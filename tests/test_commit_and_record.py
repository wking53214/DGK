"""A commit and its signed audit line belong together: neither input nor a failed write may leave one without the other."""

from types import MappingProxyType

import pytest

from dgk import Kernel, LedgerAuditMismatch, Provenance, RecordIncomplete

CALLER = "ops"
TOKEN = "ops-token-" + "z" * 40
OK = {
    "latency": 100.0,
    "abort_rate": 0.01,
    "reentry_rate": 0.1,
    "load_depth": 10.0,
    "determinism_index": 0.99,
}


def make(path, **kwargs):
    kernel = Kernel(log_path=str(path), **kwargs)
    kernel.callers.register(CALLER, TOKEN, ["p", "q"])
    return kernel


def run(kernel, telemetry=OK, text="fine", partition="p"):
    return kernel.process_transaction(partition, telemetry, text, CALLER, TOKEN)


def samples(kernel):
    trackers = kernel.hysteresis_chassis.classifier_engine.analytics_orchestrator.metric_trackers
    return trackers["latency"].sample_count


def recorded(kernel):
    """The commits the trail accounts for."""
    return [r["stream_sequence_index"] for r in kernel.audit_logger.replay_log_history()
            if "stream_sequence_index" in r]


# ---- Input that cannot be recorded is refused before anything changes --------


@pytest.mark.parametrize("text", [None, 123, 0, 1.5, True, [], ["a"], {"a": 1}, b"bytes", object()])
def test_text_that_is_not_a_string_is_refused_and_recorded(tmp_path, text):
    k = make(tmp_path / "a.log")
    run(k)
    result = run(k, text=text)
    assert result["transaction_status"] == "REJECTED"
    assert result["refusal_cause"] == "TEXT_INVALID"
    last = k.audit_logger.replay_log_history()[-1]
    assert (last["event"], last["cause"]) == ("refused", "TEXT_INVALID")
    assert k.ledger_store.event_count("p") == 1 and samples(k) == 1
    assert run(k)["ledger_sequence"] == 2
    k.close()
    again = make(tmp_path / "a.log")
    assert recorded(again) == [1, 2] and samples(again) == 2
    again.close()


def test_an_unauthorized_caller_is_refused_for_identity_whatever_the_text(tmp_path):
    k = make(tmp_path / "a.log")
    result = k.process_transaction("p", OK, 123, CALLER, "wrong")
    assert result["refusal_cause"] == "IDENTITY"
    k.close()


@pytest.mark.parametrize("text", ["", " ", "\x00", "\ud800", "a\u2028b", "x" * 100_000])
def test_any_string_is_still_accepted(tmp_path, text):
    k = make(tmp_path / "a.log")
    assert run(k, text=text)["transaction_status"] == "COMMITTED"
    k.close()
    make(tmp_path / "a.log").close()


@pytest.mark.parametrize("telemetry", [
    dict(OK, extra=MappingProxyType({"a": 1})),
    MappingProxyType(OK),
])
def test_telemetry_the_ledger_cannot_write_never_reaches_the_regime(tmp_path, telemetry):
    k = make(tmp_path / "a.log")
    assert run(k, telemetry)["refusal_cause"] == "TELEMETRY_INVALID"
    assert samples(k) == 0 and k.ledger_store.event_count("p") == 0
    k.close()


def test_a_number_too_long_to_write_never_reaches_the_regime(tmp_path):
    k = make(tmp_path / "a.log")
    result = run(k, dict(OK, extra=10 ** 5000))
    # Python 3.10 before 3.10.7 has no limit on digits and can record it; every later one refuses it.
    if result["transaction_status"] == "REJECTED":
        assert result["refusal_cause"] == "TELEMETRY_INVALID"
        assert samples(k) == 0
    assert recorded(k) == list(range(1, k.ledger_store.event_count("p") + 1))
    k.close()


def test_a_text_check_that_fails_leaves_no_commit_behind(tmp_path, monkeypatch):
    k = make(tmp_path / "a.log")

    def broken(_text):
        raise RuntimeError("checker bug")

    monkeypatch.setattr(k.linguistic_compliance_engine, "validate_text_stream", broken)
    with pytest.raises(RuntimeError):
        run(k)
    assert k.ledger_store.event_count("p") == 0
    k.close()


# ---- A write that fails partway stops the kernel until a restart -------------


class FailingFile:
    """Stands in for a full disk: writes the first `keep` characters, then fails. Everything else is the real file."""

    def __init__(self, real, keep):
        self._real, self._keep = real, keep

    def write(self, text):
        self._real.write(text[: self._keep])
        self._real.flush()
        raise OSError("No space left on device")

    def __getattr__(self, name):
        return getattr(self._real, name)


@pytest.mark.parametrize("keep", [0, 20, None])
def test_a_commit_whose_audit_line_fails_is_accounted_for_at_the_next_start(tmp_path, keep):
    path = tmp_path / "a.log"
    k = make(path)
    run(k)
    k.audit_logger.file_descriptor = FailingFile(k.audit_logger.file_descriptor, keep)
    with pytest.raises(OSError):
        run(k)
    assert k.ledger_store.event_count("p") == 2
    for partition in ("p", "q"):  # one lock, one trail: no partition may go on
        with pytest.raises(RecordIncomplete):
            run(k, partition=partition)
    assert k.ledger_store.event_count("p") == 2 and k.ledger_store.event_count("q") == 0
    k.close()
    again = make(path)
    assert recorded(again) == [1, 2]
    assert run(again)["ledger_sequence"] == 3
    again.close()
    make(path).close()


@pytest.mark.parametrize("keep, survives", [(0, 1), (20, 1), (None, 2)])
def test_a_ledger_line_that_fails_does_not_fork_the_chain(tmp_path, keep, survives):
    """The file may hold a commit that memory does not. Going on would reuse its sequence number."""
    path = tmp_path / "a.log"
    k = make(path)
    run(k)
    k.ledger_store._file = FailingFile(k.ledger_store._file, keep)
    with pytest.raises(OSError):
        run(k)
    with pytest.raises(RecordIncomplete):
        run(k)
    k.close()
    again = make(path)
    assert again.ledger_store.event_count("p") == survives
    assert recorded(again) == list(range(1, survives + 1))
    again.close()


def test_a_refusal_line_that_fails_does_not_damage_the_trail(tmp_path):
    path = tmp_path / "a.log"
    k = make(path)
    run(k)
    k.audit_logger.file_descriptor = FailingFile(k.audit_logger.file_descriptor, 20)
    with pytest.raises(OSError):
        run(k, text="forbidden")
    with pytest.raises(RecordIncomplete):
        run(k)
    k.close()  # writes no summary after the broken line
    again = make(path)
    assert recorded(again) == [1]
    again.close()


def test_a_refusal_does_not_stop_the_kernel(tmp_path):
    k = make(tmp_path / "a.log")
    assert run(k, text="forbidden")["transaction_status"] == "REJECTED"
    assert run(k)["transaction_status"] == "COMMITTED"
    k.close()


# ---- A missing audit line is found wherever it is -----------------------------


def commit_without_a_line(kernel, partition="p"):
    kernel.ledger_store.append_event(partition, "telemetry_update", OK, Provenance("ops", "m", "j"))


def with_a_buried_gap(path):
    """What the text check crash used to leave: commit 2 has no audit line and commit 3 does."""
    k = make(path)
    run(k)
    commit_without_a_line(k)
    run(k)
    assert recorded(k) == [1, 3]
    k.close()


def test_a_gap_with_later_commits_after_it_is_refused(tmp_path):
    with_a_buried_gap(tmp_path / "a.log")
    for _ in range(2):  # refusing writes nothing, so the answer does not change
        with pytest.raises(LedgerAuditMismatch, match=r"1 ledger events have no audit record \('p' 2\)"):
            make(tmp_path / "a.log")


def test_a_reviewed_gap_is_put_on_record_once(tmp_path):
    path = tmp_path / "a.log"
    with_a_buried_gap(path)
    k = make(path, acknowledge_unrecorded=[("p", 2)])
    last = k.audit_logger.replay_log_history()[-1]
    assert last["event"] == "acknowledged_unrecorded_commit"
    assert (last["partition_id"], last["stream_sequence_index"]) == ("p", 2)
    assert last["blockchain_hash_head"] == k.ledger_store.hash_at("p", 2)
    assert run(k)["ledger_sequence"] == 4
    k.close()
    count = len(open(path).read().splitlines())
    make(path, acknowledge_unrecorded=[("p", 2)]).close()
    make(path).close()  # and it is not needed again
    assert len(open(path).read().splitlines()) == count


def test_only_the_named_commits_are_acknowledged(tmp_path):
    path = tmp_path / "a.log"
    k = make(path)
    run(k)
    for partition in ("p", "p", "q"):
        commit_without_a_line(k, partition)
    k.close()
    for named in ([], [("p", 2)], [("q", 1)], [("p", 9), ("other", 1)]):
        with pytest.raises(LedgerAuditMismatch, match="at most one"):
            make(path, acknowledge_unrecorded=named)
    k = make(path, acknowledge_unrecorded=[("p", 2), ("p", 3)])
    events = [r.get("event") for r in k.audit_logger.replay_log_history()]
    assert events == [None, "acknowledged_unrecorded_commit", "acknowledged_unrecorded_commit",
                      "reconciled_ledger_commit"]  # the one left over is a possible crash
    k.close()


def test_an_acknowledgement_does_not_excuse_a_rewritten_commit(tmp_path):
    path = tmp_path / "a.log"
    k = make(path)
    run(k)
    run(k)
    k.close()
    ledger = str(path) + ".ledger"
    lines = open(ledger).read().splitlines()
    open(ledger, "w").write(lines[0] + "\n")
    with pytest.raises(LedgerAuditMismatch, match="cut back or rewritten"):
        make(path, acknowledge_unrecorded=[("p", 2)])
