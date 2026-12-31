"""A commit and its signed audit line belong together: neither input nor a failed write may leave one without the other."""

from types import MappingProxyType

import pytest

from dgk import Kernel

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
