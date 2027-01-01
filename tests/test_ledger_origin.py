"""Someone who can write the ledger file but lacks the audit key cannot get an event onto the signed trail."""

import json
import uuid

import pytest

from dgk import Kernel, LedgerAuditMismatch, Provenance, Sha256Chain
from dgk.taxonomy import Event

CALLER = "ops"
TOKEN = "ops-token-" + "z" * 40
OK = {
    "latency": 100.0,
    "abort_rate": 0.01,
    "reentry_rate": 0.1,
    "load_depth": 10.0,
    "determinism_index": 0.99,
}
PROV = Provenance(CALLER, "CENTRAL_ORCHESTRATION_MANIFEST", "Automated ingestion block commit")


def make(path, **kwargs):
    kernel = Kernel(log_path=str(path), **kwargs)
    kernel.callers.register(CALLER, TOKEN, ["p", "q"])
    return kernel


def run(kernel, partition="p"):
    return kernel.process_transaction(partition, OK, "fine", CALLER, TOKEN)


def started(path, commits=2):
    k = make(path)
    for _ in range(commits):
        run(k)
    k.close()
    return str(path) + ".ledger"


def rows(ledger):
    return [json.loads(line) for line in open(ledger).read().splitlines()]


def save(ledger, lines):
    open(ledger, "w").write("".join(json.dumps(r, sort_keys=True) + "\n" for r in lines))


def forged(previous, sequence, partition="p", event_type="telemetry_update", delta=OK, **extra):
    """A ledger line with a correct chain hash, which needs no key."""
    event = Event(str(uuid.uuid4()), partition, sequence, event_type, delta, PROV)
    return {
        "event_id": event.event_id,
        "entity_id": partition,
        "sequence_no": sequence,
        "event_type": event_type,
        "delta": delta,
        "actor_id": PROV.actor_id,
        "policy_id": PROV.policy_id,
        "justification": PROV.justification,
        "hash": Sha256Chain().compute_hash(previous, event),
        **extra,
    }


def refused(path, **kwargs):
    """The start is refused and leaves the signed trail as it was."""
    before = open(path).read()
    with pytest.raises(LedgerAuditMismatch, match="not signed with the audit key"):
        make(path, **kwargs)
    assert open(path).read() == before


@pytest.mark.parametrize("event_type, delta", [
    ("telemetry_update", dict(OK, latency=99999.0)),
    ("status_change", {"status": "CRITICAL"}),
])
def test_an_added_event_is_refused(tmp_path, event_type, delta):
    path = tmp_path / "a.log"
    ledger = started(path)
    lines = rows(ledger)
    save(ledger, lines + [forged(lines[-1]["hash"], 3, event_type=event_type, delta=delta)])
    refused(path)
    refused(path)  # trying again does not wear it down


def test_a_first_event_for_a_new_partition_is_refused(tmp_path):
    path = tmp_path / "a.log"
    ledger = started(path)
    save(ledger, rows(ledger) + [forged("GENESIS", 1, partition="new")])
    refused(path)


@pytest.mark.parametrize("signature", ["copied", "", None, 7, ["x"], {"a": 1}, "\u00e9", "\ud800", "0" * 64])
def test_a_made_up_or_copied_signature_is_refused(tmp_path, signature):
    path = tmp_path / "a.log"
    ledger = started(path)
    lines = rows(ledger)
    if signature == "copied":
        signature = lines[-1]["signature"]
    save(ledger, lines + [forged(lines[-1]["hash"], 3, signature=signature)])
    refused(path)


def test_cutting_the_trail_back_does_not_let_the_newest_commit_be_replaced(tmp_path):
    path = tmp_path / "a.log"
    ledger = started(path)
    lines = rows(ledger)
    trail = open(path).read().splitlines()
    open(path, "w").write(trail[0] + "\n")
    replacement = forged(lines[0]["hash"], 2, delta=dict(OK, latency=1.0), signature=lines[1]["signature"])
    save(ledger, [lines[0], replacement])
    refused(path)


def test_a_real_crash_is_still_settled_by_itself(tmp_path):
    path = tmp_path / "a.log"
    k = make(path)
    run(k)

    def crash(record):
        raise KeyboardInterrupt

    k.audit_logger.append_record = crash
    with pytest.raises(KeyboardInterrupt):
        run(k)
    k.audit_logger.close_stream()
    k.ledger_store.close()
    k = make(path)
    last = k.audit_logger.replay_log_history()[-1]
    assert (last["event"], last["stream_sequence_index"]) == ("reconciled_ledger_commit", 2)
    assert run(k)["ledger_sequence"] == 3
    k.close()


def test_a_ledger_from_an_older_version_still_opens(tmp_path):
    path = tmp_path / "a.log"
    ledger = started(path)
    save(ledger, [{k: v for k, v in r.items() if k != "signature"} for r in rows(ledger)])
    k = make(path)
    assert run(k)["ledger_sequence"] == 3
    k.close()
    assert ["signature" in r for r in rows(ledger)] == [False, False, True]
    make(path).close()


def test_an_unsigned_commit_a_person_reviewed_is_recorded_as_unsigned(tmp_path):
    path = tmp_path / "a.log"
    ledger = started(path)
    lines = rows(ledger)
    save(ledger, lines + [forged(lines[-1]["hash"], 3)])
    k = make(path, acknowledge_unrecorded=[("p", 3)])
    k.ledger_store.append_event("q", "telemetry_update", OK, PROV)
    k.close()
    k = make(path, acknowledge_unrecorded=[("q", 1)])
    noted = [r for r in k.audit_logger.replay_log_history()
             if r.get("event") == "acknowledged_unrecorded_commit"]
    assert [(r["partition_id"], r["ledger_signature_valid"]) for r in noted] == [("p", False), ("q", True)]
    k.close()
