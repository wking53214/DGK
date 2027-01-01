"""One extreme reading must not blind the regime classifier, which every partition shares."""

import math

import pytest

from dgk import Kernel, RegimeClassifier, RegimeTracker, TelemetryReading

FIELDS = ("latency", "abort_rate", "reentry_rate", "load_depth", "determinism_index")
CEILINGS = (600.0, 1.0, 10.0, 5000.0, 1.0)
CALM = dict(zip(FIELDS, (100.0, 0.008, 0.04, 280.0, 0.99)))
SURGE = dict(CALM, latency=490.0, load_depth=4200.0, abort_rate=0.24)


def make(path):
    k = Kernel(log_path=str(path))
    k.callers.register("one", "1" * 40, ["p"])
    k.callers.register("two", "2" * 40, ["q"])
    return k


def run(kernel, telemetry, caller="one"):
    partition, token = {"one": ("p", "1" * 40), "two": ("q", "2" * 40)}[caller]
    return kernel.process_transaction(partition, telemetry, "fine", caller, token)


def normal(i):
    return dict(CALM, latency=100 + i % 3, load_depth=280 + i % 5, abort_rate=0.008 + 0.001 * (i % 2))


@pytest.mark.parametrize("restart", [False, True], ids=["running", "restarted"])
@pytest.mark.parametrize("before", [0, 30], ids=["first", "later"])
@pytest.mark.parametrize("value", [1e4, 1e6, 1e200, 1.7e308], ids=repr)
def test_a_surge_is_still_seen_after_another_callers_extreme_reading(tmp_path, value, before, restart):
    k = make(tmp_path / "a.log")
    for i in range(before):
        run(k, normal(i))
    assert run(k, dict.fromkeys(FIELDS, value), "two")["refusal_cause"] == "HEALTH_LIMIT"
    for i in range(30):
        assert run(k, normal(i))["transaction_status"] == "COMMITTED"
    assert k.hysteresis_chassis.current_regime.name == "NOMINAL"
    if restart:
        k.close()
        k = make(tmp_path / "a.log")
    assert run(k, SURGE)["stability_profile"]["operational_regime"] == "ANOMALOUS_DRIFT"
    k.close()


@pytest.mark.parametrize("telemetry", [
    dict.fromkeys(FIELDS, 1.7e308),
    dict(CALM, abort_rate=5e-324, load_depth=5000.0, latency=499.0),
    dict(CALM, load_depth=1.7e308),
], ids=["huge", "tiny", "huge load"])
def test_an_extreme_reading_is_answered_and_recorded(tmp_path, telemetry):
    k = make(tmp_path / "a.log")
    result = run(k, telemetry)
    assert result["transaction_status"] in ("COMMITTED", "REJECTED")
    records = k.audit_logger.replay_log_history()
    assert len(records) == 1
    assert records[0]["telemetry_reading"] == telemetry  # the real value, not the ceiling
    assert all(math.isfinite(v) for v in k.hysteresis_chassis.classifier_engine
               .analytics_orchestrator.generate_snapshot()["latency"])
    k.close()


def test_a_restart_rebuilds_the_same_statistics(tmp_path):
    def snapshot(kernel):
        return kernel.hysteresis_chassis.classifier_engine.analytics_orchestrator.generate_snapshot()

    k = make(tmp_path / "a.log")
    for telemetry in (CALM, dict.fromkeys(FIELDS, 1.7e308), SURGE, dict(CALM, latency=1e9)):
        run(k, telemetry)
    k.close()
    again = make(tmp_path / "a.log")
    assert snapshot(again) == snapshot(k)
    assert again.hysteresis_chassis.current_regime is k.hysteresis_chassis.current_regime
    again.close()


@pytest.mark.parametrize("sign", [1, -1])
def test_the_exported_classifier_holds_values_at_their_ceilings(sign):
    extreme, ceiling = RegimeClassifier(), RegimeClassifier()
    extreme.resolve_payload_regime(TelemetryReading(*[sign * 1e300] * 5))
    ceiling.resolve_payload_regime(TelemetryReading(*[sign * c for c in CEILINGS]))
    assert (extreme.analytics_orchestrator.generate_snapshot()
            == ceiling.analytics_orchestrator.generate_snapshot())


def test_latency_past_its_ceiling_still_counts_as_a_surge():
    """Normal latency near the ceiling leaves no room under it, so the surge check uses the real value."""
    tracker = RegimeTracker()
    for i in range(20):
        tracker.process_telemetry_step(TelemetryReading(**dict(CALM, latency=450.0 + 100 * (i % 2))))
    reading = TelemetryReading(**dict(CALM, latency=5000.0))
    assert tracker.process_telemetry_step(reading)["operational_regime"] == "TRANSIENT_SURGE"
