from __future__ import annotations

import hashlib
import math
from dataclasses import replace
from threading import Lock
from typing import Any, Dict, Tuple

from .taxonomy import (
    REGIME_SEVERITY,
    EnergyWeights,
    Regime,
    TelemetryLimits,
    TelemetryReading,
)

try:  # numpy powers the reservoir only; everything else is stdlib
    import numpy as np
except BaseException:  # pragma: no cover - environment dependent
    np = None


# STOCHASTIC TELEMETRY ANALYSIS & CONTROL THEORY ENERGY
# ============================================================
class RunningStats:
    """Running mean and standard deviation, updated one sample at a time."""

    def __init__(self) -> None:
        self.sample_count = 0
        self.running_mean = 0.0
        self.sum_of_squares = 0.0

    def process_sample(self, value: float) -> None:
        self.sample_count += 1
        deviation = value - self.running_mean
        self.running_mean += deviation / self.sample_count
        self.sum_of_squares += deviation * (value - self.running_mean)

    def calculate_standard_deviation(self) -> float:
        if self.sample_count < 2:
            return 1e-9
        return math.sqrt(self.sum_of_squares / (self.sample_count - 1))


class ThreadSafeStats:
    """Holds one running statistics tracker per telemetry metric, behind a lock."""

    def __init__(self) -> None:
        self.mutex_lock = Lock()
        self.metric_trackers = {
            "latency": RunningStats(),
            "abort": RunningStats(),
            "reentry": RunningStats(),
            "load": RunningStats(),
            "determinism": RunningStats(),
        }

    def register_payload(
        self, payload: TelemetryReading
    ) -> Dict[str, Tuple[float, float]]:
        with self.mutex_lock:
            self.metric_trackers["latency"].process_sample(payload.latency)
            self.metric_trackers["abort"].process_sample(payload.abort_rate)
            self.metric_trackers["reentry"].process_sample(payload.reentry_rate)
            self.metric_trackers["load"].process_sample(payload.load_depth)
            self.metric_trackers["determinism"].process_sample(
                payload.determinism_index
            )
            return self.generate_snapshot()

    def generate_snapshot(self) -> Dict[str, Tuple[float, float]]:
        return {
            key: (tracker.running_mean, tracker.calculate_standard_deviation())
            for key, tracker in self.metric_trackers.items()
        }


def calculate_entropy(payload: TelemetryReading, ceilings: TelemetryLimits) -> float:
    """Calculates systemic structural uncertainty based on entropy configurations."""
    distribution_probabilities = [
        payload.latency / ceilings.MAX_LATENCY_MS,
        payload.abort_rate,
        payload.reentry_rate / ceilings.MAX_REENTRY_RATE,
        payload.load_depth / ceilings.MAX_LOAD_DEPTH,
        payload.determinism_index,
    ]
    probability_sum = sum(distribution_probabilities)
    if probability_sum == 0:
        return 0.0
    entropy_accumulation = 0.0
    for probability in distribution_probabilities:
        normalized_p = probability / probability_sum
        # A tiny share can round to zero, which has no logarithm.
        if probability > 0 and normalized_p > 0:
            entropy_accumulation -= normalized_p * math.log2(normalized_p)
    return entropy_accumulation


def calculate_deviation_score(
    payload: TelemetryReading,
    stats: Dict[str, Tuple[float, float]],
    configuration: EnergyWeights,
) -> float:
    """Scores how far the latest reading sits from the recent baseline."""

    def resolve_z_score(value, mean, std_dev):
        # With no established spread there is no basis for a z-score. The
        # original fell back to the raw magnitude, which treats a large-but-
        # normal metric as a large deviation: load_depth 280 became a z-score
        # of 280 and squared to dominate the whole energy sum. A value with no
        # measurable deviation from its own baseline contributes nothing.
        if std_dev <= 1e-6:
            return 0.0
        return (value - mean) / std_dev

    return (
        configuration.weight_latency
        * resolve_z_score(payload.latency, *stats["latency"]) ** 2
        + configuration.weight_abort
        * resolve_z_score(payload.abort_rate, *stats["abort"]) ** 2
        + configuration.weight_reentry
        * resolve_z_score(payload.reentry_rate, *stats["reentry"]) ** 2
        + configuration.weight_load
        * resolve_z_score(payload.load_depth, *stats["load"]) ** 2
        + configuration.weight_determinism
        * resolve_z_score(payload.determinism_index, *stats["determinism"]) ** 2
    )


def _require_finite_numbers(payload: TelemetryReading) -> None:
    """Raise ValueError for a reading that is not a finite number (a bool is not a number)."""
    for name in (
        "latency",
        "abort_rate",
        "reentry_rate",
        "load_depth",
        "determinism_index",
    ):
        value = getattr(payload, name)
        if (
            isinstance(value, bool)
            or not isinstance(value, (int, float))
            or not math.isfinite(value)
        ):
            raise ValueError(f"telemetry {name} is not a finite number: {value!r}")


def _within_ceilings(
    payload: TelemetryReading, ceilings: TelemetryLimits
) -> TelemetryReading:
    """The reading with each value held at its ceiling.

    The statistics are shared by every partition and never forget a sample, so
    one huge value would widen the normal range until nothing looked unusual.
    """

    def hold(value: float, ceiling: float) -> float:
        return max(-ceiling, min(ceiling, value))

    return replace(
        payload,
        latency=hold(payload.latency, ceilings.MAX_LATENCY_MS),
        abort_rate=hold(payload.abort_rate, ceilings.MAX_ABORT_RATE),
        reentry_rate=hold(payload.reentry_rate, ceilings.MAX_REENTRY_RATE),
        load_depth=hold(payload.load_depth, ceilings.MAX_LOAD_DEPTH),
        determinism_index=hold(payload.determinism_index, ceilings.MAX_DETERMINISM),
    )


class RegimeClassifier:
    """Resolves operational severity buckets using control theory equations."""

    def __init__(self) -> None:
        self.analytics_orchestrator = ThreadSafeStats()

    def resolve_payload_regime(
        self, payload: TelemetryReading
    ) -> Tuple[Regime, float, float]:
        # Refused before the running statistics see it: one NaN would corrupt them for every
        # later reading, so a real surge would read NOMINAL. The kernel validates at intake;
        # this covers a direct caller of the exported classifier.
        _require_finite_numbers(payload)
        ceilings = TelemetryLimits()
        measured_latency = payload.latency
        payload = _within_ceilings(payload, ceilings)
        stats = self.analytics_orchestrator.register_payload(payload)
        computed_entropy = calculate_entropy(payload, ceilings)
        computed_energy = calculate_deviation_score(payload, stats, EnergyWeights())

        if payload.determinism_index > 0.85 and computed_energy > 3:
            return Regime.ANOMALOUS_DRIFT, computed_entropy, computed_energy
        if computed_entropy > 2.0:
            return (
                Regime.STOCHASTIC_CONFUSION,
                computed_entropy,
                computed_energy,
            )
        if payload.load_depth > 0.85 * ceilings.MAX_LOAD_DEPTH:
            return (
                Regime.RESOURCE_SATURATED,
                computed_entropy,
                computed_energy,
            )

        latency_mean, latency_std = stats["latency"]
        if measured_latency > latency_mean + 2 * latency_std:
            return Regime.TRANSIENT_SURGE, computed_entropy, computed_energy

        return Regime.NOMINAL, computed_entropy, computed_energy


class RegimeTracker:
    """Dampens systemic oscillation flips across configuration boundaries."""

    def __init__(self, calm_readings_before_recovery: int = 3) -> None:
        self.classifier_engine = RegimeClassifier()
        self.current_regime = Regime.NOMINAL
        self.calm_readings_before_recovery = max(1, calm_readings_before_recovery)
        self._calm_streak = 0
        self.mutex_lock = Lock()

    def process_telemetry_step(self, payload: TelemetryReading) -> Dict[str, Any]:
        """Escalate on the first bad reading, recover only after a sustained
        run of calmer ones.

        The recovered original could never recover at all. Its de-escalation
        branch required `self.current_regime == Regime.NOMINAL`, but
        NOMINAL is severity 1 -- the minimum -- so a strictly-lower resolved
        severity could not exist when that test was true. The branch was
        unreachable and the regime was a one-way ratchet: a system that spiked
        once stayed in the worse regime forever. See RECONSTRUCTION.md.
        """
        resolved_regime, entropy_metric, energy_metric = (
            self.classifier_engine.resolve_payload_regime(payload)
        )
        with self.mutex_lock:
            resolved_severity = REGIME_SEVERITY[resolved_regime]
            current_severity = REGIME_SEVERITY[self.current_regime]

            if resolved_severity > current_severity:
                self.current_regime = resolved_regime  # escalate at once
                self._calm_streak = 0
            elif resolved_severity < current_severity:
                self._calm_streak += 1
                if self._calm_streak >= self.calm_readings_before_recovery:
                    self.current_regime = resolved_regime  # sustained recovery
                    self._calm_streak = 0
            else:
                self._calm_streak = 0

        return {
            "operational_regime": self.current_regime.name,
            "entropy_value": entropy_metric,
            "lyapunov_energy": energy_metric,
        }


# ============================================================
# PIPELINE INTEGRATION & RECURRENT COMPUTATION LAYERS
# ============================================================
class Reservoir:
    """Provides high-dimensional state hashing matrices seeded via identity keys."""

    def __init__(self, seed_key: str, node_volume: int = 128):
        hashed_seed = int(hashlib.sha256(seed_key.encode()).hexdigest(), 16) % (2**32)
        np.random.seed(hashed_seed)
        self.node_volume = node_volume
        self.weight_recurrent = np.random.randn(node_volume, node_volume) * 0.05
        self.weight_input = np.random.randn(node_volume, 4) * 0.1
        self.state_vector = np.zeros(node_volume)
        self.weight_output = np.zeros((4, node_volume))

    def evaluate_step(self, input_vector: np.ndarray) -> np.ndarray:
        self.state_vector = np.tanh(
            self.weight_recurrent @ self.state_vector + self.weight_input @ input_vector
        )
        return self.state_vector

    def execute_training_batch(
        self, inputs_matrix: np.ndarray, targets_matrix: np.ndarray
    ) -> None:
        regularization_term = 1e-3
        augmented_inputs = np.hstack(
            [inputs_matrix, np.ones((inputs_matrix.shape[0], 1))]
        )
        self.weight_output = (
            np.linalg.pinv(
                augmented_inputs.T @ augmented_inputs
                + regularization_term * np.eye(augmented_inputs.shape[1])
            )
            @ augmented_inputs.T
            @ targets_matrix
        )
