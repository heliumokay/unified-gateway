from __future__ import annotations

import math
import threading
from dataclasses import dataclass
from typing import Any, Iterable

MINIMUM_USABLE_ACT_FLOOR_MS = 90_000
FINALIZE_RESERVE_FLOOR_MS = 120_000
ACT_BOOTSTRAP_BACKEND_P95_MS = 72_812
FINALIZE_BOOTSTRAP_BACKEND_P99_MS = 74_526
SAFETY_MARGIN_MS = 15_000
TELEMETRY_MIN_SAMPLES = 20
TELEMETRY_MAX_WINDOW = 64
CONTROLLER_POLICY_GENERATION = "governance-budget-runtime_metadatad/1"


@dataclass(frozen=True, slots=True)
class TelemetryScope:
    model_profile: str
    model_generation: int
    controller_policy_generation: str = CONTROLLER_POLICY_GENERATION

    @property
    def key(self) -> str:
        return f"{self.model_profile}:{self.model_generation}:{self.controller_policy_generation}"


def _nearest_rank(values: Iterable[float], percentile: float) -> float:
    seq = sorted(float(x) for x in values)
    if not seq:
        raise ValueError("EMPTY_SAMPLE")
    rank = max(1, math.ceil(float(percentile) * len(seq)))
    return seq[rank - 1]


def _valid_nonnegative(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(float(value)) and float(value) >= 0


def protocol_repair_admission_ms(evaluation: dict[str, Any], transport_guard_ms: int = 0) -> int:
    """Live remaining required before a non-finalize Primary start.

    PROTOCOL_REPAIR uses this sum. ACT and REPLAN use it too; it is the
    existing decide_primary_start predicate, not a second budget.
    """
    return (
        int(evaluation["minimum_usable_act_ms"])
        + int(evaluation["predicted_finalize_reserve_ms"])
        + max(0, int(transport_guard_ms))
    )


def repair_handoff_plan(
    *,
    horizon_seconds: float,
    evaluation: dict[str, Any],
    transport_guard_ms: int,
    reserves_already_deducted: Iterable[str],
    poll_seconds: float,
    min_observe_seconds: float,
) -> dict[str, Any]:
    """Latest handoff that can still pass protocol_repair_admission_ms.

    reserves_already_deducted names the parts of that sum already removed
    from this horizon. They are subtracted once. The width is the transport
    guard when that guard is one of those removed parts: it is the time from
    the reader decision through interrupt, queue, and readmission, and it is
    not added to the admission sum again. A width that does not exceed one
    poll is not an interval. The plan is not permission to dispatch later.
    """
    minimum_act_ms = int(evaluation["minimum_usable_act_ms"])
    finalize_ms = int(evaluation["predicted_finalize_reserve_ms"])
    transport_ms = max(0, int(transport_guard_ms))
    admission_ms = protocol_repair_admission_ms(evaluation, transport_ms)
    names = {str(item) for item in reserves_already_deducted}
    known = {"minimum_usable_act", "finalize_reserve", "transport_guard"}
    unknown = names - known
    if unknown:
        raise ValueError("unknown reserve already deducted: " + ",".join(sorted(unknown)))
    deducted_ms = 0
    if "minimum_usable_act" in names:
        deducted_ms += minimum_act_ms
    if "finalize_reserve" in names:
        deducted_ms += finalize_ms
    if "transport_guard" in names:
        deducted_ms += transport_ms
    required_ms = admission_ms - deducted_ms
    poll = max(0.05, float(poll_seconds))
    width_seconds = (transport_ms / 1000.0) if "transport_guard" in names and transport_ms > 0 else 0.0
    horizon = max(0.0, float(horizon_seconds))
    required_seconds = required_ms / 1000.0
    observe = max(0.0, float(min_observe_seconds))
    window_end = horizon - required_seconds
    window_start = window_end - width_seconds
    usable_width = width_seconds > poll
    fits_observation = window_start >= observe and window_end > window_start
    feasible = usable_width and required_ms >= 0 and fits_observation and window_end <= horizon + 1e-9
    return {
        "feasible": feasible,
        "admission_ms": admission_ms,
        "required_horizon_seconds": required_seconds,
        "reserves_already_deducted": sorted(names),
        "deducted_ms": deducted_ms,
        "handoff_width_seconds": width_seconds if usable_width else 0.0,
        "window_start_seconds": window_start if feasible else None,
        "window_end_seconds": window_end if feasible else None,
        "min_observe_seconds": observe,
        "horizon_seconds": horizon,
        "poll_seconds": poll,
        "plan_is_dispatch_permit": False,
        "inequality": (
            f"horizon_seconds {horizon:.3f} >= min_observe_seconds {observe:.3f}"
            f" + required_horizon_seconds {required_seconds:.3f}"
            f" + handoff_width_seconds {width_seconds:.3f}"
            f" and handoff_width_seconds > poll_seconds {poll:.3f}"
        ),
    }


class BudgetTelemetry:
    """Process-local rolling estimator scoped by model/policy generation.

    Restart deliberately falls back to bootstrap floors; telemetry is an
    optimization input, never deadline authority. Only successful backend
    responses are observed by the controller.
    """

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._act_backend: dict[TelemetryScope, list[float]] = {}
        self._finalize_backend: dict[TelemetryScope, list[float]] = {}
        self._admission: dict[TelemetryScope, list[float]] = {}
        self._last: dict[str, Any] | None = None

    @staticmethod
    def _append(store: dict[TelemetryScope, list[float]], scope: TelemetryScope, value: float) -> bool:
        if not _valid_nonnegative(value):
            return False
        bucket = store.setdefault(scope, [])
        bucket.append(float(value))
        if len(bucket) > TELEMETRY_MAX_WINDOW:
            del bucket[:-TELEMETRY_MAX_WINDOW]
        return True

    def observe_backend(
        self,
        scope: TelemetryScope,
        *,
        mode: str,
        backend_wall_ms: float | None,
        queue_admission_upper_bound_ms: float | None,
    ) -> dict[str, bool]:
        mode_name = str(mode).upper()
        with self._lock:
            act_added = False
            finalize_added = False
            admission_added = False
            if backend_wall_ms is not None:
                if mode_name == "ACT":
                    act_added = self._append(self._act_backend, scope, float(backend_wall_ms))
                elif mode_name == "FINALIZE":
                    finalize_added = self._append(self._finalize_backend, scope, float(backend_wall_ms))
            if queue_admission_upper_bound_ms is not None:
                admission_added = self._append(self._admission, scope, float(queue_admission_upper_bound_ms))
            result = {"act_added": act_added, "finalize_added": finalize_added, "admission_added": admission_added}
            self._last = {"scope": scope.key, "mode": mode_name, **result}
            return result

    def counts(self, scope: TelemetryScope) -> dict[str, int]:
        with self._lock:
            return {
                "act": len(self._act_backend.get(scope, [])),
                "finalize": len(self._finalize_backend.get(scope, [])),
                "admission": len(self._admission.get(scope, [])),
            }

    def evaluate(self, scope: TelemetryScope) -> dict[str, Any]:
        with self._lock:
            act = list(self._act_backend.get(scope, []))
            fin = list(self._finalize_backend.get(scope, []))
            adm = list(self._admission.get(scope, []))

        act_dynamic = len(act) >= TELEMETRY_MIN_SAMPLES
        finalize_dynamic = len(fin) >= TELEMETRY_MIN_SAMPLES
        admission_dynamic = len(adm) >= TELEMETRY_MIN_SAMPLES
        act_p95 = _nearest_rank(act, 0.95) if act_dynamic else ACT_BOOTSTRAP_BACKEND_P95_MS
        fin_p99 = _nearest_rank(fin, 0.99) if finalize_dynamic else FINALIZE_BOOTSTRAP_BACKEND_P99_MS
        admission_p95 = _nearest_rank(adm, 0.95) if admission_dynamic else 0.0
        admission_p99 = _nearest_rank(adm, 0.99) if admission_dynamic else 0.0
        minimum_act = max(MINIMUM_USABLE_ACT_FLOOR_MS, math.ceil(act_p95 + admission_p95 + SAFETY_MARGIN_MS))
        finalize_reserve = max(FINALIZE_RESERVE_FLOOR_MS, math.ceil(fin_p99 + admission_p99 + SAFETY_MARGIN_MS))
        return {
            "scope": scope.key,
            "minimum_usable_act_ms": int(minimum_act),
            "predicted_finalize_reserve_ms": int(finalize_reserve),
            "act_backend_p95_ms": int(math.ceil(act_p95)),
            "finalize_backend_p99_ms": int(math.ceil(fin_p99)),
            "admission_p95_ms": int(math.ceil(admission_p95)),
            "admission_p99_ms": int(math.ceil(admission_p99)),
            "sample_counts": {"act": len(act), "finalize": len(fin), "admission": len(adm)},
            "dynamic": {"act": act_dynamic, "finalize": finalize_dynamic, "admission": admission_dynamic},
        }

    @staticmethod
    def decide_primary_start(
        *, mode: str, remaining_ms: int, evaluation: dict[str, Any], transport_guard_ms: int = 0
    ) -> tuple[int, str]:
        remaining = int(remaining_ms)
        transport_guard = max(0, int(transport_guard_ms))
        if remaining <= 0:
            return 410, "run_step_expired"
        mode_name = str(mode).upper()
        reserve = int(evaluation["predicted_finalize_reserve_ms"])
        if mode_name == "FINALIZE":
            if remaining < reserve + transport_guard:
                return 503, "insufficient_finalize_budget"
            return 200, "finalize_started"
        if remaining < protocol_repair_admission_ms(evaluation, transport_guard):
            return 503, "insufficient_run_step_budget"
        return 200, "primary_started"

    @staticmethod
    def kernel_safe_finalize_allowed(*, remaining_ms: int) -> tuple[int, str]:
        if int(remaining_ms) <= 0:
            return 410, "run_step_expired"
        return 200, "kernel_safe_finalize"

    def status(self, scope: TelemetryScope | None = None) -> dict[str, Any]:
        with self._lock:
            known = sorted({s.key for s in set(self._act_backend) | set(self._finalize_backend) | set(self._admission)})
            last = dict(self._last) if self._last else None
        out: dict[str, Any] = {
            "controller_policy_generation": CONTROLLER_POLICY_GENERATION,
            "bootstrap": {
                "minimum_usable_act_ms": MINIMUM_USABLE_ACT_FLOOR_MS,
                "predicted_finalize_reserve_ms": FINALIZE_RESERVE_FLOOR_MS,
                "act_backend_p95_ms": ACT_BOOTSTRAP_BACKEND_P95_MS,
                "finalize_backend_p99_ms": FINALIZE_BOOTSTRAP_BACKEND_P99_MS,
                "safety_margin_ms": SAFETY_MARGIN_MS,
            },
            "telemetry_min_samples": TELEMETRY_MIN_SAMPLES,
            "telemetry_max_window": TELEMETRY_MAX_WINDOW,
            "known_scopes": known,
            "last_observation": last,
        }
        if scope is not None:
            out["current"] = self.evaluate(scope)
        return out
