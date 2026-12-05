from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class BackendAdmissionSample:
    backend_wall_ms: float
    model_accounted_ms: float | None
    queue_admission_upper_bound_ms: float | None
    timing_complete: bool


def derive_backend_admission_sample(
    *,
    backend_wall_ms: float,
    prompt_ms: float | int | None,
    predicted_ms: float | int | None,
) -> BackendAdmissionSample:
    """Derive a conservative queue/admission upper bound.

    llama.cpp's prompt_ms + predicted_ms account for model-side prefill/decode.
    The caller-measured wall clock also contains connect/transport/serialization,
    so the non-model residual is deliberately named an *upper bound* rather than
    exact queue latency. This is telemetry only and carries no deadline authority.
    """
    wall = max(0.0, float(backend_wall_ms))
    complete = (
        isinstance(prompt_ms, (int, float)) and not isinstance(prompt_ms, bool)
        and isinstance(predicted_ms, (int, float)) and not isinstance(predicted_ms, bool)
    )
    if not complete:
        return BackendAdmissionSample(
            backend_wall_ms=wall,
            model_accounted_ms=None,
            queue_admission_upper_bound_ms=None,
            timing_complete=False,
        )
    model = max(0.0, float(prompt_ms)) + max(0.0, float(predicted_ms))
    residual = max(0.0, wall - model)
    return BackendAdmissionSample(
        backend_wall_ms=wall,
        model_accounted_ms=model,
        queue_admission_upper_bound_ms=residual,
        timing_complete=True,
    )
