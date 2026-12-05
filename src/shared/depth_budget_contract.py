from __future__ import annotations


BOUNDED_UNPROVEN_CACHE_MODES = frozenset(
    {
        "COLD_OR_UNPROVEN_CACHE_BUDGET_ONLY",
        "STABLE_CACHE_TAIL_ENVELOPE_MISS_BUDGET_ONLY",
        "ESTIMATOR_UNAVAILABLE_MODEL_AUTHORITY",
        "LOCAL_UNCALIBRATED_PREFILL_OBSERVE_ONLY",
    }
)

MIN_REASONING_ACT_OUTPUT_TOKENS = 4096
MIN_CORRECTIVE_OUTPUT_TOKENS = 2048


def minimum_useful_output_tokens(*, run_mode: str, requested_output_tokens: int) -> int:
    """Return the non-negotiable output-liveness floor for a Primary phase."""

    requested = int(requested_output_tokens)
    if requested <= 0:
        raise ValueError("requested output tokens must be positive")
    mode = str(run_mode).upper()
    floor = (
        MIN_REASONING_ACT_OUTPUT_TOKENS
        if mode == "ACT"
        else MIN_CORRECTIVE_OUTPUT_TOKENS
    )
    return min(requested, floor)


def bounded_unproven_cache_output_cap(
    *,
    prediction_mode: str,
    soft_budget_ms: float,
    overhead_guard_ms: float,
    review_guard_ms: float,
    decode_tps_floor: float,
    minimum_output_tokens: int,
):
    """Return a deadline-bounded output cap when prompt cost is not authoritative.

    A controller restart erases its in-memory cache evidence but does not erase
    the external endpoint's prompt cache. A full-cold forecast is therefore
    optimization evidence, not sufficient proof that compute cannot fit. The
    same rule applies when an OpenAI-compatible black-box endpoint does not
    expose llama-specific template/tokenizer endpoints. It also applies when
    local fallback throughput values have no accepted target-hardware receipt:
    those values are observability hints, not pre-compute rejection authority.

    In those modes, charge the immutable call budget for downstream guards and
    decode, but do not subtract an unproved prompt forecast. Returning the
    minimum token count itself is unsafe for reasoning-capable models: the
    entire allowance can be consumed by private reasoning, leaving neither
    public content nor a tool call. The caller supplies a mode-specific minimum
    useful generation contract and the returned cap uses all remaining bounded
    decode capacity.
    """

    if prediction_mode not in BOUNDED_UNPROVEN_CACHE_MODES or decode_tps_floor <= 0:
        return None
    if minimum_output_tokens <= 0:
        return None
    available_decode_ms = (
        float(soft_budget_ms)
        - max(0.0, float(overhead_guard_ms))
        - max(0.0, float(review_guard_ms))
    )
    if available_decode_ms <= 0:
        return None
    cap = int(available_decode_ms * float(decode_tps_floor) / 1000.0)
    if cap < int(minimum_output_tokens):
        return None
    return cap
