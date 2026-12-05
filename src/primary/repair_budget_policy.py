from __future__ import annotations

from dataclasses import dataclass
import math
import os
from typing import Any

POLICY = "p1-v1.1.2-repair-reserve-stream-closure"
DEFAULT_NONFINALIZE_MAX_TOKENS = 8192
DEFAULT_ACTION_ACT_MAX_TOKENS = 4096
DEFAULT_CORRECTIVE_RESERVE_SECONDS = 300.0
DEFAULT_OUTPUT_BUDGET_TPS = 8.0
DEFAULT_OUTPUT_BUDGET_OVERHEAD_SECONDS = 30.0
MIN_REASONING_ACT_OUTPUT_TOKENS = 4096
MIN_CORRECTIVE_OUTPUT_TOKENS = 2048


class OutputBudgetInsufficient(RuntimeError):
    def __init__(self, mode: str, budget_seconds: float, minimum_tokens: int) -> None:
        super().__init__(
            f"{mode} budget cannot accommodate the minimum useful output contract"
        )
        self.mode = str(mode)
        self.budget_seconds = float(budget_seconds)
        self.minimum_tokens = int(minimum_tokens)


def _env_int(name: str, default: int, low: int, high: int) -> int:
    raw = os.environ.get(name)
    try:
        value = int(raw) if raw is not None else int(default)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{name} must be an integer") from exc
    if not low <= value <= high:
        raise ValueError(f"{name} out of range [{low}, {high}]")
    return value


def _env_float(name: str, default: float, low: float, high: float) -> float:
    raw = os.environ.get(name)
    try:
        value = float(raw) if raw is not None else float(default)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{name} must be numeric") from exc
    if not math.isfinite(value) or not low <= value <= high:
        raise ValueError(f"{name} out of range [{low}, {high}]")
    return value


def settings() -> dict[str, int | float | str]:
    return {
        "policy": POLICY,
        "nonfinalize_max_tokens": _env_int(
            "PRIMARY_NONFINALIZE_MAX_TOKENS", DEFAULT_NONFINALIZE_MAX_TOKENS, 1024, 32768
        ),
        "action_act_max_tokens": _env_int(
            "PRIMARY_ACTION_ACT_MAX_TOKENS", DEFAULT_ACTION_ACT_MAX_TOKENS, 1024, 8192
        ),
        "corrective_reserve_seconds": _env_float(
            "PRIMARY_CORRECTIVE_RESERVE_SECONDS",
            DEFAULT_CORRECTIVE_RESERVE_SECONDS,
            0.0,
            900.0,
        ),
        "output_budget_tps": _env_float(
            "PRIMARY_OUTPUT_BUDGET_TPS", DEFAULT_OUTPUT_BUDGET_TPS, 1.0, 128.0
        ),
        "output_budget_overhead_seconds": _env_float(
            "PRIMARY_OUTPUT_BUDGET_OVERHEAD_SECONDS",
            DEFAULT_OUTPUT_BUDGET_OVERHEAD_SECONDS,
            0.0,
            300.0,
        ),
    }


def action_surface_present(backend_obj: dict[str, Any]) -> bool:
    """Return whether this ACT can legally produce a Cursor tool action.

    The model adapter removes tools when the canonical client requested
    tool_choice=none.  Therefore a non-empty backend tools list is a bounded,
    protocol-derived action surface; no semantic intent inference is used.
    """
    tools = backend_obj.get("tools")
    return isinstance(tools, list) and any(isinstance(item, dict) for item in tools)


def minimum_useful_output_tokens(*, run_mode: str, requested_output_tokens: int) -> int:
    requested = int(requested_output_tokens)
    if requested <= 0:
        raise ValueError("requested output tokens must be positive")
    floor = (
        MIN_REASONING_ACT_OUTPUT_TOKENS
        if str(run_mode).upper() == "ACT"
        else MIN_CORRECTIVE_OUTPUT_TOKENS
    )
    return min(requested, floor)


@dataclass(frozen=True, slots=True)
class OutputShape:
    effective_max_tokens: int
    requested_max_tokens: int | None
    soft_budget_seconds: float | None
    minimum_useful_output_tokens: int
    action_surface: bool
    corrective_reserve_seconds: float
    output_budget_tps: float
    output_budget_overhead_seconds: float
    budget_token_cap: int | None
    phase_token_cap: int
    effective_call_budget_seconds: float | None

    def telemetry(self) -> dict[str, Any]:
        return {
            "policy": POLICY,
            "requested_max_tokens": self.requested_max_tokens,
            "effective_max_tokens": self.effective_max_tokens,
            "soft_budget_seconds": self.soft_budget_seconds,
            "minimum_useful_output_tokens": self.minimum_useful_output_tokens,
            "action_surface": self.action_surface,
            "corrective_reserve_seconds": self.corrective_reserve_seconds,
            "output_budget_tps": self.output_budget_tps,
            "output_budget_overhead_seconds": self.output_budget_overhead_seconds,
            "budget_token_cap": self.budget_token_cap,
            "phase_token_cap": self.phase_token_cap,
            "effective_call_budget_seconds": self.effective_call_budget_seconds,
        }


def shape_request(
    backend_obj: dict[str, Any],
    *,
    run_mode: str,
    soft_budget_seconds: float | None,
    nonfinalize_cap_tokens: int | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Bound action output and reserve time for a corrective phase. Refuse dispatch when
    the minimum useful output does not fit."""
    mode = str(run_mode).upper()
    if mode == "FINALIZE":
        requested = backend_obj.get("max_tokens")
        return backend_obj, {
            "policy": POLICY,
            "changed": False,
            "requested_max_tokens": requested,
            "effective_max_tokens": requested,
            "soft_budget_seconds": soft_budget_seconds,
            "action_surface": action_surface_present(backend_obj),
            "effective_call_budget_seconds": soft_budget_seconds,
        }

    cfg = settings()
    requested_raw = backend_obj.get("max_tokens")
    requested = (
        int(requested_raw)
        if isinstance(requested_raw, int)
        and not isinstance(requested_raw, bool)
        and requested_raw > 0
        else int(cfg["nonfinalize_max_tokens"])
    )
    useful_floor = minimum_useful_output_tokens(
        run_mode=mode, requested_output_tokens=requested
    )
    action_surface = mode == "ACT" and action_surface_present(backend_obj)
    phase_cap = int(cfg["nonfinalize_max_tokens"])
    if nonfinalize_cap_tokens is not None:
        phase_cap = min(phase_cap, max(1, int(nonfinalize_cap_tokens)))
    reserve = 0.0
    if action_surface:
        phase_cap = min(phase_cap, int(cfg["action_act_max_tokens"]))
        reserve = float(cfg["corrective_reserve_seconds"])

    budget_cap: int | None = None
    effective_call_budget_seconds = (
        None if soft_budget_seconds is None else float(soft_budget_seconds)
    )
    if soft_budget_seconds is not None:
        usable = (
            float(soft_budget_seconds)
            - float(cfg["output_budget_overhead_seconds"])
            - reserve
        )
        budget_cap = max(0, int(usable * float(cfg["output_budget_tps"])))
        if action_surface:
            # The watchdog itself must preserve the corrective reserve; token
            # sizing alone is not sufficient when observed decode throughput
            # falls below the planning floor.
            effective_call_budget_seconds = max(0.0, float(soft_budget_seconds) - reserve)
        if budget_cap < useful_floor:
            raise OutputBudgetInsufficient(mode, float(soft_budget_seconds), useful_floor)

    effective = min(requested, phase_cap)
    if budget_cap is not None:
        effective = min(effective, budget_cap)
    if effective < useful_floor:
        raise OutputBudgetInsufficient(
            mode, float(soft_budget_seconds or 0.0), useful_floor
        )

    shaped = dict(backend_obj)
    shaped["max_tokens"] = int(effective)
    decision = OutputShape(
        effective_max_tokens=int(effective),
        requested_max_tokens=(
            int(requested_raw)
            if isinstance(requested_raw, int)
            and not isinstance(requested_raw, bool)
            and requested_raw > 0
            else None
        ),
        soft_budget_seconds=(
            None if soft_budget_seconds is None else float(soft_budget_seconds)
        ),
        minimum_useful_output_tokens=int(useful_floor),
        action_surface=bool(action_surface),
        corrective_reserve_seconds=float(reserve),
        output_budget_tps=float(cfg["output_budget_tps"]),
        output_budget_overhead_seconds=float(
            cfg["output_budget_overhead_seconds"]
        ),
        budget_token_cap=budget_cap,
        phase_token_cap=int(phase_cap),
        effective_call_budget_seconds=effective_call_budget_seconds,
    )
    info = decision.telemetry()
    info["changed"] = shaped != backend_obj
    return shaped, info
