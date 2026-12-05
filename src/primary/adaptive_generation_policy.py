from __future__ import annotations

import math
import os
from typing import Any

from budget_policy import repair_handoff_plan

POLICY = "o7-phase-reader-observation/1"
DEFAULT_RECOVERY_DECODE_TPS = 8.0
DEFAULT_RECOVERY_WARM_PREFILL_SECONDS = 60.0
DEFAULT_RECOVERY_OVERHEAD_SECONDS = 30.0
DEFAULT_FUNCTION_RECOVERY_TOKENS = 1024
DEFAULT_CUSTOM_RECOVERY_TOKENS = 4096
DEFAULT_TEXT_RECOVERY_TOKENS = 1536
DEFAULT_MIN_REASONING_OBSERVE_SECONDS = 120.0
DEFAULT_PHASE_ENFORCEMENT = "shadow"


class OutputBudgetInsufficient(RuntimeError):
    def __init__(self, mode: str, budget_seconds: float, minimum_tokens: int) -> None:
        super().__init__(f"{mode} budget cannot accommodate the bounded output contract")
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


def _env_choice(name: str, default: str, choices: set[str]) -> str:
    value = os.environ.get(name, default).strip().lower()
    if value not in choices:
        raise ValueError(f"{name} must be one of {sorted(choices)}")
    return value


def settings() -> dict[str, int | float | str]:
    return {
        "policy": POLICY,
        "phase_enforcement": _env_choice(
            "PRIMARY_PHASE_AWARE_ENFORCEMENT", DEFAULT_PHASE_ENFORCEMENT, {"off", "shadow", "enforce"}
        ),
        "recovery_decode_tps": _env_float(
            "PRIMARY_ACTION_RECOVERY_DECODE_TPS", DEFAULT_RECOVERY_DECODE_TPS, 1.0, 128.0
        ),
        "recovery_warm_prefill_seconds": _env_float(
            "PRIMARY_ACTION_RECOVERY_WARM_PREFILL_SECONDS",
            DEFAULT_RECOVERY_WARM_PREFILL_SECONDS,
            0.0,
            600.0,
        ),
        "recovery_overhead_seconds": _env_float(
            "PRIMARY_ACTION_RECOVERY_OVERHEAD_SECONDS",
            DEFAULT_RECOVERY_OVERHEAD_SECONDS,
            0.0,
            300.0,
        ),
        "function_recovery_tokens": _env_int(
            "PRIMARY_FUNCTION_RECOVERY_TOKENS", DEFAULT_FUNCTION_RECOVERY_TOKENS, 128, 8192
        ),
        "custom_recovery_tokens": _env_int(
            "PRIMARY_CUSTOM_RECOVERY_TOKENS", DEFAULT_CUSTOM_RECOVERY_TOKENS, 512, 16384
        ),
        "text_recovery_tokens": _env_int(
            "PRIMARY_TEXT_RECOVERY_TOKENS", DEFAULT_TEXT_RECOVERY_TOKENS, 256, 8192
        ),
        "min_reasoning_observe_seconds": _env_float(
            "PRIMARY_MIN_REASONING_OBSERVE_SECONDS",
            DEFAULT_MIN_REASONING_OBSERVE_SECONDS,
            0.0,
            900.0,
        ),
    }


def action_surface_present(backend_obj: dict[str, Any]) -> bool:
    tools = backend_obj.get("tools")
    return isinstance(tools, list) and any(isinstance(item, dict) for item in tools)


def _tool_name(item: dict[str, Any]) -> str:
    function = item.get("function")
    if isinstance(function, dict) and isinstance(function.get("name"), str):
        return function["name"]
    if isinstance(item.get("name"), str):
        return item["name"]
    custom = item.get("custom")
    if isinstance(custom, dict) and isinstance(custom.get("name"), str):
        return custom["name"]
    return ""


def _explicit_tool_choice_name(backend_obj: dict[str, Any]) -> str:
    choice = backend_obj.get("tool_choice")
    if not isinstance(choice, dict):
        return ""
    for key in ("function", "custom"):
        value = choice.get(key)
        if isinstance(value, dict) and isinstance(value.get("name"), str):
            return str(value["name"])
    if isinstance(choice.get("name"), str):
        return str(choice["name"])
    return ""


def _is_custom_or_patch_tool(item: dict[str, Any]) -> bool:
    return (
        str(item.get("type") or "").lower() == "custom"
        or _tool_name(item).lower() in {"applypatch", "apply_patch"}
    )


def custom_action_surface_present(backend_obj: dict[str, Any]) -> bool:
    """Return true only when the current choice commits to a custom action.

    Cursor commonly exposes ApplyPatch alongside many ordinary tools while
    ``tool_choice=auto``.  Treating mere availability as proof that the next
    candidate must reserve a 4096-token custom payload would force an early
    reasoning-only recovery on almost every Agent turn.  The large custom
    floor is therefore used only for an explicitly selected custom tool, or
    for a required turn whose lowered backend surface contains exactly one
    custom/ApplyPatch tool.  Auto/multi-tool turns use the ordinary function
    floor but may still consume a larger time-derived recovery cap.
    """
    tools = [item for item in (backend_obj.get("tools") or []) if isinstance(item, dict)]
    if not tools:
        return False
    selected = _explicit_tool_choice_name(backend_obj).lower()
    if selected:
        return selected in {"applypatch", "apply_patch"} or any(
            _tool_name(item).lower() == selected and _is_custom_or_patch_tool(item)
            for item in tools
        )
    return backend_obj.get("tool_choice") == "required" and len(tools) == 1 and _is_custom_or_patch_tool(tools[0])


def recovery_output_tokens(backend_obj: dict[str, Any]) -> int:
    cfg = settings()
    if custom_action_surface_present(backend_obj):
        return int(cfg["custom_recovery_tokens"])
    if action_surface_present(backend_obj):
        return int(cfg["function_recovery_tokens"])
    return int(cfg["text_recovery_tokens"])


def recovery_reserve_seconds(backend_obj: dict[str, Any]) -> float:
    cfg = settings()
    return (
        float(cfg["recovery_warm_prefill_seconds"])
        + float(cfg["recovery_overhead_seconds"])
        + recovery_output_tokens(backend_obj) / float(cfg["recovery_decode_tps"])
    )


def shape_request(backend_obj: dict[str, Any], *, run_mode: str,
                  soft_budget_seconds: float | None,
                  decision: dict[str, Any] | None = None,
                  repair_evaluation: dict[str, Any] | None = None,
                  transport_guard_ms: int = 0,
                  reserves_already_deducted: tuple[str, ...] = ("finalize_reserve", "transport_guard"),
                  poll_seconds: float = 0.25) -> tuple[dict[str, Any], dict[str, Any]]:
    """Reader phase metadata only. The output budget owns max_tokens; this never clips it.

    recovery_reserve_seconds remains the decode estimate. It is not the repair
    admission. A feasible handoff is the interval from repair_handoff_plan,
    which uses protocol_repair_admission_ms. Without that evaluation the reader
    does not claim a repair.
    """
    cfg = settings()
    mode = str(run_mode).upper()
    action = mode == 'ACT' and action_surface_present(backend_obj)
    rate = float((decision or {}).get('decode_tps', cfg['recovery_decode_tps']))
    estimate = (float(cfg['recovery_warm_prefill_seconds']) +
                float(cfg['recovery_overhead_seconds']) + recovery_output_tokens(backend_obj) / rate) if action else 0.0
    plan = None
    after = None
    if action and soft_budget_seconds is not None and isinstance(repair_evaluation, dict):
        plan = repair_handoff_plan(
            horizon_seconds=float(soft_budget_seconds),
            evaluation=repair_evaluation,
            transport_guard_ms=int(transport_guard_ms),
            reserves_already_deducted=reserves_already_deducted,
            poll_seconds=poll_seconds,
            min_observe_seconds=float(cfg['min_reasoning_observe_seconds']),
        )
        after = plan["window_start_seconds"]
    return backend_obj, {
        'policy': POLICY, 'changed': False,
        'requested_max_tokens': (decision or {}).get('requested_max_tokens', backend_obj.get('max_tokens')),
        'effective_max_tokens': backend_obj.get('max_tokens'),
        'soft_budget_seconds': soft_budget_seconds,
        'effective_call_budget_seconds': soft_budget_seconds,
        'action_surface': action,
        'custom_action_surface': action and custom_action_surface_present(backend_obj),
        'recovery_output_tokens': recovery_output_tokens(backend_obj),
        'recovery_reserve_seconds': estimate,
        'recovery_estimate_seconds': estimate,
        'reasoning_decision_after_seconds': after,
        'repair_feasible': bool(plan and plan.get("feasible")),
        'repair_window_end_seconds': None if plan is None else plan.get("window_end_seconds"),
        'repair_required_horizon_seconds': None if plan is None else plan.get("required_horizon_seconds"),
        'repair_admission_ms': None if plan is None else plan.get("admission_ms"),
        'repair_reserves_already_deducted': [] if plan is None else list(plan.get("reserves_already_deducted") or []),
        'repair_handoff_width_seconds': None if plan is None else plan.get("handoff_width_seconds"),
        'repair_plan_is_dispatch_permit': False,
        'repair_inequality': None if plan is None else plan.get("inequality"),
        'phase_enforcement': cfg['phase_enforcement'],
        'static_pre_prefill_reserve_seconds': 0.0,
        'global_action_cap_4096': False,
        'budget_policy': (decision or {}).get('policy'),
    }
