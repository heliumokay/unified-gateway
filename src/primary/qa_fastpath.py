from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any, Mapping

BUILD_ID = "unified-gateway-qa-fastpath"


class ToolChoiceSource(str, Enum):
    CLIENT_CANONICAL = "CLIENT_CANONICAL"
    KERNEL_CONTROL = "KERNEL_CONTROL"
    BACKEND_LOWERING = "BACKEND_LOWERING"


class ToolChoice(str, Enum):
    AUTO = "AUTO"
    NONE = "NONE"
    REQUIRED = "REQUIRED"
    FUNCTION_SPECIFIC = "FUNCTION_SPECIFIC"
    INVALID = "INVALID"


class StepOrigin(str, Enum):
    REAL_USER_TURN = "REAL_USER_TURN"
    VERIFIED_TOOL_CONTINUATION = "VERIFIED_TOOL_CONTINUATION"


class ReviewPath(str, Enum):
    HARD_BYPASS = "HARD_BYPASS"
    CHEAP_REVIEW = "CHEAP_REVIEW"
    FULL_REVIEW = "FULL_REVIEW"


@dataclass(frozen=True)
class QAContext:
    candidate_fully_normalized: bool
    candidate_has_tool_call: bool
    step_origin: StepOrigin
    no_active_progress_incident_same_lineage: bool
    open_tool_owner_count_same_lineage: int
    current_tool_result_frontier_present: bool
    frontier_ambiguity: bool
    canonical_declared_tools: int
    canonical_client_tool_choice: ToolChoice
    tool_choice_source: ToolChoiceSource


def normalize_client_tool_choice(request: Mapping[str, Any]) -> ToolChoice:
    value = request.get("tool_choice")
    if value is None or value == "auto":
        return ToolChoice.AUTO
    if value == "none":
        return ToolChoice.NONE
    if value == "required":
        return ToolChoice.REQUIRED
    if isinstance(value, Mapping) and value.get("type") == "function":
        function = value.get("function")
        if isinstance(function, Mapping) and isinstance(function.get("name"), str) and function.get("name"):
            return ToolChoice.FUNCTION_SPECIFIC
    return ToolChoice.INVALID


def declared_tool_count(request: Mapping[str, Any]) -> int:
    tools = request.get("tools")
    if not isinstance(tools, list):
        return 0
    return sum(1 for item in tools if isinstance(item, Mapping) and item.get("type") == "function")


def classify(ctx: QAContext) -> ReviewPath:
    common = (
        ctx.candidate_fully_normalized
        and not ctx.candidate_has_tool_call
        and ctx.tool_choice_source == ToolChoiceSource.CLIENT_CANONICAL
        and ctx.step_origin == StepOrigin.REAL_USER_TURN
        and ctx.no_active_progress_incident_same_lineage
        and ctx.open_tool_owner_count_same_lineage == 0
        and not ctx.current_tool_result_frontier_present
        and not ctx.frontier_ambiguity
        and ctx.canonical_client_tool_choice != ToolChoice.INVALID
    )
    if not common:
        return ReviewPath.FULL_REVIEW
    if ctx.canonical_declared_tools == 0:
        return ReviewPath.HARD_BYPASS
    if ctx.canonical_client_tool_choice == ToolChoice.NONE:
        return ReviewPath.CHEAP_REVIEW
    return ReviewPath.FULL_REVIEW


def classify_client_candidate(
    *,
    request: Mapping[str, Any],
    candidate_has_tool_call: bool,
    candidate_fully_normalized: bool,
    new_verified_tool_results: int,
    active_progress_incident_same_lineage: bool,
    current_tool_result_frontier_present: bool | None = None,
    pending_tool_owner_count_same_lineage: int,
    frontier_ambiguity: bool = False,
) -> ReviewPath:
    return classify(QAContext(
        candidate_fully_normalized=bool(candidate_fully_normalized),
        candidate_has_tool_call=bool(candidate_has_tool_call),
        step_origin=(
            StepOrigin.VERIFIED_TOOL_CONTINUATION
            if bool(current_tool_result_frontier_present) or int(new_verified_tool_results) > 0
            else StepOrigin.REAL_USER_TURN
        ),
        no_active_progress_incident_same_lineage=not bool(active_progress_incident_same_lineage),
        open_tool_owner_count_same_lineage=max(0, int(pending_tool_owner_count_same_lineage)),
        current_tool_result_frontier_present=(
            bool(current_tool_result_frontier_present)
            if current_tool_result_frontier_present is not None
            else int(new_verified_tool_results) > 0
        ),
        frontier_ambiguity=bool(frontier_ambiguity),
        canonical_declared_tools=declared_tool_count(request),
        canonical_client_tool_choice=normalize_client_tool_choice(request),
        tool_choice_source=ToolChoiceSource.CLIENT_CANONICAL,
    ))
