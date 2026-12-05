"""Call-closure decisions for one Controller generation.

This module does not schedule work, settle effect debt, or store a second
ledger. Token numbers stay in OutputBudgetPolicy. Task completion stays in
decide_task_terminal and evaluate_completion. The Controller asks three
questions that those owners do not answer by themselves: whether this request
is an admitted execution goal, whether one verified effect may enter the
existing end receiver, and whether a candidate that the gate would otherwise
accept may be published.
"""
from __future__ import annotations

import hashlib
import json
from typing import Any, Mapping

from task_terminal import goal_revision_of, selected_contract


def admitted_execution_goal(goal_texts: list[Any], goal_integrity: str) -> bool:
    """True only when the admitted verifier contract names this exact goal.

    Tools on the request are an action surface, not an obligation. Keyword
    scans are not a source. No admitted contract means ordinary text may end.
    """
    contract = selected_contract()
    if not isinstance(contract, dict) or goal_integrity != "complete":
        return False
    if not isinstance(goal_texts, list) or not goal_texts:
        return False
    texts: list[str] = []
    for item in goal_texts:
        if not isinstance(item, str) or not item:
            return False
        texts.append(item)
    bound = False
    expected_goal = contract.get("goal_sha256")
    if isinstance(expected_goal, str) and expected_goal:
        bound = True
        if len(texts) != 1 or hashlib.sha256(texts[0].encode("utf-8")).hexdigest() != expected_goal:
            return False
    revision = contract.get("supported_goal_revision")
    if isinstance(revision, str) and revision:
        bound = True
        if goal_revision_of(texts) != revision:
            return False
    supported_ids = contract.get("supported_condition_ids")
    if isinstance(supported_ids, list) and supported_ids:
        bound = True
        actual = [hashlib.sha256(text.encode("utf-8")).hexdigest() for text in texts]
        if [str(item) for item in supported_ids] != actual:
            return False
    return bound


def _sealed_obligation_state(
    goal_texts: list[Any], goal_integrity: str, sealed_obligation: Mapping[str, Any] | None,
) -> str:
    """absent, bound, or mismatch. The sealed fact is not a completion proof."""
    if not isinstance(sealed_obligation, Mapping) or not sealed_obligation:
        return "absent"
    from shared.execution_adapter import ACCEPTANCE, ADAPTER_ID, SOURCE, goal_sha256

    digest = goal_sha256(goal_texts)
    if (
        sealed_obligation.get("adapter_id") != ADAPTER_ID
        or sealed_obligation.get("source") != SOURCE
        or sealed_obligation.get("acceptance") != ACCEPTANCE
        or goal_integrity != "complete"
        or not isinstance(sealed_obligation.get("goal_sha256"), str)
        or sealed_obligation.get("goal_sha256") != digest
    ):
        return "mismatch"
    return "bound"


def short_task_end_due(
    *,
    review_due: bool,
    unvalidated_debt: int,
    unresolved_debt: int,
    pending_tools: int,
    goal_texts: list[Any],
    goal_integrity: str,
) -> bool:
    """Enter the existing end receiver for one verified effect.

    The three-effect process review stays on review_due. This flag does not
    settle that debt and does not invent a completion record.
    """
    if review_due or int(unresolved_debt) > 0 or int(pending_tools) > 0:
        return False
    if int(unvalidated_debt) < 1:
        return False
    return admitted_execution_goal(goal_texts, goal_integrity)


def _required_arguments(request: Mapping[str, Any]) -> dict[str, list[str]]:
    found: dict[str, list[str]] = {}
    tools = request.get("tools")
    if not isinstance(tools, list):
        return found
    for item in tools:
        if not isinstance(item, dict):
            continue
        function = item.get("function") if isinstance(item.get("function"), dict) else item
        if not isinstance(function, dict):
            continue
        name = function.get("name")
        parameters = function.get("parameters") if isinstance(function.get("parameters"), dict) else {}
        required = parameters.get("required") if isinstance(parameters, dict) else None
        if isinstance(name, str) and name and isinstance(required, list):
            found[name] = [str(key) for key in required if isinstance(key, str) and key]
    return found


def tool_publication_problem(candidate: Mapping[str, Any], request: Mapping[str, Any]) -> str | None:
    """Refuse a tool delivery that is cut off or not a complete object.

    Missing keys are not filled. A length finish is not completed by parsing
    whatever prefix happened to be valid JSON.
    """
    calls = candidate.get("tool_calls")
    finish = candidate.get("finish_reason")
    finishes = candidate.get("finish_reasons") if isinstance(candidate.get("finish_reasons"), list) else []
    length_finish = finish == "length" or "length" in finishes
    truncated = bool(candidate.get("tool_calls_truncated") or candidate.get("arguments_truncated"))
    if not isinstance(calls, list) or not calls:
        return "length" if length_finish and truncated else None
    if length_finish or truncated:
        return "length" if length_finish else "truncated"
    required = _required_arguments(request)
    for call in calls:
        if not isinstance(call, dict):
            return "shape"
        function = call.get("function")
        if not isinstance(function, dict):
            return "shape"
        if function.get("arguments_truncated"):
            return "truncated"
        arguments = function.get("arguments")
        if not isinstance(arguments, str):
            return "arguments"
        try:
            parsed = json.loads(arguments)
        except json.JSONDecodeError:
            return "arguments"
        if not isinstance(parsed, dict):
            return "arguments"
        name = function.get("name")
        needed = required.get(name) if isinstance(name, str) else None
        if needed and any(key not in parsed for key in needed):
            return "missing_argument"
    return None


def publication_disposition(
    *,
    candidate: Mapping[str, Any],
    request: Mapping[str, Any],
    goal_texts: list[Any],
    goal_integrity: str,
    verified_effects: int,
    terminal_dispatched: bool,
    repair_used: bool,
    sealed_obligation: Mapping[str, Any] | None = None,
) -> str:
    """publish, one protocol repair, or an existing visible control error.

    A deliverable tool call is published. Text for a goal this process does
    not recognize is ordinary output. An admitted goal with no tool, no
    verified effect, and no end-gate dispatch is not success.

    A sealed local-adapter obligation is not a mechanical acceptor. Verified
    work without an acceptor is reported, not signed as completion. A sealed
    fact that does not match this goal is not ordinary text.

    tool_choice none forbids a tool call on this turn. It does not cancel an
    admitted goal, and it is not rewritten to auto or required.
    """
    calls = candidate.get("tool_calls") if isinstance(candidate.get("tool_calls"), list) else []
    tool_choice = request.get("tool_choice") if isinstance(request, Mapping) else None
    if tool_choice == "none" and calls:
        return "fail_tool_forbidden"
    problem = tool_publication_problem(candidate, request)
    if calls and problem:
        return "fail_truncated" if repair_used else "repair_truncated"
    obligation = _sealed_obligation_state(goal_texts, goal_integrity, sealed_obligation)
    if obligation == "mismatch":
        return "fail_obligation_mismatch"
    if calls:
        return "publish"
    if terminal_dispatched:
        return "publish"
    required = tool_choice == "required" or (
        isinstance(tool_choice, Mapping) and tool_choice.get("type") == "function"
    )
    admitted = admitted_execution_goal(goal_texts, goal_integrity)
    if not admitted and obligation != "bound" and not required:
        return "publish"
    if int(verified_effects) > 0:
        if admitted:
            return "unaccepted"
        return "report_executed_unaccepted"
    if tool_choice == "none":
        return "fail_tool_forbidden"
    return "fail_no_action" if repair_used else "repair_no_action"
