from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable

BUILD_ID = "unified-gateway-terminal-eligibility"
POLICY = "governance-semantic_recovery-candidate-disposition-task-terminality/1"

COMPLETION_PROVED = "COMPLETION_PROVED"
BLOCKER_PROVED = "BLOCKER_PROVED"
USER_INPUT_REQUIRED_PROVED = "USER_INPUT_REQUIRED_PROVED"
NOT_TERMINAL = "NOT_TERMINAL"

USER_INPUT_CODES = {
    "USER_INPUT_REQUIRED",
    "MISSING_REQUIRED_USER_INPUT",
    "BLOCKED_REQUIRES_USER_INPUT",
}

# These are *not* terminal predicates. They are deliberately listed to make the
# policy auditable and to prevent repair/liveness failures from silently being
# promoted into blocker authority.
NON_TERMINAL_FAILURE_CODES = {
    "NO_PROGRESS",
    "RECOVERY_EXHAUSTED",
    "PRIMARY_GENERATION_BUDGET_EXHAUSTED",
    "RECOVERY_TAIL_BUDGET_UNAVAILABLE",
    "EVIDENCE_CONTRADICTION",
    "REPEATED_ACTION",
    "FALSE_COMPLETION",
    "ARTIFACT_INCOMPLETE",
    "INCOMPLETE_ARTIFACT",
    "UNJUSTIFIED_REFUSAL",
    "CRITIC_TIMEOUT",
    "CRITIC_PROTOCOL_FAILURE",
    "CRITIC_CAPACITY_UNAVAILABLE",
    "SEMANTIC_CANDIDATE_REPAIR_EXHAUSTED",
}


@dataclass(frozen=True)
class TerminalEligibility:
    predicate: str
    proof_refs: tuple[str, ...]
    reason: str

    @property
    def eligible(self) -> bool:
        return self.predicate != NOT_TERMINAL


def outcome_for_predicate(predicate: str) -> str | None:
    """The one public outcome a verified predicate allows the model to select."""
    return {
        COMPLETION_PROVED: "COMPLETED",
        BLOCKER_PROVED: "PARTIAL_WITH_BLOCKER",
        USER_INPUT_REQUIRED_PROVED: "BLOCKED_REQUIRES_USER_INPUT",
    }.get(predicate)


def require_outcome(predicate: str, outcome: str) -> str:
    expected = outcome_for_predicate(predicate)
    if expected is None or outcome != expected:
        raise ValueError("TERMINAL_PREDICATE_OUTCOME_MISMATCH")
    return expected


def evaluate(
    projection: Any,
    *,
    reason_codes: Iterable[str] = (),
    requires_user_input: bool = False,
) -> TerminalEligibility:
    """Return only Kernel-verifiable task terminal predicates.

    Governance SEMANTIC_RECOVERY intentionally does not treat candidate rejection, repair
    exhaustion, critic failure, or Primary liveness exhaustion as task blockers.
    Existing bounded projection blocker refs are authoritative because they were
    present before the rejected candidate's repair path. Explicit user-input
    codes are accepted only when the caller marks them as user-input predicates.
    """
    codes = tuple(dict.fromkeys(str(x)[:128] for x in reason_codes if str(x)))
    blocker_refs = tuple(str(x) for x in getattr(projection, "blocker_refs", ()) if str(x))
    unresolved_refs = tuple(str(x) for x in getattr(projection, "unresolved_refs", ()) if str(x))
    completion_refs = tuple(
        str(getattr(item, "ref", ""))
        for item in getattr(projection, "catalog", ())
        if str(getattr(item, "kind", "")) == "completion_proof" and str(getattr(item, "ref", ""))
    )

    if requires_user_input and any(code in USER_INPUT_CODES for code in codes):
        refs = blocker_refs or tuple(f"predicate:user-input:{code}" for code in codes if code in USER_INPUT_CODES)
        return TerminalEligibility(USER_INPUT_REQUIRED_PROVED, refs[:16], "explicit_user_input_predicate")

    if blocker_refs:
        return TerminalEligibility(BLOCKER_PROVED, blocker_refs[:16], "preexisting_finalize_projection_blocker")

    if completion_refs and not unresolved_refs:
        return TerminalEligibility(COMPLETION_PROVED, completion_refs[:16], "bounded_finalize_projection_completion_proof")

    # COMPLETION_PROVED is never inferred from the mere absence of blockers.
    # A dedicated Kernel-owned completion_proof catalog entry is required.
    return TerminalEligibility(NOT_TERMINAL, (), "no_verified_task_terminal_predicate")
