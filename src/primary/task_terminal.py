"""Bounded task-terminal record from one effect-review response.

Effect-progress outcomes stay effect progress. A task disposition is a separate
object in that same response. Missing, conflicting, or uncovered reviews stay
UNKNOWN and do not block an ordinary answer.
"""
from __future__ import annotations

import hashlib
import importlib.util
import inspect
import json
import os
import re
import time
from pathlib import Path
from typing import Any, Callable, Mapping

from effect_progress import effect_sample_id
from finalize_projection import CatalogEntry, FinalizeProjection
from shared.execution_adapter import goal_sha256, normalize_tool_path, validate_sealed_obligation

BUILD_ID = "unified-gateway-task-terminal"
SCHEMA = "task-terminal-record/2"
DISPOSITIONS = {"COMPLETED", "BLOCKED", "USER_INPUT_REQUIRED", "UNKNOWN"}
PROOF_LEVEL = "bounded-semantic-review"
ADMISSIONS = {"ACCEPTED", "REJECTED", "NOT_PROVIDED", "UNKNOWN", "NOT_EXECUTED"}
REASONS = {
    "ACCEPTED", "NOT_PROVIDED", "UNKNOWN", "NOT_EXECUTED", "CANCELLED", "SHAPE",
    "DISPOSITION_INVALID", "GOAL_REVISION", "EFFECT_INSUFFICIENT_EVIDENCE",
    "EFFECT_CONTRADICTION", "STALL_COMPLETED_CONFLICT", "GOAL_TRUNCATED",
    "CONDITION_INVENTORY_EMPTY", "PENDING_TOOLS", "SUPPORT_REFS", "COVERED_CONDITIONS",
    "UNPROVED_CONDITIONS", "CONDITION_SHAPE", "CONDITION_DUPLICATE",
    "COMPLETED_COVERAGE", "BLOCKED_COVERAGE", "USER_INPUT_FIELDS", "CANDIDATE_HASH",
    "GOAL_SOURCE_UNKNOWN",
}
PROTOCOL_RESULTS = {"ACCEPTED", "REJECTED", "NOT_EXECUTED", "UNKNOWN"}
PRESENCE_VALUES = {"ABSENT", "OBJECT", "INVALID_SHAPE", "UNKNOWN"}
CATALOG_RESULTS = {"COMMITTED", "FAILED", "NOT_ATTEMPTED", "UNKNOWN"}
PHASES = {"SETTLEMENT", "ADMISSION", "CATALOG_COMMIT", "ELIGIBILITY", "FINALIZE", "OBSERVATION", "RECOVERY"}
ELIGIBILITY_RESULTS = {"ELIGIBLE", "INELIGIBLE", "NOT_EVALUATED", "UNKNOWN"}
REVIEW_ATTEMPTS = {"LIVE", "REUSED", "NOT_EXECUTED", "UNKNOWN"}
RECORD_SOURCES = {"THIS_REVIEW", "RESTORED_CATALOG", "NONE"}
KERNEL_REPORT_AUTHORITIES = {"KERNEL"}
KERNEL_REPORT_DECISIONS = {"REQUIRED", "NOT_REQUIRED", "REFUSED", "NOT_EVALUATED"}
KERNEL_REPORT_REASONS = {
    "NO_RECORD", "NOT_COMMITTED", "OUT_OF_SCOPE", "INELIGIBLE",
    "ELIGIBLE_COMMITTED_RECORD", "NOT_EVALUATED",
}
_ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")
_HASH_RE = re.compile(r"^[0-9a-f]{64}$")
_CONDITION_LIMIT = 8


def use_condition_scope() -> bool:
    """Non-completion terminals use covered ∪ unproved. Off restores covered-only."""
    return os.environ.get("GATEWAY_CONDITION_SCOPE", "1") != "0"


def _condition_list(raw: Mapping[str, Any], key: str) -> tuple[list[str] | None, str | None]:
    """Keep the caller's array. A bad element is a rejection, not something to drop."""
    if key not in raw:
        return None, "CONDITION_SHAPE"
    value = raw.get(key)
    if not isinstance(value, list) or len(value) > _CONDITION_LIMIT:
        return None, "CONDITION_SHAPE"
    if any(type(item) is not str or item == "" for item in value):
        return None, "CONDITION_SHAPE"
    if len(value) != len(set(value)):
        return None, "CONDITION_DUPLICATE"
    return list(value), None


def _canonical(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _sha(value: Any) -> str:
    return hashlib.sha256(_canonical(value)).hexdigest()


def goal_revision_of(goal_context: Any) -> str:
    return _sha(goal_context)


def _snapshot_id_for(*, supplied: str | None, goal_revision: str, goal_integrity: str, goal_truncated: bool) -> str:
    """Prefer the caller-supplied snapshot identity. Never invent coverage.

    A missing caller identity is a stamp of the review revision plus the
    integrity fact the receiver actually checked. It is not a claim that the
    unseen source was complete.
    """
    if isinstance(supplied, str) and _HASH_RE.fullmatch(supplied):
        return supplied
    integrity = goal_integrity if goal_integrity in {"complete", "truncated", "unknown_part", "empty"} else "unknown_part"
    return _sha({
        "identity_version": "goal-snapshot-id/fallback",
        "goal_revision": goal_revision,
        "goal_integrity": integrity,
        "goal_truncated": bool(goal_truncated),
    })


def condition_inventory(
    goal_context: list[str],
    *,
    truncated: bool | None = None,
    integrity: str | None = None,
) -> tuple[tuple[str, ...], bool]:
    """Condition ids for the goal text the review actually saw.

    Without an explicit integrity fact, a leading or trailing ellipsis remains
    the legacy incomplete-extract mark. Callers that have the goal snapshot pass
    that structural fact and do not infer truncation from the source characters.
    """
    if integrity is None and truncated is None:
        inferred = False
        ids: list[str] = []
        for part in goal_context:
            text = str(part or "")
            if not text.strip() or text.strip("…") == "" or text.endswith("…") or text.startswith("…"):
                inferred = True
                continue
            ids.append(hashlib.sha256(text.encode("utf-8")).hexdigest())
        return tuple(dict.fromkeys(ids)), inferred
    structural = bool(truncated) or integrity not in {None, "complete"}
    ids = []
    for part in goal_context:
        text = str(part or "")
        if not text.strip():
            continue
        if structural and text.strip("…") == "":
            continue
        ids.append(hashlib.sha256(text.encode("utf-8")).hexdigest())
    return tuple(dict.fromkeys(ids)), structural


def scope_id_for(*, branch_key: str, run_step_id: str, goal_revision: str, evidence_generation: int, review_identity: str) -> str:
    return _sha({
        "branch_key": branch_key[:256],
        "run_step_id": run_step_id[:256],
        "goal_revision": goal_revision,
        "evidence_generation": int(evidence_generation),
        "review_identity": review_identity[:128],
    })


def _decision(admission: str, reason: str, record: dict[str, Any] | None = None) -> dict[str, Any]:
    return {"admission": admission, "reason": reason, "record": record}


def decide_task_terminal(
    raw: Mapping[str, Any] | None,
    *,
    effect_outcome: str,
    trusted_refs: set[str],
    goal_revision: str,
    condition_ids: tuple[str, ...] | list[str],
    goal_truncated: bool,
    goal_integrity: str = "complete",
    goal_snapshot_id: str | None = None,
    branch_key: str,
    run_step_id: str,
    evidence_generation: int,
    owner_epoch: int,
    cancelled: bool,
    candidate_hash: str | None,
    review_identity: str,
    pending_tools: int = 0,
    verified_sources: list[Mapping[str, Any]] | tuple[Mapping[str, Any], ...] | None = None,
) -> dict[str, Any]:
    """The one receiver rule. The record body is unchanged; the reason is separate."""
    if cancelled:
        return _decision("REJECTED", "CANCELLED")
    if raw is None:
        return _decision("NOT_PROVIDED", "NOT_PROVIDED")
    if not isinstance(raw, Mapping):
        return _decision("REJECTED", "SHAPE")
    disposition = str(raw.get("disposition") or "")
    if disposition == "UNKNOWN":
        return _decision("UNKNOWN", "UNKNOWN")
    if disposition not in DISPOSITIONS:
        return _decision("REJECTED", "DISPOSITION_INVALID")
    if str(raw.get("goal_revision") or "") != goal_revision or len(goal_revision) != 64:
        return _decision("REJECTED", "GOAL_REVISION")
    inventory = tuple(dict.fromkeys(str(x) for x in condition_ids if str(x)))
    if effect_outcome == "EFFECT_PROGRESS_INSUFFICIENT_EVIDENCE":
        return _decision("REJECTED", "EFFECT_INSUFFICIENT_EVIDENCE")
    if effect_outcome == "EFFECT_PROGRESS_CONTRADICTION":
        return _decision("REJECTED", "EFFECT_CONTRADICTION")
    if effect_outcome == "EFFECT_PROGRESS_STALL" and disposition == "COMPLETED":
        return _decision("REJECTED", "STALL_COMPLETED_CONFLICT")
    # ADVANCE records that task knowledge moved. It does not authorize a terminal.
    # BLOCKED and USER_INPUT_REQUIRED continue into their own evidence checks.
    if disposition == "COMPLETED" and goal_integrity == "unknown_part":
        return _decision("REJECTED", "GOAL_SOURCE_UNKNOWN")
    if disposition == "COMPLETED" and (goal_truncated or goal_integrity not in {"complete", "unknown_part"} or not inventory or int(pending_tools) > 0):
        if goal_truncated or goal_integrity == "truncated":
            return _decision("REJECTED", "GOAL_TRUNCATED")
        if not inventory:
            return _decision("REJECTED", "CONDITION_INVENTORY_EMPTY")
        return _decision("REJECTED", "PENDING_TOOLS")
    support = [str(x) for x in (raw.get("support_refs") or []) if isinstance(x, str) and x]
    if not support or any(ref not in trusted_refs for ref in support):
        return _decision("REJECTED", "SUPPORT_REFS")
    missing = str(raw.get("missing_input") or "")
    why = str(raw.get("why_not_tool") or "")
    if use_condition_scope():
        covered, shape = _condition_list(raw, "covered_conditions")
        if shape:
            return _decision("REJECTED", shape)
        unproved, shape = _condition_list(raw, "unproved_conditions")
        if shape:
            return _decision("REJECTED", shape)
        assert covered is not None and unproved is not None
        if any(item not in inventory for item in unproved):
            return _decision("REJECTED", "UNPROVED_CONDITIONS")
        applicable = list(dict.fromkeys([*covered, *unproved]))
    else:
        covered = [str(x) for x in (raw.get("covered_conditions") or []) if isinstance(x, str) and x]
        unproved = [str(x) for x in (raw.get("unproved_conditions") or []) if isinstance(x, str) and x]
        applicable = list(covered)
    if any(item not in inventory for item in covered):
        return _decision("REJECTED", "COVERED_CONDITIONS")
    if disposition == "COMPLETED" and (set(covered) != set(inventory) or unproved):
        return _decision("REJECTED", "COMPLETED_COVERAGE")
    if use_condition_scope():
        if disposition == "BLOCKED" and not applicable:
            return _decision("REJECTED", "BLOCKED_COVERAGE")
        if disposition == "USER_INPUT_REQUIRED" and (not missing or not why or not applicable):
            return _decision("REJECTED", "USER_INPUT_FIELDS")
    else:
        if disposition == "BLOCKED" and not covered:
            return _decision("REJECTED", "BLOCKED_COVERAGE")
        if disposition == "USER_INPUT_REQUIRED" and (not missing or not why or not covered):
            return _decision("REJECTED", "USER_INPUT_FIELDS")
        covered = covered[:_CONDITION_LIMIT]
        unproved = unproved[:_CONDITION_LIMIT]
    bound_candidate = str(raw.get("candidate_hash") or "")
    if bound_candidate and bound_candidate != (candidate_hash or ""):
        return _decision("REJECTED", "CANDIDATE_HASH")
    record = {
        "schema": SCHEMA,
        "disposition": disposition,
        "proof_level": PROOF_LEVEL,
        "goal_revision": goal_revision,
        "condition_ids": list(inventory),
        "goal_truncated": bool(goal_truncated),
        "goal_integrity": goal_integrity if goal_integrity in {"complete", "truncated", "unknown_part", "empty"} else "unknown_part",
        "goal_snapshot_id": _snapshot_id_for(
            supplied=goal_snapshot_id,
            goal_revision=goal_revision,
            goal_integrity=goal_integrity,
            goal_truncated=bool(goal_truncated),
        ),
        "branch_key": branch_key[:256],
        "run_step_id": run_step_id[:256],
        "evidence_generation": int(evidence_generation),
        "owner_epoch": int(owner_epoch),
        "support_refs": support[:8],
        "covered_conditions": covered[:8],
        "unproved_conditions": unproved[:8],
        "missing_input": missing[:256],
        "why_not_tool": why[:256],
        "report_required": bool(raw.get("report_required")),
        "candidate_hash": bound_candidate,
        "review_identity": review_identity[:128],
        "pending_tools": int(pending_tools),
        "scope_id": scope_id_for(
            branch_key=branch_key,
            run_step_id=run_step_id,
            goal_revision=goal_revision,
            evidence_generation=evidence_generation,
            review_identity=review_identity,
        ),
    }
    copied_sources = _kernel_sources(verified_sources)
    if copied_sources:
        record["verified_sources"] = copied_sources
    record["digest"] = _sha({k: record[k] for k in record if k != "digest"})
    return _decision("ACCEPTED", "ACCEPTED", record)


def accept_task_terminal(
    raw: Mapping[str, Any] | None,
    *,
    effect_outcome: str,
    trusted_refs: set[str],
    goal_revision: str,
    condition_ids: tuple[str, ...] | list[str],
    goal_truncated: bool,
    goal_integrity: str = "complete",
    goal_snapshot_id: str | None = None,
    branch_key: str,
    run_step_id: str,
    evidence_generation: int,
    owner_epoch: int,
    cancelled: bool,
    candidate_hash: str | None,
    review_identity: str,
    pending_tools: int = 0,
    verified_sources: list[Mapping[str, Any]] | tuple[Mapping[str, Any], ...] | None = None,
) -> dict[str, Any] | None:
    """Return a record, or None when this review does not authorize one."""
    return decide_task_terminal(
        raw,
        effect_outcome=effect_outcome,
        trusted_refs=trusted_refs,
        goal_revision=goal_revision,
        condition_ids=condition_ids,
        goal_truncated=goal_truncated,
        goal_integrity=goal_integrity,
        goal_snapshot_id=goal_snapshot_id,
        branch_key=branch_key,
        run_step_id=run_step_id,
        evidence_generation=evidence_generation,
        owner_epoch=owner_epoch,
        cancelled=cancelled,
        candidate_hash=candidate_hash,
        review_identity=review_identity,
        pending_tools=pending_tools,
        verified_sources=verified_sources,
    ).get("record")


def kernel_report_authority(
    *,
    record: Mapping[str, Any] | None,
    committed: bool,
    in_scope: bool,
    eligible: bool | None,
) -> dict[str, str]:
    """Whether this reply must enter one typed FINALIZE.

    The model's report_required is advice stored on the record. It is not read
    here and cannot authorize or veto the public report.
    """
    if not isinstance(record, Mapping) or not record:
        decision, reason = "NOT_REQUIRED", "NO_RECORD"
    elif committed is not True:
        decision, reason = "REFUSED", "NOT_COMMITTED"
    elif in_scope is not True:
        decision, reason = "REFUSED", "OUT_OF_SCOPE"
    elif eligible is None:
        decision, reason = "NOT_EVALUATED", "NOT_EVALUATED"
    elif eligible is not True:
        decision, reason = "REFUSED", "INELIGIBLE"
    else:
        decision, reason = "REQUIRED", "ELIGIBLE_COMMITTED_RECORD"
    return {
        "kernel_report_authority": "KERNEL",
        "kernel_report_decision": decision,
        "kernel_report_reason": reason,
    }


def _enum(value: Any, allowed: set[str]) -> str:
    text = str(value or "")
    return text if text in allowed else "UNKNOWN"


def _public_id(value: Any) -> str:
    text = str(value or "")
    if _ID_RE.fullmatch(text):
        return text
    if not text:
        return "UNKNOWN"
    return "sha256:" + hashlib.sha256(text.encode("utf-8")).hexdigest()


def _public_hash(value: Any) -> str | None:
    text = str(value or "")
    if _HASH_RE.fullmatch(text):
        return text
    return None


def public_terminal_event(fields: Mapping[str, Any]) -> dict[str, Any]:
    """Bounded event body. Unknown keys and prose are dropped."""
    event = {
        "request_id": _public_id(fields.get("request_id")),
        "transaction_id": _public_id(fields.get("transaction_id")),
        "execution_id": _public_id(fields.get("execution_id")),
        "node_id": _public_id(fields.get("node_id")),
        "branch_id": _public_id(fields.get("branch_id")),
        "run_step_id": _public_id(fields.get("run_step_id")),
        "owner_epoch": int(fields.get("owner_epoch") or 0),
        "branch_key": _public_id(fields.get("branch_key")),
        "phase": _enum(fields.get("phase"), PHASES),
        "checkpoint_input_sha256": _public_hash(fields.get("checkpoint_input_sha256")),
        "critic_payload_sha256": _public_hash(fields.get("critic_payload_sha256")),
        "review_input_sha256": _public_hash(fields.get("review_input_sha256")),
        "response_sha256": _public_hash(fields.get("response_sha256")),
        "source_run_step_id": _public_id(fields.get("source_run_step_id")) if fields.get("source_run_step_id") else None,
        "record_digest": _public_hash(fields.get("record_digest")),
        "review_reused": bool(fields.get("review_reused")),
        "review_attempt": _enum(fields.get("review_attempt"), REVIEW_ATTEMPTS),
        "evidence_generation": int(fields.get("evidence_generation") or 0),
        "protocol_result": _enum(fields.get("protocol_result"), PROTOCOL_RESULTS),
        "task_terminal_presence": _enum(fields.get("task_terminal_presence"), PRESENCE_VALUES),
        "admission": _enum(fields.get("admission"), ADMISSIONS),
        "reason": _enum(fields.get("reason"), REASONS),
        "record_source": _enum(fields.get("record_source"), RECORD_SOURCES),
        "catalog_commit": _enum(fields.get("catalog_commit"), CATALOG_RESULTS),
        "report_required": fields.get("report_required") if isinstance(fields.get("report_required"), bool) else None,
        "eligibility": _enum(fields.get("eligibility"), ELIGIBILITY_RESULTS),
        "finalize_entered": bool(fields.get("finalize_entered")),
    }
    if fields.get("kernel_report_decision") is not None:
        event["kernel_report_authority"] = _enum(fields.get("kernel_report_authority"), KERNEL_REPORT_AUTHORITIES)
        event["kernel_report_decision"] = _enum(fields.get("kernel_report_decision"), KERNEL_REPORT_DECISIONS)
        event["kernel_report_reason"] = _enum(fields.get("kernel_report_reason"), KERNEL_REPORT_REASONS)
    return {key: value for key, value in event.items() if value is not None}


def restore_task_terminal(
    stored: Mapping[str, Any] | None,
    *,
    goal_revision: str,
    branch_key: str,
    run_step_id: str,
    evidence_generation: int,
    owner_epoch: int,
    review_identity: str,
    cancelled: bool,
    candidate_hash: str | None = None,
    owner_loss: Mapping[str, Any] | None = None,
    goal_snapshot_id: str | None = None,
    goal_integrity: str | None = None,
) -> dict[str, Any] | None:
    """Re-check a stored record. A matching digest is not source validity.

    The same step must still have the owner epoch that committed it. A different
    step is eligible only when the ledger's owner-loss event names this record's
    step and previous epoch. The stored proof is returned unchanged.
    """
    if cancelled or not isinstance(stored, Mapping):
        return None
    if str(stored.get("schema") or "") != SCHEMA:
        return None
    if str(stored.get("goal_revision") or "") != goal_revision:
        return None
    if str(stored.get("branch_key") or "") != branch_key[:256]:
        return None
    stored_step = str(stored.get("run_step_id") or "")
    current_step = str(run_step_id)[:256]
    if stored_step != current_step:
        if not isinstance(owner_loss, Mapping):
            return None
        if str(owner_loss.get("run_step_id") or "") != stored_step:
            return None
        if str(owner_loss.get("terminal_state") or "") != "INTERRUPTED_OWNER_LOST":
            return None
        try:
            previous_epoch = int(owner_loss.get("previous_execution_owner_epoch"))
        except (TypeError, ValueError):
            return None
        if previous_epoch != int(stored.get("owner_epoch") or -1):
            return None
        identity_step = stored_step
    else:
        if int(stored.get("owner_epoch") or -1) != int(owner_epoch):
            return None
        identity_step = current_step
    if int(stored.get("evidence_generation") or -1) != int(evidence_generation):
        return None
    if str(stored.get("review_identity") or "") != str(review_identity)[:128]:
        return None
    expected_scope = scope_id_for(
        branch_key=branch_key,
        run_step_id=identity_step,
        goal_revision=goal_revision,
        evidence_generation=evidence_generation,
        review_identity=review_identity,
    )
    if str(stored.get("scope_id") or "") != expected_scope:
        return None
    bound = str(stored.get("candidate_hash") or "")
    if bound and (candidate_hash is None or bound != candidate_hash):
        return None
    digest = str(stored.get("digest") or "")
    body = {k: stored[k] for k in stored if k != "digest"}
    if len(digest) != 64 or _sha(body) != digest:
        return None
    stored_snapshot = str(stored.get("goal_snapshot_id") or "")
    if stored_snapshot:
        if not isinstance(goal_snapshot_id, str) or goal_snapshot_id != stored_snapshot:
            return None
    else:
        # A record from before snapshot identity cannot be treated as complete
        # merely because the field is absent. A current unknown or truncated
        # goal does not inherit it. Callers that do not name the current
        # integrity keep the historical revision check only for records that
        # themselves do not claim a conflicting integrity.
        if goal_integrity not in (None, "complete"):
            return None
        stored_integrity = stored.get("goal_integrity")
        if stored_integrity not in (None, "complete"):
            return None
        if goal_snapshot_id and goal_integrity != "complete":
            return None
    return dict(stored)



TEMPLATE_SCHEMA = "completion-acceptance-template/20261025-1"
RESULT_SCHEMA = "completion-acceptance-result/20261025-1"
_SOURCE_LIMIT = 4096
_ADMISSION: dict[str, Any] | None = None
_ISSUED: dict[str, str] = {}
_LEDGER_HANDOFFS: set[str] = set()


class _Registry:
    def __init__(self) -> None:
        self.items: dict[tuple[str, str], Callable[[Mapping[str, Any]], dict[str, Any]]] = {}
        self.contracts: dict[tuple[str, str], dict[str, Any]] = {}
        self.conflicts: set[tuple[str, str]] = set()

    def add(self, verifier_id: str, version: str, fn: Callable[[Mapping[str, Any]], dict[str, Any]], contract: Mapping[str, Any] | None = None) -> None:
        """One callback owns one id and version. A later module cannot keep the old identity."""
        key = (str(verifier_id), str(version))
        if key in self.conflicts:
            return
        if key in self.items:
            previous = self.items[key]
            if previous is fn:
                return
            self.conflicts.add(key)
            self.items.pop(key, None)
            self.contracts.pop(key, None)
            return
        self.items[key] = fn
        if isinstance(contract, Mapping):
            self.contracts[key] = {str(k): v for k, v in contract.items()}


def _core_identity() -> str:
    parts = []
    for fn in (
        _Registry.add, _copy_source, _source_identity, _consume_binding,
        _consume_scope, _supported_goal, freeze_completion_binding, evaluate_completion,
    ):
        try:
            parts.append(inspect.getsource(fn))
        except (OSError, TypeError):
            parts.append(getattr(fn, "__name__", "fn"))
    return hashlib.sha256("".join(parts).encode("utf-8")).hexdigest()


def admission_state() -> dict[str, Any]:
    if _ADMISSION is None:
        return {"status": "absent", "digest": "", "selected": ""}
    return {
        "status": str(_ADMISSION.get("status") or ""),
        "digest": str(_ADMISSION.get("digest") or ""),
        "selected": str(_ADMISSION.get("selected") or ""),
    }


def selected_contract() -> dict[str, Any] | None:
    """The admitted verifier contract. Absence is not a wildcard goal."""
    if _ADMISSION is None or _ADMISSION.get("status") != "admitted":
        return None
    selected = str(_ADMISSION.get("selected") or "")
    implementation = (_ADMISSION.get("implementations") or {}).get(selected)
    if not isinstance(implementation, dict):
        return None
    contract = implementation.get("contract")
    if not isinstance(contract, dict):
        return None
    return dict(contract)


def admit_completion_template(path: str | None = None) -> dict[str, Any]:
    """Read the launcher template once. Later file changes are not authorization."""
    global _ADMISSION
    if _ADMISSION is not None:
        return admission_state()
    target = path if path is not None else (os.environ.get("GATEWAY_COMPLETION_ACCEPTANCE") or "")
    if not target:
        _ADMISSION = {"status": "absent", "digest": "", "selected": "", "implementations": {}, "registry": _Registry(), "path": ""}
        return admission_state()
    try:
        raw = Path(target).read_bytes()
        document = json.loads(raw.decode("utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        _ADMISSION = {"status": "error", "digest": "", "selected": "", "implementations": {}, "registry": _Registry(), "path": target}
        return admission_state()
    registry = _Registry()
    implementations: dict[str, dict[str, Any]] = {}
    rows = document.get("implementations") if isinstance(document, dict) else None
    selected = str(document.get("selected") or "") if isinstance(document, dict) else ""
    if not isinstance(document, dict) or document.get("schema") != TEMPLATE_SCHEMA or not isinstance(rows, list) or not selected:
        _ADMISSION = {"status": "error", "digest": hashlib.sha256(raw).hexdigest(), "selected": "", "implementations": {}, "registry": registry, "path": target}
        return admission_state()
    loaded: dict[str, str] = {}
    for row in rows:
        if not isinstance(row, dict):
            continue
        file_path = str(row.get("path") or "")
        sealed = str(row.get("sha256") or "")
        if Path(file_path).suffix != ".py" or len(sealed) != 64 or file_path in loaded:
            continue
        try:
            source = Path(file_path).read_bytes()
        except OSError:
            continue
        if hashlib.sha256(source).hexdigest() != sealed:
            continue
        module_name = f"gateway_verifier_{hashlib.sha256(file_path.encode()).hexdigest()[:12]}"
        spec = importlib.util.spec_from_file_location(module_name, file_path)
        if spec is None or spec.loader is None or spec.origin is None:
            continue
        module = importlib.util.module_from_spec(spec)
        # Execute the source bytes whose digest matched the operator's manifest.
        exec(compile(source, spec.origin, "exec", dont_inherit=True), module.__dict__)
        register = getattr(module, "register", None)
        if not callable(register):
            continue
        register(registry)
        loaded[file_path] = sealed
    for row in rows:
        if not isinstance(row, dict):
            continue
        verifier_id = str(row.get("id") or "")
        version = str(row.get("version") or "")
        file_path = str(row.get("path") or "")
        sealed = str(row.get("sha256") or "")
        key = (verifier_id, version)
        if not verifier_id or not version or loaded.get(file_path) != sealed or key in registry.conflicts:
            continue
        fn = registry.items.get(key)
        filename = str(getattr(getattr(fn, "__code__", None), "co_filename", "") or "")
        if fn is None or not filename or os.path.realpath(filename) != os.path.realpath(file_path):
            continue
        try:
            callback_hash = hashlib.sha256(Path(filename).read_bytes()).hexdigest()
        except OSError:
            continue
        if callback_hash != sealed:
            continue
        implementations[verifier_id] = {
            "version": version,
            "sha256": sealed,
            "path": file_path,
            "contract": dict(registry.contracts.get(key) or {}),
        }
    if selected not in implementations:
        _ADMISSION = {
            "status": "error", "digest": hashlib.sha256(raw).hexdigest(), "selected": "",
            "implementations": implementations, "registry": registry, "path": target,
        }
        return admission_state()
    _ADMISSION = {
        "status": "admitted",
        "digest": hashlib.sha256(raw).hexdigest(),
        "selected": selected,
        "implementations": implementations,
        "registry": registry,
        "callbacks": {key: registry.items[key] for key in registry.items if key not in registry.conflicts},
        "path": target,
    }
    return admission_state()


def _hash_re(value: Any) -> bool:
    return isinstance(value, str) and bool(_HASH_RE.fullmatch(value))


def _copy_source(item: Mapping[str, Any], fallback_generation: int) -> dict[str, Any] | None:
    """Keep the action identity the projection already verified. Bytes alone are not a source."""
    if "evidence_truncated" not in item or item.get("evidence_truncated") is not False:
        return None
    excerpt = str(item.get("result_excerpt") or "")
    if not excerpt or hashlib.sha256(excerpt.encode("utf-8")).hexdigest() != str(item.get("result_sha256") or ""):
        return None
    tool_name = item.get("tool_name")
    arguments = item.get("arguments_excerpt")
    if not isinstance(tool_name, str) or not tool_name or not isinstance(arguments, str):
        return None
    arguments_sha = hashlib.sha256(arguments.encode("utf-8")).hexdigest()
    declared_arguments = str(item.get("arguments_sha256") or "")
    if declared_arguments and declared_arguments != arguments_sha:
        return None
    try:
        parsed = json.loads(arguments)
        raw_generation = item.get("evidence_generation")
        generation = int(fallback_generation if raw_generation is None else raw_generation)
    except (TypeError, ValueError, json.JSONDecodeError):
        return None
    fingerprint = hashlib.sha256(_canonical({"arguments": parsed, "name": tool_name})).hexdigest()
    if fingerprint != str(item.get("action_fingerprint_sha256") or ""):
        return None
    copied = {
        "effect_ref": str(item.get("effect_ref") or ""),
        "tool_call_id_sha256": str(item.get("tool_call_id_sha256") or ""),
        "result_sha256": str(item.get("result_sha256") or ""),
        "result_excerpt": excerpt,
        "tool_name": tool_name,
        "arguments_excerpt": arguments,
        "arguments_sha256": arguments_sha,
        "action_fingerprint_sha256": fingerprint,
        "evidence_truncated": False,
        "evidence_generation": generation,
    }
    object_id = item.get("evidence_object_id")
    if isinstance(object_id, str) and object_id:
        copied["evidence_object_id"] = object_id
    return copied


def _kernel_sources(items: list[Mapping[str, Any]] | tuple[Mapping[str, Any], ...] | None) -> list[dict[str, Any]]:
    """Copy effect objects the kernel already projected. Model JSON is not a source."""
    copied = []
    for item in list(items or [])[:6]:
        if not isinstance(item, Mapping):
            continue
        row = _copy_source(item, 0)
        if row is not None:
            copied.append(row)
    return copied


def _gate_sources(binding: Mapping[str, Any]) -> tuple[list[dict[str, Any]], str | None]:
    """The source gate. A directory on the binding is not consulted."""
    sources = _sources_for_acceptance(binding)
    if not sources:
        return [], "INCOMPLETE_SOURCES"
    return sources, _source_identity(binding, sources)


def _sources_for_acceptance(binding: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Kernel source objects only. A directory string is not a source."""
    rows = binding.get("sources")
    if not isinstance(rows, list) or not rows:
        return []
    sources = []
    for item in rows:
        if isinstance(item, dict):
            sources.append(dict(item))
    return sources


def _handoff_ok(record: Mapping[str, Any], binding: Mapping[str, Any]) -> bool:
    if str(binding.get("run_step_id") or "") == str(record.get("run_step_id") or "") and int(binding.get("owner_epoch") or -1) == int(record.get("owner_epoch") or -2):
        return True
    handoff = binding.get("handoff")
    if not isinstance(handoff, Mapping):
        return False
    if str(handoff.get("terminal_state") or "") != "INTERRUPTED_OWNER_LOST":
        return False
    if str(handoff.get("run_step_id") or "") != str(record.get("run_step_id") or ""):
        return False
    try:
        previous = int(handoff.get("previous_execution_owner_epoch"))
    except (TypeError, ValueError):
        return False
    if previous != int(record.get("owner_epoch") or -1):
        return False
    if str(binding.get("run_step_id") or "") == str(record.get("run_step_id") or ""):
        return False
    return True


def note_ledger_handoff(fact: Mapping[str, Any] | None) -> None:
    """Remember one RunLedger owner-loss fact. A caller-built dict is not noted here."""
    if not isinstance(fact, Mapping) or str(fact.get("terminal_state") or "") != "INTERRUPTED_OWNER_LOST":
        return
    _LEDGER_HANDOFFS.add(_sha({
        "previous_execution_owner_epoch": fact.get("previous_execution_owner_epoch"),
        "run_step_id": str(fact.get("run_step_id") or ""),
        "terminal_state": "INTERRUPTED_OWNER_LOST",
    }))


def _issued_body(binding: Mapping[str, Any]) -> dict[str, Any]:
    return {key: binding[key] for key in binding if key not in {"digest", "support_refs"}}


def _issued_match(binding: Mapping[str, Any]) -> bool:
    digest = binding.get("digest")
    if not isinstance(digest, str) or digest not in _ISSUED:
        return False
    return _canonical(_issued_body(binding)).decode("utf-8") == _ISSUED[digest]


def _consume_binding(record: Mapping[str, Any], binding: Mapping[str, Any]) -> str | None:
    """The presented dict must be the object Kernel issued, and its sources the committed set."""
    if not _issued_match(binding):
        return "BINDING"
    for key in ("execution_id", "node_id", "branch_id", "run_step_id", "goal_revision", "goal_snapshot_id", "review_identity", "proposal_digest", "verifier_id", "branch_key"):
        if not isinstance(binding.get(key), str) or not binding.get(key):
            return "BINDING_FIELD"
    if not isinstance(binding.get("owner_epoch"), int) or not isinstance(binding.get("evidence_generation"), int):
        return "BINDING_FIELD"
    if not isinstance(binding.get("condition_ids"), list) or not binding.get("condition_ids"):
        return "CONDITIONS"
    anchored = record.get("verified_sources")
    if not isinstance(anchored, list) or not anchored:
        return "NO_SOURCE_ANCHOR"
    if _canonical(binding.get("sources")) != _canonical(anchored):
        return "SOURCE_SET"
    admitted = ((_ADMISSION or {}).get("implementations") or {}).get(str(binding.get("verifier_id") or ""), {})
    if binding.get("task_contract") != (admitted.get("contract") if isinstance(admitted, dict) else None):
        return "CONTRACT"
    return _consume_scope(record, binding)


def _consume_scope(record: Mapping[str, Any], binding: Mapping[str, Any]) -> str | None:
    """A stored contract covers one complete goal. It does not grow to the record's extra spans."""
    contract = binding.get("task_contract")
    if not isinstance(contract, Mapping):
        return "GOAL_SCOPE"
    if record.get("goal_truncated") is True or str(record.get("goal_integrity") or "complete") != "complete":
        return "GOAL_SCOPE"
    supported = contract.get("supported_goal_revision")
    if isinstance(supported, str) and supported and supported != str(record.get("goal_revision") or ""):
        return "GOAL_SCOPE"
    supported_ids = contract.get("supported_condition_ids")
    if isinstance(supported_ids, list) and supported_ids:
        actual = [str(item) for item in (record.get("condition_ids") or [])]
        if [str(item) for item in supported_ids] != actual:
            return "GOAL_SCOPE"
    return None


def _supported_goal(contract: Mapping[str, Any], record: Mapping[str, Any], goal_texts: list[str] | tuple[str, ...] | None) -> str | None:
    """The texts being frozen must be this record's complete ordered goal, and the contract's whole support."""
    if not isinstance(goal_texts, (list, tuple)) or not goal_texts:
        return "GOAL_SCOPE"
    texts: list[str] = []
    for text in goal_texts:
        if not isinstance(text, str) or not text:
            return "GOAL_SCOPE"
        texts.append(text)
    if goal_revision_of(texts) != str(record.get("goal_revision") or ""):
        return "GOAL_SCOPE"
    ids, _structural = condition_inventory(
        texts,
        truncated=bool(record.get("goal_truncated")),
        integrity=str(record.get("goal_integrity") or "complete"),
    )
    if list(ids) != [str(item) for item in (record.get("condition_ids") or [])]:
        return "GOAL_SCOPE"
    if record.get("goal_truncated") is True or str(record.get("goal_integrity") or "complete") != "complete":
        return "GOAL_SCOPE"
    supported = contract.get("supported_goal_revision")
    if isinstance(supported, str) and supported and goal_revision_of(texts) != supported:
        return "GOAL_SCOPE"
    supported_ids = contract.get("supported_condition_ids")
    if isinstance(supported_ids, list) and supported_ids and [str(item) for item in supported_ids] != list(ids):
        return "GOAL_SCOPE"
    expected_goal = contract.get("goal_sha256")
    if isinstance(expected_goal, str) and expected_goal:
        if len(texts) != 1 or hashlib.sha256(texts[0].encode("utf-8")).hexdigest() != expected_goal:
            return "GOAL_SCOPE"
    return None


def freeze_completion_binding(
    record: Mapping[str, Any],
    *,
    execution_id: str,
    node_id: str,
    branch_id: str,
    run_step_id: str,
    owner_epoch: int,
    sources: list[Mapping[str, Any]] | tuple[Mapping[str, Any], ...],
    deadline_monotonic: float,
    goal_texts: list[str] | tuple[str, ...] | None = None,
    handoff: Mapping[str, Any] | None = None,
    verifier_id: str | None = None,
) -> dict[str, Any] | None:
    """Copy this request's kernel identities. Missing fields are not wildcards."""
    if _ADMISSION is None or _ADMISSION.get("status") != "admitted":
        return None
    selected = str(verifier_id or _ADMISSION.get("selected") or "")
    if selected not in (_ADMISSION.get("implementations") or {}):
        return None
    required_text = {
        "execution_id": execution_id,
        "node_id": node_id,
        "branch_id": branch_id,
        "goal_revision": record.get("goal_revision"),
        "goal_snapshot_id": record.get("goal_snapshot_id"),
        "branch_key": record.get("branch_key"),
        "review_identity": record.get("review_identity"),
        "proposal_digest": record.get("digest"),
    }
    if not isinstance(run_step_id, str) or not run_step_id:
        return None
    if any(not isinstance(value, str) or not value for value in required_text.values()):
        return None
    if not _hash_re(required_text["goal_revision"]) or not _hash_re(required_text["goal_snapshot_id"]):
        return None
    if not _hash_re(required_text["review_identity"]) or not _hash_re(required_text["proposal_digest"]):
        return None
    conditions = record.get("condition_ids")
    if not isinstance(conditions, list) or not conditions or any(not isinstance(item, str) or not item for item in conditions):
        return None
    try:
        kernel_epoch = int(owner_epoch)
        evidence_generation = int(record.get("evidence_generation"))
        deadline = float(deadline_monotonic)
    except (TypeError, ValueError):
        return None
    implementation = (_ADMISSION.get("implementations") or {}).get(selected) or {}
    contract = dict(implementation.get("contract") or {})
    if _supported_goal(contract, record, goal_texts):
        return None
    copied = []
    for item in sources:
        if not isinstance(item, Mapping):
            return None
        row = _copy_source(item, evidence_generation)
        if row is None:
            return None
        copied.append(row)
    if not copied:
        return None
    anchored = record.get("verified_sources")
    if not isinstance(anchored, list) or _canonical(copied) != _canonical(anchored):
        return None
    frozen = {
        "verifier_id": selected,
        "execution_id": execution_id,
        "node_id": node_id,
        "branch_id": branch_id,
        "goal_revision": required_text["goal_revision"],
        "goal_snapshot_id": required_text["goal_snapshot_id"],
        "condition_ids": list(conditions),
        "branch_key": required_text["branch_key"],
        "run_step_id": run_step_id,
        "owner_epoch": kernel_epoch,
        "evidence_generation": evidence_generation,
        "review_identity": required_text["review_identity"],
        "proposal_digest": required_text["proposal_digest"],
        "sources": copied,
        "task_contract": contract,
        "deadline_monotonic": deadline,
    }
    if isinstance(handoff, Mapping):
        reduced = {
            "previous_execution_owner_epoch": handoff.get("previous_execution_owner_epoch"),
            "run_step_id": str(handoff.get("run_step_id") or ""),
            "terminal_state": str(handoff.get("terminal_state") or ""),
        }
        if _sha(reduced) not in _LEDGER_HANDOFFS:
            return None
        frozen["handoff"] = reduced
    body = {key: value for key, value in frozen.items() if key != "digest"}
    digest = _sha(body)
    frozen["digest"] = digest
    _ISSUED[digest] = _canonical(body).decode("utf-8")
    return frozen


def _source_identity(binding: Mapping[str, Any], sources: list[dict[str, Any]]) -> str | None:
    seen: set[str] = set()
    branch_key = str(binding.get("branch_key") or "")
    for source in sources:
        if source.get("evidence_truncated") is not False:
            return "TRUNCATED_SOURCE"
        excerpt = str(source.get("result_excerpt") or "")
        if not excerpt or len(excerpt.encode("utf-8")) > _SOURCE_LIMIT:
            return "SOURCE_BOUND"
        digest = hashlib.sha256(excerpt.encode("utf-8")).hexdigest()
        if digest != str(source.get("result_sha256") or ""):
            return "SOURCE_HASH"
        call_id = str(source.get("tool_call_id_sha256") or "")
        if len(call_id) != 64 or call_id in seen:
            return "SOURCE_IDENTITY"
        seen.add(call_id)
        try:
            sample = effect_sample_id(branch_key=branch_key, tool_call_id_sha256=call_id, result_sha256=digest)
        except Exception:
            return "SOURCE_IDENTITY"
        if str(source.get("effect_ref") or "") != f"effect:{sample}":
            return "SOURCE_IDENTITY"
    support = [str(item) for item in (binding.get("support_refs") or []) if isinstance(item, str)]
    refs = {str(source.get("effect_ref") or "") for source in sources}
    if support and any(item not in refs for item in support):
        return "SUPPORT_SOURCE"
    return None


def _result(binding: Mapping[str, Any], *, verdict: str, reason: str, sources: list[dict[str, Any]] | None = None, **extra: Any) -> dict[str, Any]:
    verifier_id = str(binding.get("verifier_id") or (_ADMISSION or {}).get("selected") or "")
    implementation = ((_ADMISSION or {}).get("implementations") or {}).get(verifier_id) or {}
    body = {
        "schema": RESULT_SCHEMA,
        "verdict": verdict,
        "reason": reason,
        "admission_digest": str((_ADMISSION or {}).get("digest") or ""),
        "verifier_id": verifier_id,
        "verifier_version": str(implementation.get("version") or ""),
        "code_identity": str(implementation.get("sha256") or ""),
        "core_identity": _core_identity(),
        "binding_digest": str(binding.get("digest") or ""),
        "goal_revision": str(binding.get("goal_revision") or ""),
        "goal_snapshot_id": str(binding.get("goal_snapshot_id") or ""),
        "execution_id": str(binding.get("execution_id") or ""),
        "node_id": str(binding.get("node_id") or ""),
        "branch_id": str(binding.get("branch_id") or ""),
        "branch_key": str(binding.get("branch_key") or ""),
        "run_step_id": str(binding.get("run_step_id") or ""),
        "owner_epoch": int(binding.get("owner_epoch") or 0),
        "evidence_generation": int(binding.get("evidence_generation") or 0),
        "review_identity": str(binding.get("review_identity") or ""),
        "proposal_digest": str(binding.get("proposal_digest") or ""),
        "sources": [
            {"effect_ref": str(item.get("effect_ref") or ""), "result_sha256": str(item.get("result_sha256") or "")}
            for item in (sources or [])
        ],
    }
    body.update(extra)
    body["result_digest"] = _sha(body)
    _append_result(body)
    return body


def _append_result(result: dict[str, Any]) -> None:
    path = str((_ADMISSION or {}).get("path") or "")
    if not path:
        return
    log = Path(path).with_name("completion-acceptance-results.jsonl")
    try:
        with log.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(result, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n")
    except OSError:
        return


def dispatch_admitted(verifier_id: str, binding: Mapping[str, Any]) -> dict[str, Any]:
    """Run one already-admitted implementation. This is not a model-selected import."""
    if _ADMISSION is None or _ADMISSION.get("status") != "admitted":
        return _result(binding, verdict="UNKNOWN", reason="NO_ADMISSION")
    implementation = (_ADMISSION.get("implementations") or {}).get(verifier_id)
    registry = _ADMISSION.get("registry")
    if not isinstance(implementation, dict) or not isinstance(registry, _Registry):
        return _result(binding, verdict="UNKNOWN", reason="UNKNOWN_VERIFIER")
    callbacks = (_ADMISSION or {}).get("callbacks")
    fn = None
    if isinstance(callbacks, dict):
        fn = callbacks.get((verifier_id, str(implementation.get("version") or "")))
    if fn is None:
        return _result(binding, verdict="UNKNOWN", reason="UNKNOWN_VERIFIER")
    filename = str(getattr(getattr(fn, "__code__", None), "co_filename", "") or "")
    try:
        callback_hash = hashlib.sha256(Path(filename).read_bytes()).hexdigest() if filename else ""
    except OSError:
        callback_hash = ""
    if callback_hash != str(implementation.get("sha256") or "") or not filename or os.path.realpath(filename) != os.path.realpath(str(implementation.get("path") or "")):
        return _result(binding, verdict="ERROR", reason="CODE_IDENTITY")
    try:
        deadline = float(binding.get("deadline_monotonic"))
    except (TypeError, ValueError):
        return _result(binding, verdict="ERROR", reason="DEADLINE")
    if time.monotonic() >= deadline:
        return _result(binding, verdict="ERROR", reason="DEADLINE")
    sources, problem = _gate_sources(binding)
    if problem:
        return _result(binding, verdict="UNKNOWN" if problem == "INCOMPLETE_SOURCES" else "ERROR", reason=problem, sources=sources)
    try:
        produced = fn({"sources": sources, "binding_digest": binding.get("digest"), "task_contract": binding.get("task_contract")})
    except Exception:
        return _result(binding, verdict="ERROR", reason="VERIFIER_ERROR", sources=sources)
    if time.monotonic() >= deadline:
        return _result(binding, verdict="ERROR", reason="DEADLINE", sources=sources)
    verdict = str(produced.get("verdict") or "") if isinstance(produced, dict) else ""
    reason = str(produced.get("reason") or "") if isinstance(produced, dict) else ""
    if verdict not in {"MATCH", "MISMATCH", "UNKNOWN", "ERROR"}:
        return _result(binding, verdict="ERROR", reason="VERIFIER_RESULT", sources=sources)
    extra = {}
    if isinstance(produced, dict):
        for key in ("input_sha256", "artifact_sha256", "readback_sha256", "expected_sha256"):
            if isinstance(produced.get(key), str):
                extra[key] = produced[key]
    return _result(binding, verdict=verdict, reason=reason or verdict, sources=sources, **extra)


def evaluate_completion(record: Mapping[str, Any], binding: Mapping[str, Any] | None) -> dict[str, Any]:
    if _ADMISSION is None or _ADMISSION.get("status") != "admitted":
        return _result(binding or {}, verdict="UNKNOWN", reason="NO_ADMISSION")
    if not isinstance(binding, Mapping):
        return _result({}, verdict="UNKNOWN", reason="NO_BINDING")
    consumed = _consume_binding(record, binding)
    if consumed:
        return _result(binding, verdict="UNKNOWN", reason=consumed)
    if str(binding.get("proposal_digest") or "") != str(record.get("digest") or ""):
        return _result(binding, verdict="UNKNOWN", reason="PROPOSAL")
    if str(binding.get("goal_revision") or "") != str(record.get("goal_revision") or ""):
        return _result(binding, verdict="UNKNOWN", reason="GOAL")
    if str(binding.get("goal_snapshot_id") or "") != str(record.get("goal_snapshot_id") or ""):
        return _result(binding, verdict="UNKNOWN", reason="SNAPSHOT")
    if str(binding.get("branch_key") or "") != str(record.get("branch_key") or ""):
        return _result(binding, verdict="UNKNOWN", reason="BRANCH")
    if str(binding.get("review_identity") or "") != str(record.get("review_identity") or ""):
        return _result(binding, verdict="UNKNOWN", reason="REVIEW")
    if int(binding.get("evidence_generation") or -1) != int(record.get("evidence_generation") or -2):
        return _result(binding, verdict="UNKNOWN", reason="EVIDENCE_GENERATION")
    if list(binding.get("condition_ids") or []) != list(record.get("condition_ids") or []):
        return _result(binding, verdict="UNKNOWN", reason="CONDITIONS")
    if not _handoff_ok(record, binding):
        return _result(binding, verdict="UNKNOWN", reason="OWNER_STEP")
    checked = dict(binding)
    checked["support_refs"] = list(record.get("support_refs") or [])
    verifier_id = str(binding.get("verifier_id") or "")
    if verifier_id not in (_ADMISSION.get("implementations") or {}):
        return _result(binding, verdict="UNKNOWN", reason="UNKNOWN_VERIFIER")
    return dispatch_admitted(verifier_id, checked)


def _declared_input(obligation: Mapping[str, Any] | None) -> dict[str, str] | None:
    try:
        sealed = validate_sealed_obligation(obligation)
    except ValueError:
        return None
    if not isinstance(sealed, dict) or "required_input_field" not in sealed:
        return None
    return sealed


def _source_generation(source: Mapping[str, Any]) -> int | None:
    raw = source.get("evidence_generation")
    if isinstance(raw, bool) or not isinstance(raw, int):
        return None
    return raw


def _scope_observation(source: Mapping[str, Any], declared: Mapping[str, str]) -> str:
    """Classify one read against the declared tool-namespace object.

    A different object does not participate. A read of this object that is
    truncated, unverified, or outside the declared key set is unusable: it is
    not dropped. Model text is not read. Symlink identity is not inferred.
    """
    if str(source.get("tool_name") or "") != "read_file_v2":
        return "ignore"
    arguments = source.get("arguments_excerpt")
    if not isinstance(arguments, str) or not arguments:
        return "ignore"
    if hashlib.sha256(arguments.encode("utf-8")).hexdigest() != str(source.get("arguments_sha256") or ""):
        return "ignore"
    try:
        parsed = json.loads(arguments)
    except (TypeError, ValueError, json.JSONDecodeError):
        return "ignore"
    raw_path = parsed.get("path") if isinstance(parsed, dict) else None
    named = normalize_tool_path(raw_path) if isinstance(raw_path, str) else None
    if named is None or named != declared["required_input_path"]:
        return "ignore"
    excerpt = str(source.get("result_excerpt") or "")
    if source.get("evidence_truncated") is not False or not excerpt:
        return "unusable"
    if hashlib.sha256(excerpt.encode("utf-8")).hexdigest() != str(source.get("result_sha256") or ""):
        return "unusable"
    try:
        value = json.loads(excerpt)
        if isinstance(value, str):
            value = json.loads(value)
    except (TypeError, ValueError, json.JSONDecodeError):
        return "unusable"
    if not isinstance(value, dict) or any(not isinstance(key, str) for key in value):
        return "unusable"
    allowed = set(declared["required_input_keys"].split(","))
    if not set(value).issubset(allowed):
        return "unusable"
    field = declared["required_input_field"]
    if field not in value or value[field] is None:
        return "absent"
    return "present"


def user_input_proved(
    record: Mapping[str, Any],
    obligation: Mapping[str, Any] | None,
    goal_texts: list[Any] | tuple[Any, ...] | None,
) -> bool:
    """True only for the current compatible reads of the one declared object.

    When every participating read has evidence_generation, the highest
    generation is current. A missing generation makes the set unordered, so any
    present or unusable read blocks proof. Array position is not a clock.
    """
    declared = _declared_input(obligation)
    digest = goal_sha256(list(goal_texts or []))
    if declared is None or digest is None or digest != declared.get("goal_sha256"):
        return False
    seen: list[tuple[int | None, str]] = []
    for item in list(record.get("verified_sources") or []):
        if not isinstance(item, Mapping):
            continue
        kind = _scope_observation(item, declared)
        if kind == "ignore":
            continue
        seen.append((_source_generation(item), kind))
    if not seen:
        return False
    if any(generation is None for generation, _kind in seen):
        return all(kind == "absent" for _generation, kind in seen)
    current = max(generation for generation, _kind in seen if generation is not None)
    current_kinds = [kind for generation, kind in seen if generation == current]
    return bool(current_kinds) and all(kind == "absent" for kind in current_kinds)


def project_record(
    projection: FinalizeProjection,
    record: Mapping[str, Any],
    binding: Mapping[str, Any] | None = None,
    obligation: Mapping[str, Any] | None = None,
    goal_texts: list[Any] | tuple[Any, ...] | None = None,
) -> FinalizeProjection:
    disposition = str(record.get("disposition") or "")
    requires_user_input = False
    if disposition == "COMPLETED":
        acceptance = evaluate_completion(record, binding)
        if acceptance.get("verdict") != "MATCH":
            return projection
        digest = str(acceptance.get("result_digest") or "")
        ref = "completion_proof:" + digest[:16]
        kind = "completion_proof"
        blocker_refs = projection.blocker_refs
    elif user_input_proved(record, obligation, goal_texts):
        digest = str(record.get("digest") or "")
        ref = "blocker:" + digest[:16]
        kind = "blocker"
        blocker_refs = tuple(dict.fromkeys((*projection.blocker_refs, ref)))
        requires_user_input = True
    else:
        # A BLOCKED or USER_INPUT_REQUIRED proposal stays stored by the receiver.
        # Shape, refs, and text do not add a terminable fact. Existing projection
        # blocker refs stay in place.
        return projection
    entry = CatalogEntry(
        ref=ref,
        kind=kind,
        text="USER_INPUT_REQUIRED" if requires_user_input else disposition[:64],
        requires_user_input=requires_user_input,
    )
    catalog = tuple(item for item in projection.catalog if item.ref != ref) + (entry,)
    return FinalizeProjection(
        schema_version=projection.schema_version,
        latest_user_goal_ref=projection.latest_user_goal_ref,
        verified_fact_refs=projection.verified_fact_refs,
        artifact_state_refs=projection.artifact_state_refs,
        blocker_refs=blocker_refs,
        incident_summary=projection.incident_summary,
        unresolved_refs=projection.unresolved_refs,
        catalog=catalog,
    )
