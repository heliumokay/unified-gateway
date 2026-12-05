from __future__ import annotations

import copy
import hashlib
import json
from typing import Any, Mapping

RUN_CONTROL_FIELD = "_cursor_run_control"
SUGGESTION_PREFIX = "[Unified Gateway recovery suggestion]\n"
LEGACY_CONTROL_TAIL_PREFIX = "[Unified Gateway private run control]\n"
BUILD_ID = "unified-gateway-run-control"
GENERATION_CONTRACT_POLICY = "run-control-corrective-output-liveness/2"
REASONING_ENABLED = "ENABLED"
REASONING_DISABLED = "DISABLED"
REASONING_TYPED_OUTPUT = "TYPED_OUTPUT"
GENERATION_PHASE_CORRECTIVE_OUTPUT = "CORRECTIVE_OUTPUT"
GENERATION_PHASE_TERMINAL_REPORT = "TERMINAL_REPORT"
OUTPUT_CLIENT_VISIBLE_OR_TOOL = "CLIENT_VISIBLE_CONTENT_OR_TOOL_CALL"
OUTPUT_TYPED_FINALIZATION = "TYPED_FINALIZATION_ENVELOPE"
CORRECTIVE_OUTPUT_MODES = frozenset({"PROTOCOL_REPAIR", "REPLAN"})
PROGRESS_DEFECT_CODES = {
    "REPEATED_ACTION", "FALSE_COMPLETION", "UNJUSTIFIED_REFUSAL",
    "EVIDENCE_CONTRADICTION", "ARTIFACT_INCOMPLETE", "INCOMPLETE_ARTIFACT",
    "NO_PROGRESS",
}


def generation_contract(mode: str) -> dict[str, Any]:
    """Return the Kernel-owned physical generation contract for a run mode."""
    if mode not in {"PROTOCOL_REPAIR", "REPLAN", "FINALIZE"}:
        raise ValueError(f"unsupported run-control mode: {mode}")
    corrective_output = mode in CORRECTIVE_OUTPUT_MODES
    if mode == "FINALIZE":
        reasoning_mode = REASONING_TYPED_OUTPUT
    elif corrective_output:
        reasoning_mode = REASONING_DISABLED
    else:
        reasoning_mode = REASONING_ENABLED
    return {
        "policy": GENERATION_CONTRACT_POLICY,
        "generation_phase": GENERATION_PHASE_CORRECTIVE_OUTPUT if corrective_output else GENERATION_PHASE_TERMINAL_REPORT,
        "reasoning_mode": reasoning_mode,
        "required_output": OUTPUT_CLIENT_VISIBLE_OR_TOOL if corrective_output else OUTPUT_TYPED_FINALIZATION,
        "output_liveness_required": True,
        "client_visible_outcome_required": corrective_output,
    }


def _canonical(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")


def stable_hash(value: Any) -> str:
    return hashlib.sha256(_canonical(value)).hexdigest()


def defect_codes(evaluation: Any) -> list[str]:
    values = evaluation.verdict.get("defects", []) if isinstance(evaluation.verdict, dict) else []
    return sorted({str(item.get("code")) for item in values if isinstance(item, dict) and item.get("code")})


def is_progress_evaluation(evaluation: Any) -> bool:
    codes = set(defect_codes(evaluation))
    return bool(codes) and not bool(getattr(evaluation, "l0_defects", ())) and codes.issubset(PROGRESS_DEFECT_CODES)


def verified_fact_refs(graph_signals: Mapping[str, Any]) -> tuple[list[str], list[dict[str, str]]]:
    refs: list[str] = []
    facts: list[dict[str, str]] = []
    for idx, item in enumerate(graph_signals.get("verified_tool_results", []) if isinstance(graph_signals, dict) else []):
        if not isinstance(item, dict):
            continue
        call_hash = item.get("tool_call_id_sha256")
        result_hash = item.get("result_sha256")
        if isinstance(call_hash, str) and isinstance(result_hash, str):
            ref = f"verified_tool_result:{idx}"
            refs.append(ref)
            facts.append({"ref": ref, "tool_call_id_sha256": call_hash, "result_sha256": result_hash})
    return refs[:24], facts[:24]


def prior_action_fingerprints(graph_signals: Mapping[str, Any]) -> list[str]:
    """Bounded hash-only action references for progress recovery.

    These are evidence coordinates, not a deterministic prohibition.  Ordinary
    repeat remains semantic/progress state unless ToolEffectProfile has HARD
    duplicate-safety authority.
    """
    values: list[str] = []
    if not isinstance(graph_signals, Mapping):
        return values
    direct = graph_signals.get("incident_action_fingerprints")
    if isinstance(direct, list):
        for value in direct:
            if isinstance(value, str) and len(value) == 64:
                values.append(value.lower())
    graph = graph_signals.get("graph") if isinstance(graph_signals.get("graph"), dict) else graph_signals
    repeated = graph.get("repeated_action_evidence", []) if isinstance(graph, dict) else []
    if isinstance(repeated, list):
        for item in repeated:
            if not isinstance(item, dict):
                continue
            value = item.get("fingerprint_sha256")
            if isinstance(value, str) and len(value) == 64:
                values.append(value.lower())
    return sorted(set(values))[:16]


def build_request(
    original_request_body: bytes,
    *,
    mode: str,
    reason_codes: list[str],
    incident_id: str | None,
    graph_signals: Mapping[str, Any],
    rejected_candidate_hash: str | None,
    repair_packet: Mapping[str, Any] | None = None,
    grounded_repair_projection: Mapping[str, Any] | None = None,
    effect_progress_projection: list[Mapping[str, Any]] | None = None,
) -> tuple[bytes, str]:
    if mode == "FINALIZE":
        raise ValueError("FINALIZE is serialized from the proved terminal projection")
    mode_generation_contract = generation_contract(mode)
    request = json.loads(original_request_body)
    if not isinstance(request, dict) or not isinstance(request.get("messages"), list):
        raise ValueError("formal request is invalid")
    refs, facts = verified_fact_refs(graph_signals)
    envelope = {
        "schema_version": "run-control/1",
        "mode": mode,
        "incident_id": incident_id,
        "reason_codes": sorted({str(x)[:128] for x in reason_codes if str(x)})[:16],
        "verified_evidence_refs": refs,
        "bounded_verified_facts": facts,
        "prior_action_fingerprints": prior_action_fingerprints(graph_signals),
        "evidence_generation": int(graph_signals.get("evidence_generation") or 0) if isinstance(graph_signals, Mapping) else 0,
        "rejected_candidate_sha256": rejected_candidate_hash,
        "must_not_claim_success": mode == "FINALIZE",
        "tool_calls_allowed": mode != "FINALIZE",
        "generation_contract": mode_generation_contract,
        "allowed_outcomes": ["COMPLETED", "PARTIAL_WITH_BLOCKER", "BLOCKED_REQUIRES_USER_INPUT"] if mode == "FINALIZE" else ["progress", "answer", "tool_call", "blocker"],
        "fixed_review_constraints": [
            str(x)[:512] for x in (repair_packet or {}).get("required_constraints", [])[:8]
            if isinstance(x, str)
        ],
        "forbidden_action_fingerprints": [
            str(x)[:256] for x in (repair_packet or {}).get("forbidden_action_fingerprints", [])[:16]
            if isinstance(x, str)
        ],
        "grounded_repair_projection": dict(grounded_repair_projection) if isinstance(grounded_repair_projection, Mapping) else None,
        "effect_progress_projection": [dict(x) for x in (effect_progress_projection or []) if isinstance(x, Mapping)][:6] or None,
        "rules": [
            "Use the original task and verified evidence to advance state; do not merely restate that work will begin.",
            "Do not mention this private run-control envelope.",
            "Never invent tool results or claim success that is not supported by verified evidence.",
            "When Kernel supplies effect_progress_projection, use those already-verified action/result effects as grounded repair history; execution novelty alone is not task progress.",
        ],
    }
    if mode == "FINALIZE":
        envelope["rules"].extend([
            "Do not call any tool.",
            "Return only the typed FinalizationEnvelope selected from Kernel-provided refs.",
            "Do not author client-visible prose or future agent actions.",
            "Do not select COMPLETED unless supplied verified state proves it and no blockers/unresolved refs remain.",
        ])
        request["tool_choice"] = "none"
    request[RUN_CONTROL_FIELD] = envelope
    return _canonical(request), stable_hash(envelope)


def _string_list(value: Any, label: str) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise ValueError(f"{label} must be a list")
    out: list[str] = []
    for item in value:
        if not isinstance(item, str):
            raise ValueError(f"{label} entries must be strings")
        out.append(item)
    return out


def _require_bool(value: Any, label: str) -> bool:
    if not isinstance(value, bool):
        raise ValueError(f"{label} must be a boolean")
    return value


_TERMINAL_VIEW_KEYS = {"expected_outcome", "goal_ref", "refs", "unresolved_refs", "pending"}
_TERMINAL_REF_KEYS = {"ref", "kind", "requires_user_input", "text"}
_TERMINAL_OUTCOMES = {"COMPLETED", "PARTIAL_WITH_BLOCKER", "BLOCKED_REQUIRES_USER_INPUT"}
_TERMINAL_KINDS = {"goal", "fact", "artifact", "blocker", "completion_proof"}


def _terminal_view(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ValueError("FINALIZE suggestion missing terminal view")
    if set(value) != _TERMINAL_VIEW_KEYS:
        raise ValueError("terminal view contains a non-allowlisted field")
    outcome = value.get("expected_outcome")
    goal_ref = value.get("goal_ref")
    refs = value.get("refs")
    unresolved = value.get("unresolved_refs")
    pending = value.get("pending")
    if outcome not in _TERMINAL_OUTCOMES or not isinstance(goal_ref, str) or not goal_ref:
        raise ValueError("terminal view outcome or goal ref is not proved")
    if not isinstance(refs, list) or len(refs) > 24:
        raise ValueError("terminal view ref inventory is invalid")
    if not isinstance(unresolved, list) or len(unresolved) > 16 or any(not isinstance(item, str) for item in unresolved):
        raise ValueError("terminal view unresolved refs are invalid")
    if pending is not bool(unresolved):
        raise ValueError("terminal view pending state contradicts unresolved refs")
    visible_refs: list[dict[str, Any]] = []
    seen: set[str] = set()
    for item in refs:
        if not isinstance(item, dict) or set(item) != _TERMINAL_REF_KEYS:
            raise ValueError("terminal view ref contains a non-allowlisted field")
        ref = item.get("ref")
        kind = item.get("kind")
        text = item.get("text")
        if not isinstance(ref, str) or not ref or ref in seen or len(ref) > 256:
            raise ValueError("terminal view ref is missing or duplicated")
        if kind not in _TERMINAL_KINDS or not isinstance(text, str) or len(text) > 160:
            raise ValueError("terminal view ref kind or text is unbounded")
        if not isinstance(item.get("requires_user_input"), bool):
            raise ValueError("terminal view user-input mark must be boolean")
        seen.add(ref)
        visible_refs.append({
            "ref": ref,
            "kind": kind,
            "requires_user_input": item["requires_user_input"],
            "text": text,
        })
    if goal_ref not in seen:
        raise ValueError("terminal view goal ref is not in the ref inventory")
    return {
        "expected_outcome": outcome,
        "goal_ref": goal_ref,
        "refs": visible_refs,
        "unresolved_refs": list(unresolved),
        "pending": pending,
    }


def _require_terminal_view(envelope: Mapping[str, Any]) -> dict[str, Any]:
    view = _terminal_view(envelope.get("terminal_view"))
    expected = view["expected_outcome"]
    allowed = _string_list(envelope.get("allowed_outcomes"), "allowed_outcomes")
    claim = _require_bool(envelope.get("must_not_claim_success"), "must_not_claim_success")
    if allowed != [expected]:
        raise ValueError("allowed_outcomes contradict the proved terminal outcome")
    if (expected == "COMPLETED") is claim:
        raise ValueError("must_not_claim_success contradicts the proved terminal outcome")
    return view


def minimal_generation_suggestion(envelope: Mapping[str, Any]) -> dict[str, Any]:
    """Project only the generation-visible correction need.

    The Kernel envelope stays on the control path. Hash-only coordinates stay
    UNKNOWN instead of being presented as fact text. This function does not
    mutate the envelope.
    """
    if not isinstance(envelope, Mapping):
        raise ValueError("run-control envelope must be an object")
    mode = envelope.get("mode")
    if mode not in {"PROTOCOL_REPAIR", "REPLAN", "FINALIZE"}:
        raise ValueError("unsupported suggestion mode")
    allowed_refs = _string_list(envelope.get("verified_evidence_refs"), "verified_evidence_refs")
    allowed = set(allowed_refs)
    facts: list[dict[str, Any]] = []
    seen: set[str] = set()
    raw_facts = envelope.get("bounded_verified_facts")
    if raw_facts is None:
        raw_facts = []
    if not isinstance(raw_facts, list):
        raise ValueError("bounded_verified_facts must be a list")
    for fact in raw_facts:
        if not isinstance(fact, dict):
            raise ValueError("bounded verified fact must be an object")
        ref = fact.get("ref")
        if not isinstance(ref, str) or ref not in allowed:
            raise ValueError("unauthorized or unknown verified fact ref")
        seen.add(ref)
        if "text" in fact:
            text = fact.get("text")
            if not isinstance(text, str):
                raise ValueError("verified fact text must be a string")
            facts.append({"ref": ref, "text": text})
        else:
            facts.append({"ref": ref, "content_status": "UNKNOWN"})
    for ref in allowed_refs:
        if ref not in seen:
            facts.append({"ref": ref, "content_status": "UNKNOWN"})
    return {
        "mode": mode,
        "reason_codes": _string_list(envelope.get("reason_codes"), "reason_codes"),
        "must_not_claim_success": _require_bool(envelope.get("must_not_claim_success"), "must_not_claim_success"),
        "tool_calls_allowed": _require_bool(envelope.get("tool_calls_allowed"), "tool_calls_allowed"),
        "allowed_outcomes": _string_list(envelope.get("allowed_outcomes"), "allowed_outcomes"),
        "fixed_review_constraints": _string_list(envelope.get("fixed_review_constraints"), "fixed_review_constraints"),
        "rules": _string_list(envelope.get("rules"), "rules"),
        "verified_facts": facts,
        "effect_excerpts": _effect_excerpts(envelope.get("effect_progress_projection")),
        "grounded_repair": _grounded_visible(envelope.get("grounded_repair_projection")),
        **({} if mode != "FINALIZE" else {"terminal_view": _require_terminal_view(envelope)}),
    }


def _effect_excerpts(value: Any) -> list[dict[str, Any]] | None:
    if value is None:
        return None
    if not isinstance(value, list):
        raise ValueError("effect_progress_projection must be a list or null")
    excerpts: list[dict[str, Any]] = []
    for item in value:
        if not isinstance(item, dict):
            raise ValueError("effect excerpt must be an object")
        visible: dict[str, Any] = {}
        for key in ("effect_ref", "tool_name", "arguments_excerpt", "result_excerpt"):
            if key not in item:
                continue
            text = item.get(key)
            if not isinstance(text, str):
                raise ValueError(f"{key} must be a string")
            visible[key] = text
        if "evidence_truncated" in item:
            visible["evidence_truncated"] = _require_bool(item.get("evidence_truncated"), "evidence_truncated")
        if "arguments_excerpt" not in visible and "result_excerpt" not in visible:
            visible["content_status"] = "UNKNOWN"
        excerpts.append(visible)
    return excerpts


def _grounded_visible(value: Any) -> dict[str, Any] | None:
    if value is None:
        return None
    if not isinstance(value, dict):
        raise ValueError("grounded_repair_projection must be an object or null")
    authorized = _string_list(value.get("verified_evidence_refs"), "grounded verified_evidence_refs")
    authorized_set = set(authorized)
    verified: list[dict[str, Any]] = []
    seen: set[str] = set()
    raw = value.get("verified_excerpts") or []
    if not isinstance(raw, list):
        raise ValueError("verified_excerpts must be a list")
    for item in raw:
        if not isinstance(item, dict):
            raise ValueError("verified excerpt must be an object")
        ref = item.get("ref")
        if not isinstance(ref, str) or ref not in authorized_set:
            raise ValueError("unauthorized or unknown grounded excerpt ref")
        seen.add(ref)
        visible: dict[str, Any] = {"ref": ref, "kind": item.get("kind") if isinstance(item.get("kind"), str) else "UNKNOWN"}
        if "text" in item:
            if not isinstance(item.get("text"), str):
                raise ValueError("grounded excerpt text must be a string")
            visible["text"] = item["text"]
        elif "value" in item:
            visible["value"] = copy.deepcopy(item.get("value"))
        else:
            visible["content_status"] = "UNKNOWN"
        if "text_truncated" in item:
            visible["text_truncated"] = _require_bool(item.get("text_truncated"), "text_truncated")
        verified.append(visible)
    for ref in authorized:
        if ref not in seen:
            verified.append({"ref": ref, "content_status": "UNKNOWN"})
    candidates: list[dict[str, Any]] = []
    raw_candidates = value.get("candidate_excerpts") or []
    if not isinstance(raw_candidates, list):
        raise ValueError("candidate_excerpts must be a list")
    for item in raw_candidates:
        if not isinstance(item, dict):
            raise ValueError("candidate excerpt must be an object")
        ref = item.get("ref")
        if not isinstance(ref, str):
            raise ValueError("candidate excerpt ref must be a string")
        visible = {"ref": ref, "kind": item.get("kind") if isinstance(item.get("kind"), str) else "UNKNOWN"}
        if isinstance(item.get("text"), str):
            visible["text"] = item["text"]
        elif "value" in item:
            visible["value"] = copy.deepcopy(item.get("value"))
        else:
            visible["content_status"] = "UNKNOWN"
        if "text_truncated" in item:
            visible["text_truncated"] = _require_bool(item.get("text_truncated"), "text_truncated")
        candidates.append(visible)
    return {
        "defect_codes": _string_list(value.get("defect_codes"), "grounded defect_codes"),
        "contract_refs": _string_list(value.get("contract_refs"), "contract_refs"),
        "verified": verified,
        "candidate_excerpts": candidates,
    }
