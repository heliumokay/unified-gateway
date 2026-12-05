from __future__ import annotations

import copy
import hashlib
import json
import time
from typing import Any, Mapping

from outbound_gate import Candidate
from internal_schema_lowering import lower_internal_json_schema_for_llamacpp, POLICY as INTERNAL_SCHEMA_LOWERING_POLICY
from run_control import RUN_CONTROL_FIELD, generation_contract, stable_hash as run_control_hash
from finalize_projection import FinalizeProjection
from finalization_kernel import (
    SCHEMA_VERSION,
    FinalizationTypedOutputInvalid,
    deterministic_safe_envelope,
    parse_and_validate,
    public_template_for_outcome,
    render,
    schema as finalization_schema,
)

BUILD_ID = "unified-gateway-terminal-report"
_VIEW_REFS = 24
_VIEW_TEXT = 160


class TerminalReportError(ValueError):
    """Primary backend violated the typed FINALIZE contract."""


def proved_outcome(projection: FinalizeProjection) -> str:
    """Derive the one legal outcome already proved by this projection.

    This uses the same order as terminal eligibility: a user-input blocker is
    more specific than a generic blocker, and completion requires a proof entry
    with no blocker or unresolved ref. Absence of a blocker is not completion.
    """
    user_input = [
        item for item in projection.catalog
        if item.kind == "blocker" and item.requires_user_input and item.ref in projection.blocker_refs
    ]
    if user_input:
        return "BLOCKED_REQUIRES_USER_INPUT"
    if projection.blocker_refs:
        return "PARTIAL_WITH_BLOCKER"
    proofs = [item for item in projection.catalog if item.kind == "completion_proof"]
    if proofs and not projection.unresolved_refs:
        return "COMPLETED"
    raise TerminalReportError("TASK_TERMINAL_WITHOUT_VERIFIED_PREDICATE")


def terminal_view(projection: FinalizeProjection, outcome: str) -> dict[str, Any]:
    """Bounded model-visible inventory. No incident, owner, or execution identity."""
    rank = {"goal": 0, "completion_proof": 1, "blocker": 2, "fact": 3, "artifact": 4}
    ordered = sorted(projection.catalog, key=lambda item: rank.get(item.kind, 9))
    refs: list[dict[str, Any]] = []
    for item in ordered[:_VIEW_REFS]:
        # Fact and artifact text is tool or file content. The model only needs
        # their refs. Goal, blocker, and completion-proof text is the bounded
        # label required to choose the already-proved type.
        text = item.text if item.kind in {"goal", "blocker", "completion_proof"} else ""
        refs.append({
            "ref": item.ref[:256],
            "kind": item.kind[:32],
            "requires_user_input": bool(item.requires_user_input),
            "text": text[:_VIEW_TEXT],
        })
    unresolved = [str(item)[:256] for item in projection.unresolved_refs[:16]]
    return {
        "expected_outcome": outcome,
        "goal_ref": projection.latest_user_goal_ref,
        "refs": refs,
        "unresolved_refs": unresolved,
        "pending": bool(unresolved),
    }


def _canonical(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")


def build_request(
    request_template: Mapping[str, Any],
    *,
    projection: FinalizeProjection,
    incident_id: str | None,
    reason_codes: list[str],
    rejected_candidate_hash: str | None,
    progress_evidence: Mapping[str, Any] | None = None,
) -> tuple[bytes, dict[str, Any]]:
    """Build FINALIZE only from bounded authoritative state.

    Raw conversation history and raw tool dumps are intentionally unavailable here.
    The Primary may select only a typed outcome and Kernel-owned refs. Client-visible
    prose is rendered mechanically by the Kernel after exact validation.
    """
    schema = finalization_schema(projection)
    outcome = proved_outcome(projection)
    schema = copy.deepcopy(schema)
    schema["properties"]["outcome"]["enum"] = [outcome]
    backend_schema = lower_internal_json_schema_for_llamacpp(schema)
    progress = dict(progress_evidence or {})
    view = terminal_view(projection, outcome)

    control = {
        "schema_version": "run-control/2-finalize",
        "mode": "FINALIZE",
        "incident_id": incident_id,
        "reason_codes": sorted({str(x)[:128] for x in reason_codes if str(x)})[:16],
        "rejected_candidate_sha256": rejected_candidate_hash,
        "finalization_protocol": SCHEMA_VERSION,
        "finalize_projection": projection.public_view(),
        "progress_evidence": {
            "schema_version": str(progress.get("schema_version") or "typed-progress-evidence/1-kernel-normalized"),
            "assessment": str(progress.get("assessment") or "PROGRESS_OK")[:128],
            "recommended_mode": str(progress.get("recommended_mode") or "SAFE_TYPED_FINALIZE")[:64],
            "reason_codes": [str(x)[:128] for x in progress.get("reason_codes", []) if isinstance(x, str)][:16],
            "evidence_generation": int(progress.get("evidence_generation") or 0),
            "evidence_sha256": str(progress.get("evidence_sha256") or "")[:64],
        },
        "terminal_view": view,
        "must_not_claim_success": outcome != "COMPLETED",
        "allowed_outcomes": [outcome],
        "tool_calls_allowed": False,
        "generation_contract": generation_contract("FINALIZE"),
        "rules": [
            "Return exactly one FinalizationEnvelope/2 JSON object.",
            "Select only the outcome named by terminal_view.expected_outcome.",
            "Select only refs present in terminal_view.refs.",
            "Do not write client-visible prose, plans, future actions, promises, or tool calls.",
            "COMPLETED is valid only when there are no blocker_refs or unresolved_refs.",
            "PARTIAL_WITH_BLOCKER requires at least one blocker ref.",
            "BLOCKED_REQUIRES_USER_INPUT requires a blocker explicitly marked requires_user_input=true.",
        ],
    }

    request = dict(request_template)
    request["messages"] = [{
        "role": "user",
        "content": "Select the terminal outcome and verified references from the private FinalizationEnvelope/2 control. Return JSON only.",
    }]
    request[RUN_CONTROL_FIELD] = control
    request["temperature"] = 0
    request["stream"] = False
    request["tool_choice"] = "none"
    request["response_format"] = {
        "type": "json_schema",
        "json_schema": {"name": "finalization_envelope", "strict": True, "schema": backend_schema},
    }

    context_view = {
        "schema_version": "terminal-report-context/3-bounded-projection",
        "incident_id": incident_id,
        "reason_codes": control["reason_codes"],
        "projection_sha256": hashlib.sha256(_canonical(projection.public_view())).hexdigest(),
        "run_control_sha256": run_control_hash(control),
        "projection_estimated_bytes": len(_canonical(projection.public_view())),
        "raw_history_included": False,
        "private_reasoning_included": False,
    }
    return _canonical(request), {
        "snapshot": context_view,
        "projection": projection,
        "schema": schema,
        "backend_schema_lowering": INTERNAL_SCHEMA_LOWERING_POLICY,
        "context_sha256": hashlib.sha256(_canonical(context_view)).hexdigest(),
        "context_policy": "bounded-finalize-projection-only",
        "builder_inputs": {
            "request_template": request_template,
            "projection": projection,
            "incident_id": incident_id,
            "reason_codes": list(reason_codes),
            "rejected_candidate_hash": rejected_candidate_hash,
            "progress_evidence": progress_evidence,
        },
    }


def _extract_content(candidate: Candidate) -> tuple[dict[str, Any], str]:
    if candidate.is_stream:
        raise TerminalReportError("typed FINALIZE backend response must be non-stream")
    try:
        outer = json.loads(candidate.body)
    except Exception as exc:
        raise TerminalReportError("typed FINALIZE outer response is not JSON") from exc
    if not isinstance(outer, dict):
        raise TerminalReportError("typed FINALIZE outer response must be object")
    choices = outer.get("choices")
    if not isinstance(choices, list) or len(choices) != 1 or not isinstance(choices[0], dict):
        raise TerminalReportError("typed FINALIZE response must have exactly one choice")
    message = choices[0].get("message")
    if not isinstance(message, dict) or not isinstance(message.get("content"), str):
        raise TerminalReportError("typed FINALIZE response has no JSON content")
    if message.get("tool_calls"):
        raise TerminalReportError("typed FINALIZE response contains tool calls")
    return outer, message["content"]


def _project_outer(outer: Mapping[str, Any], text: str, candidate: Candidate) -> Candidate:
    projected = copy.deepcopy(dict(outer))
    choices = projected.get("choices")
    if not isinstance(choices, list) or not choices or not isinstance(choices[0], dict):
        raise TerminalReportError("typed FINALIZE projection missing choice")
    choices[0]["message"] = {"role": "assistant", "content": text}
    choices[0]["finish_reason"] = "stop"
    body = json.dumps(projected, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return Candidate(
        body=body,
        status=candidate.status,
        reason=candidate.reason,
        headers=candidate.headers,
        content_type=candidate.content_type,
        is_stream=False,
        sse_terminal_normalized=False,
        private_reasoning_stripped_fields=candidate.private_reasoning_stripped_fields,
    )


def public_candidate_text(candidate: Candidate) -> str:
    """Extract the exact client-visible FINALIZE text from non-stream or SSE projection."""
    if not candidate.is_stream:
        try:
            outer = json.loads(candidate.body)
        except Exception as exc:
            raise TerminalReportError("typed FINALIZE public candidate is not JSON") from exc
        choices = outer.get("choices") if isinstance(outer, dict) else None
        if not isinstance(choices, list) or len(choices) != 1 or not isinstance(choices[0], dict):
            raise TerminalReportError("typed FINALIZE public candidate missing choice")
        message = choices[0].get("message")
        if not isinstance(message, dict) or not isinstance(message.get("content"), str):
            raise TerminalReportError("typed FINALIZE public candidate missing content")
        return message["content"]

    parts: list[str] = []
    for raw_line in candidate.body.splitlines():
        line = raw_line.strip()
        if not line.startswith(b"data:"):
            continue
        payload = line[5:].strip()
        if not payload or payload == b"[DONE]":
            continue
        try:
            event = json.loads(payload)
        except Exception as exc:
            raise TerminalReportError("typed FINALIZE SSE projection contains invalid JSON") from exc
        choices = event.get("choices") if isinstance(event, dict) else None
        if not isinstance(choices, list):
            raise TerminalReportError("typed FINALIZE SSE projection missing choices")
        for choice in choices:
            if not isinstance(choice, dict):
                continue
            delta = choice.get("delta")
            if isinstance(delta, dict) and isinstance(delta.get("content"), str):
                parts.append(delta["content"])
    return "".join(parts)


def assert_frozen_public_candidate(candidate: Candidate, *, outcome: str) -> str:
    actual = public_candidate_text(candidate)
    expected = public_template_for_outcome(outcome)
    if actual != expected:
        raise TerminalReportError("FINALIZE_PUBLIC_TEMPLATE_VIOLATION")
    return actual


def normalize_candidate(candidate: Candidate, *, projection: FinalizeProjection) -> tuple[Candidate, dict[str, Any]]:
    outer, content = _extract_content(candidate)
    try:
        envelope = parse_and_validate(content, projection)
        client_text = render(envelope, projection)
    except FinalizationTypedOutputInvalid as exc:
        raise TerminalReportError(FinalizationTypedOutputInvalid.code) from exc
    return _project_outer(outer, client_text, candidate), envelope


def build_safe_candidate(
    *,
    projection: FinalizeProjection,
    requested_model: str,
    original_candidate: Candidate | None = None,
    requires_user_input: bool = False,
) -> tuple[Candidate, dict[str, Any]]:
    """Kernel-only safe finalization. No Primary/critic call is made here."""
    envelope = deterministic_safe_envelope(projection, requires_user_input=requires_user_input)
    text = render(envelope, projection)
    outer = {
        "id": "chatcmpl-gateway-safe-finalize",
        "object": "chat.completion",
        "created": int(time.time()),
        "model": requested_model,
        "choices": [{"index": 0, "message": {"role": "assistant", "content": text}, "finish_reason": "stop"}],
    }
    headers = original_candidate.headers if original_candidate is not None else (("Content-Type", "application/json"),)
    return Candidate(
        body=json.dumps(outer, ensure_ascii=False, separators=(",", ":")).encode("utf-8"),
        status=200,
        reason="OK",
        headers=headers,
        content_type="application/json",
        is_stream=False,
        sse_terminal_normalized=False,
        private_reasoning_stripped_fields=0,
    ), envelope


def project_for_client_stream(candidate: Candidate, *, client_requested_stream: bool) -> Candidate:
    if not client_requested_stream or candidate.is_stream:
        return candidate
    try:
        outer = json.loads(candidate.body)
    except Exception as exc:
        raise TerminalReportError("typed FINALIZE client projection missing JSON") from exc
    choices = outer.get("choices") if isinstance(outer, dict) else None
    if not isinstance(choices, list) or len(choices) != 1 or not isinstance(choices[0], dict):
        raise TerminalReportError("typed FINALIZE client projection missing choice")
    message = choices[0].get("message")
    if not isinstance(message, dict) or not isinstance(message.get("content"), str):
        raise TerminalReportError("typed FINALIZE client projection missing message")
    content = message["content"]
    event_base = {
        "id": outer.get("id", "chatcmpl-gateway-terminal"),
        "object": "chat.completion.chunk",
        "created": outer.get("created", 0),
        "model": outer.get("model"),
    }
    first = dict(event_base)
    first["choices"] = [{"index": 0, "delta": {"role": "assistant", "content": content}, "finish_reason": None}]
    final = dict(event_base)
    final["choices"] = [{"index": 0, "delta": {}, "finish_reason": "stop"}]
    body = (
        b"data: " + json.dumps(first, ensure_ascii=False, separators=(",", ":")).encode("utf-8") + b"\n\n"
        + b"data: " + json.dumps(final, ensure_ascii=False, separators=(",", ":")).encode("utf-8") + b"\n\n"
        + b"data: [DONE]\n\n"
    )
    headers = []
    for key, value in candidate.headers:
        if key.lower() in {"content-length", "transfer-encoding", "content-type", "connection"}:
            continue
        headers.append((key, value))
    headers.append(("Content-Type", "text/event-stream"))
    return Candidate(
        body=body,
        status=candidate.status,
        reason=candidate.reason,
        headers=tuple(headers),
        content_type="text/event-stream",
        is_stream=True,
        sse_terminal_normalized=False,
        private_reasoning_stripped_fields=candidate.private_reasoning_stripped_fields,
    )
