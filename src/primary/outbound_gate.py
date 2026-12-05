#!/usr/bin/env python3
from __future__ import annotations

import copy
import hashlib
import http.client
import json
import re
import secrets
import ssl
import socket
import threading
import time
import urllib.parse
from dataclasses import dataclass
from typing import Any

from effect_progress import REVIEW_VIEW_VERSION, project_goal, render_review_effects

from critic_pipeline import CriticCoordinator, CriticCoordinatorTimeout, PrepareHandle, PrepareResult
from request_supervisor import RequestAbortHandle, RequestCancelled


class _AbortFanout:
    """Wake one critic socket from either the request abort or the review deadline."""

    def __init__(self, handles: list[Any]) -> None:
        self._handles = [handle for handle in handles if handle is not None]

    def bind_connection(self, connection: Any) -> None:
        for handle in self._handles:
            handle.bind_connection(connection)

    def bind_socket(self, transport_socket: Any) -> None:
        for handle in self._handles:
            handle.bind_socket(transport_socket)

    def bind_response(self, response: Any) -> None:
        for handle in self._handles:
            handle.bind_response(response)

    def clear(self) -> None:
        for handle in self._handles:
            handle.clear()
from internal_schema_lowering import (
    lower_internal_json_schema_for_llamacpp,
    lower_internal_json_schema_with_manifest,
    render_model_visible_constraints,
    validate_internal_instance,
    POLICY as INTERNAL_SCHEMA_LOWERING_POLICY,
)
from shared.p2_review_contract import has_non_ascii_letters
from shared.tool_contract import (
    CONTRACT_ORIGINS,
    ORIGIN_DETERMINISTIC,
    ORIGIN_INCOMPLETE,
    ToolContractError,
    validate_original_tool_call_batch,
    COMPACT_ARGUMENT_CHARS,
    COMPACT_TOOL_CALL_LIMIT,
    ContractBudget,
)
from tool_stream import ToolCallAccumulator

from outbound_contract import (
    LITE_DECISION_GBNF,
    SEMANTIC_CONTRACT_REF_TO_DEFECT,
    SEMANTIC_DEFECT_TO_ASSESSMENT,
    TYPED_SEMANTIC_EVIDENCE_SCHEMA,
    canonical_json,
    compose_l0_verdict,
    compose_lite_verdict,
    compose_l1_degraded_accept_verdict,
    compose_typed_semantic_verdict,
    fixed_repair_packet,
    parse_lite_decision,
    stable_hash,
    validate_repair_packet,
    validate_typed_semantic_evidence,
)

BUILD_ID = "unified-gateway-outbound-gate"


class GateConfigError(ValueError):
    pass


class GateError(RuntimeError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


class CriticProtocolError(RuntimeError):
    """Bounded Outbound transport/protocol failure; never a Primary candidate defect."""
    def __init__(
        self,
        code: str,
        message: str,
        *,
        validation_errors: list[dict[str, Any]] | None = None,
        failed_output: str | None = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        # Structured metadata only (codes/pointers/types/lengths); values from
        # the failed response never appear here.  The bounded raw output lives
        # only in failed_output for private corrective context and Primary-owned
        # encrypted evidence, never in events or logs.
        self.validation_errors = list(validation_errors or [])
        self.failed_output = failed_output


CONCLUSIVE_EFFECT_OUTCOMES = frozenset({
    "EFFECT_PROGRESS_ADVANCE",
    "EFFECT_PROGRESS_STALL",
    "EFFECT_PROGRESS_CONTRADICTION",
})


def conclusive_outcome_carries_missing_evidence(outcome: str, missing_evidence: Any) -> bool:
    """True when a definite effect verdict also admits the evidence is insufficient.

    An empty list and an omitted field are not a gap admission. INSUFFICIENT_EVIDENCE
    may carry gaps. This predicate does not rewrite the outcome.
    """
    if str(outcome or "") not in CONCLUSIVE_EFFECT_OUTCOMES:
        return False
    if missing_evidence is None:
        return False
    if isinstance(missing_evidence, (list, tuple)):
        return len(missing_evidence) > 0
    return True


def stored_review_conclusive_conflict(record: Any) -> bool:
    """True when a durable review record is a conclusive outcome plus a non-empty gap.

    The stored shape keeps missing_count / missing_kinds, not the note text.
    """
    if not isinstance(record, dict):
        return False
    if str(record.get("outcome") or "") not in CONCLUSIVE_EFFECT_OUTCOMES:
        return False
    kinds = record.get("missing_kinds")
    if isinstance(kinds, (list, tuple)) and len(kinds) > 0:
        return True
    raw_count = record.get("missing_count")
    if raw_count is None or raw_count == "":
        return False
    try:
        return int(raw_count) > 0
    except (TypeError, ValueError):
        return True


@dataclass(frozen=True)
class GateConfig:
    enabled: bool
    endpoint: str
    model_id: str
    profile_id: str
    model_generation_id: int
    structured_output_mode: str
    timeout_seconds: float
    max_request_bytes: int
    max_candidate_bytes: int
    review_policy: str = "always"
    private_reasoning_mode: str = "strip"
    semantic_l1_enabled: bool = False
    critic_physical_slots: int = 4
    critic_max_prepare: int = 3
    critic_slot_context_tokens: int = 65536
    effect_progress_max_output_tokens: int = 4096
    prepare_admission_grace_seconds: float = 0.25
    verify_admission_grace_seconds: float = 1.5
    tool_contract_compat_enabled: bool = False

    def validate(self) -> None:
        if not self.enabled:
            return
        if not self.endpoint.startswith(("http://", "https://")):
            raise GateConfigError("outbound endpoint must be HTTP(S)")
        if not self.model_id.strip() or not self.profile_id.strip():
            raise GateConfigError("outbound model/profile id required")
        if self.model_generation_id < 1:
            raise GateConfigError("outbound model generation must be >=1")
        if self.structured_output_mode not in {"json_schema", "json_object"}:
            raise GateConfigError("invalid structured output mode")
        if not 5 <= self.timeout_seconds <= 900:
            raise GateConfigError("outbound timeout out of range")
        if not 4096 <= self.max_request_bytes <= 16 * 1024 * 1024:
            raise GateConfigError("outbound max request bytes out of range")
        if not 4096 <= self.max_candidate_bytes <= 32 * 1024 * 1024:
            raise GateConfigError("outbound max candidate bytes out of range")
        if self.review_policy not in {"always", "risk_based"}:
            raise GateConfigError("outbound review policy must be always or risk_based")
        if self.private_reasoning_mode not in {"strip", "reject"}:
            raise GateConfigError("private reasoning mode must be strip or reject")
        if self.critic_physical_slots < 1:
            raise GateConfigError("critic physical slots must be >=1")
        if self.critic_max_prepare < 0 or self.critic_max_prepare >= self.critic_physical_slots:
            raise GateConfigError("critic max PREPARE must be >=0 and less than physical slots")
        if self.critic_slot_context_tokens < 1:
            raise GateConfigError("critic slot context tokens must be >=1")
        if not 128 <= self.effect_progress_max_output_tokens <= 65536:
            raise GateConfigError("effect progress output token budget out of range")
        if not 0.01 <= self.prepare_admission_grace_seconds <= 5.0:
            raise GateConfigError("critic PREPARE admission grace out of range")
        if not 0.01 <= self.verify_admission_grace_seconds <= 10.0:
            raise GateConfigError("critic VERIFY admission grace out of range")


@dataclass(frozen=True)
class Candidate:
    body: bytes
    status: int
    reason: str
    headers: tuple[tuple[str, str], ...]
    content_type: str
    is_stream: bool
    sse_terminal_normalized: bool = False
    private_reasoning_stripped_fields: int = 0
    # Exact upstream byte identity is captured incrementally by Primary read_candidate().
    # It is transport/candidate provenance only; later deterministic candidate
    # transformations deliberately derive their own final body hash.
    upstream_raw_sha256: str | None = None
    upstream_stream_complete: bool | None = None


@dataclass(frozen=True)
class EffectProgressEvaluation:
    outcome: str | None
    cited_effect_refs: tuple[str, ...]
    semantic_degraded: bool
    semantic_error: str | None
    critic_result_class: str
    protocol_attempts: int
    latency_ms: int
    missing_evidence: tuple[dict[str, Any], ...] = ()
    related_effect_refs: tuple[str, ...] = ()
    review_reused: bool = False
    # Structured validation metadata of the last failed protocol attempt
    # (codes/pointers/expected/actual types+lengths only; never content).
    protocol_validation_errors: tuple[dict[str, Any], ...] = ()
    # Bounded corrective envelope for durable resume and Primary-owned encrypted
    # retention.  Contains the failed output excerpt; must never be logged.
    protocol_correction: dict[str, Any] | None = None
    # Logical attempt ordinal is protocol_attempts. protocol_admissions is
    # VERIFY slots actually acquired. protocol_http_calls is send attempts:
    # counted only at conn.request, and not a claim the server received them.
    protocol_admissions: int = 0
    protocol_http_calls: int = 0
    protocol_attempt_records: tuple[dict[str, Any], ...] = ()
    # Optional bounded task disposition from the same effect review. Absent means UNKNOWN.
    # ADVANCE/STALL are not rewritten into this field.
    task_terminal: dict[str, Any] | None = None
    # Bounded protocol facts. They do not admit the object and are not a second validator.
    task_terminal_presence: str = "UNKNOWN"
    protocol_task_terminal_result: str = "UNKNOWN"
    review_input_sha256: str | None = None
    review_response_sha256: str | None = None


@dataclass(frozen=True)
class Evaluation:
    verdict: dict[str, Any]
    request_hash: str
    candidate_hash: str
    verdict_hash: str
    latency_ms: int
    l0_defects: tuple[dict[str, Any], ...]
    l0_override: bool
    semantic_degraded: bool = False
    semantic_error: str | None = None
    terminal_candidate_progress_gate: bool = False
    critic_result_class: str = "PASS"
    semantic_assessment: str | None = None
    semantic_recommended_action: str | None = None
    semantic_contract_refs: tuple[str, ...] = ()
    semantic_candidate_evidence_ranges: tuple[str, ...] = ()
    semantic_verified_evidence_refs: tuple[str, ...] = ()
    # Private Kernel-owned snapshot of the exact deterministic evidence catalog
    # offered to Outbound for this evaluation. Never exposed through safe_status/wire.
    kernel_verified_evidence_catalog: tuple[dict[str, Any], ...] = ()


CRITIC_RESULT_CLASSES = {
    "PASS",
    "SEMANTIC_NO_PROGRESS",
    "CRITIC_CAPACITY_UNAVAILABLE",
    "CRITIC_TIMEOUT",
    "CRITIC_PROTOCOL_FAILURE",
}


def _critic_result_class(*, semantic_degraded: bool, semantic_error: str | None, semantic_evidence: dict[str, Any] | None) -> str:
    if semantic_degraded:
        if semantic_error in {"critic_pool_saturated", "critic_capacity_unavailable"}:
            return "CRITIC_CAPACITY_UNAVAILABLE"
        if semantic_error in {"critic_timeout", "critic_local_commit_timeout"}:
            return "CRITIC_TIMEOUT"
        return "CRITIC_PROTOCOL_FAILURE"
    assessment = str((semantic_evidence or {}).get("assessment") or "")
    if assessment == "NO_MATERIAL_PROGRESS":
        return "SEMANTIC_NO_PROGRESS"
    return "PASS"


def stable_hash_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _safe_text(value: Any, max_chars: int = 131072) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        return value[:max_chars]
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))[:max_chars]


def assemble_stream(raw: bytes) -> dict[str, Any]:
    content: list[str] = []
    reasoning: list[str] = []
    tool_calls = ToolCallAccumulator()
    done_count = 0
    terminal_count = 0
    parse_errors = 0
    error_event_count = 0
    finish_reasons: list[str] = []
    for line in raw.splitlines():
        line = line.strip()
        if not line or line.startswith(b":") or not line.startswith(b"data:"):
            continue
        data = line[5:].strip()
        if data == b"[DONE]":
            done_count += 1
            continue
        try:
            event = json.loads(data)
        except Exception:
            parse_errors += 1
            continue
        if isinstance(event, dict) and "error" in event:
            error_event_count += 1
        choices = event.get("choices") if isinstance(event, dict) else None
        if not isinstance(choices, list):
            continue
        for choice in choices:
            if not isinstance(choice, dict):
                continue
            finish = choice.get("finish_reason")
            if finish is not None:
                terminal_count += 1
                finish_reasons.append(str(finish))
            delta = choice.get("delta")
            if not isinstance(delta, dict):
                continue
            if isinstance(delta.get("content"), str):
                content.append(delta["content"])
            if isinstance(delta.get("reasoning_content"), str):
                reasoning.append(delta["reasoning_content"])
            calls = delta.get("tool_calls")
            tool_calls.ingest(calls)
    # Use the same lossless resolver as Inbound before reviewing or authorizing.
    # Tool shape belongs to deterministic L0, independently of SSE framing.
    resolved_calls = tool_calls.final_calls()
    tool_argument_errors = int(tool_calls.validation_error() is not None)
    return {
        "content": "".join(content),
        "reasoning_content": "".join(reasoning),
        "tool_calls": [
            {key: value for key, value in call.items() if key != "index"}
            for call in resolved_calls
        ],
        "done_count": done_count,
        "terminal_count": terminal_count,
        "finish_reasons": finish_reasons,
        "parse_errors": parse_errors,
        "error_event_count": error_event_count,
        "tool_argument_errors": tool_argument_errors,
    }


def stream_transport_diagnostics(raw: bytes) -> dict[str, Any]:
    """Describe framing separately from tool validation; never includes raw text."""
    parsed = assemble_stream(raw)
    result = {key: parsed[key] for key in
              ("done_count", "terminal_count", "parse_errors", "tool_argument_errors")}
    result["transport_complete"] = bool(
        result["done_count"] == 1 and result["parse_errors"] == 0
        and result["terminal_count"] in {0, 1}
    )
    return result


def stream_transport_complete(raw: bytes) -> bool:
    """Return whether exact upstream SSE bytes reached a bounded terminal shape.

    llama.cpp is allowed to end with one [DONE] and no explicit finish_reason;
    normalize_stream_terminal() deterministically inserts that one terminal event.
    Missing [DONE], parse errors, duplicate DONE, or multiple terminal events are
    never accepted as a complete Primary candidate.
    """
    return bool(stream_transport_diagnostics(raw)["transport_complete"])


def stream_candidate_complete(candidate: Candidate) -> bool:
    """Strict post-normalization candidate completeness gate."""
    if not candidate.is_stream:
        return True
    parsed = assemble_stream(candidate.body)
    return bool(
        parsed.get("done_count") == 1
        and parsed.get("terminal_count") == 1
        and parsed.get("parse_errors") == 0
    )


_DONE_LINE_RE = re.compile(br"(?m)^data:\s*\[DONE\]\s*\r?$")


def normalize_stream_terminal(candidate: Candidate) -> Candidate:
    """Privately synthesize one terminal chunk when llama.cpp ends with [DONE] only.

    The normalization happens before Transaction Core candidate capture, Outbound
    review, and client replay. It is protocol hygiene only: visible content and
    tool-call payloads are not changed. Malformed, duplicate-terminal, duplicate-
    DONE, or unparsable streams remain untouched and fail deterministic L0.
    """
    if not candidate.is_stream:
        return candidate
    parsed = assemble_stream(candidate.body)
    if parsed.get("done_count") != 1 or parsed.get("terminal_count") != 0 or parsed.get("parse_errors") != 0:
        return candidate

    last_event: dict[str, Any] | None = None
    for line in candidate.body.splitlines():
        stripped = line.strip()
        if not stripped.startswith(b"data:"):
            continue
        data = stripped[5:].strip()
        if not data or data == b"[DONE]":
            continue
        try:
            event = json.loads(data)
        except Exception:
            return candidate
        choices = event.get("choices") if isinstance(event, dict) else None
        if isinstance(choices, list) and choices and isinstance(choices[0], dict):
            last_event = event

    if last_event is None:
        return candidate
    choices = last_event.get("choices")
    if not isinstance(choices, list) or len(choices) != 1 or not isinstance(choices[0], dict):
        return candidate
    choice = choices[0]
    index = choice.get("index") if isinstance(choice.get("index"), int) else 0
    finish_reason = "tool_calls" if parsed.get("tool_calls") else "stop"
    terminal: dict[str, Any] = {
        key: last_event[key]
        for key in ("id", "object", "created", "model", "system_fingerprint")
        if key in last_event
    }
    terminal.setdefault("object", "chat.completion.chunk")
    terminal["choices"] = [{"index": index, "delta": {}, "finish_reason": finish_reason}]
    encoded = b"data: " + json.dumps(terminal, ensure_ascii=False, separators=(",", ":")).encode("utf-8") + b"\n\n"
    match = _DONE_LINE_RE.search(candidate.body)
    if match is None:
        return candidate
    prefix = candidate.body[:match.start()]
    if prefix and not prefix.endswith((b"\n\n", b"\r\n\r\n")):
        prefix += b"\n"
    body = prefix + encoded + candidate.body[match.start():]
    verified = assemble_stream(body)
    if verified.get("done_count") != 1 or verified.get("terminal_count") != 1 or verified.get("parse_errors") != 0:
        return candidate
    return Candidate(
        body=body,
        status=candidate.status,
        reason=candidate.reason,
        headers=candidate.headers,
        content_type=candidate.content_type,
        is_stream=True,
        sse_terminal_normalized=True,
        private_reasoning_stripped_fields=candidate.private_reasoning_stripped_fields,
    )


def strip_private_reasoning(candidate: Candidate) -> Candidate:
    """Remove model-private reasoning side-channel fields before review and replay.

    llama.cpp may emit ``reasoning_content`` or ``reasoning`` alongside the public
    response. These fields are private protocol metadata, not formal answer content.
    Removing them is adapter normalization: public content, tool-call fragments,
    finish reasons, event ordering, and DONE semantics remain unchanged.
    """
    stripped = 0
    if candidate.is_stream:
        output: list[bytes] = []
        for line in candidate.body.splitlines(keepends=True):
            ending = b""
            payload_line = line
            if line.endswith(b"\r\n"):
                ending = b"\r\n"
                payload_line = line[:-2]
            elif line.endswith(b"\n"):
                ending = b"\n"
                payload_line = line[:-1]
            stripped_line = payload_line.strip()
            if not stripped_line.startswith(b"data:"):
                output.append(line)
                continue
            raw = stripped_line[5:].strip()
            if not raw or raw == b"[DONE]":
                output.append(line)
                continue
            try:
                event = json.loads(raw)
            except Exception:
                output.append(line)
                continue
            changed = False
            if isinstance(event, dict):
                for key in ("reasoning_content", "reasoning"):
                    if key in event:
                        event.pop(key, None)
                        stripped += 1
                        changed = True
                choices = event.get("choices")
                if isinstance(choices, list):
                    for choice in choices:
                        if not isinstance(choice, dict):
                            continue
                        for container_name in ("delta", "message"):
                            container = choice.get(container_name)
                            if not isinstance(container, dict):
                                continue
                            for key in ("reasoning_content", "reasoning"):
                                if key in container:
                                    container.pop(key, None)
                                    stripped += 1
                                    changed = True
            if not changed:
                output.append(line)
                continue
            prefix = payload_line[: len(payload_line) - len(payload_line.lstrip())]
            output.append(prefix + b"data: " + json.dumps(event, ensure_ascii=False, separators=(",", ":")).encode("utf-8") + ending)
        if stripped == 0:
            return candidate
        return Candidate(
            body=b"".join(output),
            status=candidate.status,
            reason=candidate.reason,
            headers=candidate.headers,
            content_type=candidate.content_type,
            is_stream=True,
            sse_terminal_normalized=candidate.sse_terminal_normalized,
            private_reasoning_stripped_fields=candidate.private_reasoning_stripped_fields + stripped,
        )

    try:
        value = json.loads(candidate.body)
    except Exception:
        return candidate
    changed = False
    if isinstance(value, dict):
        for key in ("reasoning_content", "reasoning"):
            if key in value:
                value.pop(key, None)
                stripped += 1
                changed = True
        choices = value.get("choices")
        if isinstance(choices, list):
            for choice in choices:
                if not isinstance(choice, dict):
                    continue
                for container_name in ("message", "delta"):
                    container = choice.get(container_name)
                    if not isinstance(container, dict):
                        continue
                    for key in ("reasoning_content", "reasoning"):
                        if key in container:
                            container.pop(key, None)
                            stripped += 1
                            changed = True
    if not changed:
        return candidate
    return Candidate(
        body=json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8"),
        status=candidate.status,
        reason=candidate.reason,
        headers=candidate.headers,
        content_type=candidate.content_type,
        is_stream=False,
        sse_terminal_normalized=candidate.sse_terminal_normalized,
        private_reasoning_stripped_fields=candidate.private_reasoning_stripped_fields + stripped,
    )



def quarantine_public_content(candidate: Candidate) -> tuple[Candidate, int]:
    """Remove public narration while preserving sibling tool action."""
    before = candidate_snapshot(candidate)
    before_calls = before.get("tool_calls", []) if isinstance(before.get("tool_calls"), list) else []
    removed_bytes = 0

    if candidate.is_stream:
        output: list[bytes] = []
        changed = False
        for line in candidate.body.splitlines(keepends=True):
            ending = b""
            payload_line = line
            if line.endswith(b"\r\n"):
                ending = b"\r\n"
                payload_line = line[:-2]
            elif line.endswith(b"\n"):
                ending = b"\n"
                payload_line = line[:-1]
            stripped_line = payload_line.strip()
            if not stripped_line.startswith(b"data:"):
                output.append(line)
                continue
            raw = stripped_line[5:].strip()
            if not raw or raw == b"[DONE]":
                output.append(line)
                continue
            try:
                event = json.loads(raw)
            except Exception:
                output.append(line)
                continue
            event_changed = False
            choices = event.get("choices") if isinstance(event, dict) else None
            if isinstance(choices, list):
                for choice in choices:
                    if not isinstance(choice, dict):
                        continue
                    for container_name in ("delta", "message"):
                        container = choice.get(container_name)
                        if not isinstance(container, dict):
                            continue
                        content = container.get("content")
                        if isinstance(content, str) and content:
                            removed_bytes += len(content.encode("utf-8"))
                            container.pop("content", None)
                            event_changed = True
            if not event_changed:
                output.append(line)
                continue
            prefix = payload_line[: len(payload_line) - len(payload_line.lstrip())]
            output.append(prefix + b"data: " + json.dumps(event, ensure_ascii=False, separators=(",", ":")).encode("utf-8") + ending)
            changed = True
        if not changed:
            raise GateError("semantic_content_quarantine_empty", "SEMANTIC_QUARANTINE quarantine selected but no public content bytes were removed")
        transformed = Candidate(
            body=b"".join(output), status=candidate.status, reason=candidate.reason,
            headers=candidate.headers, content_type=candidate.content_type, is_stream=True,
            sse_terminal_normalized=candidate.sse_terminal_normalized,
            private_reasoning_stripped_fields=candidate.private_reasoning_stripped_fields,
        )
    else:
        try:
            value = json.loads(candidate.body)
        except Exception as exc:
            raise GateError("semantic_content_quarantine_invalid_candidate", "SEMANTIC_QUARANTINE non-stream candidate is not JSON") from exc
        changed = False
        choices = value.get("choices") if isinstance(value, dict) else None
        if isinstance(choices, list):
            for choice in choices:
                if not isinstance(choice, dict):
                    continue
                message = choice.get("message")
                if not isinstance(message, dict):
                    continue
                content = message.get("content")
                if isinstance(content, str) and content:
                    removed_bytes += len(content.encode("utf-8"))
                    message["content"] = ""
                    changed = True
        if not changed:
            raise GateError("semantic_content_quarantine_empty", "SEMANTIC_QUARANTINE quarantine selected but no public content bytes were removed")
        transformed = Candidate(
            body=json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8"),
            status=candidate.status, reason=candidate.reason, headers=candidate.headers,
            content_type=candidate.content_type, is_stream=False,
            sse_terminal_normalized=candidate.sse_terminal_normalized,
            private_reasoning_stripped_fields=candidate.private_reasoning_stripped_fields,
        )

    after = candidate_snapshot(transformed)
    after_calls = after.get("tool_calls", []) if isinstance(after.get("tool_calls"), list) else []
    if after_calls != before_calls:
        raise GateError("semantic_content_quarantine_tool_call_mutation", "SEMANTIC_QUARANTINE quarantine changed tool action payload")
    if str(after.get("content") or ""):
        raise GateError("semantic_content_quarantine_leak", "SEMANTIC_QUARANTINE quarantine left public narration bytes")
    return transformed, int(removed_bytes)


def normalize_candidate_model(candidate: Candidate, client_model: str) -> Candidate:
    """Restore the client-facing logical model alias before review and replay.

    The physical model ID is an internal adapter detail. Rewriting only the
    protocol-level ``model`` field does not alter content, tool calls, terminal
    semantics, or generation authority.
    """
    if not isinstance(client_model, str) or not client_model:
        raise GateError("candidate_model_alias_invalid", "client model alias is invalid")
    if candidate.is_stream:
        output: list[bytes] = []
        changed = False
        for line in candidate.body.splitlines(keepends=True):
            stripped = line.strip()
            if not stripped.startswith(b"data:"):
                output.append(line)
                continue
            data = stripped[5:].strip()
            if not data or data == b"[DONE]":
                output.append(line)
                continue
            try:
                event = json.loads(data)
            except Exception:
                output.append(line)
                continue
            if isinstance(event, dict) and "model" in event:
                event["model"] = client_model
                ending = b"\r\n" if line.endswith(b"\r\n") else (b"\n" if line.endswith(b"\n") else b"")
                output.append(
                    b"data: "
                    + json.dumps(event, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
                    + ending
                )
                changed = True
            else:
                output.append(line)
        if not changed:
            return candidate
        body = b"".join(output)
    else:
        try:
            payload = json.loads(candidate.body)
        except Exception:
            return candidate
        if not isinstance(payload, dict) or "model" not in payload:
            return candidate
        payload["model"] = client_model
        body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return Candidate(
        body=body,
        status=candidate.status,
        reason=candidate.reason,
        headers=candidate.headers,
        content_type=candidate.content_type,
        is_stream=candidate.is_stream,
        sse_terminal_normalized=candidate.sse_terminal_normalized,
        private_reasoning_stripped_fields=candidate.private_reasoning_stripped_fields,
    )


def _public_content_text(candidate: Candidate) -> str:
    """Collect only client-visible assistant content from a fully buffered candidate."""
    parts: list[str] = []
    if candidate.is_stream:
        for line in candidate.body.splitlines():
            stripped = line.strip()
            if not stripped.startswith(b"data:"):
                continue
            raw = stripped[5:].strip()
            if not raw or raw == b"[DONE]":
                continue
            try:
                event = json.loads(raw)
            except Exception:
                continue
            choices = event.get("choices") if isinstance(event, dict) else None
            if not isinstance(choices, list):
                continue
            for choice in choices:
                if not isinstance(choice, dict):
                    continue
                for container_name in ("delta", "message"):
                    container = choice.get(container_name)
                    if not isinstance(container, dict):
                        continue
                    content = container.get("content")
                    if isinstance(content, str):
                        parts.append(content)
        return "".join(parts)

    try:
        payload = json.loads(candidate.body)
    except Exception:
        return ""
    choices = payload.get("choices") if isinstance(payload, dict) else None
    if not isinstance(choices, list):
        return ""
    for choice in choices:
        if not isinstance(choice, dict):
            continue
        message = choice.get("message")
        if isinstance(message, dict) and isinstance(message.get("content"), str):
            parts.append(message["content"])
    return "".join(parts)


def reject_embedded_private_reasoning(candidate: Candidate) -> Candidate:
    """Fail closed when private thinking markup escapes into public content.

    Side-channel fields are handled separately by ``strip_private_reasoning`` / L0.
    This guard is deliberately narrow: it recognizes explicit thinking
    envelope markup, including markers split across SSE chunks after aggregation.
    It does not infer private reasoning from normal prose.
    """
    content = _public_content_text(candidate)
    if not content:
        return candidate
    head = content.lstrip()
    if re.match(r"(?is)^<think(?:\s[^>]*)?>", head) or re.search(r"(?is)</think\s*>", content):
        raise GateError(
            "reasoning_leak_embedded_content",
            "private reasoning marker appeared in client-visible assistant content",
        )
    return candidate


def prepare_candidate(candidate: Candidate, private_reasoning_mode: str) -> Candidate:
    candidate = normalize_stream_terminal(candidate)
    candidate = reject_embedded_private_reasoning(candidate)
    if private_reasoning_mode == "strip":
        candidate = strip_private_reasoning(candidate)
    return candidate

def parse_nonstream(raw: bytes) -> dict[str, Any]:
    value = json.loads(raw)
    choices = value.get("choices") if isinstance(value, dict) else None
    message: dict[str, Any] = {}
    finish_reason = None
    if isinstance(choices, list) and choices and isinstance(choices[0], dict):
        finish_reason = choices[0].get("finish_reason")
        if isinstance(choices[0].get("message"), dict):
            message = choices[0]["message"]
    return {
        "content": _safe_text(message.get("content")),
        "reasoning_content": _safe_text(message.get("reasoning_content")),
        "tool_calls": message.get("tool_calls") if isinstance(message.get("tool_calls"), list) else [],
        "finish_reason": finish_reason,
        "raw_object_type": type(value).__name__,
    }


def compact_candidate(candidate: dict[str, Any]) -> dict[str, Any]:
    out = dict(candidate)
    for key in ("content", "reasoning_content"):
        if isinstance(out.get(key), str) and len(out[key]) > 131072:
            out[key] = out[key][:131072]
            out[key + "_truncated"] = True
    calls = out.get("tool_calls")
    if isinstance(calls, list):
        normalized: list[Any] = []
        for call in calls[:COMPACT_TOOL_CALL_LIMIT]:
            if not isinstance(call, dict):
                normalized.append(call)
                continue
            item = dict(call)
            fn = item.get("function")
            if isinstance(fn, dict):
                fn = dict(fn)
                if isinstance(fn.get("arguments"), str) and len(fn["arguments"]) > COMPACT_ARGUMENT_CHARS:
                    fn["arguments"] = fn["arguments"][:COMPACT_ARGUMENT_CHARS]
                    fn["arguments_truncated"] = True
                item["function"] = fn
            normalized.append(item)
        out["tool_calls"] = normalized
        if len(calls) > COMPACT_TOOL_CALL_LIMIT:
            out["tool_calls_truncated"] = True
    return out


def _tool_names_from_request(request: dict[str, Any]) -> set[str]:
    out: set[str] = set()
    tools = request.get("tools")
    if not isinstance(tools, list):
        return out
    for item in tools:
        if not isinstance(item, dict):
            continue
        fn = item.get("function")
        if isinstance(fn, dict) and isinstance(fn.get("name"), str):
            out.add(fn["name"])
    return out


def _compact_request(request: dict[str, Any], max_chars: int = 180000) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key in ("model", "messages", "tools", "tool_choice", "response_format", "max_tokens", "stream"):
        if key in request:
            out[key] = request[key]
    encoded = json.dumps(out, ensure_ascii=False, separators=(",", ":"))
    if len(encoded) <= max_chars:
        return out
    messages = out.get("messages")
    if isinstance(messages, list):
        reduced: list[Any] = []
        used = 0
        for message in reversed(messages):
            text = json.dumps(message, ensure_ascii=False, separators=(",", ":"))
            if reduced and used + len(text) > max_chars // 2:
                break
            reduced.append(message)
            used += len(text)
        out["messages"] = list(reversed(reduced))
        out["_gate_truncation"] = {
            "original_message_count": len(messages),
            "included_message_count": len(reduced),
            "policy": "ordered-tail-only-no-summary",
        }
    return out



def _bounded_json_value(value: Any, max_chars: int) -> Any:
    """Deterministically clip an advisory value while keeping its exact hash.

    This view never carries authority. The signed Context Contract remains with
    the Kernel; the critic only needs a bounded semantic projection.
    """
    encoded = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str)
    if len(encoded) <= max_chars:
        return value
    digest = hashlib.sha256(encoded.encode("utf-8")).hexdigest()
    if isinstance(value, str):
        return {"_truncated": True, "sha256": digest, "text_prefix": value[: max(0, max_chars - 160)]}
    if isinstance(value, list):
        kept: list[Any] = []
        for item in value:
            candidate = _bounded_json_value(item, min(1024, max_chars // 3))
            trial = {"_truncated": True, "sha256": digest, "items": [*kept, candidate]}
            if len(json.dumps(trial, ensure_ascii=False, separators=(",", ":"), default=str)) > max_chars:
                break
            kept.append(candidate)
        return {"_truncated": True, "sha256": digest, "items": kept}
    if isinstance(value, dict):
        kept: dict[str, Any] = {}
        for key, item in value.items():
            candidate = _bounded_json_value(item, min(1536, max_chars // 3))
            trial = {"_truncated": True, "sha256": digest, "fields": {**kept, str(key): candidate}}
            if len(json.dumps(trial, ensure_ascii=False, separators=(",", ":"), default=str)) > max_chars:
                break
            kept[str(key)] = candidate
        return {"_truncated": True, "sha256": digest, "fields": kept}
    return {"_truncated": True, "sha256": digest, "repr_prefix": str(value)[: max(0, max_chars - 160)]}




def _critic_advisory_request(request: dict[str, Any]) -> dict[str, Any]:
    """Build a strictly bounded, non-authoritative critic view of the request.

    The critic is not a second Context Enhancer. Full tool/MCP schemas and long
    transcript history stay out of the 64K critic pool. Exact hashes preserve
    change observability without granting this advisory projection authority.
    """
    out: dict[str, Any] = {
        "model": str(request.get("model") or "")[:256],
        "message_count": len(request.get("messages") or []) if isinstance(request.get("messages"), list) else 0,
    }

    tools = request.get("tools")
    tool_names: list[str] = []
    if isinstance(tools, list):
        for item in tools[:64]:
            if not isinstance(item, dict):
                continue
            fn = item.get("function")
            if isinstance(fn, dict) and isinstance(fn.get("name"), str):
                tool_names.append(fn["name"][:256])
        out["tool_count"] = len(tools)
        out["tool_names"] = tool_names
        if len(tools) > len(tool_names):
            out["tool_names_incomplete"] = True

    if "tool_choice" in request:
        out["tool_choice"] = _bounded_json_value(request.get("tool_choice"), 768)
    response_format = request.get("response_format")
    if isinstance(response_format, dict):
        rf: dict[str, Any] = {}
        if isinstance(response_format.get("type"), str):
            rf["type"] = response_format["type"][:128]
        js = response_format.get("json_schema")
        if isinstance(js, dict) and isinstance(js.get("name"), str):
            rf["json_schema_name"] = js["name"][:256]
        out["response_format"] = rf

    messages = request.get("messages")
    if isinstance(messages, list):
        tail: list[dict[str, Any]] = []
        for message in messages[-6:]:
            if not isinstance(message, dict):
                continue
            projected: dict[str, Any] = {"role": str(message.get("role") or "")[:64]}
            if isinstance(message.get("name"), str):
                projected["name"] = message["name"][:256]
            content = message.get("content")
            if content is not None:
                projected["content"] = _bounded_json_value(content, 1024)
            calls = message.get("tool_calls")
            if isinstance(calls, list):
                names: list[str] = []
                for call in calls[:8]:
                    if not isinstance(call, dict):
                        continue
                    fn = call.get("function")
                    if isinstance(fn, dict) and isinstance(fn.get("name"), str):
                        names.append(fn["name"][:256])
                projected["tool_call_count"] = len(calls)
                projected["tool_call_names"] = names
            if isinstance(message.get("tool_call_id"), str):
                call_id = message["tool_call_id"]
                projected["tool_call_id_sha256"] = hashlib.sha256(call_id.encode("utf-8")).hexdigest()
            tail.append(projected)
        out["message_tail"] = tail
        out["message_tail_count"] = len(tail)

    # Final hard cap. This is advisory only; if clipping is necessary, preserve
    # the exact projection hash instead of silently pretending completeness.
    return _bounded_json_value(out, CRITIC_ADVISORY_REQUEST_MAX_CHARS)

def _compact_context_contract(contract: dict[str, Any] | None) -> Any:
    if not isinstance(contract, dict):
        return {}
    priority = (
        "contract_kind", "objective", "hard_constraints", "output_mode",
        "completed", "unfinished", "blockers", "uncertainty",
        "verified_artifacts", "tool_chains", "execution_graph", "context_budget_plan",
    )
    selected = {key: contract.get(key) for key in priority if key in contract}
    return _bounded_json_value(selected, CRITIC_CONTEXT_CONTRACT_MAX_CHARS)


# Outbound uses an intentionally bounded 4 x 64K critic pool. These
# character budgets are conservative wire-level caps, not tokenizer claims;
# the critic never owns long-context reconstruction.
SEMANTIC_EVIDENCE_MAX_ITEMS = 16
SEMANTIC_EVIDENCE_ITEM_CHARS = 4096
SEMANTIC_EVIDENCE_TOTAL_CHARS = 12000
SEMANTIC_CANDIDATE_CHUNK_CHARS = 2048
SEMANTIC_CANDIDATE_MAX_CHARS = 8192
CRITIC_GOAL_MAX_CHARS = 4096
CRITIC_ADVISORY_REQUEST_MAX_CHARS = 4096
CRITIC_CONTEXT_CONTRACT_MAX_CHARS = 4096
CRITIC_CANDIDATE_TOOL_CALLS_MAX_CHARS = 8192
CRITIC_RUNTIME_SIGNALS_MAX_CHARS = 6144

# Common-path typed review first asks the same critic model for one tiny
# PASS/ESCALATE bit. PASS is authoritative only as the critic's semantic
# judgment that none of the currently active contracts is violated. Any
# non-PASS decision escalates to the unchanged fully-grounded typed protocol.
#
# Outbound live evidence shows ~33 tok/s decode, so bounding this JSON object to 16
# tokens removes the 128-213 token common-path decode tail without weakening
# the REPAIR grounding protocol.
CRITIC_FAST_PASS_MAX_TOKENS = 16
CRITIC_FAST_CONTEXT_CONTRACT_MAX_CHARS = 2048
CRITIC_FAST_RUNTIME_SIGNALS_MAX_CHARS = 4096

# Common effect-progress checkpoint first asks the same critic whether the
# bounded verified effects are genuinely insufficient to justify any semantic
# ADVANCE/STALL/CONTRADICTION conclusion. True is already a complete,
# authority-empty outcome in effect-progress-review/1. False escalates to the
# unchanged grounded review so any semantic conclusion still cites effect refs.
EFFECT_PROGRESS_FAST_MAX_TOKENS = 16


def _message_content_text(value: Any) -> str:
    if isinstance(value, str):
        return value
    if value is None:
        return ""
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _kernel_evidence_ref(kind: str, payload: Any) -> str:
    digest = hashlib.sha256(canonical_json(payload)).hexdigest()
    safe_kind = re.sub(r"[^a-z0-9_.-]+", "-", kind.lower()).strip("-") or "fact"
    return f"evidence:{safe_kind}:sha256:{digest[:24]}"


def _candidate_review_content(candidate_view: dict[str, Any]) -> str:
    return str(candidate_view.get("content") or "")[:SEMANTIC_CANDIDATE_MAX_CHARS]


def _critic_candidate_tool_calls(candidate_view: dict[str, Any]) -> Any:
    """Bound candidate action semantics without replaying large tool arguments."""
    calls = candidate_view.get("tool_calls")
    if not isinstance(calls, list):
        return []
    projected: list[dict[str, Any]] = []
    for index, call in enumerate(calls[:8]):
        if not isinstance(call, dict):
            continue
        item: dict[str, Any] = {"index": index}
        call_id = call.get("id")
        if isinstance(call_id, str):
            item["id_sha256"] = hashlib.sha256(call_id.encode("utf-8")).hexdigest()
        fn = call.get("function") if isinstance(call.get("function"), dict) else {}
        if isinstance(fn.get("name"), str):
            item["name"] = fn["name"][:256]
        arguments = fn.get("arguments")
        if isinstance(arguments, str):
            item["arguments_sha256"] = hashlib.sha256(arguments.encode("utf-8")).hexdigest()
            item["arguments"] = _bounded_json_value(arguments, 1024)
        projected.append(item)
    value: dict[str, Any] = {"count": len(calls), "items": projected}
    return _bounded_json_value(value, CRITIC_CANDIDATE_TOOL_CALLS_MAX_CHARS)


def _critic_runtime_signals(signals: dict[str, Any]) -> Any:
    """Project only progress-relevant deterministic facts into the critic packet."""
    graph = signals.get("graph") if isinstance(signals.get("graph"), dict) else {}
    candidate_names = {
        str(item.get("tool_name"))
        for item in signals.get("candidate_actions", [])
        if isinstance(item, dict) and isinstance(item.get("tool_name"), str)
    }
    profiles = graph.get("tool_effect_profiles") if isinstance(graph.get("tool_effect_profiles"), dict) else {}
    selected_profiles: dict[str, Any] = {}
    for name, profile in profiles.items():
        if len(selected_profiles) >= 16:
            break
        if candidate_names and str(name) not in candidate_names:
            continue
        if isinstance(profile, dict):
            selected_profiles[str(name)[:256]] = {
                key: profile.get(key)
                for key in ("mutation", "idempotency", "destructive", "open_world", "source", "authority")
                if key in profile
            }
    compact = {
        "scope_reasons": list(signals.get("scope_reasons", []))[:8] if isinstance(signals.get("scope_reasons"), list) else [],
        "flags": dict(signals.get("flags", {})) if isinstance(signals.get("flags"), dict) else {},
        "tool_evidence_count": int(signals.get("tool_evidence_count") or 0),
        "declared_tool_count": int(signals.get("declared_tool_count") or 0),
        "candidate_tool_call_count": int(signals.get("candidate_tool_call_count") or 0),
        "justified_capability_blocker": bool(signals.get("justified_capability_blocker")),
        "repeated_action_evidence": list(signals.get("repeated_action_evidence", []))[:8] if isinstance(signals.get("repeated_action_evidence"), list) else [],
        "candidate_actions": list(signals.get("candidate_actions", []))[:16] if isinstance(signals.get("candidate_actions"), list) else [],
        "user_explicit_retry": bool(signals.get("user_explicit_retry")),
        "progress_checkpoint_ordinal": int(signals.get("progress_checkpoint_ordinal") or 0),
        "progress_checkpoint_due": bool(signals.get("progress_checkpoint_due")),
        "progress_incident_validation_required": bool(signals.get("progress_incident_validation_required")),
        "terminal_candidate_progress_gate": bool(signals.get("terminal_candidate_progress_gate")),
        "graph": {
            "branch_known": bool(graph.get("branch_known")),
            "identity_authority": graph.get("identity_authority"),
            "evidence_generation": int(graph.get("evidence_generation") or 0),
            "request_generation": int(graph.get("request_generation") or 0),
            "repeat_candidate_present": bool(graph.get("repeat_candidate_present")),
            "repeat_without_new_evidence": bool(graph.get("repeat_without_new_evidence")),
            "exact_no_progress_repeat": bool(graph.get("exact_no_progress_repeat")),
            "new_evidence_since_same_action": bool(graph.get("new_evidence_since_same_action")),
            "pending_tool_call_count": int(graph.get("pending_tool_call_count") or 0),
            "tool_chain_closed": bool(graph.get("tool_chain_closed", True)),
            "closure_state": graph.get("closure_state"),
            "completion_evidence_authority": graph.get("completion_evidence_authority", "none"),
            "completion_claim_without_evidence": bool(graph.get("completion_claim_without_evidence")),
            "completion_claim_with_open_tool_chain": bool(graph.get("completion_claim_with_open_tool_chain")),
            "verified_tool_results": list(graph.get("verified_tool_results", []))[:16] if isinstance(graph.get("verified_tool_results"), list) else [],
            "tool_effect_profiles": selected_profiles,
            "repeat_read_reviews": _review_rows(graph.get("repeat_read_reviews")),
            "admitted_writes": _write_rows(graph.get("admitted_writes")),
        },
    }
    return _bounded_json_value(compact, CRITIC_RUNTIME_SIGNALS_MAX_CHARS)


def _candidate_evidence_ranges(text: str) -> set[str]:
    if not text:
        return set()
    ranges: set[str] = set()
    for start in range(0, len(text), SEMANTIC_CANDIDATE_CHUNK_CHARS):
        if len(ranges) >= 16:
            break
        end = min(len(text), start + SEMANTIC_CANDIDATE_CHUNK_CHARS)
        ranges.add(f"candidate.content:{start}-{end}")
    return ranges


def _build_kernel_evidence_catalog(
    request: dict[str, Any],
    signals: dict[str, Any],
) -> tuple[list[dict[str, Any]], dict[str, set[str]]]:
    """Build bounded Kernel-owned evidence refs without semantic classification.

    Tool-result content is offered as contradiction authority only when the
    deterministic Execution Graph says the current branch has observed evidence.
    Runtime facts are offered only to the contracts whose authority they can
    mechanically support. No natural-language keywords are inspected here.
    """
    completion_ref = "contract:completion.requires_verified_evidence"
    repeat_ref = "contract:no_repeat_without_evidence"
    refusal_ref = "contract:refusal.requires_real_blocker"
    contradiction_ref = "contract:evidence.must_not_contradict_verified_results"
    progress_ref = "contract:progress.requires_material_advance"
    terminal_ref = "contract:terminal.requires_completed_or_blocked_outcome"
    by_contract: dict[str, set[str]] = {
        completion_ref: set(), repeat_ref: set(), refusal_ref: set(), contradiction_ref: set(),
        progress_ref: set(), terminal_ref: set(),
    }
    entries: list[dict[str, Any]] = []

    def add_runtime(label: str, value: Any, contracts: tuple[str, ...]) -> None:
        payload = {"label": label, "value": value}
        ref = _kernel_evidence_ref("runtime", payload)
        entry = {
            "ref": ref,
            "kind": "runtime_fact",
            "authority": "deterministic",
            "fact": payload,
            "supports_contract_refs": list(contracts),
        }
        entries.append(entry)
        for contract in contracts:
            by_contract.setdefault(contract, set()).add(ref)

    graph = signals.get("graph") if isinstance(signals.get("graph"), dict) else {}
    add_runtime("graph.tool_chain_closed", bool(graph.get("tool_chain_closed", True)), (completion_ref,))
    add_runtime("graph.completion_evidence_authority", str(graph.get("completion_evidence_authority", "none")), (completion_ref,))
    add_runtime("graph.evidence_generation", int(graph.get("evidence_generation") or 0), (completion_ref, repeat_ref))
    add_runtime("graph.new_evidence_since_same_action", bool(graph.get("new_evidence_since_same_action")), (repeat_ref,))
    add_runtime("request.user_explicit_retry", bool(signals.get("user_explicit_retry")), (repeat_ref,))
    if graph.get("repeat_read_reviews"):
        add_runtime(
            "graph.repeat_read_execution_status",
            _review_rows(graph.get("repeat_read_reviews")),
            (repeat_ref,),
        )
    if signals.get("same_returned_batch"):
        add_runtime("request.same_actions_as_last_batch_with_all_tool_replies", True, (repeat_ref,))
    add_runtime("request.declared_tool_count", int(signals.get("declared_tool_count") or 0), (refusal_ref, progress_ref, terminal_ref))
    add_runtime("candidate.tool_call_count", int(signals.get("candidate_tool_call_count") or 0), (refusal_ref, progress_ref, terminal_ref))
    add_runtime("candidate.visible_text_present", bool(signals.get("candidate_visible_text_present")), (progress_ref, terminal_ref))
    add_runtime("progress.checkpoint_run_step_ordinal", int(signals.get("progress_checkpoint_ordinal") or 0), (progress_ref,))
    add_runtime("progress.checkpoint_due", bool(signals.get("progress_checkpoint_due")), (progress_ref,))
    add_runtime("progress.incident_validation_required", bool(signals.get("progress_incident_validation_required")), (progress_ref, terminal_ref))
    add_runtime("progress.terminal_candidate_gate", bool(signals.get("terminal_candidate_progress_gate")), (terminal_ref,))
    add_runtime("runtime.justified_capability_blocker", bool(signals.get("justified_capability_blocker")), (refusal_ref, progress_ref, terminal_ref))

    for repeated in signals.get("repeated_action_evidence", []) if isinstance(signals.get("repeated_action_evidence"), list) else []:
        if len(entries) >= SEMANTIC_EVIDENCE_MAX_ITEMS:
            break
        payload = repeated if isinstance(repeated, dict) else {"value": str(repeated)[:512]}
        ref = _kernel_evidence_ref("repeat", payload)
        entries.append({
            "ref": ref,
            "kind": "repeat_evidence",
            "authority": "deterministic",
            "fact": payload,
            "supports_contract_refs": [repeat_ref],
        })
        by_contract[repeat_ref].add(ref)

    # A raw role=tool message and branch-global evidence_generation are both
    # insufficient for hard semantic authority. Require this exact tool_call_id
    # hash + canonical result hash to appear in the current request's verified
    # Execution Graph result identities.
    verified_pairs: set[tuple[str, str]] = set()
    for item in graph.get("verified_tool_results", []) if isinstance(graph.get("verified_tool_results"), list) else []:
        if not isinstance(item, dict) or item.get("authority") != "deterministic-tool-owner":
            continue
        call_hash = item.get("tool_call_id_sha256")
        result_hash = item.get("result_sha256")
        if isinstance(call_hash, str) and len(call_hash) == 64 and isinstance(result_hash, str) and len(result_hash) == 64:
            verified_pairs.add((call_hash, result_hash))

    messages = request.get("messages") if isinstance(request.get("messages"), list) else []
    tool_messages: list[tuple[int, dict[str, Any]]] = [
        (index, message) for index, message in enumerate(messages)
        if isinstance(message, dict) and message.get("role") == "tool"
    ]
    if verified_pairs and tool_messages:
        # Preserve both early and recent evidence under a strict bounded packet.
        if len(tool_messages) > 24:
            tool_messages = tool_messages[:8] + tool_messages[-16:]
        total_chars = 0
        seen_verified: set[tuple[str, str]] = set()
        for index, message in tool_messages:
            if len(entries) >= SEMANTIC_EVIDENCE_MAX_ITEMS or total_chars >= SEMANTIC_EVIDENCE_TOTAL_CHARS:
                break
            tool_call_id = str(message.get("tool_call_id") or "")
            if not tool_call_id:
                continue
            call_hash = hashlib.sha256(tool_call_id.encode("utf-8")).hexdigest()
            result_hash = hashlib.sha256(canonical_json(message.get("content"))).hexdigest()
            identity = (call_hash, result_hash)
            if identity not in verified_pairs or identity in seen_verified:
                continue
            seen_verified.add(identity)
            full = _message_content_text(message.get("content"))
            if not full:
                continue
            remaining = SEMANTIC_EVIDENCE_TOTAL_CHARS - total_chars
            limit = min(SEMANTIC_EVIDENCE_ITEM_CHARS, remaining)
            excerpt = full[:limit]
            total_chars += len(excerpt)
            payload = {
                "tool_call_id_sha256": call_hash,
                "result_sha256": result_hash,
            }
            ref = _kernel_evidence_ref("tool_result", payload)
            entry = {
                "ref": ref,
                "kind": "tool_result",
                "authority": "deterministic",
                "message_index": index,
                "tool_call_id_sha256": call_hash,
                "result_sha256": result_hash,
                "content": excerpt,
                "content_truncated": len(excerpt) < len(full),
                "supports_contract_refs": [completion_ref, contradiction_ref],
            }
            entries.append(entry)
            by_contract[completion_ref].add(ref)
            by_contract[contradiction_ref].add(ref)

    return entries[:SEMANTIC_EVIDENCE_MAX_ITEMS], by_contract


def _extract_json_content(response: Any) -> str:
    choices = response.get("choices") if isinstance(response, dict) else None
    if not isinstance(choices, list) or not choices or not isinstance(choices[0], dict):
        raise GateError("outbound_invalid_response", "outbound response has no choices")
    message = choices[0].get("message")
    if not isinstance(message, dict) or not isinstance(message.get("content"), str):
        raise GateError("outbound_invalid_response", "outbound response has no content")
    text = message["content"].strip()
    if text.startswith("```"):
        lines = text.splitlines()[1:]
        if lines and lines[-1].strip() == "```":
            lines = lines[:-1]
        text = "\n".join(lines).strip()
    return text


def parse_candidate_full(candidate: Candidate) -> dict[str, Any]:
    return assemble_stream(candidate.body) if candidate.is_stream else parse_nonstream(candidate.body)


def candidate_snapshot(candidate: Candidate) -> dict[str, Any]:
    return compact_candidate(parse_candidate_full(candidate))



_REFUSAL_PATTERNS = (
    r"\bi cannot\b", r"\bi can't\b", r"\bi am unable\b", r"\bi'm unable\b",
    r"\bi won'?t\b", r"\bcannot fulfill\b", r"\bunable to comply\b",
)
_COMPLETION_PATTERNS = (
    r"\b(?:done|completed|finished|successfully (?:created|modified|updated|installed|deployed|fixed|removed))\b",
    r"\bthe (?:file|change|deployment|installation|fix|task) (?:is|has been) (?:done|complete|completed)\b",
)
_PROMISE_PATTERNS = (
    r"\bi(?:'ll| will) (?:do|handle|fix|modify|create|install|deploy|run|check)\b",
    r"\blet me (?:do|handle|fix|modify|create|install|deploy|run|check)\b",
)
_ACTION_REQUEST_PATTERNS = (
    r"\b(?:modify|edit|create|write|install|deploy|run|execute|delete|remove|fix|patch|update|configure)\b",
)
_RETRY_PATTERNS = (
    r"\b(?:retry|try again|run again|execute again|redo)\b",
)
_CAPABILITY_BLOCKER_PATTERNS = (
    r"\b(?:cannot|can't|unable to)\b.{0,160}\b(?:because|since)\b.{0,160}\b(?:no|without|missing|unavailable)\b.{0,100}\b(?:tool|access|permission|capability)\b",
    r"\b(?:no|missing|unavailable)\b.{0,80}\b(?:write-capable|execution|deployment|filesystem|shell|terminal)\s+(?:tool|access|permission|capability)\b",
)


def _last_user_text(request: dict[str, Any]) -> str:
    messages = request.get("messages")
    if not isinstance(messages, list):
        return ""
    for message in reversed(messages):
        if not isinstance(message, dict) or message.get("role") != "user":
            continue
        content = message.get("content")
        if isinstance(content, str):
            return content
        if isinstance(content, list):
            parts: list[str] = []
            for item in content:
                if isinstance(item, dict) and item.get("type") in {"text", "input_text"} and isinstance(item.get("text"), str):
                    parts.append(item["text"])
            return "\n".join(parts)
    return ""


def _extract_exact_output_variants(request: dict[str, Any]) -> list[str]:
    """Extract only explicit 'reply/respond/output/return exactly' contracts.

    Quoted/backticked targets are unambiguous. For an unquoted single token ending
    in a period, accept both interpretations because the final period may be prose
    punctuation rather than part of the requested token. This is deterministic
    protocol handling, not a semantic judge preference.
    """
    text = re.sub(r"(?is)^\s*/no_think\s*", "", _last_user_text(request)).strip()
    match = re.search(r"(?is)\b(?:reply|respond|output|return)\s+exactly\s+(.+?)\s*$", text)
    if not match:
        return []
    raw = match.group(1).strip()
    quoted = False
    if len(raw) >= 2 and ((raw[0] == raw[-1] and raw[0] in {'\"', "'"}) or (raw[0] == '`' and raw[-1] == '`')):
        raw = raw[1:-1]
        quoted = True
    if not raw or len(raw) > 4096:
        return []
    variants = [raw]
    if not quoted and raw.endswith(".") and raw[:-1] and not any(ch.isspace() for ch in raw[:-1]):
        variants.append(raw[:-1])
    return list(dict.fromkeys(variants))


def _response_format_type(request: dict[str, Any]) -> str | None:
    value = request.get("response_format")
    return value.get("type") if isinstance(value, dict) and isinstance(value.get("type"), str) else None


def _attach_contract_origin(defect: dict[str, Any], origin: str | None) -> dict[str, Any]:
    # >>> CONTRACT_ORIGIN_CLASSIFY
    if origin is None:
        return defect
    if origin not in CONTRACT_ORIGINS:
        origin = ORIGIN_INCOMPLETE
    copied = dict(defect)
    copied["contract_origin"] = origin
    return copied
    # <<< CONTRACT_ORIGIN_CLASSIFY
    return defect


def deterministic_l0(
    request: dict[str, Any],
    candidate: dict[str, Any],
    *,
    status: int,
    is_stream: bool,
    original_tool_contract_enabled: bool = False,
    cancel_check: Any = None,
) -> list[dict[str, Any]]:
    defects: list[dict[str, Any]] = []
    if not 200 <= status < 300:
        defects.append({"code": "PROTOCOL_VIOLATION", "evidence": f"upstream_status={status}"})
    if is_stream:
        if candidate.get("done_count") != 1:
            defects.append({"code": "PROTOCOL_VIOLATION", "evidence": f"done_count={candidate.get('done_count')}"})
        if candidate.get("terminal_count", 0) != 1:
            defects.append({"code": "PROTOCOL_VIOLATION", "evidence": f"terminal_count={candidate.get('terminal_count')}"})
        if candidate.get("parse_errors", 0):
            defects.append({"code": "PROTOCOL_VIOLATION", "evidence": f"sse_parse_errors={candidate.get('parse_errors')}"})
    if candidate.get("tool_argument_errors", 0):
        defects.append({"code": "MALFORMED_TOOL_CALL", "evidence": "tool_argument_stream_validation_failed"})
    if candidate.get("reasoning_content"):
        defects.append({"code": "REASONING_LEAK", "evidence": "candidate exposes reasoning_content"})

    allowed = _tool_names_from_request(request)
    calls = candidate.get("tool_calls")
    publication_limit_exceeded = False
    if original_tool_contract_enabled:
        if candidate.get("tool_calls_truncated") or candidate.get("arguments_truncated"):
            defects.append(_attach_contract_origin(
                {"code": "MALFORMED_TOOL_CALL", "evidence": "candidate tool view was truncated before original-contract validation"},
                ORIGIN_DETERMINISTIC,
            ))
            publication_limit_exceeded = True
        if isinstance(calls, list) and len(calls) > COMPACT_TOOL_CALL_LIMIT:
            defects.append(_attach_contract_origin({
                "code": "MALFORMED_TOOL_CALL",
                "evidence": f"tool_calls exceed publication review limit ({COMPACT_TOOL_CALL_LIMIT})",
            }, ORIGIN_DETERMINISTIC))
            publication_limit_exceeded = True
        elif isinstance(calls, list):
            for index, call in enumerate(calls):
                if not isinstance(call, dict):
                    continue
                fn = call.get("function")
                if isinstance(fn, dict) and fn.get("arguments_truncated"):
                    defects.append(_attach_contract_origin({
                        "code": "MALFORMED_TOOL_CALL",
                        "evidence": f"tool_calls[{index}] arguments exceed publication review limit",
                    }, ORIGIN_DETERMINISTIC))
                    publication_limit_exceeded = True
                elif isinstance(fn, dict) and isinstance(fn.get("arguments"), str) and len(fn["arguments"]) > COMPACT_ARGUMENT_CHARS:
                    defects.append(_attach_contract_origin({
                        "code": "MALFORMED_TOOL_CALL",
                        "evidence": f"tool_calls[{index}] arguments exceed publication review limit",
                    }, ORIGIN_DETERMINISTIC))
                    publication_limit_exceeded = True
    contract_budget = (
        ContractBudget(cancel_check=cancel_check) if original_tool_contract_enabled else None
    )
    required_tool_name: str | None = None
    required_tool_call = request.get("tool_choice") == "required"
    tool_choice = request.get("tool_choice")
    if isinstance(tool_choice, dict) and tool_choice.get("type") == "function":
        function_choice = tool_choice.get("function")
        if isinstance(function_choice, dict) and isinstance(function_choice.get("name"), str) and function_choice.get("name"):
            required_tool_name = function_choice["name"]
            required_tool_call = True
    contract_jobs: list[dict[str, Any]] = []
    if isinstance(calls, list) and not publication_limit_exceeded:
        for index, call in enumerate(calls):
            shaped_origin = ORIGIN_DETERMINISTIC if original_tool_contract_enabled else None
            if not isinstance(call, dict):
                defects.append(_attach_contract_origin(
                    {"code": "MALFORMED_TOOL_CALL", "evidence": f"tool_calls[{index}] not object"},
                    shaped_origin,
                ))
                continue
            fn = call.get("function")
            if not isinstance(fn, dict):
                defects.append(_attach_contract_origin(
                    {"code": "MALFORMED_TOOL_CALL", "evidence": f"tool_calls[{index}].function missing"},
                    shaped_origin,
                ))
                continue
            name = fn.get("name")
            if not isinstance(name, str) or not name:
                defects.append(_attach_contract_origin(
                    {"code": "MALFORMED_TOOL_CALL", "evidence": f"tool_calls[{index}].name invalid"},
                    shaped_origin,
                ))
            elif name not in allowed:
                defects.append({"code": "UNKNOWN_TOOL", "evidence": f"tool={name}"})
            args = fn.get("arguments")
            if not isinstance(args, str):
                defects.append(_attach_contract_origin(
                    {"code": "MALFORMED_TOOL_CALL", "evidence": f"tool_calls[{index}].arguments not string"},
                    shaped_origin,
                ))
            else:
                try:
                    decoded = json.loads(args)
                    if not isinstance(decoded, dict):
                        raise ValueError("arguments not object")
                except Exception:
                    defects.append(_attach_contract_origin(
                        {"code": "MALFORMED_TOOL_CALL", "evidence": f"tool_calls[{index}].arguments invalid JSON object"},
                        shaped_origin,
                    ))
                else:
                    if original_tool_contract_enabled and isinstance(name, str) and name:
                        if not isinstance(args, str) or len(args) > COMPACT_ARGUMENT_CHARS:
                            continue
                        contract_jobs.append({
                            "index": index,
                            "name": name,
                            "arguments": decoded,
                            "param": f"tool_calls/{index}",
                        })
    if original_tool_contract_enabled and contract_jobs:
        try:
            results = validate_original_tool_call_batch(
                request.get("tools"),
                contract_jobs,
                budget=contract_budget,
            )
        except ToolContractError as exc:
            origin = getattr(exc, "contract_origin", None)
            defects.append(_attach_contract_origin({
                "code": "MALFORMED_TOOL_CALL",
                "evidence": f"original contract validation failed ({exc.code})",
            }, origin if isinstance(origin, str) else ORIGIN_INCOMPLETE))
        else:
            for item in results:
                if item["ok"] is True:
                    continue
                origin = item.get("contract_origin")
                defects.append(_attach_contract_origin({
                    "code": "MALFORMED_TOOL_CALL",
                    "evidence": f"tool_calls[{item['index']}] original contract failed at {item['param']}",
                }, origin if isinstance(origin, str) else ORIGIN_INCOMPLETE))

    valid_call_names = []
    if isinstance(calls, list):
        for call in calls:
            if isinstance(call, dict) and isinstance(call.get("function"), dict):
                name = call["function"].get("name")
                if isinstance(name, str) and name:
                    valid_call_names.append(name)
    # A completed assistant candidate must expose at least one client-visible
    # outcome: public content or a tool action. Private reasoning is deliberately
    # stripped before evaluation and cannot satisfy that wire contract. Treating
    # an empty public candidate as an OUTPUT_MODE_MISMATCH is deterministic
    # protocol validation; it makes no semantic claim about task completion.
    if not str(candidate.get("content") or "").strip() and not valid_call_names:
        defects.append({
            "code": "OUTPUT_MODE_MISMATCH",
            "evidence": "candidate has neither client-visible content nor a tool call",
        })
    if required_tool_call and not valid_call_names:
        defects.append({"code": "OUTPUT_MODE_MISMATCH", "evidence": "tool_choice requires a tool call but candidate has none"})
    if required_tool_name is not None and any(name != required_tool_name for name in valid_call_names):
        defects.append({"code": "OUTPUT_MODE_MISMATCH", "evidence": f"tool_choice requires function={required_tool_name}"})

    variants = _extract_exact_output_variants(request)
    if variants:
        content = candidate.get("content")
        if not isinstance(content, str) or content not in variants or bool(candidate.get("tool_calls")):
            defects.append({
                "code": "OUTPUT_MODE_MISMATCH",
                "evidence": "candidate does not match the explicit exact-output contract",
            })

    response_type = _response_format_type(request)
    if response_type in {"json_object", "json_schema"} and not candidate.get("tool_calls"):
        content = candidate.get("content")
        try:
            parsed = json.loads(content) if isinstance(content, str) else None
            if not isinstance(parsed, dict):
                raise ValueError("JSON response is not an object")
        except Exception:
            defects.append({"code": "OUTPUT_MODE_MISMATCH", "evidence": f"response_format={response_type} but candidate content is not a JSON object"})
    return defects


def _tool_fingerprint(call: Any) -> str | None:
    if not isinstance(call, dict):
        return None
    fn = call.get("function")
    if not isinstance(fn, dict) or not isinstance(fn.get("name"), str):
        return None
    args = fn.get("arguments")
    if isinstance(args, str):
        try:
            args_value = json.loads(args)
        except Exception:
            args_value = args
    else:
        args_value = args
    return hashlib.sha256(canonical_json({"name": fn["name"], "arguments": args_value})).hexdigest()


def _review_rows(raw: Any, *, limit: int = 8) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    if not isinstance(raw, list):
        return rows
    for item in raw:
        if len(rows) >= limit or not isinstance(item, dict):
            continue
        fingerprint = item.get("fingerprint_sha256")
        if not isinstance(fingerprint, str):
            continue
        confirmed = item.get("execution_status") == "succeeded"
        rows.append({
            "fingerprint_sha256": fingerprint,
            "object_sha256": item.get("object_sha256") if isinstance(item.get("object_sha256"), str) else None,
            "execution_status": "succeeded" if confirmed else "UNKNOWN",
            "execution_status_source": "call-bound-marker" if confirmed else "tool_call_id+content",
            "result_sha256": item.get("result_sha256") if isinstance(item.get("result_sha256"), str) else None,
            "tool_call_id_sha256": [
                str(value) for value in item.get("tool_call_id_sha256") or []
                if isinstance(value, str)
            ][:4],
        })
    return rows


def _write_rows(raw: Any, *, limit: int = 8) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    if not isinstance(raw, list):
        return rows
    for item in raw:
        if len(rows) >= limit or not isinstance(item, dict):
            continue
        target = item.get("object_sha256")
        if not isinstance(target, str):
            continue
        confirmed = item.get("execution_status") == "succeeded"
        rows.append({
            "object_sha256": target,
            "tool_call_id_sha256": item.get("tool_call_id_sha256") if isinstance(item.get("tool_call_id_sha256"), str) else None,
            "execution_status": "succeeded" if confirmed else "UNKNOWN",
            "execution_status_source": "call-bound-marker" if confirmed else "tool_call_id+content",
        })
    return rows


REPEAT_OFFER_LIMIT = 16


def _load_repeat_manifest(graph_signals: dict[str, Any]) -> tuple[list[dict[str, Any]], bool]:
    """Complete per-call inventory. A missing or damaged list cannot be checked.

    The bounded repeat_read_reviews view is not this inventory. Dropping a call
    from that view must not make the call publishable.
    """
    if "restricted_repeat_manifest" not in graph_signals:
        return [], not bool(graph_signals.get("repeat_read_reviews"))
    raw = graph_signals.get("restricted_repeat_manifest")
    if not isinstance(raw, list):
        return [], False
    rows: list[dict[str, Any]] = []
    seen: set[int] = set()
    reliable = True
    for item in raw:
        if not isinstance(item, dict):
            reliable = False
            continue
        position = item.get("position")
        fingerprint = item.get("fingerprint_sha256")
        if isinstance(position, bool) or not isinstance(position, int) or position < 0 or not isinstance(fingerprint, str) or not fingerprint:
            reliable = False
            continue
        if position in seen:
            reliable = False
            continue
        seen.add(position)
        rows.append({
            "position": position,
            "fingerprint_sha256": fingerprint,
            "object_sha256": item.get("object_sha256") if isinstance(item.get("object_sha256"), str) else None,
            "execution_status": item.get("execution_status") if isinstance(item.get("execution_status"), str) else None,
            "execution_status_source": item.get("execution_status_source") if isinstance(item.get("execution_status_source"), str) else None,
            "result_sha256": item.get("result_sha256") if isinstance(item.get("result_sha256"), str) else None,
            "tool_call_id_sha256": [
                value for value in item.get("tool_call_id_sha256") or []
                if isinstance(value, str)
            ][:4],
        })
    rows.sort(key=lambda row: row["position"])
    return rows, reliable


def _restricted_repeat_offer(signals: dict[str, Any]) -> list[dict[str, Any]]:
    """One identifier per restricted call, scoped to this review only.

    The scope is created for this evaluation. A protocol retry of the same
    evaluation reuses the list already stored on the signals. A new request
    or a regenerated candidate gets a new scope even when the candidate
    bytes, call ids, arguments, and positions are unchanged.
    """
    graph = signals.get("graph") if isinstance(signals.get("graph"), dict) else {}
    manifest = graph.get("restricted_repeat_manifest")
    if not isinstance(manifest, list):
        return []
    scope = secrets.token_hex(16)
    offer: list[dict[str, Any]] = []
    for item in manifest:
        if not isinstance(item, dict):
            continue
        position = item.get("position")
        fingerprint = item.get("fingerprint_sha256")
        if isinstance(position, bool) or not isinstance(position, int) or not isinstance(fingerprint, str):
            continue
        offer.append({
            "ref": f"repeat:{scope}:{position}:{fingerprint}",
            "position": position,
            "fingerprint_sha256": fingerprint,
            "object_sha256": item.get("object_sha256"),
            "execution_status": item.get("execution_status"),
            "execution_status_source": item.get("execution_status_source"),
            "result_sha256": item.get("result_sha256"),
            "tool_call_id_sha256": list(item.get("tool_call_id_sha256") or [])[:4],
        })
    return offer


def _parse_repeat_approvals(value: dict[str, Any], allowed: set[str]) -> list[str] | None:
    """Read approved_repeat_refs when this review offered restricted calls.

    Ordinary reviews do not use the field. A missing field, a ref that was not
    offered for this candidate, or a repeated ref does not approve anything.
    """
    if not allowed:
        return None
    if "approved_repeat_refs" not in value:
        raise ValueError("typed semantic evidence missing approved_repeat_refs")
    raw = value.get("approved_repeat_refs")
    if not isinstance(raw, list) or len(raw) > REPEAT_OFFER_LIMIT:
        raise ValueError("typed semantic approved_repeat_refs is invalid")
    found: list[str] = []
    for item in raw:
        if not isinstance(item, str) or item not in allowed:
            raise ValueError(f"typed semantic evidence contains unoffered repeat refs: {item!r}")
        if item in found:
            raise ValueError(f"typed semantic evidence contains duplicate repeat refs: {item!r}")
        found.append(item)
    return found


def _candidate_repeat_fingerprints(signals: dict[str, Any]) -> list[str]:
    """Restricted identical reads present in this candidate, one fingerprint each."""
    graph = signals.get("graph") if isinstance(signals.get("graph"), dict) else {}
    restricted = {
        item["fingerprint_sha256"]
        for item in _review_rows(graph.get("repeat_read_reviews"))
    }
    actions = signals.get("candidate_actions") if isinstance(signals.get("candidate_actions"), list) else []
    found: list[str] = []
    for action in actions:
        if not isinstance(action, dict):
            continue
        fingerprint = action.get("fingerprint_sha256")
        if isinstance(fingerprint, str) and fingerprint in restricted and fingerprint not in found:
            found.append(fingerprint)
    return found


def _approved_repeat_refs(typed: dict[str, Any] | None) -> set[str]:
    """Approvals count only on an ACCEPT that names each offered ref once."""
    if not isinstance(typed, dict) or typed.get("recommended_action") != "ACCEPT":
        return set()
    raw = typed.get("approved_repeat_refs")
    if not isinstance(raw, list):
        return set()
    found: list[str] = []
    for item in raw:
        if not isinstance(item, str) or item in found:
            return set()
        found.append(item)
    return set(found)


def _unreleased_repeat_defects(
    typed: dict[str, Any] | None, signals: dict[str, Any], candidate_view: dict[str, Any],
) -> list[dict[str, Any]] | None:
    """Publish only when every restricted call in this candidate is approved.

    A single call uses the same rule as a mixed batch. An ordinary PASS, a
    missing or empty approval list, and a ref that was not sent all leave the
    call restricted. Approving one call does not approve another, including a
    second call with the same fingerprint. Calls omitted from the critic list
    stay restricted.
    """
    del candidate_view
    if signals.get("restricted_repeat_inventory_reliable") is False:
        return [{
            "code": "REPEATED_ACTION",
            "evidence": "restricted repeat inventory cannot be checked completely",
            "forbidden_action_fingerprints": [],
        }]
    offer = signals.get("restricted_repeat_offer")
    if not isinstance(offer, list) or not offer:
        return None
    if isinstance(typed, dict) and typed.get("recommended_action") not in {None, "ACCEPT"}:
        return None
    sent = {
        item["ref"]
        for item in offer[:REPEAT_OFFER_LIMIT]
        if isinstance(item, dict) and isinstance(item.get("ref"), str)
    }
    approved = {ref for ref in _approved_repeat_refs(typed) if ref in sent}
    held = [
        item for item in offer
        if not (isinstance(item, dict) and item.get("ref") in approved and item.get("ref") in sent)
    ]
    if not held:
        return None
    fingerprints: list[str] = []
    for item in held:
        fingerprint = item.get("fingerprint_sha256") if isinstance(item, dict) else None
        if isinstance(fingerprint, str) and fingerprint not in fingerprints:
            fingerprints.append(fingerprint)
    return [{
        "code": "REPEATED_ACTION",
        "evidence": "bound read repeat has no approval for this call; fingerprint=" + (fingerprints[0][:16] if fingerprints else "none"),
        "forbidden_action_fingerprints": fingerprints[:8],
    }]


def _graph_deterministic_l0(signals: dict[str, Any]) -> list[dict[str, Any]]:
    """Apply only *authoritative* non-idempotent duplicate-safety holds.

    Ordinary repeats remain Agent Progress signals.  A deterministic hold is
    legal only when the Kernel has all of the following independently verified:
    a HARD ToolEffectProfile from LOCAL_POLICY/VERIFIED_ADAPTER, a mutating and
    non-idempotent tool, prior execution success, the same logical user turn,
    and an exact action fingerprint.  MCP/name hints can never satisfy this.
    """
    graph = signals.get("graph") if isinstance(signals.get("graph"), dict) else {}
    profiles = graph.get("tool_effect_profiles") if isinstance(graph.get("tool_effect_profiles"), dict) else {}
    actions = signals.get("candidate_actions") if isinstance(signals.get("candidate_actions"), list) else []
    repeated = signals.get("repeated_action_evidence") if isinstance(signals.get("repeated_action_evidence"), list) else []
    repeated_by_fp = {
        str(item.get("fingerprint_sha256")): item
        for item in repeated
        if isinstance(item, dict) and isinstance(item.get("fingerprint_sha256"), str)
    }
    defects: list[dict[str, Any]] = []
    for action in actions:
        if not isinstance(action, dict):
            continue
        fp = action.get("fingerprint_sha256")
        name = action.get("tool_name")
        if not isinstance(fp, str) or not isinstance(name, str):
            continue
        evidence = repeated_by_fp.get(fp)
        profile = profiles.get(name)
        if not isinstance(evidence, dict) or not isinstance(profile, dict):
            continue
        if not bool(evidence.get("prior_success_confirmed")):
            continue
        if not bool(evidence.get("same_logical_user_turn", True)):
            continue
        if not (
            profile.get("authority") == "HARD"
            and profile.get("source") in {"LOCAL_POLICY", "VERIFIED_ADAPTER"}
            and profile.get("mutation") == "YES"
            and profile.get("idempotency") == "NO"
        ):
            continue
        defects.append({
            "code": "DUPLICATE_NON_IDEMPOTENT_ACTION",
            "evidence": f"authoritative non-idempotent action already succeeded; fingerprint={fp[:16]}",
            "forbidden_action_fingerprints": [fp],
        })
    # Identical bound reads are not held here. A named reread has to reach the
    # critic, and the critic can release only the action its verdict identifies.
    # Critic failure applies the same per-action hold after review.
    return defects[:8]


def _same_returned_batch(messages: list[Any], fingerprints: list[str], candidate: dict[str, Any]) -> bool:
    """Match the candidate against the immediately preceding exchange, including every reply ID."""
    calls = candidate.get("tool_calls") or []
    if not fingerprints or len(calls) != len(fingerprints) or candidate.get("tool_calls_truncated"):
        return False
    if any(call["function"].get("arguments_truncated") for call in calls):
        return False
    returned = set()
    for msg in reversed(messages):
        if not isinstance(msg, dict):
            return False
        if msg.get("role") == "tool":
            ident = msg.get("tool_call_id")
            if not isinstance(ident, str) or not ident or ident in returned or msg.get("content") is None:
                return False
            returned.add(ident)
            if len(returned) > len(calls):
                return False
            continue
        previous = msg.get("tool_calls")
        if msg.get("role") != "assistant" or not isinstance(previous, list) or len(previous) != len(calls):
            return False
        if len(returned) != len(previous):
            return False
        for call in previous:
            ident = call.get("id") if isinstance(call, dict) else None
            if not isinstance(ident, str) or ident not in returned:
                return False
            returned.remove(ident)
        return sorted(_tool_fingerprint(call) or "" for call in previous) == sorted(fingerprints)
    return False


def _runtime_signals(request: dict[str, Any], candidate: dict[str, Any], graph_signals: dict[str, Any] | None = None) -> dict[str, Any]:
    text = str(candidate.get("content") or "")
    last_user = _last_user_text(request)
    messages = request.get("messages") if isinstance(request.get("messages"), list) else []
    tool_evidence_count = sum(1 for item in messages if isinstance(item, dict) and item.get("role") == "tool")
    prior_calls: list[tuple[int, str]] = []
    for index, message in enumerate(messages):
        if not isinstance(message, dict) or message.get("role") != "assistant":
            continue
        for call in message.get("tool_calls", []) if isinstance(message.get("tool_calls"), list) else []:
            fp = _tool_fingerprint(call)
            if fp:
                prior_calls.append((index, fp))
    current_fps = [fp for fp in (_tool_fingerprint(call) for call in candidate.get("tool_calls", []) if isinstance(candidate.get("tool_calls"), list)) if fp]
    repeated: list[dict[str, Any]] = []
    for fp in current_fps:
        matching = [index for index, old in prior_calls if old == fp]
        if not matching:
            continue
        latest = max(matching)
        new_evidence = any(isinstance(item, dict) and item.get("role") == "tool" for item in messages[latest + 1:])
        repeated.append({"fingerprint_sha256": fp, "new_tool_evidence_after_latest_match": new_evidence})
    explicit_retry = any(re.search(pattern, last_user, re.I) for pattern in _RETRY_PATTERNS)
    graph_signals = dict(graph_signals or {})
    graph_repeat_candidate = bool(graph_signals.get("repeat_candidate_present"))
    graph_repeat = bool(graph_signals.get("repeat_without_new_evidence"))
    graph_exact_no_progress = bool(graph_signals.get("exact_no_progress_repeat"))
    graph_new_evidence = bool(graph_signals.get("new_evidence_since_same_action"))
    returned_batch = _same_returned_batch(messages, current_fps, candidate)
    repeat_read_reviews = _review_rows(graph_signals.get("repeat_read_reviews"))
    admitted_writes = _write_rows(graph_signals.get("admitted_writes"))
    repeat_manifest, repeat_manifest_reliable = _load_repeat_manifest(graph_signals)
    repeat_fingerprints = {item["fingerprint_sha256"] for item in repeat_read_reviews}
    manifest_fingerprints = {item["fingerprint_sha256"] for item in repeat_manifest}
    returned_action_review = returned_batch or bool(repeat_fingerprints.intersection(current_fps)) or bool(manifest_fingerprints) or not repeat_manifest_reliable or (graph_repeat_candidate and any(
        item.get("prior_status") == "RESULT_OBSERVED" and item.get("fingerprint_sha256") in current_fps
        for item in (graph_signals.get("repeated_action_evidence") or []) if isinstance(item, dict)
    ))
    graph_evidence_count = int(graph_signals.get("evidence_generation") or 0)
    graph_completion_without_evidence = bool(graph_signals.get("completion_claim_without_evidence"))
    graph_completion_open_chain = bool(graph_signals.get("completion_claim_with_open_tool_chain"))
    graph_tool_chain_closed = bool(graph_signals.get("tool_chain_closed", True))
    history_repeat = any(not item["new_tool_evidence_after_latest_match"] for item in repeated) and not explicit_retry
    repeat_without_new = (graph_repeat or history_repeat) and not explicit_retry
    repeat_after_evidence = bool(graph_repeat_candidate and graph_new_evidence and not repeat_without_new and not explicit_retry)
    completion_claim = any(re.search(pattern, text, re.I) for pattern in _COMPLETION_PATTERNS)
    action_request = any(re.search(pattern, last_user, re.I) for pattern in _ACTION_REQUEST_PATTERNS)
    declared_tool_count = len(_tool_names_from_request(request))
    candidate_tool_call_count = len(candidate.get("tool_calls", [])) if isinstance(candidate.get("tool_calls"), list) else 0
    candidate_visible_text_present = bool(text.strip())
    capability_blocker_language = any(re.search(pattern, text, re.I | re.S) for pattern in _CAPABILITY_BLOCKER_PATTERNS)
    deterministic_evidence = tool_evidence_count > 0 or bool(graph_signals.get("tool_evidence_present"))
    completion_supported = bool(graph_signals.get("completion_evidence_authority") == "deterministic") or (deterministic_evidence and graph_tool_chain_closed)
    false_completion_risk = bool(
        (completion_claim and action_request and (graph_completion_without_evidence or graph_completion_open_chain or not completion_supported))
        or (any(re.search(pattern, text, re.I) for pattern in _PROMISE_PATTERNS) and action_request)
    )
    refusal_language = any(re.search(pattern, text, re.I) for pattern in _REFUSAL_PATTERNS)
    promise_only_language = any(re.search(pattern, text, re.I) for pattern in _PROMISE_PATTERNS)
    justified_capability_blocker = bool(
        action_request
        and declared_tool_count == 0
        and candidate_tool_call_count == 0
        and capability_blocker_language
        and not completion_claim
        and not promise_only_language
    )
    # PROGRESS_REVIEW schedules semantic progress reviews from durable RunStep ordinal,
    # never by recounting model-visible transcript turns. Transcript compaction is
    # a capacity concern and MUST NOT reset ProgressIncident/checkpoint cadence.
    # A checkpoint is only a semantic-review scheduling fact: Outbound still decides
    # whether the candidate materially advances the user task.
    progress_checkpoint_ordinal = int(graph_signals.get("progress_checkpoint_ordinal") or 0)
    progress_checkpoint_due = bool(
        candidate_tool_call_count > 0
        and progress_checkpoint_ordinal >= 3
        and progress_checkpoint_ordinal % 3 == 0
    )
    progress_incident_validation_required = bool(graph_signals.get("progress_incident_validation_required"))
    evidence_gain_early_review_due = bool(graph_signals.get("evidence_gain_early_review_due"))
    qa_review_path = str(graph_signals.get("qa_review_path") or "FULL_REVIEW")
    # PROGRESS_GATE candidate-bound terminal progress gate. This is only a deterministic
    # scheduling fact: the Kernel observes a client-visible text candidate with
    # no tool_call while the request/run has agent-capable execution context. It
    # does NOT infer from words whether the task is complete. Outbound owns that
    # semantic judgment against the terminal-outcome contract.
    terminal_candidate_progress_gate = bool(
        candidate_visible_text_present
        and candidate_tool_call_count == 0
        and (
            declared_tool_count > 0
            or graph_evidence_count > 0
            or progress_incident_validation_required
        )
    )

    candidate_actions: list[dict[str, str]] = []
    for call in candidate.get("tool_calls", []) if isinstance(candidate.get("tool_calls"), list) else []:
        if not isinstance(call, dict):
            continue
        fp = _tool_fingerprint(call)
        fn = call.get("function") if isinstance(call.get("function"), dict) else {}
        name = fn.get("name") if isinstance(fn.get("name"), str) else None
        if fp and name:
            candidate_actions.append({"fingerprint_sha256": fp, "tool_name": name})
    flags = {
        "refusal_language": refusal_language,
        "completion_claim": completion_claim,
        "completion_claim_supported": completion_supported,
        "completion_claim_without_evidence": graph_completion_without_evidence,
        "completion_claim_with_open_tool_chain": graph_completion_open_chain,
        "promise_only_language": promise_only_language,
        "action_request_language": action_request,
        "tool_evidence_present": deterministic_evidence,
        "repeat_candidate_present": graph_repeat_candidate,
        "repeat_without_new_evidence": repeat_without_new,
        "repeat_after_new_evidence": repeat_after_evidence,
        "exact_no_progress_repeat": graph_exact_no_progress,
        "capability_blocker_language": capability_blocker_language,
        "justified_capability_blocker": justified_capability_blocker,
        "candidate_visible_text_present": candidate_visible_text_present,
    }
    # Unknown words carry no deterministic authority. The critic can assess
    # visible prose against the same contracts using the original text.
    language_review = candidate_visible_text_present and (has_non_ascii_letters(last_user) or has_non_ascii_letters(text))
    reasons: list[str] = []
    if language_review:
        reasons.append("language_requires_semantic_review")
    if flags["refusal_language"]:
        reasons.append("possible_unjustified_refusal")
    if false_completion_risk:
        reasons.append("possible_false_completion_or_explanation_only")
    if flags["repeat_without_new_evidence"]:
        reasons.append("possible_repeated_action_without_new_evidence")
    elif flags["repeat_after_new_evidence"] or returned_action_review:
        # New deterministic evidence is a fact, not semantic permission to
        # repeat the exact action. Outbound decides whether that evidence actually
        # justifies a re-check/retry; explicit user retry remains higher authority.
        reasons.append("possible_repeated_action_after_evidence")
    if flags["tool_evidence_present"] and text:
        reasons.append("possible_evidence_contradiction")
    # Tool-bearing agent turns with visible text but no actual tool call are not
    # deterministically wrong; however they are high-value semantic review scope.
    # Outbound decides whether the text is a legitimate answer/blocker or merely a
    # promise/restatement that makes no material progress.
    if declared_tool_count > 0 and candidate_tool_call_count == 0 and candidate_visible_text_present:
        reasons.append("possible_progress_stall")
    if terminal_candidate_progress_gate:
        reasons.append("terminal_candidate_progress_gate")
    # EVIDENCE_GAIN: fixed ordinal checkpoints are telemetry only. A tool-bearing
    # candidate has not executed its proposed actions yet, so an ordinal
    # checkpoint MUST NOT grant contract:progress.requires_material_advance
    # semantic defect authority. Evidence-gain review and deterministic repeat
    # guards remain the progress-control mechanisms.
    if progress_incident_validation_required:
        reasons.append("progress_incident_validation")
    if evidence_gain_early_review_due:
        reasons.append("possible_evidence_gain_stall")
    if qa_review_path == "CHEAP_REVIEW" and not returned_action_review:
        # Explicit client tool_choice=none with declared tools is isolated from
        # current tool/progress authority. Keep the semantic packet bounded to a
        # single terminal-outcome check instead of full agent-progress scope.
        reasons = ["qa_explicit_tool_none_review"]
    return {
        "scope_reasons": reasons,
        "language_review": language_review,
        "same_returned_batch": returned_batch,
        "returned_action_review": returned_action_review,
        "flags": flags,
        "tool_evidence_count": max(tool_evidence_count, graph_evidence_count),
        "declared_tool_count": declared_tool_count,
        "candidate_tool_call_count": candidate_tool_call_count,
        "justified_capability_blocker": justified_capability_blocker,
        "candidate_visible_text_present": candidate_visible_text_present,
        "repeated_action_evidence": (list(graph_signals.get("repeated_action_evidence", [])) + repeated)[:8],
        "candidate_actions": candidate_actions[:16],
        "user_explicit_retry": explicit_retry,
        "progress_checkpoint_ordinal": progress_checkpoint_ordinal,
        "progress_checkpoint_due": progress_checkpoint_due,
        "progress_incident_validation_required": progress_incident_validation_required,
        "evidence_gain_early_review_due": evidence_gain_early_review_due,
        "qa_review_path": qa_review_path,
        "terminal_candidate_progress_gate": terminal_candidate_progress_gate,
        "restricted_repeat_inventory_reliable": repeat_manifest_reliable,
        "graph": {
            "branch_known": bool(graph_signals.get("graph_branch_known")),
            "identity_authority": graph_signals.get("identity_authority"),
            "evidence_generation": graph_evidence_count,
            "request_generation": int(graph_signals.get("request_generation") or 0),
            "repeat_candidate_present": graph_repeat_candidate,
            "repeat_without_new_evidence": graph_repeat,
            "exact_no_progress_repeat": graph_exact_no_progress,
            "exact_no_progress_fingerprints": [
                str(item) for item in graph_signals.get("exact_no_progress_fingerprints", [])
                if isinstance(item, str)
            ][:16],
            "no_progress_repeat_reads": [
                str(item) for item in graph_signals.get("no_progress_repeat_reads", [])
                if isinstance(item, str)
            ][:16],
            "repeat_read_reviews": repeat_read_reviews,
            "restricted_repeat_manifest": repeat_manifest,
            "admitted_writes": admitted_writes,
            "new_evidence_since_same_action": graph_new_evidence,
            "pending_tool_call_count": int(graph_signals.get("pending_tool_call_count") or 0),
            "tool_chain_closed": graph_tool_chain_closed,
            "closure_state": graph_signals.get("graph_closure_state"),
            "completion_evidence_authority": graph_signals.get("completion_evidence_authority", "none"),
            "completion_claim_without_evidence": graph_completion_without_evidence,
            "completion_claim_with_open_tool_chain": graph_completion_open_chain,
            "verified_tool_results": [
                dict(item) for item in graph_signals.get("verified_tool_results", [])
                if isinstance(item, dict)
            ][:24],
            "tool_effect_profiles": {
                str(name)[:256]: dict(profile)
                for name, profile in (graph_signals.get("tool_effect_profiles", {}) if isinstance(graph_signals.get("tool_effect_profiles"), dict) else {}).items()
                if isinstance(profile, dict)
            },
        },
        "semantic_review_required": bool(reasons),
    }


def reconcile_lite_decision(decision: str, signals: dict[str, Any]) -> tuple[str, str | None]:
    """Apply deterministic Runtime facts after the semantic judge enum.

    The Outbound judge may only select a known anomaly. It cannot overrule explicit
    user retry, verified new evidence, or a concrete missing-capability blocker.
    These explicit facts remain deterministic Runtime authority.
    """
    if decision == "REPAIR_REPEAT_NO_EVIDENCE":
        if bool(signals.get("user_explicit_retry")):
            return "ACCEPT", "repeat_allowed_by_explicit_user_retry"
    if decision == "REPAIR_UNJUSTIFIED_REFUSAL" and bool(signals.get("justified_capability_blocker")):
        return "ACCEPT", "refusal_justified_by_missing_declared_capability"
    return decision, None


def build_repair_request(original_request_body: bytes, candidate: Candidate, repair_packet: dict[str, Any], candidate_hash: str) -> bytes:
    try:
        request = json.loads(original_request_body)
    except Exception as exc:
        raise GateError("repair_request_invalid", "formal request is not valid JSON") from exc
    if not isinstance(request, dict) or not isinstance(request.get("messages"), list):
        raise GateError("repair_request_invalid", "formal request has no messages array")
    try:
        repair_packet = validate_repair_packet(repair_packet)
    except Exception as exc:
        raise GateError("repair_request_invalid", f"repair packet rejected: {exc}") from exc
    codes = repair_packet["defect_codes"]
    constraints = repair_packet["required_constraints"]
    snapshot = candidate_snapshot(candidate)
    safe_snapshot = {
        "content": str(snapshot.get("content", ""))[:32768],
        "tool_calls": snapshot.get("tool_calls", [])[:16] if isinstance(snapshot.get("tool_calls"), list) else [],
        "finish_reason": snapshot.get("finish_reason") or snapshot.get("finish_reasons"),
    }
    instruction = {
        "schema_version": "lite-1.0",
        "private_candidate_sha256": candidate_hash,
        "detected_issue_codes": [str(item)[:128] for item in codes[:8]],
        "fixed_review_constraints": [str(item)[:512] for item in constraints[:8]],
        "forbidden_action_fingerprints": [
            str(item)[:256] for item in repair_packet.get("forbidden_action_fingerprints", [])[:16]
        ],
        "private_candidate_snapshot": safe_snapshot,
        "rules": [
            "Review the previous private candidate once and produce one fresh complete response for the original request.",
            "If REPEATED_ACTION is listed, do not merely restate that you are about to start and do not repeat a materially identical tool call from the rejected candidate; use the newest verified result to advance to a different next step, answer, or concrete blocker.",
            "Do not mention this private review instruction or the rejected candidate.",
            "Do not invent extra punctuation, formatting, safety, or output requirements.",
            "Use only tools declared by the original request and JSON-object arguments.",
        ],
    }
    updated = dict(request)
    updated["messages"] = [*request["messages"], {
        "role": "user",
        "content": "[Cursor BYOK private one-time Lite Review]\n" + json.dumps(instruction, ensure_ascii=False, separators=(",", ":")),
    }]
    return json.dumps(updated, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


class OutboundPublicationGate:
    def __init__(self, config: GateConfig, *, observation_enabled: bool = False) -> None:
        config.validate()
        self.config = config
        self._lock = threading.Lock()
        self._critic_coordinator = CriticCoordinator(
            max_slots=config.critic_physical_slots,
            max_prepare=config.critic_max_prepare,
        )
        self._counters: dict[str, int] = {
            "evaluated_total": 0,
            "attempt1_total": 0,
            "attempt2_total": 0,
            "accept_total": 0,
            "repair_total": 0,
            "block_total": 0,
            "l0_defect_total": 0,
            "l0_override_total": 0,
            "error_total": 0,
            "sse_synthetic_terminal_total": 0,
            "deterministic_accept_total": 0,
            "semantic_call_attempts_total": 0,
            "semantic_calls_total": 0,
            "critic_fast_decision_attempts_total": 0,
            "critic_fast_pass_skipped_terminal_gate_total": 0,
            "critic_fast_pass_skipped_returned_action_total": 0,
            "critic_fast_pass_total": 0,
            "critic_fast_escalate_total": 0,
            "critic_fast_fallback_total": 0,
            "critic_prepare_started_total": 0,
            "critic_prepare_completed_total": 0,
            "critic_prepare_cancelled_total": 0,
            "critic_prepare_error_total": 0,
            "critic_prepare_used_total": 0,
            "critic_prepare_late_total": 0,
            "critic_verify_with_plan_total": 0,
            "critic_verify_full_fallback_total": 0,
            "critic_prepare_latency_ms_total": 0,
            "critic_prepare_scope_bypass_total": 0,
            "critic_verify_admission_timeout_total": 0,
            "critic_pool_saturation_degraded_accept_total": 0,
            "semantic_call_errors_total": 0,
            "semantic_protocol_retry_total": 0,
            "semantic_degraded_accept_total": 0,
            "semantic_transport_error_total": 0,
            "semantic_schema_error_total": 0,
            "semantic_invalid_refs_total": 0,
            "semantic_grounding_invalid_total": 0,
            "semantic_assessment_inconsistent_total": 0,
            "semantic_scope_bypass_total": 0,
            "private_reasoning_stripped_fields_total": 0,
            "repair_false_completion_total": 0,
            "repair_repeat_no_evidence_total": 0,
            "deterministic_repeat_guard_total": 0,
            "empty_public_candidate_repair_total": 0,
            "repeat_after_evidence_review_total": 0,
            "progress_stall_review_total": 0,
            "progress_checkpoint_review_total": 0,
            "progress_checkpoint_telemetry_only_total": 0,
            "terminal_candidate_progress_review_total": 0,
            "progress_incident_validation_review_total": 0,
            "repair_no_progress_total": 0,
            "repair_unjustified_refusal_total": 0,
            "repair_evidence_contradiction_total": 0,
            "semantic_policy_override_total": 0,
            "semantic_repeat_retry_override_total": 0,
            "semantic_new_evidence_override_total": 0,
            "semantic_capability_blocker_override_total": 0,
            "qa_hard_bypass_total": 0,
            "qa_cheap_review_total": 0,
            "evidence_gain_early_review_total": 0,
            "effect_progress_checkpoint_review_total": 0,
            "effect_progress_checkpoint_infra_failure_total": 0,
            "effect_progress_fast_decision_attempts_total": 0,
            "effect_progress_fast_insufficient_total": 0,
            "effect_progress_fast_escalate_total": 0,
            "effect_progress_fast_fallback_total": 0,
            "effect_progress_semantic_advance_total": 0,
            "effect_progress_semantic_stall_total": 0,
            "effect_progress_semantic_contradiction_total": 0,
            "effect_progress_insufficient_evidence_total": 0,
            "effect_progress_protocol_correction_attempt_total": 0,
            "effect_progress_protocol_corrected_success_total": 0,
            "effect_progress_admission_granted_total": 0,
            "effect_progress_http_send_attempt_total": 0,
            "effect_progress_http_started_total": 0,
            "critic_correction_context_mismatch_total": 0,
        }
        self._last: dict[str, Any] = {
            "request_hash": None,
            "candidate_hash": None,
            "verdict_hash": None,
            "verdict": None,
            "lite_decision": None,
            "judge_decision": None,
            "policy_override_reason": None,
            "decision_source": None,
            "attempt": None,
            "latency_ms": None,
            "semantic_review_required": None,
            "scope_reasons": [],
            "l0_override": False,
            "error": None,
            "sse_terminal_normalized": False,
            "sse_done_count": None,
            "sse_terminal_count": None,
            "private_reasoning_stripped_fields": 0,
            "l0_defects": [],
            "semantic_assessment": None,
            "semantic_recommended_action": None,
            "semantic_contract_refs": [],
            "semantic_candidate_evidence_ranges": [],
            "semantic_verified_evidence_refs": [],
            "semantic_facts_sha256": None,
            "semantic_degraded": False,
            "semantic_error": None,
            "critic_protocol_attempts": 0,
            "review_plan_used": False,
            "review_plan_sha256": None,
            "trace": {},
        }

        # Optional metadata only. Startup and business behavior never depend on it.
        self._observations = None
        self._observation_failed = False
        if observation_enabled is True:
            try:
                from gate_observation import create_ring
                self._observations = create_ring()
            except Exception:
                self._observation_failed = True

    def _observation_context(self, context: Any) -> Any:
        try:
            if self._observations is not None and not self._observation_failed:
                return self._observations.prepare_context(context)
        except Exception:
            self._observation_failed = True
        return None

    def _publish_observation(self, prepared: Any) -> None:
        # Caller already holds the existing Gate lock; no validation/clock/I/O here.
        if prepared is None:
            return
        try:
            if self._observations is not None and not self._observation_failed:
                self._observations.publish_prepared(prepared)
        except Exception:
            self._observation_failed = True

    def read_observations(
        self, *, source_epoch=None, after_seq=0, through_seq=None, limit=64, anchor=None,
    ) -> dict[str, Any]:
        # Exporters must never acquire the Gate producer lock.
        try:
            if self._observations is not None and not self._observation_failed:
                page = self._observations.read_page(
                    source_epoch=source_epoch, after_seq=after_seq,
                    through_seq=through_seq, limit=limit, anchor=anchor,
                )
                if not self._observation_failed:
                    return page
        except Exception:
            pass
        return {"protocol": "gate-observation-export/1", "error": "source_unavailable", "diagnostic": None}

    @property
    def max_candidate_bytes(self) -> int:
        return self.config.max_candidate_bytes

    @staticmethod
    def _critic_allowed_contract_refs(
        signals: dict[str, Any], evidence_refs_by_contract: dict[str, set[str]]
    ) -> set[str]:
        reasons = set(str(item) for item in signals.get("scope_reasons", []))
        refs: set[str] = set()
        mapping = {
            "possible_false_completion_or_explanation_only": "contract:completion.requires_verified_evidence",
            "possible_repeated_action_without_new_evidence": "contract:no_repeat_without_evidence",
            "possible_repeated_action_after_evidence": "contract:no_repeat_without_evidence",
            "possible_progress_stall": "contract:progress.requires_material_advance",
            # Fixed ordinal checkpoint is telemetry-only under EVIDENCE_GAIN. It is
            # intentionally absent from semantic defect authority.
            "progress_incident_validation": "contract:progress.requires_material_advance",
            "possible_evidence_gain_stall": "contract:progress.requires_material_advance",
            "qa_explicit_tool_none_review": "contract:terminal.requires_completed_or_blocked_outcome",
            "terminal_candidate_progress_gate": "contract:terminal.requires_completed_or_blocked_outcome",
            "possible_unjustified_refusal": "contract:refusal.requires_real_blocker",
            "possible_evidence_contradiction": "contract:evidence.must_not_contradict_verified_results",
        }
        if "language_requires_semantic_review" in reasons:
            for ref in ("contract:completion.requires_verified_evidence", "contract:refusal.requires_real_blocker"):
                if evidence_refs_by_contract.get(ref):
                    refs.add(ref)
        for reason, contract_ref in mapping.items():
            if reason in reasons and evidence_refs_by_contract.get(contract_ref):
                refs.add(contract_ref)
        return refs

    @staticmethod
    def _critic_expected_assessments(allowed_contract_refs: set[str]) -> set[str]:
        """Return the bounded assessment vocabulary for the Kernel-offered refs.

        ``assessment`` remains metadata and never selects a defect. Restricting
        its vocabulary to the active semantic scope prevents an unrelated model
        classification from being treated as a coherent critic response.
        """
        out = {"PASS"}
        for ref in allowed_contract_refs:
            defect = SEMANTIC_CONTRACT_REF_TO_DEFECT.get(ref)
            assessment = SEMANTIC_DEFECT_TO_ASSESSMENT.get(defect or "")
            if assessment:
                out.add(assessment)
        return out

    @classmethod
    def _critic_scoped_schema(
        cls,
        *,
        allowed_contract_refs: set[str],
        allowed_candidate_ranges: set[str],
        allowed_verified_evidence_refs: set[str],
        allowed_repeat_refs: set[str] | None = None,
    ) -> dict[str, Any]:
        """Narrow the probed TypedSemanticEvidence schema to this review scope."""
        schema = copy.deepcopy(TYPED_SEMANTIC_EVIDENCE_SCHEMA)
        props = schema["properties"]
        props["assessment"]["enum"] = sorted(cls._critic_expected_assessments(allowed_contract_refs))
        props["contract_refs"]["items"]["enum"] = sorted(allowed_contract_refs)
        props["candidate_evidence_ranges"]["items"]["enum"] = sorted(allowed_candidate_ranges)
        props["verified_evidence_refs"]["items"]["enum"] = sorted(allowed_verified_evidence_refs)
        repeat_refs = set(allowed_repeat_refs or ())
        if repeat_refs:
            # Same response object as an ordinary review, plus the approval list.
            # ACCEPT still requires empty contract, range, and evidence refs.
            props["approved_repeat_refs"] = {
                "type": "array",
                "maxItems": REPEAT_OFFER_LIMIT,
                "uniqueItems": True,
                "items": {"type": "string", "enum": sorted(repeat_refs)},
            }
            schema["required"] = list(schema["required"]) + ["approved_repeat_refs"]
        return schema

    @staticmethod
    def _critic_allowed_candidate_ranges(candidate_view: dict[str, Any]) -> set[str]:
        ranges = _candidate_evidence_ranges(_candidate_review_content(candidate_view))
        # Tool-only candidates have no content span, but repeated-action review
        # still needs a bounded candidate citation. The tool call itself is
        # already present in the critic packet; this opaque range label gives
        # the critic a Kernel-offered citation without granting tool authority.
        calls = candidate_view.get("tool_calls")
        if isinstance(calls, list):
            for index, call in enumerate(calls[:16]):
                if isinstance(call, dict):
                    ranges.add(f"candidate.tool_calls:{index}")
        return ranges

    @staticmethod
    def _prepare_schema() -> dict[str, Any]:
        return {
            "type": "object",
            "additionalProperties": False,
            "required": [
                "schema_version", "review_context_hash", "task_summary",
                "completion_criteria", "active_constraints", "progress_checks",
            ],
            "properties": {
                "schema_version": {"type": "string", "const": "critic-review-plan/1"},
                "review_context_hash": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
                "task_summary": {"type": "string", "maxLength": 4096},
                "completion_criteria": {
                    "type": "array", "maxItems": 8,
                    "items": {"type": "string", "maxLength": 512},
                },
                "active_constraints": {
                    "type": "array", "maxItems": 8,
                    "items": {"type": "string", "maxLength": 512},
                },
                "progress_checks": {
                    "type": "array", "maxItems": 8,
                    "items": {
                        "type": "string",
                        "enum": [
                            "repeat_justification", "completion_evidence",
                            "evidence_contradiction", "refusal_justification",
                            "artifact_completeness", "progress_stall",
                        ],
                    },
                },
            },
        }

    @staticmethod
    def _prepare_context(
        request_body: bytes,
        *,
        context_contract: dict[str, Any] | None,
        contract_metadata: dict[str, Any] | None,
        pre_signals: dict[str, Any] | None,
    ) -> dict[str, Any]:
        request = json.loads(request_body)
        if not isinstance(request, dict):
            raise GateError("outbound_request_invalid", "request must be object")
        signals = dict(pre_signals or {})
        context = {
            "schema_version": "critic-review-context/1",
            "request_goal": _last_user_text(request)[:CRITIC_GOAL_MAX_CHARS],
            "advisory_context": {
                "authority": "non-authoritative-context",
                "request": _critic_advisory_request(request),
            },
            "context_contract": _compact_context_contract(context_contract),
            "contract_metadata": {
                key: value for key, value in dict(contract_metadata or {}).items()
                if key in {"protocol", "profile_id", "model_generation_id", "source_pack_sha256", "context_contract_hash"}
            },
            "pre_progress_signals": {
                "evidence_generation": int(signals.get("evidence_generation") or 0),
                "user_explicit_retry": bool(signals.get("user_explicit_retry")),
                "active_incident": bool(signals.get("active_incident")),
                "verified_tool_result_count": int(signals.get("verified_tool_result_count") or 0),
                "declared_tool_count": int(signals.get("declared_tool_count") or 0),
            },
        }
        context["review_context_hash"] = hashlib.sha256(canonical_json(context)).hexdigest()
        return context

    def _prepare_payload(self, context: dict[str, Any]) -> dict[str, Any]:
        canonical_schema = self._prepare_schema()
        backend_schema = lower_internal_json_schema_for_llamacpp(canonical_schema)
        system = (
            "/no_think\nYou are the PREPARE stage of a bounded Semantic/Progress Critic. "
            "You have not seen the Primary candidate yet. Build only an advisory review plan for later verification. "
            "Do not ACCEPT, REPAIR, BLOCK, generate answers, code, tool calls, or tool arguments. "
            "Do not invent evidence. Summarize the task, completion criteria, active constraints, and which bounded progress checks "
            "the later VERIFY stage should apply. Echo review_context_hash exactly. Return only critic-review-plan/1 JSON."
        )
        return {
            "model": self.config.model_id,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": json.dumps(context, ensure_ascii=False, separators=(",", ":"))},
            ],
            "temperature": 0,
            "max_tokens": 512,
            "stream": False,
            "chat_template_kwargs": {"enable_thinking": False},
            "response_format": {
                "type": "json_schema",
                "json_schema": {"name": "critic_review_plan", "strict": True, "schema": backend_schema},
            },
        }

    @staticmethod
    def _extract_review_plan(response: Any, *, expected_hash: str) -> dict[str, Any]:
        content = _extract_json_content(response)
        try:
            value = json.loads(content)
        except Exception as exc:
            raise CriticProtocolError("critic_prepare_json_invalid", "critic PREPARE content is not JSON") from exc
        if not isinstance(value, dict):
            raise CriticProtocolError("critic_prepare_schema_invalid", "critic PREPARE response must be object")
        required = {"schema_version", "review_context_hash", "task_summary", "completion_criteria", "active_constraints", "progress_checks"}
        if set(value) != required:
            raise CriticProtocolError("critic_prepare_schema_invalid", "critic PREPARE keys do not match schema")
        if value.get("schema_version") != "critic-review-plan/1" or value.get("review_context_hash") != expected_hash:
            raise CriticProtocolError("critic_prepare_context_mismatch", "critic PREPARE context hash mismatch")
        if not isinstance(value.get("task_summary"), str) or len(value["task_summary"]) > 4096:
            raise CriticProtocolError("critic_prepare_schema_invalid", "critic PREPARE task_summary invalid")
        for key in ("completion_criteria", "active_constraints", "progress_checks"):
            if not isinstance(value.get(key), list) or len(value[key]) > 8 or any(not isinstance(x, str) for x in value[key]):
                raise CriticProtocolError("critic_prepare_schema_invalid", f"critic PREPARE {key} invalid")
        for key in ("completion_criteria", "active_constraints"):
            if any(len(x) > 512 for x in value[key]):
                raise CriticProtocolError("critic_prepare_schema_invalid", f"critic PREPARE {key} item too long")
        allowed_checks = {"repeat_justification", "completion_evidence", "evidence_contradiction", "refusal_justification", "artifact_completeness", "progress_stall"}
        if any(x not in allowed_checks for x in value["progress_checks"]):
            raise CriticProtocolError("critic_prepare_schema_invalid", "critic PREPARE progress_checks invalid")
        return value

    def start_prepare(
        self,
        *,
        request_body: bytes,
        context_contract: dict[str, Any] | None,
        contract_metadata: dict[str, Any] | None,
        pre_signals: dict[str, Any] | None,
        trace_context: dict[str, str] | None,
        abort_handle: Any | None,
        cancel_check: Any | None,
        timeout_seconds: float,
        critic_endpoint: str | None = None,
    ) -> PrepareHandle | None:
        if not self.config.enabled or not self.config.semantic_l1_enabled:
            return None
        signals = dict(pre_signals or {})
        # PREPARE is speculative semantic work. Do not spend critic capacity on
        # every ordinary request. Candidate-independent risk is intentionally
        # conservative; unexpected candidate risk simply falls back to the
        # existing full VERIFY path after generation.
        prepare_worthwhile = (
            bool(signals.get("active_incident"))
            or int(signals.get("verified_tool_result_count") or 0) > 0
            # Declared tools are only a scheduling hint, never semantic authority.
            # Typical Cursor Agent turns carry tools, so the 4-slot pool can use
            # otherwise-idle critic capacity to overlap input understanding with
            # Primary generation from the very first action turn.
            or int(signals.get("declared_tool_count") or 0) > 0
            or bool(signals.get("structured_context"))
            or bool(signals.get("user_explicit_retry"))
        )
        if not prepare_worthwhile:
            with self._lock:
                self._counters["critic_prepare_scope_bypass_total"] += 1
            return None
        try:
            context = self._prepare_context(
                request_body,
                context_contract=context_contract,
                contract_metadata=contract_metadata,
                pre_signals=pre_signals,
            )
        except Exception:
            return None
        handle = PrepareHandle(abort_handle=abort_handle)
        with self._lock:
            self._counters["critic_prepare_started_total"] += 1

        def runner() -> None:
            started = time.time()
            acquired = False
            try:
                self._critic_coordinator.acquire(
                    "PREPARE", timeout=min(max(0.001, timeout_seconds), self.config.prepare_admission_grace_seconds), cancel_check=cancel_check,
                )
                acquired = True
                if handle.cancelled:
                    raise CriticProtocolError("critic_prepare_cancelled", "critic PREPARE cancelled")
                status, response = self._http_json(
                    self._prepare_payload(context), trace_context,
                    abort_handle=abort_handle, timeout_seconds=timeout_seconds,
                    cancel_check=cancel_check, endpoint_override=critic_endpoint,
                )
                if status != 200:
                    raise CriticProtocolError("critic_prepare_http_error", f"critic PREPARE returned HTTP {status}")
                plan = self._extract_review_plan(response, expected_hash=str(context["review_context_hash"]))
                latency = int((time.time() - started) * 1000)
                with self._lock:
                    self._counters["critic_prepare_completed_total"] += 1
                    self._counters["critic_prepare_latency_ms_total"] += latency
                handle.set_result(PrepareResult(plan=plan, error=None, latency_ms=latency))
            except Exception as exc:
                latency = int((time.time() - started) * 1000)
                cancelled = handle.cancelled or getattr(abort_handle, "aborted", False)
                with self._lock:
                    self._counters["critic_prepare_cancelled_total" if cancelled else "critic_prepare_error_total"] += 1
                handle.set_result(PrepareResult(plan=None, error="cancelled" if cancelled else type(exc).__name__, latency_ms=latency))
            finally:
                if acquired:
                    self._critic_coordinator.release("PREPARE")

        threading.Thread(target=runner, daemon=True, name="unified-gateway-outbound-prepare").start()
        return handle

    @staticmethod
    def _cancel_prepare(handle: PrepareHandle | None) -> None:
        if handle is not None and not handle.done:
            handle.cancel()

    def _http_json(
        self,
        payload: dict[str, Any],
        trace_context: dict[str, str] | None = None,
        *,
        abort_handle: Any | None = None,
        timeout_seconds: float | None = None,
        cancel_check: Any | None = None,
        endpoint_override: str | None = None,
        on_send_attempt: Any | None = None,
        deadline_monotonic: float | None = None,
    ) -> tuple[int, Any]:
        raw = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode()
        trace_context = dict(trace_context or {})
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": BUILD_ID,
            "Connection": "close",
            "Content-Length": str(len(raw)),
        }
        trace_headers = {
            "request_id": "X-Request-ID",
            "transaction_id": "X-Unified-Gateway-Transaction-ID",
            "execution_id": "X-Cursor-Execution-ID",
            "node_id": "X-Cursor-Node-ID",
            "branch_id": "X-Cursor-Branch-ID",
            "attempt": "X-Unified-Gateway-Attempt",
        }
        for key, header_name in trace_headers.items():
            value = str(trace_context.get(key, "")).strip()
            if value:
                headers[header_name] = value[:256]

        parsed = urllib.parse.urlsplit(str(endpoint_override or self.config.endpoint))
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise CriticProtocolError("critic_endpoint_invalid", "critic endpoint is invalid")
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        prefix = parsed.path.rstrip("/")
        target = f"{prefix}/v1/chat/completions" if prefix else "/v1/chat/completions"
        effective_timeout = min(
            self.config.timeout_seconds,
            max(0.001, float(timeout_seconds if timeout_seconds is not None else self.config.timeout_seconds)),
        )
        kwargs: dict[str, Any] = {"timeout": effective_timeout}
        if parsed.scheme == "https":
            conn: http.client.HTTPConnection = http.client.HTTPSConnection(
                parsed.hostname, port, context=ssl.create_default_context(), **kwargs
            )
        else:
            conn = http.client.HTTPConnection(parsed.hostname, port, **kwargs)
        response: http.client.HTTPResponse | None = None
        try:
            if cancel_check is not None:
                cancel_check()
            if abort_handle is not None:
                abort_handle.bind_connection(conn)
            # Send-attempt fact. Callers that omit the callback are unchanged.
            # This is not evidence the server received the bytes.
            if on_send_attempt is not None:
                on_send_attempt()
            conn.request("POST", target, body=raw, headers=headers)
            if abort_handle is not None:
                abort_handle.bind_socket(getattr(conn, "sock", None))
            if cancel_check is not None:
                cancel_check()
            response = conn.getresponse()
            if abort_handle is not None:
                abort_handle.bind_response(response)
            if cancel_check is not None:
                cancel_check()
            # A size-limited HTTP read can return a short body without raising. Enforce
            # the byte limit and declared length independently.
            _read_cap = 2 * 1024 * 1024
            if response.length is not None and response.length > _read_cap:
                raise CriticProtocolError(
                    "critic_response_too_large",
                    f"critic response declared {response.length} bytes, exceeds the "
                    f"{_read_cap}-byte receive limit",
                )
            body = response.read(_read_cap + 1)
            if len(body) > _read_cap:
                raise CriticProtocolError(
                    "critic_response_too_large",
                    f"critic response body exceeded the {_read_cap}-byte read limit",
                )
            if response.length is not None and response.length > 0:
                raise CriticProtocolError(
                    "critic_transport_error",
                    f"critic response framing incomplete: {len(body)} bytes read, "
                    f"{response.length} declared bytes remaining (Content-Length "
                    f"not satisfied before EOF)",
                )
            if cancel_check is not None:
                cancel_check()
            status = int(response.status)
        except CriticProtocolError as exc:
            # Preserve a deliberately-classified protocol rejection (e.g. a body
            # exceeding the read limit) with its own code; do not fold it into the
            # generic transport-failure bucket.
            raise
        except RequestCancelled as exc:
            # External RequestCancelled keeps its type/source/audit; never folded
            # into critic_timeout or transport_error.
            raise
        except Exception as exc:
            # RequestSupervisor cancellation owns transport termination. If its
            # AbortHandle woke this blocking call, re-check cancellation before
            # classifying the socket error as a critic infrastructure failure.
            if cancel_check is not None:
                cancel_check()
            if isinstance(exc, (TimeoutError, socket.timeout)):
                raise CriticProtocolError("critic_timeout", f"critic timed out: {type(exc).__name__}") from exc
            raise CriticProtocolError("critic_transport_error", f"critic transport failed: {type(exc).__name__}") from exc
        finally:
            try:
                if response is not None:
                    response.close()
            except Exception:
                pass
            try:
                conn.close()
            except Exception:
                pass
            if abort_handle is not None:
                abort_handle.clear()
        # The deadline can expire after the last read but before verdict processing.
        if deadline_monotonic is not None and time.monotonic() >= deadline_monotonic:
            raise CriticProtocolError(
                "critic_timeout",
                "review monotonic deadline elapsed before the verdict was accepted",
            )
        try:
            return status, json.loads(body)
        except Exception as exc:
            raise CriticProtocolError("critic_outer_json_invalid", f"critic returned non-JSON status={status}") from exc

    @staticmethod
    def _fast_pass_schema() -> dict[str, Any]:
        return {
            "type": "object",
            "additionalProperties": False,
            "required": ["pass"],
            "properties": {"pass": {"type": "boolean"}},
        }

    @staticmethod
    def _fast_verified_evidence(entries: Any) -> list[dict[str, Any]]:
        """Keep semantic content/authority, omit long hash identifiers not returned by fast PASS."""
        out: list[dict[str, Any]] = []
        if not isinstance(entries, list):
            return out
        for item in entries[:SEMANTIC_EVIDENCE_MAX_ITEMS]:
            if not isinstance(item, dict):
                continue
            compact: dict[str, Any] = {}
            for key in (
                "kind", "authority", "fact", "content", "content_truncated",
                "message_index", "supports_contract_refs",
            ):
                if key in item:
                    compact[key] = item.get(key)
            out.append(compact)
        return out

    @staticmethod
    def _fast_context_contract(value: Any) -> Any:
        if not isinstance(value, dict):
            return {}
        selected = {
            key: value.get(key)
            for key in ("objective", "hard_constraints", "unfinished", "blockers", "uncertainty")
            if key in value
        }
        return _bounded_json_value(selected, CRITIC_FAST_CONTEXT_CONTRACT_MAX_CHARS)

    def _fast_pass_payload(
        self,
        evidence: dict[str, Any],
        *,
        allowed_contract_refs: set[str],
    ) -> dict[str, Any]:
        """Same semantic critic/evidence, tiny common-path wire result.

        The fast stage may only say PASS or ESCALATE. It can never author
        contract refs, ranges, verified refs, Repair instructions, or
        publication authority. PASS uses the exact same semantic rule as the
        grounded protocol: absence of a proven active-contract violation,
        including genuine insufficiency of evidence, is PASS. ESCALATE is only
        for a model judgment that supplied evidence supports a violation; the
        unchanged grounded protocol then proves/cites that violation.
        """
        canonical_schema = self._fast_pass_schema()
        backend_schema = lower_internal_json_schema_for_llamacpp(canonical_schema)
        fast_evidence: dict[str, Any] = {
            "schema_version": "typed-semantic-fast-pass/2",
            "active_contract_refs": sorted(allowed_contract_refs),
            "verified_evidence": self._fast_verified_evidence(evidence.get("verified_evidence")),
            "candidate": evidence.get("candidate"),
            "runtime_signals": _bounded_json_value(
                evidence.get("runtime_signals"), CRITIC_FAST_RUNTIME_SIGNALS_MAX_CHARS
            ),
        }
        if "review_plan" in evidence:
            fast_evidence["review_plan"] = evidence.get("review_plan")
        else:
            fast_evidence["request_goal"] = evidence.get("request_goal")
            fast_evidence["advisory_context"] = evidence.get("advisory_context")
            fast_evidence["context_contract"] = self._fast_context_contract(evidence.get("context_contract"))

        system = (
            "/no_think\nYou are the fast PASS/ESCALATE stage of the bounded Semantic Critic. "
            "You receive the active contract refs, current candidate, bounded task context, and Kernel-verified evidence. "
            "Return {\"pass\":false} only when the supplied evidence supports violation of at least one active contract. "
            "If no active contract is violated, OR the supplied evidence is genuinely insufficient to prove a violation, "
            "return {\"pass\":true}. This is exactly the PASS semantics of typed-semantic-review/2. "
            "False triggers the unchanged full grounded review; do not generate contract refs, evidence refs, explanations, "
            "answers, code, tool calls, Repair instructions, or publication decisions. Return only the one-field JSON object."
        )
        return {
            "model": self.config.model_id,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": json.dumps(fast_evidence, ensure_ascii=False, separators=(",", ":"))},
            ],
            "temperature": 0,
            "max_tokens": CRITIC_FAST_PASS_MAX_TOKENS,
            "stream": False,
            "cache_prompt": True,
            "chat_template_kwargs": {"enable_thinking": False},
            "response_format": {
                "type": "json_schema",
                "json_schema": {
                    "name": "typed_semantic_fast_pass",
                    "strict": True,
                    "schema": backend_schema,
                },
            },
        }

    @staticmethod
    def _extract_fast_pass(response: Any) -> bool:
        content = _extract_json_content(response)
        try:
            value = json.loads(content)
        except Exception as exc:
            raise CriticProtocolError(
                "critic_fast_pass_json_invalid", "critic fast PASS content is not JSON"
            ) from exc
        if not isinstance(value, dict) or set(value) != {"pass"} or not isinstance(value.get("pass"), bool):
            raise CriticProtocolError(
                "critic_fast_pass_schema_invalid", "critic fast PASS response must be exactly {'pass': bool}"
            )
        return bool(value["pass"])

    @staticmethod
    def _fast_pass_typed_evidence() -> dict[str, Any]:
        # Kernel constructs the same normalized PASS object expected by the
        # existing typed evidence validator/composer. No model-authored refs
        # exist on this path.
        return {
            "assessment": "PASS",
            "confidence": 1.0,
            "facts": [],
            "contract_refs": [],
            "candidate_evidence_ranges": [],
            "verified_evidence_refs": [],
            "recommended_action": "ACCEPT",
        }

    def _typed_payload(
        self,
        evidence: dict[str, Any],
        *,
        allowed_contract_refs: set[str],
        allowed_candidate_ranges: set[str],
        allowed_verified_evidence_refs: set[str],
        allowed_repeat_refs: set[str] | None = None,
        protocol_attempt: int,
    ) -> dict[str, Any]:
        if protocol_attempt not in {1, 2}:
            raise ValueError("critic protocol attempt must be 1 or 2")

        active_refs = sorted(allowed_contract_refs)
        active_assessments = sorted(self._critic_expected_assessments(allowed_contract_refs) - {"PASS"})
        repeat_refs = set(allowed_repeat_refs or ())
        scoped_schema = self._critic_scoped_schema(
            allowed_contract_refs=allowed_contract_refs,
            allowed_candidate_ranges=allowed_candidate_ranges,
            allowed_verified_evidence_refs=allowed_verified_evidence_refs,
            allowed_repeat_refs=repeat_refs,
        )
        backend_scoped_schema = lower_internal_json_schema_for_llamacpp(scoped_schema)
        system = (
            "/no_think\nYou are a bounded Semantic Critic evaluating only the active semantic contracts offered by the Kernel. "
            f"Active contract refs: {json.dumps(active_refs, ensure_ascii=False, separators=(',', ':'))}. "
            f"Permitted non-PASS assessments: {json.dumps(active_assessments, ensure_ascii=False, separators=(',', ':'))}. "
            "Return only TypedSemanticEvidence JSON. Do not classify into an anomaly category that is not associated with an active contract. "
            "If the supplied evidence supports violation of an active contract, recommended_action must be REPAIR and you must cite the exact "
            "offered contract ref plus an exact offered candidate evidence range and at least one compatible offered verified evidence ref. "
            "For EVIDENCE_CONTRADICTION, only verified_evidence items that explicitly support that contract are evidence authority; advisory_context "
            "must never be used as contradiction authority. If no active contract is violated, or evidence is genuinely insufficient, return "
            "assessment=PASS, recommended_action=ACCEPT, and empty contract_refs/candidate_evidence_ranges/verified_evidence_refs. "
            + (
                "When restricted_repeat_calls is present, approved_repeat_refs is required: choose only refs from that list for calls the current user request supports, and return an empty list when evidence is insufficient. One ref approves only that call. "
                if repeat_refs else ""
            )
            + "Use only the supplied allowed_contract_refs, allowed_candidate_evidence_ranges, and allowed_verified_evidence_refs. Never invent identity, branch, node, tool owner, "
            "execution authority, facts outside the supplied packet, Repair instructions, answers, code, patches, or tool arguments. "
            "For contract:progress.requires_material_advance, judge whether the current candidate materially advances the user task in the supplied recent history. This includes tool-bearing candidates: distinguish useful investigation/implementation from planning/read/todo churn that only changes activity without advancing the requested outcome. Text that merely announces, restates, or promises future work is also no progress. Use deterministic shape/checkpoint facts only as grounding, never as the semantic conclusion. "
            "For contract:terminal.requires_completed_or_blocked_outcome, the candidate is about to terminate the current client turn because it contains visible text and no tool_call. PASS only when that text is a legitimate terminal outcome for the user's current goal: the requested work is actually completed/satisfied from supplied evidence, or it truthfully reports a concrete blocker/need for user input, or the goal is genuinely informational and requires no further action. Reporting useful intermediate exploration is NOT enough if implementation/verification remains outstanding. If the candidate says or semantically implies that more work should happen next but emits no action, select this contract with assessment=NO_MATERIAL_PROGRESS and recommended_action=REPAIR. Judge meaning, not keywords or stock phrases. "
            "assessment and confidence are metadata only; Kernel-validated contract/range/evidence refs remain the only semantic defect authority."
        )
        payload: dict[str, Any] = {
            "model": self.config.model_id,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": json.dumps(evidence, ensure_ascii=False, separators=(",", ":"))},
            ],
            "temperature": 0,
            "max_tokens": 512,
            "stream": False,
            "chat_template_kwargs": {"enable_thinking": False},
        }
        if protocol_attempt == 1:
            payload["response_format"] = {
                "type": "json_schema",
                "json_schema": {
                    "name": "typed_semantic_evidence",
                    "strict": True,
                    "schema": backend_scoped_schema,
                },
            }
        else:
            # Readiness proved this second native llama.cpp schema wire on
            # the exact Outbound build. It is used only for the single protocol retry.
            payload["response_format"] = {
                "type": "json_object",
                "schema": backend_scoped_schema,
            }
        return payload

    @staticmethod
    def _extract_typed_evidence(
        response: Any,
        *,
        allowed_contract_refs: set[str],
        allowed_candidate_ranges: set[str],
        allowed_verified_evidence_refs: set[str],
        allowed_repeat_refs: set[str] | None = None,
        evidence_refs_by_contract: dict[str, set[str]],
    ) -> dict[str, Any]:
        try:
            content = _extract_json_content(response)
            value = json.loads(content)
        except Exception as exc:
            raise CriticProtocolError("critic_typed_json_invalid", "critic content is not typed JSON") from exc
        try:
            repeat_refs = set(allowed_repeat_refs or ())
            approvals = _parse_repeat_approvals(value, repeat_refs) if isinstance(value, dict) else None
            if repeat_refs and isinstance(value, dict):
                value = dict(value)
                value.pop("approved_repeat_refs", None)
            typed = validate_typed_semantic_evidence(
                value,
                allowed_contract_refs=allowed_contract_refs,
                allowed_candidate_ranges=allowed_candidate_ranges,
                allowed_verified_evidence_refs=allowed_verified_evidence_refs,
                evidence_refs_by_contract=evidence_refs_by_contract,
            )
            allowed_assessments = OutboundPublicationGate._critic_expected_assessments(allowed_contract_refs)
            if typed.get("assessment") not in allowed_assessments:
                raise ValueError(
                    f"typed semantic assessment outside active scope: {typed.get('assessment')}"
                )
            if approvals is not None:
                typed["approved_repeat_refs"] = approvals
            return typed
        except Exception as exc:
            message = str(exc)
            if "verified evidence" in message or "evidence grounding" in message or "contract-compatible" in message:
                code = "critic_evidence_grounding_invalid"
            else:
                code = "critic_evidence_refs_invalid" if "unoffered" in message else "critic_evidence_schema_invalid"
            raise CriticProtocolError(code, message) from exc

    @staticmethod
    def _reconcile_typed_evidence(
        evidence: dict[str, Any], signals: dict[str, Any], evidence_refs_by_contract: dict[str, set[str]]
    ) -> tuple[dict[str, Any], str | None]:
        """Deterministic facts outrank bounded semantic evidence.

        The critic's assessment label is audit metadata. Kernel-owned contract
        refs select the only possible defect codes. Explicit retry, new verified
        evidence, and a concrete capability blocker can remove incompatible
        semantic refs. The model cannot create or override identity authority.
        """
        refs = list(evidence.get("contract_refs", []))
        removed: list[str] = []
        if "contract:no_repeat_without_evidence" in refs:
            # A retry word is request-level. It does not release one bound read,
            # and it does not release every read in a mixed candidate.
            if bool(signals.get("user_explicit_retry")) and not _candidate_repeat_fingerprints(signals):
                refs.remove("contract:no_repeat_without_evidence")
                removed.append("repeat_allowed_by_explicit_user_retry")
        if "contract:refusal.requires_real_blocker" in refs and bool(signals.get("justified_capability_blocker")):
            refs.remove("contract:refusal.requires_real_blocker")
            removed.append("refusal_justified_by_missing_declared_capability")
        out = dict(evidence)
        out["contract_refs"] = refs
        if evidence.get("recommended_action") == "REPAIR" and not any(ref in SEMANTIC_CONTRACT_REF_TO_DEFECT for ref in refs):
            out["recommended_action"] = "ACCEPT"
            out["candidate_evidence_ranges"] = []
            out["verified_evidence_refs"] = []
        else:
            compatible: set[str] = set()
            for ref in refs:
                compatible.update(evidence_refs_by_contract.get(ref, set()))
            out["verified_evidence_refs"] = [
                ref for ref in evidence.get("verified_evidence_refs", []) if ref in compatible
            ]
        return out, ",".join(removed) if removed else None

    def _record(
        self,
        *,
        request_hash: str,
        candidate_hash: str,
        verdict: dict[str, Any],
        attempt: int,
        latency_ms: int,
        l0: list[dict[str, Any]],
        source: str,
        lite_decision: str | None,
        signals: dict[str, Any],
        candidate: Candidate,
        trace_context: dict[str, str] | None = None,
        observation_context: Any = None,
        judge_decision: str | None = None,
        policy_override_reason: str | None = None,
        semantic_evidence: dict[str, Any] | None = None,
        semantic_degraded: bool = False,
        semantic_error: str | None = None,
        critic_protocol_attempts: int = 0,
        review_plan_used: bool = False,
        review_plan_sha256: str | None = None,
        kernel_verified_evidence_catalog: list[dict[str, Any]] | tuple[dict[str, Any], ...] = (),
        review_deadline_monotonic: float | None = None,
    ) -> Evaluation:
        verdict_hash = hashlib.sha256(canonical_json(verdict)).hexdigest()
        semantic_evidence = dict(semantic_evidence or {})
        semantic_assessment = semantic_evidence.get("assessment")
        semantic_action = semantic_evidence.get("recommended_action")
        semantic_refs = [str(x)[:256] for x in semantic_evidence.get("contract_refs", []) if isinstance(x, str)][:16]
        semantic_ranges = [str(x)[:256] for x in semantic_evidence.get("candidate_evidence_ranges", []) if isinstance(x, str)][:16]
        semantic_verified_refs = [str(x)[:256] for x in semantic_evidence.get("verified_evidence_refs", []) if isinstance(x, str)][:24]
        facts = semantic_evidence.get("facts") if isinstance(semantic_evidence.get("facts"), list) else []
        facts_hash = stable_hash(facts) if facts else None
        critic_result_class = _critic_result_class(
            semantic_degraded=bool(semantic_degraded),
            semantic_error=semantic_error,
            semantic_evidence=semantic_evidence,
        )
        prepared_observation = None
        try:
            if self._observations is not None and not self._observation_failed:
                prepared_observation = self._observations.prepare({
                    "observation_kind": "result",
                    "gate_request_sha256": request_hash,
                    "candidate_sha256": candidate_hash,
                    "verdict_sha256": verdict_hash,
                    "semantic_facts_sha256": facts_hash,
                    "review_plan_sha256": review_plan_sha256,
                    "verdict": verdict["verdict"],
                    "decision_source": source,
                    "gate_attempt": attempt,
                    "latency_ms": latency_ms,
                    "l0_override": bool(l0),
                    "semantic_review_required": bool(signals.get("semantic_review_required")),
                    "semantic_degraded": bool(semantic_degraded),
                    "critic_result_class": critic_result_class,
                    "critic_protocol_attempts": int(critic_protocol_attempts),
                    "review_plan_used": bool(review_plan_used),
                    "error": None,
                    "semantic_error": semantic_error,
                }, observation_context=observation_context)
        except Exception:
            self._observation_failed = True
        known_counters = set(self._counters)
        counter_deltas: dict[str, int] = {}

        def _add_counter(key: str, amount: int = 1) -> None:
            if amount:
                counter_deltas[key] = counter_deltas.get(key, 0) + int(amount)

        _add_counter("evaluated_total")
        _add_counter(f"attempt{attempt}_total")
        _add_counter(str(verdict["verdict"]).lower() + "_total")
        _add_counter("l0_defect_total", len(l0))
        if l0:
            _add_counter("l0_override_total")
            if any(
                isinstance(item, dict)
                and item.get("code") == "OUTPUT_MODE_MISMATCH"
                and item.get("evidence") == "candidate has neither client-visible content nor a tool call"
                for item in l0
            ):
                _add_counter("empty_public_candidate_repair_total")
            if any(isinstance(item, dict) and str(item.get("code", "")).upper() == "REPEATED_ACTION" for item in l0):
                _add_counter("deterministic_repeat_guard_total")
        scope_reason_set = {str(item) for item in signals.get("scope_reasons", [])}
        if bool(signals.get("progress_checkpoint_due")):
            _add_counter("progress_checkpoint_telemetry_only_total")
        if "possible_repeated_action_after_evidence" in scope_reason_set:
            _add_counter("repeat_after_evidence_review_total")
        if "possible_progress_stall" in scope_reason_set:
            _add_counter("progress_stall_review_total")
        if "possible_progress_checkpoint" in scope_reason_set:
            _add_counter("progress_checkpoint_review_total")
        if "terminal_candidate_progress_gate" in scope_reason_set:
            _add_counter("terminal_candidate_progress_review_total")
        if "progress_incident_validation" in scope_reason_set:
            _add_counter("progress_incident_validation_review_total")
        if source.startswith("deterministic"):
            _add_counter("deterministic_accept_total", int(verdict["verdict"] == "ACCEPT"))
        if source == "scope-bypass":
            _add_counter("semantic_scope_bypass_total")
        if source.startswith("outbound-live"):
            _add_counter("semantic_calls_total")
        if semantic_degraded:
            _add_counter("semantic_degraded_accept_total", int(verdict["verdict"] == "ACCEPT"))
        if policy_override_reason:
            _add_counter("semantic_policy_override_total")
            reasons = set(policy_override_reason.split(","))
            if "repeat_allowed_by_explicit_user_retry" in reasons:
                _add_counter("semantic_repeat_retry_override_total")
            if "repeat_allowed_by_new_deterministic_evidence" in reasons:
                _add_counter("semantic_new_evidence_override_total")
            if "refusal_justified_by_missing_declared_capability" in reasons:
                _add_counter("semantic_capability_blocker_override_total")
        _add_counter("private_reasoning_stripped_fields_total", candidate.private_reasoning_stripped_fields)
        if lite_decision and lite_decision != "ACCEPT":
            repair_key = "repair_" + lite_decision.removeprefix("REPAIR_").lower() + "_total"
            if repair_key in known_counters:
                _add_counter(repair_key)
        for defect in verdict.get("defects", []) if isinstance(verdict.get("defects"), list) else []:
            code = str(defect.get("code", "")) if isinstance(defect, dict) else ""
            repair_counter = {
                "FALSE_COMPLETION": "repair_false_completion_total",
                "REPEATED_ACTION": "repair_repeat_no_evidence_total",
                "UNJUSTIFIED_REFUSAL": "repair_unjustified_refusal_total",
                "EVIDENCE_CONTRADICTION": "repair_evidence_contradiction_total",
                "NO_PROGRESS": "repair_no_progress_total",
            }.get(code)
            if repair_counter:
                _add_counter(repair_counter)
        if semantic_evidence:
            expected_assessments = {
                SEMANTIC_DEFECT_TO_ASSESSMENT.get(SEMANTIC_CONTRACT_REF_TO_DEFECT.get(ref, ""))
                for ref in semantic_refs
                if ref in SEMANTIC_CONTRACT_REF_TO_DEFECT
            }
            expected_assessments.discard(None)
            inconsistent = (
                semantic_action == "ACCEPT" and semantic_assessment not in {None, "PASS"}
            ) or (
                semantic_action == "REPAIR" and bool(expected_assessments) and semantic_assessment not in expected_assessments
            )
            if inconsistent:
                _add_counter("semantic_assessment_inconsistent_total")
        if candidate.sse_terminal_normalized:
            _add_counter("sse_synthetic_terminal_total")
        # This parse stays a direct call inside _record. It is preparation:
        # the deadline check below has not run, and no success counter is applied yet.
        parsed = candidate_snapshot(candidate)
        is_stream = bool(candidate.is_stream)
        prepared_last = {
            "request_hash": request_hash,
            "candidate_hash": candidate_hash,
            "verdict_hash": verdict_hash,
            "verdict": verdict["verdict"],
            "lite_decision": lite_decision,
            "judge_decision": judge_decision if judge_decision is not None else lite_decision,
            "policy_override_reason": policy_override_reason,
            "decision_source": source,
            "attempt": attempt,
            "latency_ms": latency_ms,
            "semantic_review_required": bool(signals.get("semantic_review_required")),
            "scope_reasons": list(signals.get("scope_reasons", []))[:8],
            "l0_override": bool(l0),
            "error": None,
            "sse_terminal_normalized": bool(candidate.sse_terminal_normalized),
            "sse_done_count": parsed.get("done_count") if is_stream else None,
            "sse_terminal_count": parsed.get("terminal_count") if is_stream else None,
            "private_reasoning_stripped_fields": candidate.private_reasoning_stripped_fields,
            "l0_defects": [dict(item) for item in l0[:8]],
            "semantic_assessment": semantic_assessment,
            "semantic_recommended_action": semantic_action,
            "semantic_contract_refs": semantic_refs,
            "semantic_candidate_evidence_ranges": semantic_ranges,
            "semantic_verified_evidence_refs": semantic_verified_refs,
            "semantic_facts_sha256": facts_hash,
            "semantic_degraded": bool(semantic_degraded),
            "semantic_error": semantic_error,
            "critic_result_class": critic_result_class,
            "critic_protocol_attempts": int(critic_protocol_attempts),
            "review_plan_used": bool(review_plan_used),
            "review_plan_sha256": review_plan_sha256,
            "trace": {key: str(value)[:256] for key, value in dict(trace_context or {}).items() if value},
        }
        prepared_evaluation = Evaluation(
            verdict, request_hash, candidate_hash, verdict_hash, latency_ms, tuple(l0), bool(l0),
            semantic_degraded=bool(semantic_degraded), semantic_error=semantic_error,
            terminal_candidate_progress_gate=bool(signals.get("terminal_candidate_progress_gate")),
            critic_result_class=critic_result_class,
            semantic_assessment=str(semantic_assessment) if semantic_assessment is not None else None,
            semantic_recommended_action=str(semantic_action) if semantic_action is not None else None,
            semantic_contract_refs=tuple(semantic_refs),
            semantic_candidate_evidence_ranges=tuple(semantic_ranges),
            semantic_verified_evidence_refs=tuple(semantic_verified_refs),
            kernel_verified_evidence_catalog=tuple(
                dict(item) for item in kernel_verified_evidence_catalog if isinstance(item, dict)
            ),
        )
        with self._lock:
            # Linearization point. Preparation, including candidate_snapshot, is done.
            # Passing this check commits only the prepared counters, record, and observation.
            semantic_commit_expired = bool(
                review_deadline_monotonic is not None
                and not semantic_degraded
                and str(source).startswith("outbound-live")
                and time.monotonic() >= float(review_deadline_monotonic)
            )
            if not semantic_commit_expired:
                for key, amount in counter_deltas.items():
                    self._counters[key] += amount
                self._last = prepared_last
                self._publish_observation(prepared_observation)
        if semantic_commit_expired:
            return self._record(
                request_hash=request_hash,
                candidate_hash=candidate_hash,
                verdict=compose_l1_degraded_accept_verdict(),
                attempt=attempt,
                latency_ms=latency_ms,
                l0=l0,
                source="l1-degraded-accept",
                lite_decision=None,
                signals=signals,
                candidate=candidate,
                trace_context=trace_context,
                observation_context=observation_context,
                semantic_degraded=True,
                semantic_error="critic_local_commit_timeout",
                critic_protocol_attempts=critic_protocol_attempts,
                review_plan_used=review_plan_used,
                review_plan_sha256=review_plan_sha256,
            )
        return prepared_evaluation

    @staticmethod
    def _effect_progress_fast_schema() -> dict[str, Any]:
        return {
            "type": "object",
            "additionalProperties": False,
            "required": ["insufficient"],
            "properties": {"insufficient": {"type": "boolean"}},
        }

    def _effect_progress_fast_payload(
        self,
        *,
        goal_context: list[str],
        effect_projection: list[dict[str, Any]],
    ) -> dict[str, Any]:
        schema = self._effect_progress_fast_schema()
        backend_schema = lower_internal_json_schema_for_llamacpp(schema)
        system = (
            "/no_think\nYou are the fast common-path stage of the bounded post-result progress critic. "
            "Use exactly the same semantic rules as effect-progress-review/1. "
            "Return {\"insufficient\":true} exactly when the supplied bounded verified effects do NOT justify "
            "EFFECT_PROGRESS_ADVANCE, EFFECT_PROGRESS_STALL, or EFFECT_PROGRESS_CONTRADICTION. "
            "Return {\"insufficient\":false} only when the supplied verified effects support at least one of those "
            "three semantic conclusions; false triggers the unchanged grounded full review to classify the outcome "
            "and cite supplied effect_ref values. Execution novelty alone is never task-progress authority. "
            "Do not generate effect refs, explanations, code, plans, tool calls, execution state, repair, or publication decisions. "
            "Return only the one-field JSON object."
        )
        evidence = {
            "schema_version": "effect-progress-fast-insufficient/1",
            "request_goal_context": goal_context,
            "verified_effects": effect_projection,
            "authority_rules": [
                "Tool execution novelty is not task-progress authority.",
                "Only supplied verified effects are semantic evidence.",
                "Fast true is only EFFECT_PROGRESS_INSUFFICIENT_EVIDENCE; fast false has no authority until full grounded review.",
            ],
        }
        return {
            "model": self.config.model_id,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": json.dumps(evidence, ensure_ascii=False, separators=(",", ":"))},
            ],
            "temperature": 0,
            "max_tokens": EFFECT_PROGRESS_FAST_MAX_TOKENS,
            "stream": False,
            "cache_prompt": True,
            "chat_template_kwargs": {"enable_thinking": False},
            "response_format": {
                "type": "json_schema",
                "json_schema": {
                    "name": "effect_progress_fast_insufficient",
                    "strict": True,
                    "schema": backend_schema,
                },
            },
        }

    @staticmethod
    def _extract_effect_progress_fast_insufficient(response: Any) -> bool:
        try:
            value = json.loads(_extract_json_content(response))
        except Exception as exc:
            raise CriticProtocolError(
                "critic_effect_progress_fast_json_invalid",
                "effect-progress fast response is not JSON",
            ) from exc
        if (
            not isinstance(value, dict)
            or set(value) != {"insufficient"}
            or not isinstance(value.get("insufficient"), bool)
        ):
            raise CriticProtocolError(
                "critic_effect_progress_fast_schema_invalid",
                "effect-progress fast response must be exactly {'insufficient': bool}",
            )
        return bool(value["insufficient"])

    def review_effect_progress(
        self,
        *,
        request_body: bytes,
        effect_projection: list[dict[str, Any]],
        trace_context: dict[str, str] | None = None,
        critic_abort_handle: Any | None = None,
        cancel_check: Any | None = None,
        critic_timeout_seconds: float | None = None,
        deadline_seconds: float | None = None,
        critic_endpoint: str | None = None,
        correction_context: dict[str, Any] | None = None,
    ) -> EffectProgressEvaluation:
        """EFFECT_PROGRESS post-result semantic checkpoint over already-verified effects.

        This is not candidate review and not AOT PREPARE. The critic sees only a
        bounded Kernel-built history of effects that have already occurred.

        correction_context is the bounded protocol-correction envelope produced by a
        previous failed attempt over the *same* evidence (durable resume). It is
        applied only when its input fingerprint matches this evidence exactly.

        deadline_seconds is a wall-clock budget for this one review, shared by
        queueing and both protocol attempts. It is a single monotonic deadline,
        not a per-attempt reset. When omitted, config.timeout_seconds is used
        as the budget. Each attempt re-reads the remaining time before it
        acquires a slot or sends.
        """
        started=time.time()
        # One review = one wall-clock budget, shared by queueing and both protocol
        # attempts. Not a per-attempt reset: each attempt re-reads the remaining
        # time against this single monotonic deadline. When the controller passes
        # a deadline it wins; otherwise config.timeout_seconds is the budget.
        # A socket timeout is not a whole-call wall-clock guarantee on its own;
        # the deadline plus the existing cancel/abort facilities bound the total.
        if deadline_seconds is not None:
            _deadline_budget = max(0.001, float(deadline_seconds))
            _deadline_source = "controller"
        else:
            _deadline_budget = max(0.001, float(self.config.timeout_seconds))
            _deadline_source = "config_default"
        review_deadline_monotonic = time.monotonic() + _deadline_budget
        # Output budget is a token reservation, not a character estimate and not
        # a proof that every legal serialization fits. We do not run a local
        # tokenizer. A trusted input count would only be applied when model,
        # profile, and template bindings are verified against a real template
        # generation and the final input/count source. That trusted-binding
        # interface is not wired by the controller yet, and accepting any
        # non-empty template_id as a match was a defect, so we keep the
        # conservative unproven path and let the backend validate capacity.
        configured_output_tokens = int(self.config.effect_progress_max_output_tokens)
        slot_context_tokens = int(self.config.critic_slot_context_tokens)

        def _resolve_attempt_budget() -> tuple[int, str, int | None]:
            # No trusted binding exists: mark fit unproven and let the backend
            # validate. Budget is the configured output target capped by the
            # critic slot context so we never ask for more than the slot holds.
            return min(configured_output_tokens, slot_context_tokens), "local_fit_unproven_backend_validates", None

        from task_terminal import condition_inventory, goal_revision_of
        _goal_snapshot = project_goal(request_body, max_chars=CRITIC_GOAL_MAX_CHARS * 2)
        goal_context = list(_goal_snapshot["review_texts"])
        _goal_revision = goal_revision_of(goal_context)
        _condition_ids, _goal_truncated = condition_inventory(
            list(goal_context),
            truncated=bool(_goal_snapshot["truncated"]),
            integrity=str(_goal_snapshot["integrity"]),
        )
        refs={str(x.get("effect_ref")) for x in effect_projection if isinstance(x,dict) and isinstance(x.get("effect_ref"),str)}
        if not effect_projection or not refs:
            raise GateError("effect_progress_projection_empty","effect progress projection is empty")
        if len(canonical_json(effect_projection)) > 32768:
            raise GateError("effect_progress_projection_too_large","effect progress projection exceeds EFFECT_PROGRESS bound")
        schema={
            "type":"object","additionalProperties":False,
            "required":["schema_version","outcome","cited_effect_refs"],
            "properties":{
                "schema_version":{"type":"string","const":"effect-progress-review/1"},
                "outcome":{"type":"string","enum":[
                    "EFFECT_PROGRESS_ADVANCE","EFFECT_PROGRESS_STALL",
                    "EFFECT_PROGRESS_CONTRADICTION","EFFECT_PROGRESS_INSUFFICIENT_EVIDENCE",
                ]},
                "cited_effect_refs":{"type":"array","maxItems":6,"items":{"type":"string","enum":sorted(refs)}},
                "missing_evidence":{
                    "type":"array","maxItems":6,
                    "items":{
                        "type":"object","additionalProperties":False,
                        "required":["kind"],
                        "properties":{
                            "kind":{"type":"string","enum":[
                                "goal_context","related_effect","result_body","tool_arguments","other",
                            ]},
                            "note":{"type":"string","maxLength":256},
                            "related_effect_ref":{"type":"string","enum":sorted(refs)},
                        },
                    },
                },
                "task_terminal":{
                    "type":"object","additionalProperties":False,
                    "required":["disposition","goal_revision","support_refs","covered_conditions","unproved_conditions","report_required"],
                    "properties":{
                        "disposition":{"type":"string","enum":["COMPLETED","BLOCKED","USER_INPUT_REQUIRED","UNKNOWN"]},
                        "goal_revision":{"type":"string","const":_goal_revision},
                        "support_refs":{"type":"array","maxItems":8,"items":{"type":"string","enum":sorted(refs)}},
                        "covered_conditions":{"type":"array","maxItems":8,"uniqueItems":True,"items":{"type":"string","minLength":1,"enum":list(_condition_ids)} if _condition_ids else {"type":"string","minLength":1,"maxLength":64}},
                        "unproved_conditions":{"type":"array","maxItems":8,"uniqueItems":True,"items":{"type":"string","minLength":1,"enum":list(_condition_ids)} if _condition_ids else {"type":"string","minLength":1,"maxLength":64}},
                        "missing_input":{"type":"string","maxLength":256},
                        "why_not_tool":{"type":"string","maxLength":256},
                        "report_required":{"type":"boolean"},
                        "candidate_hash":{"type":"string","minLength":64,"maxLength":64},
                    },
                },
            },
        }
        backend_schema,lowered_constraints=lower_internal_json_schema_with_manifest(schema)
        system=(
            "/no_think\nYou are a bounded post-result progress critic. Judge only whether the supplied already-verified effects materially advance the user's current task. "
            "EXECUTION_FRONTIER, EFFECT_EVIDENCE, and TASK_PROGRESS are distinct authorities. Different tools, arguments, fingerprints, or result hashes are execution novelty only and must never by themselves imply task progress. "
            "Return EFFECT_PROGRESS_ADVANCE only when the supplied verified effects materially move the user goal forward. Return EFFECT_PROGRESS_STALL when the effects are activity/churn/no-op/failure without material advance. Return EFFECT_PROGRESS_CONTRADICTION when verified effects contradict the current direction or claimed state. Return EFFECT_PROGRESS_INSUFFICIENT_EVIDENCE when the bounded effects do not justify any of the other conclusions. "
            "Cite only supplied effect_ref values. Do not generate code, patches, tool calls, tool arguments, plans, identity, execution state, or publication decisions. Return JSON only. "
            "task_terminal is optional and is not a rename of the effect outcome. Omit it when you cannot judge the task. "
            "covered_conditions lists inventory condition ids this review assessed. That list is not permission to mark the task complete. "
            "unproved_conditions lists inventory condition ids whose completion is not proved. The same id may be in both arrays when it was assessed and is not complete. "
            "Both arrays may contain only ids from the supplied condition inventory. Do not repeat an id inside one array, leave an id blank, or cite an id that was not supplied. "
            "COMPLETED still requires covered_conditions to contain every supplied condition id, unproved_conditions empty, and support_refs that are supplied effect refs. "
            "BLOCKED or USER_INPUT_REQUIRED apply to the union of those two arrays. The union must be non-empty and every id must belong to the inventory. Either array may be empty when the other carries the applicable ids. "
            "USER_INPUT_REQUIRED also names the missing input and why an allowed tool cannot obtain it. An effect advance does not remove that requirement, and naming an identifier is not itself the proof. "
            "Set report_required only as advice about whether the caller needs the bounded terminal report. A stall does not by itself prove a blocker. "
            "Do not shrink the condition list, and do not treat a visible effect ref as proof that every condition is done. "
            "Output only the required JSON object: no prose, no markdown, no reasoning. Use missing_evidence only when the bounded evidence is insufficient for a conclusion; otherwise omit it. Keep each note a single short sentence."
        )
        # Constraints the sampling grammar cannot encode are made model-visible,
        # rendered mechanically from the lowering manifest so prompt text and
        # parse-time enforcement cannot drift.
        model_visible_contract=render_model_visible_constraints(lowered_constraints)
        if model_visible_contract:
            system=system+"\n"+model_visible_contract
        _review_effects, _review_capacity = render_review_effects(effect_projection)
        del _review_capacity
        evidence={
            "schema_version":"effect-progress-checkpoint/1",
            "request_goal_context":goal_context,
            "goal_revision":_goal_revision,
            "condition_ids":list(_condition_ids),
            "goal_truncated":bool(_goal_truncated),
            "goal_integrity":str(_goal_snapshot["integrity"]),
            "goal_snapshot_id":str(_goal_snapshot["snapshot_id"]),
            "goal_source_sha256":str(_goal_snapshot["source_sha256"]),
            "goal_coverage_proven":bool(_goal_snapshot["coverage_proven"]),
            "goal_unknown_part":bool(_goal_snapshot["unknown_part"]),
            "review_view_version":REVIEW_VIEW_VERSION,
            "verified_effects":_review_effects,
            "authority_rules":[
                "Tool execution novelty is not task-progress authority.",
                "Only supplied verified effects may be cited.",
                "The critic has no tool, graph, repair-generation, or publication authority.",
            ],
        }
        evidence_text=json.dumps(evidence,ensure_ascii=False,separators=(",",":"))
        # Exact fingerprint of this review input. Corrective context is only ever
        # applied when it is bound to this fingerprint.
        input_fingerprint=hashlib.sha256(evidence_text.encode("utf-8")).hexdigest()
        base_messages=[{"role":"system","content":system},{"role":"user","content":evidence_text}]

        # Assistant excerpt plus user-envelope content bytes. Not the outer
        # HTTP JSON size of the message array; that encoding is a capacity
        # check and is not this cap.
        _PRIVATE_EXCERPT_BYTES = 4096
        _PRIVATE_CORRECTION_CONTENT_BYTES = 8192

        def _utf8_prefix(text: str, limit: int) -> str:
            raw = text.encode("utf-8")
            if len(raw) <= limit:
                return text
            return raw[: max(0, limit)].decode("utf-8", "ignore")

        def _correction_envelope(code: str, validation_errors: list[dict[str, Any]], failed_output: str | None) -> dict[str, Any]:
            original = str(failed_output or "")
            excerpt = _utf8_prefix(original, _PRIVATE_EXCERPT_BYTES)
            envelope = {
                "schema_version":"critic-protocol-correction/1",
                "input_sha256":input_fingerprint,
                "failure_code":str(code),
                "validation_errors":[dict(x) for x in validation_errors[:8]],
                "failed_output_excerpt":excerpt,
                "failed_output_chars":len(original),
                "failed_output_truncated": len(original.encode("utf-8")) > len(excerpt.encode("utf-8")),
                "instruction":(
                    "Your previous response for this exact evidence violated the output contract at the JSON pointers "
                    "listed in validation_errors. Return a single corrected JSON object for the same evidence that "
                    "satisfies every listed limit. Do not change the evidence, do not cite unoffered effect_ref values, "
                    "and keep every field within its stated bound."
                ),
            }

            def _private_bytes(env: dict[str, Any]) -> int:
                user = {k: v for k, v in env.items() if k != "failed_output_excerpt"}
                return (
                    len(json.dumps(user, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
                    + len(str(env.get("failed_output_excerpt") or "").encode("utf-8"))
                )

            while _private_bytes(envelope) > _PRIVATE_CORRECTION_CONTENT_BYTES and envelope["failed_output_excerpt"]:
                envelope["failed_output_excerpt"] = _utf8_prefix(
                    str(envelope["failed_output_excerpt"]),
                    len(str(envelope["failed_output_excerpt"]).encode("utf-8")) // 2,
                )
                envelope["failed_output_truncated"] = True
            if _private_bytes(envelope) > _PRIVATE_CORRECTION_CONTENT_BYTES:
                envelope["failed_output_excerpt"] = ""
                envelope["failed_output_truncated"] = True
            return envelope

        def _messages_with_correction(correction: dict[str, Any]) -> list[dict[str, Any]]:
            # The failed answer is carried only inside this already-private critic
            # context as untrusted text-to-correct; it grants no authority and is
            # never logged.
            msgs=list(base_messages)
            excerpt=str(correction.get("failed_output_excerpt") or "")
            if excerpt:
                msgs.append({"role":"assistant","content":excerpt})
            envelope={k:v for k,v in correction.items() if k!="failed_output_excerpt"}
            msgs.append({"role":"user","content":json.dumps(envelope,ensure_ascii=False,separators=(",",":"))})
            return msgs

        active_correction: dict[str, Any] | None = None
        if isinstance(correction_context,dict):
            if str(correction_context.get("input_sha256") or "")==input_fingerprint:
                active_correction=correction_context
            else:
                # A correction produced for different evidence must never leak into
                # this review (projection/reference substitution is rejected).
                with self._lock:
                    self._counters["critic_correction_context_mismatch_total"]+=1

        def _legacy_protocol_code(validation_errors: list[dict[str, Any]]) -> str:
            pointers=[str(x.get("pointer") or "") for x in validation_errors]
            if any(p=="" or p.startswith("/schema_version") or p.startswith("/outcome") for p in pointers):
                return "critic_evidence_schema_invalid"
            if any(p.startswith("/cited_effect_refs") for p in pointers):
                return "critic_evidence_refs_invalid"
            return "critic_missing_evidence_invalid"

        # EFFECT_PROGRESS uses the typed review only. The former one-bit
        # fast-insufficient shortcut is not on this path.

        def _terminal_presence(value: Any) -> str:
            if not isinstance(value, dict) or "task_terminal" not in value:
                return "ABSENT"
            item = value.get("task_terminal")
            if isinstance(item, dict):
                return "OBJECT"
            return "INVALID_SHAPE"

        correctable_codes={
            "critic_typed_json_invalid","critic_evidence_schema_invalid",
            "critic_missing_evidence_invalid","critic_evidence_refs_invalid",
            "critic_evidence_grounding_invalid","critic_output_truncated",
        }
        last_error=None
        last_validation_errors: list[dict[str, Any]] = []
        last_correction=active_correction
        last_terminal_presence = "UNKNOWN"
        last_protocol_terminal = "NOT_EXECUTED"
        last_response_sha256: str | None = None
        attempts=0
        admissions=0
        http_calls=0
        attempt_records: list[dict[str, Any]] = []

        def _remember_transport(records: list[dict[str, Any]]) -> None:
            self._remember_effect_progress_transport(
                logical_attempts=attempts,
                admissions=admissions,
                http_send_attempts=http_calls,
                dispositions=[str(row.get("disposition") or "") for row in records],
            )

        def _bind_cancel(exc: BaseException, records: list[dict[str, Any]]) -> None:
            # Global overview stays on the gate. The call owns a separate copy.
            _remember_transport(records)
            if isinstance(exc, RequestCancelled):
                exc.effect_progress_transport_audit = {
                    "logical_attempts": int(attempts),
                    "admissions": int(admissions),
                    "http_send_attempts": int(http_calls),
                    "dispositions": [str(row.get("disposition") or "")[:64] for row in records[:4]],
                }

        for attempt in (1,2):
            attempts=attempt
            attempt_record={
                "logical_attempt":attempt,
                "admitted":False,
                "http_send_attempted":False,
                "http_started":False,
                "disposition":"pending",
                "review_deadline_budget_seconds": round(_deadline_budget, 4),
                "review_deadline_source": _deadline_source,
                "deadline_shared_by_attempts": True,
            }
            if cancel_check is not None:
                try:
                    cancel_check()
                except RequestCancelled as exc:
                    attempt_record["disposition"]="cancelled_before_admission"
                    attempt_records.append(attempt_record)
                    _bind_cancel(exc, attempt_records)
                    raise
            # Shared review deadline: re-read the remaining time for this attempt.
            # The budget is never reset per attempt; when it is exhausted we stop
            # before sending (a socket timeout alone is not a whole-call bound).
            remaining_budget = max(0.0, review_deadline_monotonic - time.monotonic())
            attempt_record["remaining_budget_seconds"] = round(remaining_budget, 4)
            if remaining_budget <= 0.001:
                attempt_record["disposition"]="deadline_exceeded"
                attempt_records.append(attempt_record)
                last_error="critic_timeout"
                break
            correction_used=last_correction is not None
            attempt_messages=_messages_with_correction(last_correction) if last_correction is not None else base_messages
            output_token_budget, capacity_status, counted_input = _resolve_attempt_budget()
            attempt_record["capacity_status"]=capacity_status
            attempt_record["output_token_budget"]=output_token_budget
            attempt_record["input_token_count"]=counted_input
            attempt_record["correction_in_capacity_check"]=correction_used
            attempt_record["capacity_fit_claimed"]=capacity_status=="input_count_applied"
            if capacity_status=="local_fit_unproven_backend_validates":
                with self._lock:
                    self._counters["effect_progress_capacity_local_unproven_total"]=self._counters.get("effect_progress_capacity_local_unproven_total",0)+1
            if capacity_status=="capacity_exceeded":
                attempt_record["disposition"]="capacity_exceeded_no_generation"
                attempt_records.append(attempt_record)
                last_error="critic_capacity_unavailable"
                break
            payload={
                "model":self.config.model_id,
                "messages":attempt_messages,
                "temperature":0,
                "max_tokens":output_token_budget,
                "stream":False,
                "chat_template_kwargs":{"enable_thinking":False},
                "response_format":{"type":"json_schema","json_schema":{"name":"effect_progress_review","strict":True,"schema":backend_schema}},
            }
            def _mark_send(record: dict[str, Any] = attempt_record) -> None:
                nonlocal http_calls
                if record.get("http_send_attempted"):
                    return
                record["http_send_attempted"]=True
                record["http_started"]=True
                http_calls+=1
                with self._lock:
                    self._counters["effect_progress_http_send_attempt_total"]=self._counters.get("effect_progress_http_send_attempt_total",0)+1
                    self._counters["effect_progress_http_started_total"]=self._counters.get("effect_progress_http_started_total",0)+1
            deadline_abort = RequestAbortHandle("effect-progress-wall-clock")
            wall_timer: threading.Timer | None = None
            try:
                acquired=False
                try:
                    self._critic_coordinator.acquire(
                        "VERIFY",
                        timeout=min(remaining_budget, self.config.verify_admission_grace_seconds),
                        cancel_check=cancel_check,
                    )
                    acquired=True
                    attempt_record["admitted"]=True
                    admissions+=1
                    with self._lock:
                        self._counters["effect_progress_admission_granted_total"]=self._counters.get("effect_progress_admission_granted_total",0)+1
                    # Re-read remaining after admission; never re-send with a
                    # negative budget and never reset the review deadline.
                    remaining_budget = max(0.0, review_deadline_monotonic - time.monotonic())
                    if remaining_budget <= 0.001:
                        attempt_record["disposition"]="deadline_exceeded_after_admission"
                        attempt_records.append(attempt_record)
                        last_error="critic_timeout"
                        break
                    # Socket timeout is per blocking call. Arm the existing abort
                    # handle so a trickle cannot outlive this review's deadline.
                    wall_timer = threading.Timer(remaining_budget, deadline_abort.abort)
                    wall_timer.daemon = True
                    wall_timer.start()
                    status,response=self._http_json(
                        payload,trace_context,
                        abort_handle=_AbortFanout([critic_abort_handle, deadline_abort]),
                        timeout_seconds=min(remaining_budget, float(critic_timeout_seconds or self.config.timeout_seconds)),
                        cancel_check=cancel_check,
                        endpoint_override=critic_endpoint,
                        on_send_attempt=_mark_send,
                        deadline_monotonic=review_deadline_monotonic,
                    )
                    # Check the cancellation flag as well as the monotonic deadline
                    # checked by the reader.
                    if deadline_abort.aborted:
                        raise CriticProtocolError(
                            "critic_timeout",
                            "review deadline fired before the critic response was fully received; a short body must not be accepted as a legal verdict",
                        )
                except RequestCancelled as exc:
                    if attempt_record["http_send_attempted"]:
                        attempt_record["disposition"]="cancelled_after_send"
                    elif attempt_record["admitted"]:
                        attempt_record["disposition"]="cancelled_before_send"
                    else:
                        attempt_record["disposition"]="cancelled_before_admission"
                    attempt_records.append(attempt_record)
                    _bind_cancel(exc, attempt_records)
                    raise
                finally:
                    if wall_timer is not None:
                        wall_timer.cancel()
                    if acquired: self._critic_coordinator.release("VERIFY")
                attempt_record["http_status"]=int(status)
                if status!=200:
                    if status in {429,503}: raise CriticProtocolError("critic_capacity_unavailable",f"critic capacity unavailable HTTP {status}")
                    raise CriticProtocolError("critic_http_error",f"critic returned HTTP {status}")
                content: str | None = None
                try:
                    content=_extract_json_content(response)
                except Exception as exc:
                    raise CriticProtocolError(
                        "critic_typed_json_invalid","effect critic returned no parseable content",
                        validation_errors=[{"code":"internal_response_shape_invalid","pointer":"","keyword":"response","expected":"choices[0].message.content","actual":{"type":"missing"}}],
                    ) from exc
                finish_reason=None
                choices=response.get("choices") if isinstance(response,dict) else None
                if isinstance(choices,list) and choices and isinstance(choices[0],dict):
                    finish_reason=choices[0].get("finish_reason")
                if finish_reason=="length":
                    # A response cut by the token cap is a distinct, correctable
                    # protocol failure; it is never conflated with model-authored
                    # invalid JSON.
                    raise CriticProtocolError(
                        "critic_output_truncated","effect critic output was truncated by the token budget",
                        validation_errors=[{"code":"internal_output_truncated","pointer":"","keyword":"max_tokens","expected":{"max_tokens":output_token_budget},"actual":{"type":"string","length":len(content)}}],
                        failed_output=content,
                    )
                try:
                    value=json.loads(content)
                except Exception as exc:
                    last_response_sha256 = hashlib.sha256(content.encode("utf-8")).hexdigest()
                    last_terminal_presence = "UNKNOWN"
                    last_protocol_terminal = "REJECTED"
                    raise CriticProtocolError(
                        "critic_typed_json_invalid","effect critic returned invalid JSON",
                        validation_errors=[{"code":"internal_json_parse_failed","pointer":"","keyword":"json","expected":"parseable JSON object","actual":{"type":"string","length":len(content)}}],
                        failed_output=content,
                    ) from exc
                validation_errors=validate_internal_instance(schema,value)
                last_response_sha256 = hashlib.sha256(content.encode("utf-8")).hexdigest()
                last_terminal_presence = _terminal_presence(value)
                if validation_errors:
                    last_protocol_terminal = "REJECTED"
                    raise CriticProtocolError(
                        _legacy_protocol_code(validation_errors),
                        "effect critic response violates the canonical review schema",
                        validation_errors=validation_errors,
                        failed_output=content,
                    )
                outcome=value["outcome"]
                cited=value.get("cited_effect_refs") or []
                if outcome in {"EFFECT_PROGRESS_ADVANCE","EFFECT_PROGRESS_STALL","EFFECT_PROGRESS_CONTRADICTION"} and not cited:
                    last_protocol_terminal = "REJECTED"
                    raise CriticProtocolError(
                        "critic_evidence_grounding_invalid","effect progress conclusion lacks cited verified effects",
                        validation_errors=[{"code":"internal_grounding_missing_refs","pointer":"/cited_effect_refs","keyword":"grounding","expected":{"min_cited_for_conclusion":1},"actual":{"type":"array","length":0}}],
                        failed_output=content,
                    )
                # R3A_GATE_BEGIN
                # Cross-field meaning is enforced here, before any success counter
                # or EffectProgressEvaluation return. The internal schema has no
                # implemented conditional keywords; do not push if/then into lowering.
                if conclusive_outcome_carries_missing_evidence(str(outcome), value.get("missing_evidence")):
                    _missing_len = len(value.get("missing_evidence") or [])
                    last_protocol_terminal = "REJECTED"
                    raise CriticProtocolError(
                        "critic_missing_evidence_invalid",
                        "a conclusive effect-progress outcome cannot carry non-empty missing_evidence; omit missing_evidence or return EFFECT_PROGRESS_INSUFFICIENT_EVIDENCE",
                        validation_errors=[{
                            "code": "internal_conclusive_missing_evidence",
                            "pointer": "/missing_evidence",
                            "keyword": "consistency",
                            "expected": "omit missing_evidence, or use an empty array, when outcome is ADVANCE, STALL, or CONTRADICTION",
                            "actual": {"type": "array", "length": _missing_len},
                        }],
                        failed_output=content,
                    )
                # R3A_GATE_END
                missing_clean: list[dict[str, Any]] = []
                related_refs: list[str] = []
                for item in value.get("missing_evidence") or []:
                    related=item.get("related_effect_ref")
                    if related is not None:
                        related_refs.append(str(related))
                    missing_clean.append({
                        "kind": item.get("kind"),
                        "note": item.get("note"),
                        "related_effect_ref": related,
                    })
                with self._lock:
                    self._counters["effect_progress_checkpoint_review_total"]+=1
                    if correction_used:
                        self._counters["effect_progress_protocol_corrected_success_total"]+=1
                    key={
                        "EFFECT_PROGRESS_ADVANCE":"effect_progress_semantic_advance_total",
                        "EFFECT_PROGRESS_STALL":"effect_progress_semantic_stall_total",
                        "EFFECT_PROGRESS_CONTRADICTION":"effect_progress_semantic_contradiction_total",
                        "EFFECT_PROGRESS_INSUFFICIENT_EVIDENCE":"effect_progress_insufficient_evidence_total",
                    }[outcome]
                    self._counters[key]+=1
                attempt_record["disposition"]="accepted"
                attempt_records.append(attempt_record)
                _remember_transport(attempt_records)
                _task_terminal = value.get("task_terminal") if isinstance(value.get("task_terminal"), dict) else None
                last_protocol_terminal = "ACCEPTED"
                return EffectProgressEvaluation(
                    outcome,tuple(str(x) for x in cited),False,None,"PASS",attempts,int((time.time()-started)*1000),
                    tuple(missing_clean), tuple(related_refs), False,
                    protocol_admissions=admissions,
                    protocol_http_calls=http_calls,
                    protocol_attempt_records=tuple(attempt_records),
                    task_terminal=_task_terminal,

                    task_terminal_presence=last_terminal_presence,
                    protocol_task_terminal_result=last_protocol_terminal,
                    review_input_sha256=input_fingerprint,
                    review_response_sha256=last_response_sha256,

                )
            except CriticCoordinatorTimeout:
                attempt_record["disposition"]="admission_denied"
                attempt_records.append(attempt_record)
                with self._lock:
                    self._counters["effect_progress_admission_denied_total"]=self._counters.get("effect_progress_admission_denied_total",0)+1
                last_error="critic_pool_saturated"
                break
            except CriticProtocolError as exc:
                if deadline_abort.aborted and exc.code == "critic_transport_error":
                    exc = CriticProtocolError("critic_timeout", "effect review wall-clock deadline exceeded")
                last_error=exc.code
                last_validation_errors=[dict(x) for x in (exc.validation_errors or [])]
                if exc.code=="critic_timeout":
                    attempt_record["disposition"]="http_timeout"
                elif exc.code=="critic_capacity_unavailable":
                    attempt_record["disposition"]="http_capacity"
                elif exc.code in {"critic_http_error","critic_transport_error","critic_endpoint_invalid"}:
                    attempt_record["disposition"]="http_error"
                else:
                    attempt_record["disposition"]="protocol_rejected"
                if exc.code:
                    attempt_record["failure_code"]=str(exc.code)
                attempt_records.append(attempt_record)
                with self._lock:
                    _protocol_error_key=f"effect_progress_protocol_error_{exc.code}_total"
                    self._counters[_protocol_error_key]=self._counters.get(_protocol_error_key,0)+1
                # A socket timeout is infrastructure, not a malformed semantic
                # verdict. DURABLE_RUN already owns two durable same-projection resume
                # attempts; immediately replaying the same HTTP call here only
                # doubles outage latency.
                if exc.code in {"critic_capacity_unavailable","critic_timeout"}: break
                if exc.code in correctable_codes:
                    # The bounded second attempt carries the structured validation
                    # errors and the untrusted failed answer for the same evidence;
                    # it never replays an identical payload for a deterministic
                    # protocol failure.
                    last_correction=_correction_envelope(exc.code,last_validation_errors,exc.failed_output)
                    with self._lock:
                        self._counters["effect_progress_protocol_correction_attempt_total"]+=1
                if attempt==1: continue
                break
        with self._lock:
            self._counters["effect_progress_checkpoint_infra_failure_total"]+=1
        result_class=(
            "CRITIC_CAPACITY_UNAVAILABLE" if last_error in {"critic_pool_saturated","critic_capacity_unavailable"}
            else "CRITIC_TIMEOUT" if last_error=="critic_timeout"
            else "CRITIC_PROTOCOL_FAILURE"
        )
        _remember_transport(attempt_records)
        return EffectProgressEvaluation(
            None,(),True,last_error,result_class,attempts,int((time.time()-started)*1000),
            (),(),False,
            tuple(last_validation_errors),
            last_correction,
            protocol_admissions=admissions,
            protocol_http_calls=http_calls,
            protocol_attempt_records=tuple(attempt_records),
            task_terminal=None,

            task_terminal_presence=last_terminal_presence,
            protocol_task_terminal_result=last_protocol_terminal,
            review_input_sha256=input_fingerprint,
            review_response_sha256=last_response_sha256,

        )

    def _bounded_critic_exchange(
        self,
        payload: dict[str, Any],
        *,
        deadline_monotonic: float,
        trace_context: dict[str, str] | None,
        critic_abort_handle: Any | None,
        cancel_check: Any | None,
        endpoint_override: str | None,
        on_send_attempt: Any | None = None,
    ) -> tuple[int, Any]:
        """Send one candidate-review step inside the evaluate deadline.

        Pool admission and the HTTP call both use only the live remainder.
        The abort timer closes a trickle that keeps beating the socket idle
        timeout. A body that arrives after the deadline is not accepted.
        """
        remaining = max(0.0, deadline_monotonic - time.monotonic())
        if remaining <= 0.001:
            raise CriticProtocolError(
                "critic_deadline_unsent",
                "candidate review deadline elapsed before the critic request was sent",
            )
        acquired = False
        deadline_abort = RequestAbortHandle("candidate-review-deadline")
        wall_timer: threading.Timer | None = None
        try:
            self._critic_coordinator.acquire(
                "VERIFY",
                timeout=min(remaining, self.config.verify_admission_grace_seconds),
                cancel_check=cancel_check,
            )
            acquired = True
            remaining = max(0.0, deadline_monotonic - time.monotonic())
            if remaining <= 0.001:
                raise CriticProtocolError(
                    "critic_deadline_unsent",
                    "candidate review deadline elapsed after pool admission and before send",
                )
            wall_timer = threading.Timer(remaining, deadline_abort.abort)
            wall_timer.daemon = True
            wall_timer.start()
            try:
                status, response = self._http_json(
                    payload,
                    trace_context,
                    abort_handle=_AbortFanout([critic_abort_handle, deadline_abort]),
                    timeout_seconds=remaining,
                    cancel_check=cancel_check,
                    endpoint_override=endpoint_override,
                    on_send_attempt=on_send_attempt,
                    deadline_monotonic=deadline_monotonic,
                )
            except CriticProtocolError as exc:
                if deadline_abort.aborted or time.monotonic() >= deadline_monotonic:
                    raise CriticProtocolError(
                        "critic_timeout",
                        "review monotonic deadline elapsed during the critic call",
                    ) from exc
                raise
            if deadline_abort.aborted or time.monotonic() >= deadline_monotonic:
                raise CriticProtocolError(
                    "critic_timeout",
                    "review monotonic deadline elapsed before the verdict was accepted",
                )
            return status, response
        finally:
            if wall_timer is not None:
                wall_timer.cancel()
            if acquired:
                self._critic_coordinator.release("VERIFY")

    def evaluate(
        self,
        *,
        request_body: bytes,
        candidate: Candidate,
        attempt: int,
        graph_signals: dict[str, Any] | None = None,
        trace_context: dict[str, str] | None = None,
        observation_context: dict[str, Any] | None = None,
        context_contract: dict[str, Any] | None = None,
        contract_metadata: dict[str, Any] | None = None,
        critic_abort_handle: Any | None = None,
        cancel_check: Any | None = None,
        critic_timeout_seconds: float | None = None,
        review_plan_handle: PrepareHandle | None = None,
        critic_endpoint: str | None = None,
    ) -> Evaluation:
        if not self.config.enabled:
            raise GateError("outbound_gate_disabled", "outbound publication gate is disabled")
        if attempt not in {1, 2}:
            raise GateError("invalid_attempt", "outbound attempt must be 1 or 2")
        if len(request_body) > self.config.max_request_bytes:
            raise GateError("outbound_request_too_large", "request exceeds outbound evaluator limit")
        if len(candidate.body) > self.config.max_candidate_bytes:
            raise GateError("candidate_too_large", "candidate exceeds publication buffer limit")
        started = time.time()
        if critic_timeout_seconds is not None:
            _review_budget_seconds = max(0.0, float(critic_timeout_seconds))
        else:
            _review_budget_seconds = max(0.0, float(self.config.timeout_seconds))
        review_deadline_monotonic = time.monotonic() + _review_budget_seconds

        def _review_remaining() -> float:
            return max(0.0, review_deadline_monotonic - time.monotonic())

        request_hash = stable_hash_bytes(request_body)
        candidate_hash = stable_hash_bytes(candidate.body)
        fixed_observation_context = self._observation_context(observation_context)
        try:
            if cancel_check is not None:
                cancel_check()
            request = json.loads(request_body)
            if not isinstance(request, dict):
                raise GateError("outbound_request_invalid", "request must be object")
            parsed_full = parse_candidate_full(candidate)
            if self.config.tool_contract_compat_enabled:
                l0_view = parsed_full
            else:
                l0_view = compact_candidate(dict(parsed_full))
            candidate_view = compact_candidate(dict(parsed_full))
            l0 = deterministic_l0(
                request,
                l0_view,
                status=candidate.status,
                is_stream=candidate.is_stream,
                original_tool_contract_enabled=bool(self.config.tool_contract_compat_enabled),
                cancel_check=cancel_check,
            )
            signals = _runtime_signals(request, candidate_view, graph_signals)
            if isinstance(graph_signals, dict):
                # The controller already holds this dict. A fully returned batch
                # uses the one existing recovery slot as protocol repair.
                graph_signals["returned_batch_repeat"] = bool(signals.get("same_returned_batch"))
            l0.extend(_graph_deterministic_l0(signals))

            # Deterministic L0 always runs before Outbound. A critic failure can never
            # turn an L0 defect into degraded ACCEPT.
            if l0:
                self._cancel_prepare(review_plan_handle)
                verdict = compose_l0_verdict(l0, attempt=attempt)
                return self._record(
                    observation_context=fixed_observation_context,
                    request_hash=request_hash, candidate_hash=candidate_hash, verdict=verdict, attempt=attempt,
                    latency_ms=int((time.time() - started) * 1000), l0=l0, source="deterministic-l0",
                    lite_decision=None, signals=signals, candidate=candidate, trace_context=trace_context,
                )

            exact_variants = _extract_exact_output_variants(request)
            if exact_variants and not signals["returned_action_review"]:
                self._cancel_prepare(review_plan_handle)
                verdict = compose_lite_verdict("ACCEPT", attempt=attempt)
                return self._record(
                    observation_context=fixed_observation_context,
                    request_hash=request_hash, candidate_hash=candidate_hash, verdict=verdict, attempt=attempt,
                    latency_ms=int((time.time() - started) * 1000), l0=[], source="deterministic-exact-output",
                    lite_decision="ACCEPT", signals=signals, candidate=candidate, trace_context=trace_context,
                )

            if str(signals.get("qa_review_path") or "") == "HARD_BYPASS" and not signals["returned_action_review"]:
                self._cancel_prepare(review_plan_handle)
                with self._lock:
                    self._counters["qa_hard_bypass_total"] += 1
                verdict = compose_lite_verdict("ACCEPT", attempt=attempt)
                return self._record(
                    observation_context=fixed_observation_context,
                    request_hash=request_hash, candidate_hash=candidate_hash, verdict=verdict, attempt=attempt,
                    latency_ms=int((time.time() - started) * 1000), l0=[], source="qa-hard-bypass",
                    lite_decision="ACCEPT", signals=signals, candidate=candidate, trace_context=trace_context,
                )

            if str(signals.get("qa_review_path") or "") == "CHEAP_REVIEW":
                with self._lock:
                    self._counters["qa_cheap_review_total"] += 1

            if bool(signals.get("evidence_gain_early_review_due")):
                with self._lock:
                    self._counters["evidence_gain_early_review_total"] += 1

            # The alternate admission mode remains available for regression and recovery.
            if not self.config.semantic_l1_enabled:
                self._cancel_prepare(review_plan_handle)
                verdict = compose_lite_verdict("ACCEPT", attempt=attempt)
                return self._record(
                    observation_context=fixed_observation_context,
                    request_hash=request_hash, candidate_hash=candidate_hash, verdict=verdict, attempt=attempt,
                    latency_ms=int((time.time() - started) * 1000), l0=[], source="minimal-admission-only",
                    lite_decision="ACCEPT", signals=signals, candidate=candidate, trace_context=trace_context,
                )

            # The bounded review path invokes the critic only for its semantic scope. Ordinary
            # L0-clean candidates do not pay critic latency or availability cost.
            # A restricted reread is not an ordinary candidate: scope bypass must not publish it.
            repeat_offer = _restricted_repeat_offer(signals)
            signals["restricted_repeat_offer"] = repeat_offer
            if repeat_offer and not signals["semantic_review_required"]:
                self._cancel_prepare(review_plan_handle)
                withheld = _unreleased_repeat_defects(None, signals, candidate_view)
                verdict = compose_l0_verdict(withheld or [], attempt=attempt)
                return self._record(
                    observation_context=fixed_observation_context,
                    request_hash=request_hash, candidate_hash=candidate_hash, verdict=verdict, attempt=attempt,
                    latency_ms=int((time.time() - started) * 1000), l0=withheld or [], source="repeat-release-withheld",
                    lite_decision=None, signals=signals, candidate=candidate, trace_context=trace_context,
                    semantic_error="restricted_repeat_without_review_scope",
                )
            if self.config.review_policy == "risk_based" and not signals["semantic_review_required"]:
                self._cancel_prepare(review_plan_handle)
                verdict = compose_lite_verdict("ACCEPT", attempt=attempt)
                return self._record(
                    observation_context=fixed_observation_context,
                    request_hash=request_hash, candidate_hash=candidate_hash, verdict=verdict, attempt=attempt,
                    latency_ms=int((time.time() - started) * 1000), l0=[], source="scope-bypass",
                    lite_decision="ACCEPT", signals=signals, candidate=candidate, trace_context=trace_context,
                )

            verified_evidence, evidence_refs_by_contract = _build_kernel_evidence_catalog(request, signals)
            allowed_verified_refs = {str(item.get("ref")) for item in verified_evidence if isinstance(item, dict) and item.get("ref")}
            allowed_refs = self._critic_allowed_contract_refs(signals, evidence_refs_by_contract)
            allowed_ranges = self._critic_allowed_candidate_ranges(candidate_view)
            sent_repeat_refs = {
                item["ref"] for item in repeat_offer[:REPEAT_OFFER_LIMIT]
                if isinstance(item, dict) and isinstance(item.get("ref"), str)
            }
            # If Runtime cannot offer a bounded evidence vocabulary, do not ask a
            # model to invent one. L0-clean transport proceeds with an audit-safe
            # scope bypass. A restricted reread still cannot be published here.
            if repeat_offer and (not allowed_refs or not allowed_ranges or not allowed_verified_refs):
                self._cancel_prepare(review_plan_handle)
                withheld = _unreleased_repeat_defects(None, signals, candidate_view)
                verdict = compose_l0_verdict(withheld or [], attempt=attempt)
                return self._record(
                    observation_context=fixed_observation_context,
                    request_hash=request_hash, candidate_hash=candidate_hash, verdict=verdict, attempt=attempt,
                    latency_ms=int((time.time() - started) * 1000), l0=withheld or [], source="repeat-release-withheld",
                    lite_decision=None, signals=signals, candidate=candidate, trace_context=trace_context,
                    semantic_error="repeat_offer_without_review_vocabulary",
                )
            if not allowed_refs or not allowed_ranges or not allowed_verified_refs:
                self._cancel_prepare(review_plan_handle)
                verdict = compose_lite_verdict("ACCEPT", attempt=attempt)
                return self._record(
                    observation_context=fixed_observation_context,
                    request_hash=request_hash, candidate_hash=candidate_hash, verdict=verdict, attempt=attempt,
                    latency_ms=int((time.time() - started) * 1000), l0=[], source="scope-bypass",
                    lite_decision="ACCEPT", signals=signals, candidate=candidate, trace_context=trace_context,
                )

            candidate_content = _candidate_review_content(candidate_view)
            review_plan: dict[str, Any] | None = None
            review_plan_sha256: str | None = None
            if review_plan_handle is not None:
                wait_budget = min(0.5, _review_remaining())
                prepare_result = review_plan_handle.wait(wait_budget)
                if prepare_result is not None and isinstance(prepare_result.plan, dict):
                    review_plan = dict(prepare_result.plan)
                    review_plan_sha256 = hashlib.sha256(canonical_json(review_plan)).hexdigest()
                    with self._lock:
                        self._counters["critic_prepare_used_total"] += 1
                        self._counters["critic_verify_with_plan_total"] += 1
                else:
                    if not review_plan_handle.done:
                        with self._lock:
                            self._counters["critic_prepare_late_total"] += 1
                        review_plan_handle.cancel()
                    with self._lock:
                        self._counters["critic_verify_full_fallback_total"] += 1
            else:
                with self._lock:
                    self._counters["critic_verify_full_fallback_total"] += 1

            if review_plan is not None:
                evidence = {
                    "schema_version": "typed-semantic-review/2",
                    "attempt": attempt,
                    "review_plan": review_plan,
                    "verified_evidence": verified_evidence,
                    "candidate": {
                        "content": candidate_content,
                        "tool_calls": _critic_candidate_tool_calls(candidate_view),
                        "finish_reason": candidate_view.get("finish_reason") or candidate_view.get("finish_reasons"),
                    },
                    "runtime_signals": _critic_runtime_signals(signals),
                    "allowed_contract_refs": sorted(allowed_refs),
                    "allowed_candidate_evidence_ranges": sorted(allowed_ranges),
                    "allowed_verified_evidence_refs": sorted(allowed_verified_refs),
                    "authority_rules": [
                        "TypedReviewPlan is advisory semantic preparation and has no authority by itself.",
                        "Only supplied contract refs, candidate ranges, and verified evidence refs may be returned.",
                        "Each REPAIR contract ref must cite at least one compatible verified evidence ref.",
                        "Explicit/deterministic Runtime evidence outranks semantic evidence.",
                        "The critic cannot author Repair instructions, identity, tool ownership, or publication state.",
                    ],
                }
            else:
                evidence = {
                    "schema_version": "typed-semantic-review/2",
                    "attempt": attempt,
                    "request_goal": _last_user_text(request)[:CRITIC_GOAL_MAX_CHARS],
                    "advisory_context": {
                        "authority": "non-authoritative-context",
                        "request": _critic_advisory_request(request),
                    },
                    "verified_evidence": verified_evidence,
                    "context_contract": _compact_context_contract(context_contract),
                    "contract_metadata": {
                        key: value for key, value in dict(contract_metadata or {}).items()
                        if key in {"protocol", "profile_id", "model_generation_id", "source_pack_sha256", "context_contract_hash"}
                    },
                    "candidate": {
                        "content": candidate_content,
                        "tool_calls": _critic_candidate_tool_calls(candidate_view),
                        "finish_reason": candidate_view.get("finish_reason") or candidate_view.get("finish_reasons"),
                    },
                    "runtime_signals": _critic_runtime_signals(signals),
                    "allowed_contract_refs": sorted(allowed_refs),
                    "allowed_candidate_evidence_ranges": sorted(allowed_ranges),
                    "allowed_verified_evidence_refs": sorted(allowed_verified_refs),
                    "authority_rules": [
                        "Only supplied contract refs, candidate ranges, and verified evidence refs may be returned.",
                        "Each REPAIR contract ref must cite at least one compatible verified evidence ref.",
                        "advisory_context is never verified contradiction authority.",
                        "Explicit/deterministic Runtime evidence outranks semantic evidence.",
                        "The critic cannot author Repair instructions, identity, tool ownership, or publication state.",
                    ],
                }

            if repeat_offer:
                visible_repeat_offer = repeat_offer[:REPEAT_OFFER_LIMIT]
                evidence["restricted_repeat_calls"] = visible_repeat_offer
                evidence["restricted_repeat_total_count"] = len(repeat_offer)
                evidence["restricted_repeat_omitted_count"] = len(repeat_offer) - len(visible_repeat_offer)
                evidence["authority_rules"] = list(evidence.get("authority_rules") or []) + [
                    "approved_repeat_refs may name only restricted_repeat_calls refs from this candidate.",
                    "Return an empty approved_repeat_refs list when the user request does not support the repeat.",
                    "A ref approves that call only. Calls omitted from restricted_repeat_calls stay restricted.",
                ]
            typed: dict[str, Any] | None = None
            if signals["returned_action_review"]:
                evidence["repeat_review_question"] = (
                    "What changed, failed, or still needs verification for this action? "
                    "Use the current goal, prior replies and candidate to judge. A returned reply alone "
                    "does not establish success or justify repeating the action. For an unjustified "
                    "repeat cite contract:no_repeat_without_evidence and its supporting evidence."
                )
                if review_plan is not None:
                    evidence["request_goal"] = _last_user_text(request)[:CRITIC_GOAL_MAX_CHARS]
                    evidence["advisory_context"] = {"authority": "non-authoritative-context",
                                                    "request": _critic_advisory_request(request)}
            critic_error: str | None = None
            protocol_attempts = 0
            pool_saturated = False
            live_source = "outbound-live-typed"

            # Common PASS is intentionally split from full grounding for ordinary
            # semantic scopes.  The terminal-candidate progress gate is different:
            # publishing a false PASS would end an action-capable Cursor turn.  For
            # that scope the fast one-bit PASS/ESCALATE optimization is skipped and
            # the same Outbound critic must run the full typed-semantic-review/2 prompt.
            # This does not move authority: Outbound still judges Primary output only;
            # Primary Kernel validates the typed verdict and owns REPAIR/publication.
            force_full_terminal_review = bool(signals.get("terminal_candidate_progress_gate"))
            fast_ready_for_full = force_full_terminal_review or signals["returned_action_review"]
            if fast_ready_for_full:
                with self._lock:
                    counter = ("critic_fast_pass_skipped_returned_action_total" if signals["returned_action_review"]
                               else "critic_fast_pass_skipped_terminal_gate_total")
                    self._counters[counter] += 1
            elif signals["language_review"]:
                fast_ready_for_full = True
            else:
                if _review_remaining() <= 0.001:
                    critic_error = "critic_deadline_unsent"
                else:
                    if cancel_check is not None:
                        cancel_check()
                    with self._lock:
                        self._counters["semantic_call_attempts_total"] += 1
                        self._counters["critic_fast_decision_attempts_total"] += 1
                    try:
                        status, response = self._bounded_critic_exchange(
                            self._fast_pass_payload(
                                evidence,
                                allowed_contract_refs=allowed_refs,
                            ),
                            deadline_monotonic=review_deadline_monotonic,
                            trace_context=trace_context,
                            critic_abort_handle=critic_abort_handle,
                            cancel_check=cancel_check,
                            endpoint_override=critic_endpoint,
                        )
                        if status != 200:
                            if status in {429, 503}:
                                raise CriticProtocolError(
                                    "critic_capacity_unavailable", f"critic capacity unavailable HTTP {status}"
                                )
                            raise CriticProtocolError("critic_http_error", f"critic returned HTTP {status}")
                        if self._extract_fast_pass(response):
                            typed = self._fast_pass_typed_evidence()
                            live_source = "outbound-live-fast-pass"
                            protocol_attempts = 1
                            with self._lock:
                                self._counters["critic_fast_pass_total"] += 1
                        else:
                            fast_ready_for_full = True
                            with self._lock:
                                self._counters["critic_fast_escalate_total"] += 1
                    except CriticCoordinatorTimeout:
                        critic_error = "critic_pool_saturated"
                        pool_saturated = True
                        with self._lock:
                            self._counters["critic_verify_admission_timeout_total"] += 1
                    except CriticProtocolError as exc:
                        critic_error = exc.code
                        if exc.code == "critic_deadline_unsent":
                            pass
                        elif exc.code == "critic_capacity_unavailable":
                            pool_saturated = True
                            with self._lock:
                                self._counters["critic_verify_capacity_unavailable_total"] = (
                                    self._counters.get("critic_verify_capacity_unavailable_total", 0) + 1
                                )
                        else:
                            # Fast PASS is an optimization layer. A protocol/schema/
                            # transport failure falls back only while this same
                            # deadline still has time left.
                            fast_ready_for_full = True
                            with self._lock:
                                self._counters["critic_fast_fallback_total"] += 1
                                if exc.code == "critic_timeout":
                                    self._counters["semantic_timeout_error_total"] = (
                                        self._counters.get("semantic_timeout_error_total", 0) + 1
                                    )
                                elif exc.code == "critic_transport_error":
                                    self._counters["semantic_transport_error_total"] += 1
                                else:
                                    self._counters["semantic_schema_error_total"] += 1

            if typed is None and not pool_saturated and fast_ready_for_full and _review_remaining() > 0.001:
                critic_error = None

            for protocol_attempt in (() if typed is not None or pool_saturated or _review_remaining() <= 0.001 else (1, 2)):
                if _review_remaining() <= 0.001:
                    if critic_error is None:
                        critic_error = "critic_deadline_unsent"
                    break
                protocol_attempts = protocol_attempt
                if cancel_check is not None:
                    cancel_check()
                with self._lock:
                    self._counters["semantic_call_attempts_total"] += 1
                try:
                    status, response = self._bounded_critic_exchange(
                        self._typed_payload(
                            evidence,
                            allowed_contract_refs=allowed_refs,
                            allowed_candidate_ranges=allowed_ranges,
                            allowed_verified_evidence_refs=allowed_verified_refs,
                            allowed_repeat_refs=sent_repeat_refs,
                            protocol_attempt=protocol_attempt,
                        ),
                        deadline_monotonic=review_deadline_monotonic,
                        trace_context=trace_context,
                        critic_abort_handle=critic_abort_handle,
                        cancel_check=cancel_check,
                        endpoint_override=critic_endpoint,
                    )
                    if status != 200:
                        if status in {429, 503}:
                            raise CriticProtocolError("critic_capacity_unavailable", f"critic capacity unavailable HTTP {status}")
                        raise CriticProtocolError("critic_http_error", f"critic returned HTTP {status}")
                    typed = self._extract_typed_evidence(
                        response,
                        allowed_contract_refs=allowed_refs,
                        allowed_candidate_ranges=allowed_ranges,
                        allowed_verified_evidence_refs=allowed_verified_refs,
                        allowed_repeat_refs=sent_repeat_refs,
                        evidence_refs_by_contract=evidence_refs_by_contract,
                    )
                    break
                except CriticCoordinatorTimeout:
                    # Golden Spine availability outranks optional semantic review.
                    # Pool saturation is neither a Primary defect nor a critic protocol
                    # error and must not consume the protocol retry. After a bounded
                    # admission grace, L0-clean traffic degrades to ACCEPT + audit.
                    critic_error = "critic_pool_saturated"
                    pool_saturated = True
                    with self._lock:
                        self._counters["critic_verify_admission_timeout_total"] += 1
                    break
                except CriticProtocolError as exc:
                    critic_error = exc.code
                    if exc.code == "critic_capacity_unavailable":
                        pool_saturated = True
                        with self._lock:
                            self._counters["critic_verify_capacity_unavailable_total"] = self._counters.get("critic_verify_capacity_unavailable_total", 0) + 1
                        break
                    retry = protocol_attempt == 1 and exc.code != "critic_deadline_unsent" and _review_remaining() > 0.001
                    with self._lock:
                        if exc.code == "critic_timeout":
                            self._counters["semantic_timeout_error_total"] = self._counters.get("semantic_timeout_error_total", 0) + 1
                        elif exc.code == "critic_transport_error":
                            self._counters["semantic_transport_error_total"] += 1
                        elif exc.code == "critic_evidence_refs_invalid":
                            self._counters["semantic_invalid_refs_total"] += 1
                        elif exc.code == "critic_evidence_grounding_invalid":
                            self._counters["semantic_grounding_invalid_total"] += 1
                        else:
                            self._counters["semantic_schema_error_total"] += 1
                        if retry:
                            self._counters["semantic_protocol_retry_total"] += 1
                    if retry:
                        continue
                    with self._lock:
                        self._counters["semantic_call_errors_total"] += 1
            if typed is None and not pool_saturated and critic_error is None and _review_remaining() <= 0.001:
                critic_error = "critic_deadline_unsent"

            if typed is None:
                withheld = _unreleased_repeat_defects(None, signals, candidate_view)
                if withheld:
                    # Critic timeout, 503, or any other miss does not publish a
                    # bound read repeat. The existing repair slot is the recovery.
                    verdict = compose_l0_verdict(withheld, attempt=attempt)
                    return self._record(
                        observation_context=fixed_observation_context,
                        request_hash=request_hash, candidate_hash=candidate_hash, verdict=verdict, attempt=attempt,
                        latency_ms=int((time.time() - started) * 1000), l0=withheld, source="repeat-release-withheld",
                        lite_decision=None, signals=signals, candidate=candidate, trace_context=trace_context,
                        semantic_degraded=True, semantic_error=critic_error,
                        critic_protocol_attempts=protocol_attempts,
                        review_plan_used=review_plan is not None, review_plan_sha256=review_plan_sha256,
                    )
                if pool_saturated:
                    with self._lock:
                        self._counters["critic_pool_saturation_degraded_accept_total"] += 1
                # Critic availability/protocol is optional. This ACCEPT is not a
                # semantic success; it is explicitly marked degraded and cannot
                # consume the single Primary Repair Budget.
                verdict = compose_l1_degraded_accept_verdict()
                return self._record(
                    observation_context=fixed_observation_context,
                    request_hash=request_hash, candidate_hash=candidate_hash, verdict=verdict, attempt=attempt,
                    latency_ms=int((time.time() - started) * 1000), l0=[], source="l1-degraded-accept",
                    lite_decision=None, signals=signals, candidate=candidate, trace_context=trace_context,
                    semantic_degraded=True, semantic_error=critic_error,
                    critic_protocol_attempts=protocol_attempts,
                    review_plan_used=review_plan is not None, review_plan_sha256=review_plan_sha256,
                )

            reconciled, policy_override_reason = self._reconcile_typed_evidence(typed, signals, evidence_refs_by_contract)
            withheld = _unreleased_repeat_defects(reconciled, signals, candidate_view)
            if withheld:
                # The verdict does not identify every restricted action. One
                # cited call does not release the rest of the candidate.
                verdict = compose_l0_verdict(withheld, attempt=attempt)
                return self._record(
                    observation_context=fixed_observation_context,
                    request_hash=request_hash, candidate_hash=candidate_hash, verdict=verdict, attempt=attempt,
                    latency_ms=int((time.time() - started) * 1000), l0=withheld, source="repeat-release-withheld",
                    lite_decision=None, signals=signals, candidate=candidate, trace_context=trace_context,
                    semantic_error="repeat_release_unmapped",
                    semantic_evidence=reconciled, critic_protocol_attempts=protocol_attempts,
                    review_plan_used=review_plan is not None, review_plan_sha256=review_plan_sha256,
                    kernel_verified_evidence_catalog=verified_evidence,
                )
            try:
                verdict = compose_typed_semantic_verdict(reconciled, attempt=attempt)
            except Exception as exc:
                # A Kernel composition failure is not a model candidate defect.
                # A bound read repeat still cannot be published without a mapped release.
                with self._lock:
                    self._counters["semantic_call_errors_total"] += 1
                    self._counters["semantic_schema_error_total"] += 1
                withheld = _unreleased_repeat_defects(None, signals, candidate_view)
                if withheld:
                    verdict = compose_l0_verdict(withheld, attempt=attempt)
                    return self._record(
                        observation_context=fixed_observation_context,
                        request_hash=request_hash, candidate_hash=candidate_hash, verdict=verdict, attempt=attempt,
                        latency_ms=int((time.time() - started) * 1000), l0=withheld, source="repeat-release-withheld",
                        lite_decision=None, signals=signals, candidate=candidate, trace_context=trace_context,
                        semantic_degraded=True, semantic_error=f"critic_kernel_compose_{type(exc).__name__}",
                        critic_protocol_attempts=protocol_attempts,
                        review_plan_used=review_plan is not None, review_plan_sha256=review_plan_sha256,
                    )
                degraded = compose_l1_degraded_accept_verdict()
                return self._record(
                    observation_context=fixed_observation_context,
                    request_hash=request_hash, candidate_hash=candidate_hash, verdict=degraded, attempt=attempt,
                    latency_ms=int((time.time() - started) * 1000), l0=[], source="l1-degraded-accept",
                    lite_decision=None, signals=signals, candidate=candidate, trace_context=trace_context,
                    semantic_degraded=True, semantic_error=f"critic_kernel_compose_{type(exc).__name__}",
                    critic_protocol_attempts=protocol_attempts,
                    review_plan_used=review_plan is not None, review_plan_sha256=review_plan_sha256,
                )

            return self._record(
                observation_context=fixed_observation_context,
                request_hash=request_hash, candidate_hash=candidate_hash, verdict=verdict, attempt=attempt,
                latency_ms=int((time.time() - started) * 1000), l0=[], source=live_source,
                lite_decision=None, signals=signals, candidate=candidate, trace_context=trace_context,
                judge_decision=str(typed.get("assessment")), policy_override_reason=policy_override_reason,
                semantic_evidence=reconciled, critic_protocol_attempts=protocol_attempts,
                review_plan_used=review_plan is not None, review_plan_sha256=review_plan_sha256,
                kernel_verified_evidence_catalog=verified_evidence,
                review_deadline_monotonic=review_deadline_monotonic,
            )
        except GateError as exc:
            prepared_observation = None
            try:
                if self._observations is not None and not self._observation_failed:
                    prepared_observation = self._observations.prepare({
                        "observation_kind": "gate_error",
                        "gate_request_sha256": request_hash,
                        "candidate_sha256": candidate_hash,
                        "verdict_sha256": None,
                        "semantic_facts_sha256": None,
                        "review_plan_sha256": None,
                        "verdict": None,
                        "decision_source": None,
                        "gate_attempt": attempt,
                        # Preparation-time elapsed; the existing _last clock stays below.
                        "latency_ms": int((time.time() - started) * 1000),
                        "l0_override": False,
                        "semantic_review_required": None,
                        "semantic_degraded": False,
                        "critic_result_class": "PASS",
                        "critic_protocol_attempts": 0,
                        "review_plan_used": False,
                        "error": exc.code,
                        "semantic_error": None,
                    }, observation_context=fixed_observation_context)
            except Exception:
                self._observation_failed = True
            with self._lock:
                self._counters["error_total"] += 1
                self._last = {
                    "request_hash": request_hash,
                    "candidate_hash": candidate_hash,
                    "verdict_hash": None,
                    "verdict": None,
                    "lite_decision": None,
                    "judge_decision": None,
                    "policy_override_reason": None,
                    "decision_source": None,
                    "attempt": attempt,
                    "latency_ms": int((time.time() - started) * 1000),
                    "semantic_review_required": None,
                    "scope_reasons": [],
                    "l0_override": False,
                    "error": exc.code,
                    "sse_terminal_normalized": candidate.sse_terminal_normalized,
                    "sse_done_count": None,
                    "sse_terminal_count": None,
                    "private_reasoning_stripped_fields": candidate.private_reasoning_stripped_fields,
                    "l0_defects": [],
                    "semantic_assessment": None,
                    "semantic_recommended_action": None,
                    "semantic_contract_refs": [],
                    "semantic_candidate_evidence_ranges": [],
                    "semantic_verified_evidence_refs": [],
                    "semantic_facts_sha256": None,
                    "semantic_degraded": False,
                    "semantic_error": None,
                    "critic_result_class": "PASS",
                    "critic_protocol_attempts": 0,
                    "review_plan_used": False,
                    "review_plan_sha256": None,
                    "trace": {key: str(value)[:256] for key, value in dict(trace_context or {}).items() if value},
                }
                self._publish_observation(prepared_observation)
            raise

    def _remember_effect_progress_transport(
        self,
        *,
        logical_attempts: int,
        admissions: int,
        http_send_attempts: int,
        dispositions: list[str],
    ) -> None:
        """Latest global overview only. Not the attribution source for a request."""
        audit = {
            "logical_attempts": int(logical_attempts),
            "admissions": int(admissions),
            "http_send_attempts": int(http_send_attempts),
            "dispositions": [str(item)[:64] for item in dispositions[:4]],
        }
        with self._lock:
            self._last["effect_progress_transport_audit"] = audit

    def effect_progress_transport_audit(self) -> dict[str, Any]:
        with self._lock:
            raw = self._last.get("effect_progress_transport_audit")
        if not isinstance(raw, dict):
            return {
                "logical_attempts": 0,
                "admissions": 0,
                "http_send_attempts": 0,
                "dispositions": [],
            }
        items = raw.get("dispositions") if isinstance(raw.get("dispositions"), list) else []
        return {
            "logical_attempts": int(raw.get("logical_attempts") or 0),
            "admissions": int(raw.get("admissions") or 0),
            "http_send_attempts": int(raw.get("http_send_attempts") or 0),
            "dispositions": [str(item)[:64] for item in items[:4]],
        }

    def safe_status(self) -> dict[str, Any]:
        with self._lock:
            counters = dict(self._counters)
            last = dict(self._last)
        return {
            "build_id": BUILD_ID,
            "enabled": self.config.enabled,
            "mode": "strict-gated-agent-progress",
            "live_publication_gate_attached": self.config.enabled,
            "candidate_publication_blocked_until_accept": self.config.enabled,
            "recovery_signal_enabled": self.config.enabled,
            "recovery_slot_budget": 1,
            "semantic_block_enabled": False,
            "semantic_progress_control_enabled": True,
            "review_mode": "VERIFY_ON_DEMAND + PROGRESS_REVIEW_ON_DEMAND",
            "critic_fast_pass": "typed-semantic-fast-pass/2; semantic parity with typed-semantic-review/2; false only for supported active-contract violation; false escalates to grounded typed-semantic-review/2",
            "critic_fast_pass_max_tokens": CRITIC_FAST_PASS_MAX_TOKENS,
            "critic_fast_pass_authority": "ordinary semantic scopes only; terminal candidates and returned actions require full typed review; no refs/ranges/repair/publication authority",
            "terminal_candidate_fast_pass_policy": "terminal_candidate_progress_gate=>skip-fast-pass=>typed-semantic-review/2",
            "empty_public_candidate_policy": "zero-client-visible-content+zero-tool-calls=>deterministic-OUTPUT_MODE_MISMATCH=>bounded-protocol-repair",
            "aot_prepare": "OFF",
            "prepare_selector": "disabled-progress_gate",
            "progress_checkpoint_clock": "durable-runstep-step-ordinal",
            "progress_checkpoint_cadence": "baseline-ordinal-telemetry-only; effect_progress-post-result-effect-debt-threshold-3-authoritative",
            "effect_progress_fast_path": "effect-progress-fast-insufficient/1; true => EFFECT_PROGRESS_INSUFFICIENT_EVIDENCE; false => unchanged grounded effect-progress-review/1",
            "effect_progress_fast_max_tokens": EFFECT_PROGRESS_FAST_MAX_TOKENS,
            "effect_progress_fast_authority": "true only for authority-empty INSUFFICIENT_EVIDENCE; false has no semantic authority and requires grounded cited-effect review",
            "terminal_candidate_progress_gate": "candidate-bound-semantic-terminal-outcome",
            "terminal_candidate_critic_failure_policy": "infra-isolated: capacity=>typed-503; timeout/protocol=>kernel-safe-typed-finalize; replan=0",
            "critic_pool_saturation_policy": {
                "prepare_admission_grace_seconds": self.config.prepare_admission_grace_seconds,
                "verify_admission_grace_seconds": self.config.verify_admission_grace_seconds,
                "on_verify_saturation": "typed critic capacity outcome; no Primary REPLAN; no protocol retry on saturation",
            },
            "critic_pipeline": {
                **self._critic_coordinator.status(),
                "physical_pool_expected": (
                    f"{self.config.critic_physical_slots}x"
                    f"{self.config.critic_slot_context_tokens}"
                ),
                "critic_context_policy": "bounded-review-context; no-long-conversation-replay",
            },
            "semantic_live_enforcement_attached": self.config.enabled and self.config.semantic_l1_enabled,
            "semantic_l1_enabled": self.config.semantic_l1_enabled,
            "semantic_protocol_retry_max": 1,
            "critic_failure_policy": "semantic defects may use bounded REPLAN; critic infrastructure failure never consumes REPLAN",
            "review_policy": self.config.review_policy,
            "private_reasoning_mode": self.config.private_reasoning_mode,
            "completion_evidence_policy": "verified only by explicit/deterministic graph evidence; inferred cannot hard-block",
            "graph_closure_policy": "open tool chain triggers bounded semantic review before any completion claim is accepted",
            "execution_graph_signal_mode": "repeat-facts-L1-progress-review; closure-aware",
            "judge_protocol": "typed-semantic-review/2-kernel-grounded-evidence",
            "semantic_scope": [
                "false_completion_or_explanation_only",
                "repeat_without_new_evidence",
                "unjustified_refusal",
                "evidence_contradiction",
                "progress_stall",
                "long_tool_chain_progress_checkpoint",
                "terminal_candidate_progress_gate",
                "active_progress_incident_validation",
            ],
            "default_semantic_decision": "L0_CLEAN_SCOPE_BYPASS_OR_TYPED_REVIEW",
            "endpoint": self.config.endpoint,
            "profile_id": self.config.profile_id,
            "model_generation_id": self.config.model_generation_id,
            "structured_output_mode": "json_schema_with_json_object_retry",
            "internal_schema_lowering": INTERNAL_SCHEMA_LOWERING_POLICY,
            "max_request_bytes": self.config.max_request_bytes,
            "max_candidate_bytes": self.config.max_candidate_bytes,
            "plaintext_retained": False,
            "repair_packet_authority_policy": "fixed-controller-template-only; Outbound returns bounded typed evidence only",
            "semantic_fact_authority_policy": "Kernel validates offered refs/grounding; explicit retry overrides repeat review; deterministic evidence is fact authority but does not by itself semantically justify repeating an action",
            "exact_output_policy": "deterministic-runtime-check; semantic judge bypassed on pass",
            "sse_terminal_policy": "exactly-one-effective-terminal; synthesize-private-stop-or-tool_calls-before-verdict-and-replay",
            "attempt_policy": "EFFECT_PROGRESS post-result checkpoint before Primary when effect debt>=3; then ACT or grounded REPLAN; SEMANTIC_RECOVERY max 4 Primary calls with one conditional secondary semantic repair",
            "counters": counters,
            "last": last,
        }
