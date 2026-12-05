#!/usr/bin/env python3
from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass
from typing import Any

POLICY = "p3-v1.0.0-cursor-augmented-authority-profile"
PROFILE_CURSOR_AUGMENTED = "cursor_augmented"
_ALLOWED_PROFILES = {PROFILE_CURSOR_AUGMENTED}
_RESERVED_EXTERNAL_KEYS = {
    "_gateway_authority_profile",
    "gateway_authority_profile",
    "cursor_task_authority",
    "tool_execution_authority",
    "publication_authority",
    "tool_choice_mutation_authority",
    "outer_task_terminality_authority",
    "_cursor_run_control",
}
_RUN_CONTROL_FIELD = "_cursor_run_control"


class AuthorityProfileError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def canonical_json(value: Any) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
        default=str,
    ).encode("utf-8")


def digest(value: Any) -> str:
    return hashlib.sha256(canonical_json(value)).hexdigest()


def _object(body: bytes) -> dict[str, Any]:
    try:
        value = json.loads(body)
    except Exception as exc:
        raise AuthorityProfileError("authority_request_json_invalid", "request is not valid JSON") from exc
    if not isinstance(value, dict):
        raise AuthorityProfileError("authority_request_not_object", "request must be a JSON object")
    return value


def _tool_contract(value: dict[str, Any]) -> dict[str, Any]:
    return {
        "tools": value.get("tools", []),
        "tool_choice": value.get("tool_choice", "auto"),
    }


def _message_contract(value: dict[str, Any]) -> Any:
    return value.get("messages", [])


def _tool_result_surface(messages: Any) -> list[dict[str, Any]]:
    if not isinstance(messages, list):
        return []
    out: list[dict[str, Any]] = []
    for index, item in enumerate(messages):
        if not isinstance(item, dict):
            continue
        role = str(item.get("role") or "")
        if role == "tool":
            out.append({
                "index": index,
                "role": "tool",
                "tool_call_id": str(item.get("tool_call_id") or ""),
                "content_sha256": digest(item.get("content")),
            })
        elif role == "assistant" and isinstance(item.get("tool_calls"), list):
            calls = []
            for call in item["tool_calls"]:
                if not isinstance(call, dict):
                    continue
                fn = call.get("function") if isinstance(call.get("function"), dict) else call.get("custom") if isinstance(call.get("custom"), dict) else {}
                calls.append({
                    "id": str(call.get("id") or ""),
                    "type": str(call.get("type") or ""),
                    "name": str(fn.get("name") or ""),
                    "arguments_sha256": digest(fn.get("arguments") if "arguments" in fn else fn.get("input")),
                })
            out.append({"index": index, "role": "assistant", "tool_calls": calls})
    return out


@dataclass(frozen=True)
class CursorAuthoritySnapshot:
    profile: str
    request_sha256: str
    messages_sha256: str
    tool_contract_sha256: str
    tools_sha256: str
    tool_result_surface_sha256: str
    original_tool_choice: Any

    @classmethod
    def capture(cls, body: bytes, profile: str | None = None) -> "CursorAuthoritySnapshot":
        selected = (profile or os.environ.get("GATEWAY_PROFILE", PROFILE_CURSOR_AUGMENTED)).strip().lower()
        if selected not in _ALLOWED_PROFILES:
            raise AuthorityProfileError("authority_profile_invalid", f"unsupported Gateway profile: {selected}")
        value = _object(body)
        collided = sorted(_RESERVED_EXTERNAL_KEYS.intersection(value.keys()))
        if collided:
            raise AuthorityProfileError(
                "external_authority_field_rejected",
                "external request attempted to set Gateway authority fields",
            )
        messages = _message_contract(value)
        if not isinstance(messages, list):
            raise AuthorityProfileError("authority_messages_invalid", "messages must be an array")
        tool_contract = _tool_contract(value)
        return cls(
            profile=selected,
            request_sha256=hashlib.sha256(body).hexdigest(),
            messages_sha256=digest(messages),
            tool_contract_sha256=digest(tool_contract),
            tools_sha256=digest(tool_contract.get("tools", [])),
            tool_result_surface_sha256=digest(_tool_result_surface(messages)),
            original_tool_choice=tool_contract["tool_choice"],
        )

    def validate_internal_request(
        self, body: bytes, run_mode: str, *, finalize_builder: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        value = _object(body)
        messages = _message_contract(value)
        mode = str(run_mode or "").upper()
        private_replacement = None
        # ACT and REPLAN keep the original Cursor surface. FINALIZE may replace
        # that surface only when the bytes are the controller's own builder
        # output for the record it already accepted. Mode, a private marker,
        # or tool_choice=none is not that proof.
        if mode != "FINALIZE":
            if digest(messages) != self.messages_sha256:
                raise AuthorityProfileError(
                    "cursor_message_surface_mutated",
                    "Gateway internal generation request changed the Cursor message surface",
                )
            if digest(_tool_result_surface(messages)) != self.tool_result_surface_sha256:
                raise AuthorityProfileError(
                    "cursor_tool_result_surface_mutated",
                    "Gateway internal generation request changed tool-call or tool-result history",
                )
        tool_contract = _tool_contract(value)
        if mode != "FINALIZE" and digest(tool_contract.get("tools", [])) != self.tools_sha256:
            raise AuthorityProfileError(
                "cursor_tool_definitions_mutated",
                "Gateway internal generation request changed the offered tool definitions",
            )
        if mode == "FINALIZE":
            if not isinstance(finalize_builder, dict):
                raise AuthorityProfileError(
                    "finalize_builder_missing",
                    "FINALIZE requires the controller builder snapshot for this accepted record",
                )
            from terminal_report import build_request as build_terminal_report_request
            try:
                expected, _meta = build_terminal_report_request(
                    finalize_builder["request_template"],
                    projection=finalize_builder["projection"],
                    incident_id=finalize_builder.get("incident_id"),
                    reason_codes=list(finalize_builder.get("reason_codes") or []),
                    rejected_candidate_hash=finalize_builder.get("rejected_candidate_hash"),
                    progress_evidence=finalize_builder.get("progress_evidence"),
                )
            except Exception as exc:
                raise AuthorityProfileError(
                    "finalize_builder_invalid",
                    "FINALIZE builder snapshot could not be reconstructed",
                ) from exc
            if body != expected:
                raise AuthorityProfileError(
                    "finalize_surface_not_builder",
                    "FINALIZE body is not the reconstructed private report",
                )
            private_replacement = "bounded-terminal-report"
        else:
            if digest(tool_contract) != self.tool_contract_sha256:
                raise AuthorityProfileError(
                    "cursor_tool_contract_mutated",
                    "Gateway internal generation request changed tools or tool_choice",
                )
        control = value.get(_RUN_CONTROL_FIELD)
        if mode == "ACT":
            if control is not None:
                raise AuthorityProfileError("unexpected_run_control_on_act", "ACT request contains private run control")
        elif mode in {"PROTOCOL_REPAIR", "REPLAN", "FINALIZE"}:
            if not isinstance(control, dict) or str(control.get("mode") or "").upper() != mode:
                raise AuthorityProfileError(
                    "run_control_mode_mismatch",
                    "private run-control mode does not match the generation mode",
                )
        else:
            raise AuthorityProfileError("authority_run_mode_invalid", f"unsupported run mode: {mode}")
        return {
            "profile": self.profile,
            "run_mode": mode,
            "messages_preserved": private_replacement is None,
            "tool_result_surface_preserved": private_replacement is None,
            "tool_contract_preserved": private_replacement is None,
            "private_finalize_tool_disable": private_replacement is not None,
            "private_message_replacement": private_replacement,
        }

    def safe_status(self) -> dict[str, Any]:
        return {
            "policy": POLICY,
            "profile": self.profile,
            "outer_agent_authority": "cursor",
            "gateway_scope": "single_inference_frontier",
            "cursor_task_authority": False,
            "outer_task_terminality_authority": False,
            "tool_execution_authority": False,
            "tool_choice_mutation_authority": False,
            "publication_authority_scope": "model_turn_candidate_only",
            "runledger_schema_modified": False,
            "option_d_modified": False,
            "delivery_replay_modified": False,
            "finalize_private_surface": "builder-snapshot-required",
        }


def static_status() -> dict[str, Any]:
    profile = os.environ.get("GATEWAY_PROFILE", PROFILE_CURSOR_AUGMENTED).strip().lower()
    if profile not in _ALLOWED_PROFILES:
        profile = "invalid"
    return {
        "policy": POLICY,
        "profile": profile,
        "outer_agent_authority": "cursor",
        "gateway_scope": "single_inference_frontier",
        "cursor_task_authority": False,
        "outer_task_terminality_authority": False,
        "tool_execution_authority": False,
        "tool_choice_mutation_authority": False,
        "publication_authority_scope": "model_turn_candidate_only",
        "runledger_schema_modified": False,
        "option_d_modified": False,
        "delivery_replay_modified": False,
    }
