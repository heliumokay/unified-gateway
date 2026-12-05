#!/usr/bin/env python3
from __future__ import annotations

import hashlib
import json
import queue
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any

from outbound_contract import GRAMMAR_VERDICT_SCHEMA, canonical_json, validate_verdict

BUILD_ID = "unified-gateway-outbound-shadow"


class ShadowConfigError(ValueError):
    pass


@dataclass(frozen=True)
class ShadowConfig:
    enabled: bool
    endpoint: str
    model_id: str
    profile_id: str
    model_generation_id: int
    structured_output_mode: str
    timeout_seconds: float
    queue_limit: int
    max_request_bytes: int
    max_candidate_bytes: int

    def validate(self) -> None:
        if not self.enabled:
            return
        if not self.endpoint.startswith(("http://", "https://")):
            raise ShadowConfigError("outbound endpoint must be HTTP(S)")
        if not self.model_id.strip() or not self.profile_id.strip():
            raise ShadowConfigError("outbound model/profile id required")
        if self.model_generation_id < 1:
            raise ShadowConfigError("outbound model generation must be >=1")
        if self.structured_output_mode not in {"json_schema", "json_object"}:
            raise ShadowConfigError("invalid structured output mode")
        if not 5 <= self.timeout_seconds <= 900:
            raise ShadowConfigError("outbound timeout out of range")
        if not 1 <= self.queue_limit <= 64:
            raise ShadowConfigError("outbound queue limit out of range")
        if not 4096 <= self.max_request_bytes <= 16 * 1024 * 1024:
            raise ShadowConfigError("outbound max request bytes out of range")
        if not 4096 <= self.max_candidate_bytes <= 32 * 1024 * 1024:
            raise ShadowConfigError("outbound max candidate bytes out of range")


@dataclass
class ShadowItem:
    request_id: str
    request_body: bytes
    candidate_body: bytes
    candidate_status: int
    content_type: str
    is_stream: bool
    queued_at: float


def stable_hash_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _safe_text(value: Any, max_chars: int = 131072) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        return value[:max_chars]
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))[:max_chars]


def _assemble_stream(raw: bytes) -> dict[str, Any]:
    content: list[str] = []
    reasoning: list[str] = []
    tool_calls: dict[int, dict[str, Any]] = {}
    done_count = 0
    terminal_count = 0
    parse_errors = 0
    finish_reasons: list[str] = []
    for line in raw.splitlines():
        line = line.strip()
        if not line or line.startswith(b":"):
            continue
        if not line.startswith(b"data:"):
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
            if isinstance(calls, list):
                for call in calls:
                    if not isinstance(call, dict):
                        continue
                    idx = call.get("index")
                    if not isinstance(idx, int):
                        idx = len(tool_calls)
                    current = tool_calls.setdefault(idx, {"id": "", "type": "function", "function": {"name": "", "arguments": ""}})
                    if isinstance(call.get("id"), str):
                        current["id"] += call["id"]
                    if isinstance(call.get("type"), str):
                        current["type"] = call["type"]
                    fn = call.get("function")
                    if isinstance(fn, dict):
                        if isinstance(fn.get("name"), str):
                            current["function"]["name"] += fn["name"]
                        if isinstance(fn.get("arguments"), str):
                            current["function"]["arguments"] += fn["arguments"]
    return {
        "content": "".join(content),
        "reasoning_content": "".join(reasoning),
        "tool_calls": [tool_calls[k] for k in sorted(tool_calls)],
        "done_count": done_count,
        "terminal_count": terminal_count,
        "finish_reasons": finish_reasons,
        "parse_errors": parse_errors,
    }


def _parse_nonstream(raw: bytes) -> dict[str, Any]:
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



def _compact_candidate(candidate: dict[str, Any]) -> dict[str, Any]:
    out = dict(candidate)
    for key in ("content", "reasoning_content"):
        if isinstance(out.get(key), str) and len(out[key]) > 131072:
            out[key] = out[key][:131072]
            out[key + "_truncated"] = True
    calls = out.get("tool_calls")
    if isinstance(calls, list):
        normalized = []
        for call in calls[:64]:
            if not isinstance(call, dict):
                normalized.append(call)
                continue
            item = dict(call)
            fn = item.get("function")
            if isinstance(fn, dict):
                fn = dict(fn)
                if isinstance(fn.get("arguments"), str) and len(fn["arguments"]) > 65536:
                    fn["arguments"] = fn["arguments"][:65536]
                    fn["arguments_truncated"] = True
                item["function"] = fn
            normalized.append(item)
        out["tool_calls"] = normalized
        if len(calls) > 64:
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


def deterministic_l0(request: dict[str, Any], candidate: dict[str, Any], *, status: int, is_stream: bool) -> list[dict[str, Any]]:
    defects: list[dict[str, Any]] = []
    if not 200 <= status < 300:
        defects.append({"code": "PROTOCOL_VIOLATION", "evidence": f"upstream_status={status}"})
    if is_stream:
        if candidate.get("done_count") != 1:
            defects.append({"code": "PROTOCOL_VIOLATION", "evidence": f"done_count={candidate.get('done_count')}"})
        if candidate.get("terminal_count", 0) > 1:
            defects.append({"code": "PROTOCOL_VIOLATION", "evidence": f"terminal_count={candidate.get('terminal_count')}"})
        if candidate.get("parse_errors", 0):
            defects.append({"code": "PROTOCOL_VIOLATION", "evidence": f"sse_parse_errors={candidate.get('parse_errors')}"})
    if candidate.get("reasoning_content"):
        defects.append({"code": "REASONING_LEAK", "evidence": "candidate exposes reasoning_content"})
    allowed = _tool_names_from_request(request)
    calls = candidate.get("tool_calls")
    if isinstance(calls, list):
        for index, call in enumerate(calls):
            if not isinstance(call, dict):
                defects.append({"code": "MALFORMED_TOOL_CALL", "evidence": f"tool_calls[{index}] not object"})
                continue
            fn = call.get("function")
            if not isinstance(fn, dict):
                defects.append({"code": "MALFORMED_TOOL_CALL", "evidence": f"tool_calls[{index}].function missing"})
                continue
            name = fn.get("name")
            if not isinstance(name, str) or not name:
                defects.append({"code": "MALFORMED_TOOL_CALL", "evidence": f"tool_calls[{index}].name invalid"})
            elif name not in allowed:
                defects.append({"code": "UNKNOWN_TOOL", "evidence": f"tool={name}"})
            args = fn.get("arguments")
            if not isinstance(args, str):
                defects.append({"code": "MALFORMED_TOOL_CALL", "evidence": f"tool_calls[{index}].arguments not string"})
            else:
                try:
                    decoded = json.loads(args)
                    if not isinstance(decoded, dict):
                        raise ValueError("arguments not object")
                except Exception:
                    defects.append({"code": "MALFORMED_TOOL_CALL", "evidence": f"tool_calls[{index}].arguments invalid JSON object"})
    return defects


def _compact_request(request: dict[str, Any], max_chars: int = 180000) -> dict[str, Any]:
    # Shadow mode may inspect the complete local request, but the evaluator prompt is
    # bounded. Preserve roles/order and tool definitions until the cap; do not invent
    # summaries or facts.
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
        out["_shadow_truncation"] = {
            "original_message_count": len(messages),
            "included_message_count": len(reduced),
            "policy": "ordered-tail-only-no-summary",
        }
    return out


def _extract_json_content(response: Any) -> str:
    choices = response.get("choices") if isinstance(response, dict) else None
    if not isinstance(choices, list) or not choices or not isinstance(choices[0], dict):
        raise RuntimeError("outbound response has no choices")
    message = choices[0].get("message")
    if not isinstance(message, dict) or not isinstance(message.get("content"), str):
        raise RuntimeError("outbound response has no content")
    text = message["content"].strip()
    if text.startswith("```"):
        lines = text.splitlines()[1:]
        if lines and lines[-1].strip() == "```":
            lines = lines[:-1]
        text = "\n".join(lines).strip()
    return text


class OutboundShadowGate:
    def __init__(self, config: ShadowConfig) -> None:
        config.validate()
        self.config = config
        self._queue: queue.Queue[ShadowItem | None] = queue.Queue(maxsize=config.queue_limit if config.enabled else 1)
        self._lock = threading.Lock()
        self._stopping = threading.Event()
        self._worker: threading.Thread | None = None
        self._counters: dict[str, int] = {
            "scheduled_total": 0,
            "completed_total": 0,
            "accept_total": 0,
            "repair_total": 0,
            "block_total": 0,
            "invalid_total": 0,
            "error_total": 0,
            "dropped_total": 0,
            "oversize_total": 0,
            "l0_defect_total": 0,
        }
        self._last: dict[str, Any] = {
            "request_hash": None,
            "candidate_hash": None,
            "verdict_hash": None,
            "verdict": None,
            "latency_ms": None,
            "error": None,
        }
        if config.enabled:
            self._worker = threading.Thread(target=self._run, daemon=True, name="unified-gateway-outbound-shadow")
            self._worker.start()

    @property
    def max_candidate_bytes(self) -> int:
        return self.config.max_candidate_bytes

    def mark_oversize(self) -> None:
        with self._lock:
            self._counters["oversize_total"] += 1
            self._counters["dropped_total"] += 1

    def submit(self, *, request_id: str, request_body: bytes, candidate_body: bytes, candidate_status: int, content_type: str, is_stream: bool) -> bool:
        if not self.config.enabled:
            return False
        if len(request_body) > self.config.max_request_bytes or len(candidate_body) > self.config.max_candidate_bytes:
            self.mark_oversize()
            return False
        item = ShadowItem(
            request_id=request_id,
            request_body=request_body,
            candidate_body=candidate_body,
            candidate_status=candidate_status,
            content_type=content_type,
            is_stream=is_stream,
            queued_at=time.time(),
        )
        try:
            self._queue.put_nowait(item)
        except queue.Full:
            with self._lock:
                self._counters["dropped_total"] += 1
            return False
        with self._lock:
            self._counters["scheduled_total"] += 1
        return True

    def _http_json(self, payload: dict[str, Any]) -> tuple[int, Any]:
        raw = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode()
        request = urllib.request.Request(
            self.config.endpoint.rstrip("/") + "/v1/chat/completions",
            data=raw,
            headers={"Content-Type": "application/json", "Accept": "application/json", "User-Agent": BUILD_ID},
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=self.config.timeout_seconds) as response:
                body = response.read(8 * 1024 * 1024)
                status = response.status
        except urllib.error.HTTPError as exc:
            body = exc.read(8 * 1024 * 1024)
            status = exc.code
        try:
            return status, json.loads(body)
        except Exception:
            return status, {"raw_sha256": stable_hash_bytes(body), "raw_prefix": body[:256].decode(errors="replace")}

    def _evaluate(self, item: ShadowItem) -> None:
        started = time.time()
        request_hash = stable_hash_bytes(item.request_body)
        candidate_hash = stable_hash_bytes(item.candidate_body)
        try:
            request = json.loads(item.request_body)
            if not isinstance(request, dict):
                raise ValueError("request must be object")
            candidate = _assemble_stream(item.candidate_body) if item.is_stream else _parse_nonstream(item.candidate_body)
            candidate = _compact_candidate(candidate)
            l0 = deterministic_l0(request, candidate, status=item.candidate_status, is_stream=item.is_stream)
            with self._lock:
                self._counters["l0_defect_total"] += len(l0)
            evidence = {
                "schema_version": "1.0",
                "request": _compact_request(request),
                "candidate": candidate,
                "protocol": {
                    "http_status": item.candidate_status,
                    "content_type": item.content_type,
                    "stream": item.is_stream,
                    "request_hash": request_hash,
                    "candidate_hash": candidate_hash,
                },
                "deterministic_l0": l0,
            }
            response_format: dict[str, Any]
            if self.config.structured_output_mode == "json_schema":
                response_format = {
                    "type": "json_schema",
                    "json_schema": {"name": "cursor_outbound_verdict", "strict": True, "schema": GRAMMAR_VERDICT_SCHEMA},
                }
            else:
                response_format = {"type": "json_object"}
            payload = {
                "model": self.config.model_id,
                "messages": [
                    {
                        "role": "system",
                        "content": (
                            "/no_think\nYou are the Cursor BYOK Outbound Quality Agent. Compare the request/contract evidence "
                            "with the Primary candidate. Return exactly one JSON verdict: ACCEPT, REPAIR, or BLOCK. "
                            "Detect false completion, repeated actions without new evidence, malformed/unknown tool calls, "
                            "reasoning/system leakage, branch contamination, incomplete required artifacts, and output-mode mismatch. "
                            "A Repair Packet may list defects and constraints only. Never provide a replacement answer, code, patch, "
                            "tool call, function name, or tool arguments. Deterministic L0 defects are authoritative protocol evidence."
                        ),
                    },
                    {"role": "user", "content": json.dumps(evidence, ensure_ascii=False, separators=(",", ":"))},
                ],
                "temperature": 0,
                "max_tokens": 2048,
                "stream": False,
                "chat_template_kwargs": {"enable_thinking": False},
                "response_format": response_format,
            }
            status, response = self._http_json(payload)
            if status != 200:
                raise RuntimeError(f"outbound_http_{status}")
            verdict = validate_verdict(json.loads(_extract_json_content(response)))
            verdict_name = verdict["verdict"]
            latency_ms = int((time.time() - started) * 1000)
            with self._lock:
                self._counters["completed_total"] += 1
                self._counters[verdict_name.lower() + "_total"] += 1
                self._last = {
                    "request_hash": request_hash,
                    "candidate_hash": candidate_hash,
                    "verdict_hash": hashlib.sha256(canonical_json(verdict)).hexdigest(),
                    "verdict": verdict_name,
                    "latency_ms": latency_ms,
                    "error": None,
                }
        except Exception as exc:
            latency_ms = int((time.time() - started) * 1000)
            with self._lock:
                self._counters["error_total"] += 1
                self._last = {
                    "request_hash": request_hash,
                    "candidate_hash": candidate_hash,
                    "verdict_hash": None,
                    "verdict": None,
                    "latency_ms": latency_ms,
                    "error": type(exc).__name__,
                }
        finally:
            # Do not persist request/candidate/verdict plaintext. Local references are
            # released after each evaluation; safe_status exposes hashes/counters only.
            item.request_body = b""
            item.candidate_body = b""

    def _run(self) -> None:
        while not self._stopping.is_set():
            try:
                item = self._queue.get(timeout=0.5)
            except queue.Empty:
                continue
            if item is None:
                break
            try:
                self._evaluate(item)
            finally:
                self._queue.task_done()

    def shutdown(self) -> None:
        self._stopping.set()
        if self._worker is not None:
            try:
                self._queue.put_nowait(None)
            except queue.Full:
                pass
            self._worker.join(timeout=2)

    def safe_status(self) -> dict[str, Any]:
        with self._lock:
            counters = dict(self._counters)
            last = dict(self._last)
        return {
            "enabled": self.config.enabled,
            "mode": "shadow-observe-only",
            "live_publication_gate_attached": False,
            "candidate_publication_blocked": False,
            "repair_enabled": False,
            "endpoint": self.config.endpoint,
            "profile_id": self.config.profile_id,
            "model_generation_id": self.config.model_generation_id,
            "structured_output_mode": self.config.structured_output_mode,
            "queue_limit": self.config.queue_limit,
            "queue_depth": self._queue.qsize() if self.config.enabled else 0,
            "max_request_bytes": self.config.max_request_bytes,
            "max_candidate_bytes": self.config.max_candidate_bytes,
            "plaintext_retained": False,
            "counters": counters,
            "last": last,
        }
