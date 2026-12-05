from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
from typing import Any

import httpx

MAX_SEMANTIC_RESPONSE_BYTES = 8 * 1024 * 1024


@dataclass(frozen=True, slots=True)
class SemanticProtocolError(RuntimeError):
    reason: str
    content_type: str
    body_bytes: int
    body_sha256: str

    def __str__(self) -> str:
        return self.reason


def response_metadata(response: httpx.Response) -> dict[str, Any]:
    raw = bytes(response.content)
    return {
        "http_status": int(response.status_code),
        "content_type": str(response.headers.get("content-type", ""))[:128],
        "body_bytes": len(raw),
        "body_sha256": hashlib.sha256(raw).hexdigest(),
    }


def _protocol_error(response: httpx.Response, reason: str) -> SemanticProtocolError:
    meta = response_metadata(response)
    return SemanticProtocolError(
        reason=reason,
        content_type=str(meta["content_type"]),
        body_bytes=int(meta["body_bytes"]),
        body_sha256=str(meta["body_sha256"]),
    )


def decode_openai_chat_response(response: httpx.Response) -> tuple[dict[str, Any], str]:
    """Decode one bounded OpenAI-compatible chat response.

    The primary contract is a JSON object. A narrowly scoped SSE compatibility
    branch is accepted because some llama.cpp builds have returned `data:` frames
    even when `stream=false`. No arbitrary text extraction or partial/truncated
    JSON recovery is allowed.
    """
    raw = bytes(response.content)
    if not raw:
        raise _protocol_error(response, "empty_semantic_response")
    if len(raw) > MAX_SEMANTIC_RESPONSE_BYTES:
        raise _protocol_error(response, "oversize_semantic_response")

    normalized = raw
    if normalized.startswith(b"\xef\xbb\xbf"):
        normalized = normalized[3:]
    normalized = normalized.strip()

    try:
        value = json.loads(normalized)
    except json.JSONDecodeError:
        value = None
    if isinstance(value, dict):
        return value, "json"
    if value is not None:
        raise _protocol_error(response, "semantic_response_not_object")

    events: list[dict[str, Any]] = []
    saw_data = False
    for line in normalized.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith(b":"):
            continue
        if not stripped.startswith(b"data:"):
            raise _protocol_error(response, "malformed_semantic_transport_json")
        saw_data = True
        payload = stripped[5:].strip()
        if payload == b"[DONE]":
            continue
        try:
            event = json.loads(payload)
        except json.JSONDecodeError as exc:
            raise _protocol_error(response, "malformed_semantic_sse_event") from exc
        if not isinstance(event, dict):
            raise _protocol_error(response, "semantic_sse_event_not_object")
        events.append(event)
    if saw_data and events:
        for event in reversed(events):
            choices = event.get("choices")
            if isinstance(choices, list) and choices:
                return event, "sse-compat"
        raise _protocol_error(response, "semantic_sse_missing_choices")

    raise _protocol_error(response, "malformed_semantic_transport_json")
