from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import time
from pathlib import Path
from typing import Any

PROTOCOL = "context-contract/1"
TOOL_PLAN_BINDING_PROTOCOL = "tool-plan-binding/1"
TOOL_PLAN_BINDING_FIELD = "_unified_gateway_tool_plan_binding"
EXTENSION_KEY = "_unified_gateway"
ISSUER = "unified-gateway-inbound"
AUDIENCE = "unified-gateway-primary"
FORBIDDEN_EXTERNAL_BODY_KEYS = {
    EXTENSION_KEY,
    "_cursor_inbound_contract",
    "_cursor_inbound_contract_transport",
    "_gateway_tool_contract_binding",
    "_gateway_tool_plan",
    "_unified_gateway_tool_plan_binding",
}
FORBIDDEN_EXTERNAL_HEADER_PREFIXES = (
    "x-cursor-inbound-contract-",
    "x-primary-inbound-",
    "x-unified-gateway-internal-",
)
FORBIDDEN_CONTRACT_KEYS = {
    "answer", "final_answer", "replacement_answer", "code", "tool_args",
    "tool_arguments", "tool_calls", "function_arguments", "repair_answer",
}
REQUIRED_CONTRACT_KEYS = {
    "schema_version", "contract_kind", "objective", "hard_constraints", "output_mode",
    "tool_chains", "execution_graph", "verified_artifacts", "completed",
    "unfinished", "blockers", "context_budget_plan", "uncertainty",
}


def canonical_json(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")


def stable_hash(value: Any) -> str:
    return hashlib.sha256(canonical_json(value)).hexdigest()


def load_hmac_key(path: Path) -> bytes:
    raw = path.read_text(encoding="utf-8").strip()
    try:
        key = bytes.fromhex(raw)
    except ValueError as exc:
        raise ValueError("context contract HMAC key must be hexadecimal") from exc
    if len(key) != 32:
        raise ValueError("context contract HMAC key must be exactly 32 bytes")
    return key


def key_id(key: bytes) -> str:
    return hashlib.sha256(key).hexdigest()


def sign_envelope(unsigned_envelope: dict[str, Any], key: bytes) -> str:
    return "hmac-sha256:" + hmac.new(key, canonical_json(unsigned_envelope), hashlib.sha256).hexdigest()


def create_envelope(
    *,
    original_request: dict[str, Any],
    inbound_contract_hash: str,
    context_contract: dict[str, Any],
    source_pack_sha256: str,
    profile_id: str,
    model_generation_id: int,
    key: bytes,
    ttl_seconds: int,
    now: float | None = None,
) -> dict[str, Any]:
    issued_at = int(now if now is not None else time.time())
    unsigned = {
        "protocol": PROTOCOL,
        "issuer": ISSUER,
        "audience": AUDIENCE,
        "key_id": key_id(key),
        "issued_at": issued_at,
        "expires_at": issued_at + ttl_seconds,
        "nonce": secrets.token_hex(24),
        "request_hash": stable_hash(original_request),
        "messages_hash": stable_hash(original_request.get("messages")),
        "tools_hash": stable_hash(original_request.get("tools")),
        "inbound_contract_hash": inbound_contract_hash,
        "context_contract_hash": stable_hash(context_contract),
        "source_pack_sha256": source_pack_sha256,
        "profile_id": profile_id,
        "model_generation_id": int(model_generation_id),
        "contract": context_contract,
    }
    return {**unsigned, "signature": sign_envelope(unsigned, key)}


def create_tool_plan_binding_envelope(
    binding: dict[str, Any],
    key: bytes,
    *,
    now: float | None = None,
) -> dict[str, Any]:
    issued_at = int(now if now is not None else time.time())
    unsigned = {
        "protocol": TOOL_PLAN_BINDING_PROTOCOL,
        "issuer": ISSUER,
        "audience": AUDIENCE,
        "key_id": key_id(key),
        "issued_at": issued_at,
        "binding": dict(binding),
    }
    return {**unsigned, "signature": sign_envelope(unsigned, key)}


def open_tool_plan_binding_envelope(
    envelope: Any,
    key: bytes,
    *,
    now: float | None = None,
    ttl_seconds: int = 300,
) -> dict[str, Any]:
    if not isinstance(envelope, dict):
        raise ValueError("tool plan binding envelope must be an object")
    signature = envelope.get("signature")
    if not isinstance(signature, str) or not signature.startswith("hmac-sha256:"):
        raise ValueError("tool plan binding HMAC is missing")
    unsigned = dict(envelope)
    unsigned.pop("signature", None)
    expected = sign_envelope(unsigned, key)
    if not hmac.compare_digest(signature, expected):
        raise ValueError("tool plan binding HMAC verification failed")
    if (
        envelope.get("protocol") != TOOL_PLAN_BINDING_PROTOCOL
        or envelope.get("issuer") != ISSUER
        or envelope.get("audience") != AUDIENCE
    ):
        raise ValueError("tool plan binding protocol mismatch")
    if envelope.get("key_id") != key_id(key):
        raise ValueError("tool plan binding key id mismatch")
    issued = envelope.get("issued_at")
    current = float(now if now is not None else time.time())
    if not isinstance(issued, (int, float)):
        raise ValueError("tool plan binding issued_at is invalid")
    if issued > current + 5 or current - float(issued) > ttl_seconds:
        raise ValueError("tool plan binding is expired")
    binding = envelope.get("binding")
    if not isinstance(binding, dict):
        raise ValueError("tool plan binding payload is invalid")
    return dict(binding)


def attach_envelope(original_request: dict[str, Any], envelope: dict[str, Any]) -> dict[str, Any]:
    if any(key in original_request for key in FORBIDDEN_EXTERNAL_BODY_KEYS):
        raise ValueError("request contains reserved Unified Gateway internal field")
    out = dict(original_request)
    out[EXTENSION_KEY] = envelope
    return out


def reject_external_internal_fields(body: dict[str, Any], headers: Any) -> None:
    for key in FORBIDDEN_EXTERNAL_BODY_KEYS:
        if key in body:
            raise ValueError(f"reserved internal field is not allowed: {key}")
    for name in headers.keys():
        lower = str(name).lower()
        if any(lower.startswith(prefix) for prefix in FORBIDDEN_EXTERNAL_HEADER_PREFIXES):
            raise ValueError(f"reserved internal header is not allowed: {name}")
