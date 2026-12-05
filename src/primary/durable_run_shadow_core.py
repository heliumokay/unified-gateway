#!/usr/bin/env python3
from __future__ import annotations

import base64
import hashlib
import json
import math
from dataclasses import dataclass
from typing import Any, Iterable, Mapping

PROTOCOL_DOMAIN = "unified-gateway-durable-run/v1"
AGENT_RUN_DOMAIN = f"{PROTOCOL_DOMAIN}/agent-run-anchor"
RUN_STEP_DOMAIN = f"{PROTOCOL_DOMAIN}/run-step-key"
BRANCH_IDENTITY_DOMAIN = f"{PROTOCOL_DOMAIN}/branch-identity"
ACTOR_IDENTITY_DOMAIN = f"{PROTOCOL_DOMAIN}/actor-identity"
COMPAT_IDENTITY_DOMAIN = f"{PROTOCOL_DOMAIN}/model-adapter-compatibility"
FRONTIER_VERSION = "v1"
SNAPSHOT_PROFILE = "model-visible-input/shadow-shadow-v1"
GENERATION_PARAMETERS_PROFILE = "canonical-generation-parameters/shadow-shadow-v1"
IDENTITY_PROFILE = "baseline-execution-graph-shadow-shadow-v1"
MAX_SAFE_INTEGER = 9007199254740991

# These are separated from the model-visible input snapshot because the
# protocol gives generation parameters their own digest. Unknown fields remain
# in the snapshot conservatively, which can create a new shadow Step but can
# never create false reuse.
GENERATION_PARAMETER_KEYS = frozenset({
    "max_tokens", "max_completion_tokens", "temperature", "top_p", "top_k",
    "min_p", "typical_p", "tfs_z", "seed", "stop", "n", "logprobs",
    "top_logprobs", "presence_penalty", "frequency_penalty", "repeat_penalty",
    "min_keep", "reasoning_effort",
})

# Pure transport/accounting fields that do not change model semantic input.
TRANSPORT_ONLY_KEYS = frozenset({
    "stream", "stream_options", "user", "metadata", "store", "service_tier",
})


class ShadowIdentityError(ValueError):
    pass


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _require_unicode_scalar_string(value: str) -> None:
    for ch in value:
        cp = ord(ch)
        if 0xD800 <= cp <= 0xDFFF:
            raise ShadowIdentityError("JCS string contains lone surrogate")


def _string_json(value: str) -> str:
    _require_unicode_scalar_string(value)
    # CPython's encoder with ensure_ascii=False emits the RFC8259 escaping form
    # required by JCS for ordinary Unicode scalar strings. Lone surrogates are
    # rejected above rather than serialized.
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def _utf16_sort_key(value: str) -> bytes:
    _require_unicode_scalar_string(value)
    return value.encode("utf-16-be")


def _ecmascript_number(value: int | float) -> str:
    if isinstance(value, bool):
        raise ShadowIdentityError("boolean is not a JCS number")
    if isinstance(value, int):
        if abs(value) > MAX_SAFE_INTEGER:
            raise ShadowIdentityError("integer exceeds interoperable IEEE-754 safe range")
        return str(value)
    if not isinstance(value, float) or not math.isfinite(value):
        raise ShadowIdentityError("JCS number must be finite IEEE-754")
    if value == 0.0:
        return "0"

    negative = value < 0
    x = -value if negative else value
    s = repr(x).lower()
    if "e" in s:
        mantissa, exp_text = s.split("e", 1)
        exp = int(exp_text)
    else:
        mantissa, exp = s, 0

    if "." in mantissa:
        integer, fraction = mantissa.split(".", 1)
    else:
        integer, fraction = mantissa, ""
    digits = (integer + fraction).lstrip("0") or "0"
    expolicy0 = exp - len(fraction)

    # Normalize coefficient without changing numeric value.
    while len(digits) > 1 and digits.endswith("0"):
        digits = digits[:-1]
        expolicy0 += 1

    use_scientific = x >= 1e21 or x < 1e-6
    if use_scientific:
        exponent = expolicy0 + len(digits) - 1
        coeff = digits[0]
        if len(digits) > 1:
            coeff += "." + digits[1:]
        sign = "+" if exponent >= 0 else ""
        out = f"{coeff}e{sign}{exponent}"
    else:
        point = len(digits) + expolicy0
        if point <= 0:
            out = "0." + ("0" * (-point)) + digits
        elif point >= len(digits):
            out = digits + ("0" * (point - len(digits)))
        else:
            out = digits[:point] + "." + digits[point:]
    return "-" + out if negative else out


def jcs_dumps(value: Any) -> str:
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return _ecmascript_number(value)
    if isinstance(value, str):
        return _string_json(value)
    if isinstance(value, list):
        return "[" + ",".join(jcs_dumps(item) for item in value) + "]"
    if isinstance(value, dict):
        for key in value:
            if not isinstance(key, str):
                raise ShadowIdentityError("JCS object member names must be strings")
        ordered = sorted(value.keys(), key=_utf16_sort_key)
        return "{" + ",".join(_string_json(key) + ":" + jcs_dumps(value[key]) for key in ordered) + "}"
    raise ShadowIdentityError(f"unsupported JCS type: {type(value).__name__}")


def jcs_bytes(value: Any) -> bytes:
    return jcs_dumps(value).encode("utf-8")


def _json_object(value: Mapping[str, Any] | bytes | bytearray | memoryview) -> dict[str, Any]:
    if isinstance(value, Mapping):
        return dict(value)
    try:
        parsed = json.loads(bytes(value))
    except Exception as exc:
        raise ShadowIdentityError("request body is not a JSON object") from exc
    if not isinstance(parsed, dict):
        raise ShadowIdentityError("request body is not a JSON object")
    return parsed


def _messages(request: Mapping[str, Any]) -> list[dict[str, Any]]:
    raw = request.get("messages")
    if not isinstance(raw, list):
        raise ShadowIdentityError("request messages must be an array")
    out: list[dict[str, Any]] = []
    for item in raw:
        if not isinstance(item, dict):
            raise ShadowIdentityError("message must be an object")
        out.append(item)
    return out


def _branch_identity(execution_id: str, branch_id: str) -> str:
    payload = [BRANCH_IDENTITY_DOMAIN, str(execution_id), str(branch_id)]
    return sha256_hex(jcs_bytes(payload))


def _actor_identity(execution_id: str, node_id: str, parent_node_id: str | None) -> str:
    # Current signed execution identity has no distinct actor/subagent field.
    # SHADOW maps Graph node lineage to the actor/subagent dimension and
    # advertises this mapping explicitly as IDENTITY_PROFILE.
    payload = [ACTOR_IDENTITY_DOMAIN, str(execution_id), str(node_id), str(parent_node_id or "")]
    return sha256_hex(jcs_bytes(payload))


def branch_identity_digest(execution_id: str, branch_id: str) -> str:
    """Public deterministic branch digest shared by RunLedger reconciliation.

    This is the exact identity transform used by AgentRun derivation.  Exposing
    it avoids a second hashing implementation in Execution Graph while keeping
    raw graph identifiers out of the RunLedger.
    """
    return _branch_identity(execution_id, branch_id)


def actor_identity_digest(execution_id: str, node_id: str, parent_node_id: str | None) -> str:
    """Public deterministic actor/subagent digest used for reconciliation."""
    return _actor_identity(execution_id, node_id, parent_node_id)


def deterministic_request_execution_id(request_hash: str) -> str:
    """Return the durable execution identity for a headerless signed request.

    An HTTP transaction id identifies one transport attempt and must never be
    used as AgentRun identity. Inbound's authenticated canonical request hash is
    stable across exact retries, so it is the idempotency authority when no
    explicit or tool-owner identity exists.
    """
    value = str(request_hash)
    if len(value) != 64 or any(ch not in "0123456789abcdef" for ch in value):
        raise ShadowIdentityError("request_hash must be a lowercase SHA-256 digest")
    return "request:" + value


def _latest_real_user_prefix(request: Mapping[str, Any]) -> tuple[list[dict[str, Any]], int]:
    messages = _messages(request)
    boundary = -1
    for idx, message in enumerate(messages):
        if message.get("role") == "user":
            boundary = idx
    if boundary < 0:
        raise ShadowIdentityError("no real user boundary found")
    return messages[: boundary + 1], boundary


def derive_agent_run_anchor(
    request: Mapping[str, Any] | bytes | bytearray | memoryview,
    *,
    execution_id: str,
    node_id: str,
    branch_id: str,
    parent_node_id: str | None,
) -> dict[str, Any]:
    obj = _json_object(request)
    prefix, boundary = _latest_real_user_prefix(obj)
    branch_identity = _branch_identity(execution_id, branch_id)
    actor_identity = _actor_identity(execution_id, node_id, parent_node_id)
    anchor_material = {
        "domain": AGENT_RUN_DOMAIN,
        "branch_identity": branch_identity,
        "actor_identity": actor_identity,
        "transcript_prefix": prefix,
    }
    anchor = sha256_hex(jcs_bytes(anchor_material))
    return {
        "agent_run_anchor": anchor,
        "branch_identity_sha256": branch_identity,
        "actor_identity_sha256": actor_identity,
        "latest_real_user_boundary_index": boundary,
        "agent_run_identity_profile": IDENTITY_PROFILE,
    }


def split_backend_request(backend_obj: Mapping[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    snapshot: dict[str, Any] = {}
    generation: dict[str, Any] = {}
    for key, value in backend_obj.items():
        if key == "model" or key in TRANSPORT_ONLY_KEYS:
            continue
        if key in GENERATION_PARAMETER_KEYS:
            generation[key] = value
            continue
        snapshot[key] = value
    return snapshot, generation


def canonical_input_snapshot_hash(backend_obj: Mapping[str, Any]) -> tuple[str, int]:
    snapshot, _ = split_backend_request(backend_obj)
    raw = jcs_bytes({"profile": SNAPSHOT_PROFILE, "payload": snapshot})
    return sha256_hex(raw), len(raw)


def canonical_generation_parameters_digest(backend_obj: Mapping[str, Any]) -> str:
    _, generation = split_backend_request(backend_obj)
    return sha256_hex(jcs_bytes({"profile": GENERATION_PARAMETERS_PROFILE, "parameters": generation}))


def graph_result_content_bytes(content: Any) -> bytes:
    # This deliberately mirrors the existing Execution Graph's accepted result
    # normalization. It is *not* a second JCS canonicalizer.
    return json.dumps(content, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _opaque_tool_id_sha(value: Any) -> str:
    if not isinstance(value, str) or not value:
        raise ShadowIdentityError("tool_call_id must be a non-empty string")
    return sha256_hex(value.encode("utf-8"))


def _current_tool_frontier(messages: list[dict[str, Any]]) -> list[tuple[int, dict[str, Any]]]:
    idx = len(messages) - 1
    frontier: list[tuple[int, dict[str, Any]]] = []
    while idx >= 0:
        message = messages[idx]
        role = message.get("role")
        if role in {"system", "developer"}:
            idx -= 1
            continue
        if role != "tool":
            break
        frontier.append((idx, message))
        idx -= 1
    frontier.reverse()
    return frontier


def _tool_name_for_id(messages: list[dict[str, Any]], tool_message_index: int, tool_call_id: str) -> str:
    for message in reversed(messages[:tool_message_index]):
        if message.get("role") != "assistant":
            continue
        calls = message.get("tool_calls")
        if not isinstance(calls, list):
            continue
        for call in calls:
            if not isinstance(call, dict) or call.get("id") != tool_call_id:
                continue
            fn = call.get("function")
            if isinstance(fn, dict) and isinstance(fn.get("name"), str) and fn["name"].strip():
                return fn["name"].strip()
    raise ShadowIdentityError("verified tool result has no matching transcript tool name")


def _b64url_no_pad(text: str) -> str:
    return base64.urlsafe_b64encode(text.encode("utf-8")).decode("ascii").rstrip("=")


def verified_tool_frontier_digest(
    request: Mapping[str, Any] | bytes | bytearray | memoryview,
    *,
    verified_tool_results: Iterable[Mapping[str, Any]] | None = None,
    assume_opened_transaction_means_verified: bool = False,
    historical_context_only: bool = False,
) -> tuple[str, int]:
    obj = _json_object(request)
    messages = _messages(obj)
    frontier = _current_tool_frontier(messages)
    if not frontier:
        return sha256_hex(b"v1:empty"), 0
    if historical_context_only:
        return sha256_hex(b"v1:historical-tool-context-only"), 0

    verified_hashes: set[str] = set()
    if verified_tool_results is not None:
        for item in verified_tool_results:
            value = item.get("tool_call_id_sha256") if isinstance(item, Mapping) else None
            if isinstance(value, str) and len(value) == 64:
                verified_hashes.add(value)

    tuples: list[str] = []
    seen_ids: set[str] = set()
    for index, message in frontier:
        tool_call_id = message.get("tool_call_id")
        key = _opaque_tool_id_sha(tool_call_id)
        if key in seen_ids:
            # Execution Graph treats identical duplicate results in one frontier
            # idempotently; a shadow digest includes each authority identity once.
            continue
        seen_ids.add(key)
        if not assume_opened_transaction_means_verified and key not in verified_hashes:
            raise ShadowIdentityError("current tool frontier is not Graph-verified")
        tool_name = _tool_name_for_id(messages, index, str(tool_call_id))
        result_sha = sha256_hex(graph_result_content_bytes(message.get("content")))
        status = "RESULT_OBSERVED"
        tuples.append(
            _b64url_no_pad(str(tool_call_id))
            + ":"
            + _b64url_no_pad(tool_name)
            + ":"
            + result_sha
            + ":"
            + _b64url_no_pad(status)
        )
    return sha256_hex(("v1:" + "|".join(tuples)).encode("utf-8")), len(tuples)


def model_adapter_compatibility_identity(
    *,
    canonical_model_sha256: str,
    adapter_id: str,
    adapter_build: str,
) -> str:
    material = {
        "domain": COMPAT_IDENTITY_DOMAIN,
        "canonical_model_sha256": canonical_model_sha256,
        "adapter_id": adapter_id,
        "adapter_build": adapter_build,
        "snapshot_profile": SNAPSHOT_PROFILE,
        "frontier_version": FRONTIER_VERSION,
        "identity_profile": IDENTITY_PROFILE,
    }
    return sha256_hex(jcs_bytes(material))


def derive_run_step_identity(
    *,
    original_request: Mapping[str, Any] | bytes | bytearray | memoryview,
    backend_obj: Mapping[str, Any],
    execution_id: str,
    node_id: str,
    branch_id: str,
    parent_node_id: str | None,
    evidence_generation: int,
    verified_tool_results: Iterable[Mapping[str, Any]] | None,
    canonical_model_sha256: str,
    adapter_id: str,
    adapter_build: str,
    assume_opened_transaction_means_verified: bool = False,
    agent_run_anchor_override: str | None = None,
    historical_tool_frontier_context_only: bool = False,
) -> dict[str, Any]:
    anchor = derive_agent_run_anchor(
        original_request,
        execution_id=execution_id,
        node_id=node_id,
        branch_id=branch_id,
        parent_node_id=parent_node_id,
    )
    if agent_run_anchor_override is not None:
        effective_anchor = str(agent_run_anchor_override)
        if len(effective_anchor) != 64 or any(ch not in "0123456789abcdef" for ch in effective_anchor):
            raise ShadowIdentityError("agent_run_anchor_override must be a lowercase SHA-256 digest")
        anchor = {**anchor, "agent_run_anchor": effective_anchor}
    snapshot_hash, snapshot_bytes = canonical_input_snapshot_hash(backend_obj)
    frontier_hash, frontier_count = verified_tool_frontier_digest(
        original_request,
        verified_tool_results=verified_tool_results,
        assume_opened_transaction_means_verified=assume_opened_transaction_means_verified,
        historical_context_only=historical_tool_frontier_context_only,
    )
    gen_hash = canonical_generation_parameters_digest(backend_obj)
    compat = model_adapter_compatibility_identity(
        canonical_model_sha256=canonical_model_sha256,
        adapter_id=adapter_id,
        adapter_build=adapter_build,
    )
    material = {
        "domain": RUN_STEP_DOMAIN,
        "agent_run_anchor": anchor["agent_run_anchor"],
        "branch_identity": anchor["branch_identity_sha256"],
        "node_identity": sha256_hex(str(node_id).encode("utf-8")),
        "canonical_input_snapshot_hash": snapshot_hash,
        "verified_tool_frontier_digest": frontier_hash,
        "evidence_generation": int(evidence_generation),
        "canonical_generation_parameters_digest": gen_hash,
        "model_adapter_compatibility_identity": compat,
    }
    step_key = sha256_hex(jcs_bytes(material))
    return {
        **anchor,
        "run_step_key": step_key,
        "canonical_input_snapshot_hash": snapshot_hash,
        "canonical_input_snapshot_bytes": snapshot_bytes,
        "verified_tool_frontier_digest": frontier_hash,
        "verified_tool_frontier_count": frontier_count,
        "evidence_generation": int(evidence_generation),
        "canonical_generation_parameters_digest": gen_hash,
        "model_adapter_compatibility_identity": compat,
        "jcs_profile": "RFC8785-shadow-implementation-v1",
        "plaintext_retained": False,
    }
