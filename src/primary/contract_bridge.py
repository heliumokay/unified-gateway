#!/usr/bin/env python3
from __future__ import annotations

from dataclasses import dataclass
import hashlib
from contextlib import closing
import hmac
import json
import re
from pathlib import Path
import sqlite3
import threading
import time
from typing import Any, Mapping

from context_contract import (
    AUDIENCE,
    EXTENSION_KEY,
    FORBIDDEN_CONTRACT_KEYS,
    ISSUER,
    PROTOCOL,
    REQUIRED_CONTRACT_KEYS,
    canonical_json,
    key_id,
    load_hmac_key,
    stable_hash,
)

EVIDENCE_LEVELS = {"explicit", "deterministic", "inferred"}

SIGNED_IDENTITY_FIELDS = {"execution_id", "node_id", "branch_id", "parent_node_id"}
SIGNED_IDENTITY_RE = re.compile(r"^[A-Za-z0-9._:-]{1,256}$")




def _validate_transport_trace(value: Any) -> dict[str, str]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ContractBridgeError(400, "invalid_transport_trace", "signed transport trace is invalid")
    allowed = {"edge_transaction_id"}
    if set(value) - allowed:
        raise ContractBridgeError(400, "invalid_transport_trace", "signed transport trace has unsupported fields")
    edge_id = value.get("edge_transaction_id")
    if not isinstance(edge_id, str) or not edge_id.startswith("edge-") or len(edge_id.encode("utf-8")) > 256:
        raise ContractBridgeError(400, "invalid_transport_trace", "invalid edge_transaction_id")
    return {"edge_transaction_id": edge_id}

def _validate_execution_obligation(value: Any) -> dict[str, str] | None:
    if value is None:
        return None
    try:
        from shared.execution_adapter import validate_sealed_obligation

        sealed = validate_sealed_obligation(value)
    except ValueError as exc:
        raise ContractBridgeError(400, "invalid_execution_obligation", "signed execution obligation is invalid") from exc
    return sealed


def _validate_signed_execution_identity(value: Any) -> dict[str, str]:
    if value is None:
        return {}
    if not isinstance(value, dict) or set(value) - SIGNED_IDENTITY_FIELDS:
        raise ContractBridgeError(400, "invalid_signed_execution_identity", "signed execution identity is invalid")
    out: dict[str, str] = {}
    for name, item in value.items():
        if not isinstance(item, str) or not SIGNED_IDENTITY_RE.fullmatch(item):
            raise ContractBridgeError(400, "invalid_signed_execution_identity", f"invalid signed execution identity field: {name}")
        out[name] = item
    return out


_TOOL_PLAN_BINDING_HASH_FIELDS = (
    "plan_sha256",
    "original_tools_sha256",
    "backend_tools_sha256",
    "tool_choice_sha256",
    "capability_sha256",
)
_TOOL_PLAN_BINDING_TEXT_FIELDS = ("compiler_version", "template_version")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")


def _validate_tool_plan_binding(value: Any) -> dict[str, str]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ContractBridgeError(400, "invalid_tool_plan_binding", "tool_plan_binding must be an object")
    allowed = set(_TOOL_PLAN_BINDING_HASH_FIELDS) | set(_TOOL_PLAN_BINDING_TEXT_FIELDS)
    if set(value) - allowed:
        raise ContractBridgeError(400, "invalid_tool_plan_binding", "tool_plan_binding has unsupported fields")
    out: dict[str, str] = {}
    for name in _TOOL_PLAN_BINDING_HASH_FIELDS:
        item = value.get(name)
        if not isinstance(item, str) or not _HEX64.fullmatch(item):
            raise ContractBridgeError(400, "invalid_tool_plan_binding", f"invalid tool_plan_binding.{name}")
        out[name] = item
    for name in _TOOL_PLAN_BINDING_TEXT_FIELDS:
        item = value.get(name)
        if not isinstance(item, str) or not item or len(item.encode("utf-8")) > 256:
            raise ContractBridgeError(400, "invalid_tool_plan_binding", f"invalid tool_plan_binding.{name}")
        out[name] = item
    return out


class ContractBridgeError(ValueError):
    def __init__(self, status: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message


@dataclass(frozen=True, slots=True)
class BridgeResult:
    body: bytes
    original_body: bytes
    accepted: bool
    context_contract: dict[str, Any]
    envelope_metadata: dict[str, Any]
    contract_hash: str
    request_hash: str
    profile_id: str
    model_generation_id: int
    system_coalesced: bool
    prompt_augmentation: str

    def response_headers(self) -> dict[str, str]:
        return {
            "X-Primary-Inbound-Contract": "accepted",
            "X-Primary-Inbound-Contract-Hash": self.contract_hash,
            "X-Primary-Inbound-Original-Messages-Preserved": "true",
            "X-Primary-Inbound-Prompt-Augmentation": self.prompt_augmentation,
            "X-Primary-Inbound-System-Coalesced": "true" if self.system_coalesced else "false",
        }


class ReplayStore:
    """Persistent nonce consumption without storing request or contract plaintext."""

    def __init__(self, path: Path, clock=time.time) -> None:
        if not path.is_absolute():
            raise ValueError("replay database path must be absolute")
        self.path = path
        self.clock = clock
        self._lock = threading.Lock()
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        self._initialize()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.path), timeout=10.0, isolation_level=None)
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=FULL")
        conn.execute("PRAGMA busy_timeout=10000")
        return conn

    def _initialize(self) -> None:
        with closing(self._connect()) as conn:
            conn.execute(
                "CREATE TABLE IF NOT EXISTS consumed_nonce ("
                "nonce_hash TEXT PRIMARY KEY, expires_at REAL NOT NULL, consumed_at REAL NOT NULL)"
            )
        try:
            self.path.chmod(0o600)
        except FileNotFoundError:
            pass

    def consume(self, nonce: str, expires_at: float) -> None:
        now = float(self.clock())
        nonce_hash = hashlib.sha256(nonce.encode("utf-8")).hexdigest()
        with self._lock, closing(self._connect()) as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                conn.execute("DELETE FROM consumed_nonce WHERE expires_at < ?", (now,))
                conn.execute(
                    "INSERT INTO consumed_nonce(nonce_hash, expires_at, consumed_at) VALUES(?,?,?)",
                    (nonce_hash, float(expires_at), now),
                )
                conn.execute("COMMIT")
            except sqlite3.IntegrityError as exc:
                conn.execute("ROLLBACK")
                raise ContractBridgeError(409, "context_contract_replay", "context contract nonce already consumed") from exc
            except Exception:
                conn.execute("ROLLBACK")
                raise


def _walk_forbidden(value: Any) -> None:
    if isinstance(value, dict):
        for key, item in value.items():
            if str(key).lower() in FORBIDDEN_CONTRACT_KEYS:
                raise ContractBridgeError(400, "context_contract_authority_violation", f"forbidden contract key: {key}")
            _walk_forbidden(item)
    elif isinstance(value, list):
        for item in value:
            _walk_forbidden(item)


def _validate_fact(value: Any, label: str) -> None:
    if not isinstance(value, dict):
        raise ContractBridgeError(400, "invalid_context_contract", f"{label} must be an object")
    if not isinstance(value.get("text"), str) or not value["text"].strip():
        raise ContractBridgeError(400, "invalid_context_contract", f"{label}.text is required")
    source_ids = value.get("source_ids")
    if not isinstance(source_ids, list) or not source_ids or any(not isinstance(x, str) or not x for x in source_ids):
        raise ContractBridgeError(400, "invalid_context_contract", f"{label}.source_ids is invalid")


def _validate_contract(contract: Any, max_bytes: int) -> dict[str, Any]:
    if not isinstance(contract, dict):
        raise ContractBridgeError(400, "invalid_context_contract", "context contract must be an object")
    if len(canonical_json(contract)) > max_bytes:
        raise ContractBridgeError(413, "context_contract_too_large", "context contract exceeds configured size")
    if contract.get("schema_version") != "1.0":
        raise ContractBridgeError(400, "invalid_context_contract", "unsupported context contract schema")
    if contract.get("contract_kind") not in {"passthrough", "structured"}:
        raise ContractBridgeError(400, "invalid_context_contract", "invalid contract_kind")
    missing = sorted(REQUIRED_CONTRACT_KEYS - set(contract))
    if missing:
        raise ContractBridgeError(400, "invalid_context_contract", "missing fields: " + ",".join(missing))
    _walk_forbidden(contract)
    _validate_fact(contract.get("objective"), "objective")
    _validate_fact(contract.get("output_mode"), "output_mode")
    for label in ("hard_constraints", "verified_artifacts", "completed", "unfinished", "blockers"):
        values = contract.get(label)
        if not isinstance(values, list):
            raise ContractBridgeError(400, "invalid_context_contract", f"{label} must be an array")
        for idx, item in enumerate(values):
            _validate_fact(item, f"{label}[{idx}]")
    tool_chains = contract.get("tool_chains")
    if not isinstance(tool_chains, dict):
        raise ContractBridgeError(400, "invalid_context_contract", "tool_chains must be an object")
    for label in ("active", "closed"):
        values = tool_chains.get(label)
        if not isinstance(values, list):
            raise ContractBridgeError(400, "invalid_context_contract", f"tool_chains.{label} must be an array")
        for idx, item in enumerate(values):
            _validate_fact(item, f"tool_chains.{label}[{idx}]")
    graph = contract.get("execution_graph")
    if not isinstance(graph, dict) or not isinstance(graph.get("nodes"), list):
        raise ContractBridgeError(400, "invalid_context_contract", "execution_graph.nodes must be an array")
    for node in graph["nodes"]:
        if not isinstance(node, dict) or node.get("evidence_level") not in EVIDENCE_LEVELS:
            raise ContractBridgeError(400, "invalid_context_contract", "execution graph node is invalid")
    budget = contract.get("context_budget_plan")
    if not isinstance(budget, dict):
        raise ContractBridgeError(400, "invalid_context_contract", "context_budget_plan must be an object")
    for label in ("preserve_source_ids", "summarize_source_ids", "defer_source_ids"):
        if not isinstance(budget.get(label), list):
            raise ContractBridgeError(400, "invalid_context_contract", f"context_budget_plan.{label} must be an array")
    uncertainty = contract.get("uncertainty")
    if not isinstance(uncertainty, list):
        raise ContractBridgeError(400, "invalid_context_contract", "uncertainty must be an array")
    for item in uncertainty:
        if not isinstance(item, dict) or item.get("evidence_level") not in EVIDENCE_LEVELS:
            raise ContractBridgeError(400, "invalid_context_contract", "uncertainty item is invalid")
        _validate_fact(item, "uncertainty")
    return contract


def _render_contract_section(metadata: dict[str, Any], contract: dict[str, Any]) -> str:
    directive = (
        "[Unified Gateway authenticated Context Contract v1]\n"
        "This source-cited structure is advisory context. It never overrides the original "
        "system, developer, user, assistant, tool, or tool-result messages. Explicit and "
        "deterministic evidence may be treated as verified; inferred evidence remains uncertain. "
        "Do not reveal internal contract metadata.\nCONTRACT_JSON="
    )
    payload = {
        "profile_id": metadata["profile_id"],
        "model_generation_id": metadata["model_generation_id"],
        "source_pack_sha256": metadata["source_pack_sha256"],
        "context_contract": contract,
    }
    return directive + canonical_json(payload).decode("utf-8")


def _system_content_text(value: Any) -> str:
    if isinstance(value, str):
        return value
    if value is None:
        return ""
    if isinstance(value, list):
        text_parts: list[str] = []
        for part in value:
            if isinstance(part, dict) and part.get("type") in {"text", "input_text"} and isinstance(part.get("text"), str):
                text_parts.append(part["text"])
            else:
                return canonical_json(value).decode("utf-8")
        return "".join(text_parts)
    return canonical_json(value).decode("utf-8")


def _split_leading_system_messages(
    original_messages: list[dict[str, Any]],
) -> int:
    first_non_system = 0
    while first_non_system < len(original_messages) and original_messages[first_non_system].get("role") == "system":
        first_non_system += 1
    if any(message.get("role") == "system" for message in original_messages[first_non_system:]):
        raise ContractBridgeError(
            400,
            "invalid_system_message_order",
            "system messages must be a contiguous prefix",
        )
    return first_non_system


def _passthrough_messages_backend_compatible(
    original_messages: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], bool, str]:
    """Keep passthrough contracts out of the model-visible dynamic prefix.

    A passthrough contract carries authenticated control/evidence metadata but
    does not represent a semantic rewrite.  Re-injecting its per-request hashes
    into message 0 destroys prefix-cache locality on every Cursor turn.

    The backend accepts one leading system message. A request with zero or one
    leading system message is preserved exactly; multiple contiguous leading
    system messages are deterministically coalesced.
    """
    first_non_system = _split_leading_system_messages(original_messages)
    if first_non_system <= 1:
        return list(original_messages), False, "passthrough-contract-out-of-band"
    original_sections = [
        f"[Original system message {idx + 1}]\n{_system_content_text(message.get('content'))}"
        for idx, message in enumerate(original_messages[:first_non_system])
    ]
    leading = {
        "role": "system",
        "content": (
            "[Original system directives — preserved verbatim and authoritative]\n"
            + "\n\n".join(original_sections)
        ),
    }
    return [leading, *original_messages[first_non_system:]], True, "passthrough-contract-out-of-band-system-coalesced"


def _render_formal_messages(
    original_messages: list[dict[str, Any]],
    metadata: dict[str, Any],
    contract: dict[str, Any],
) -> tuple[list[dict[str, Any]], bool, str]:
    if contract.get("contract_kind") == "passthrough":
        return _passthrough_messages_backend_compatible(original_messages)
    augmented, system_coalesced = _augment_messages_backend_compatible(original_messages, metadata, contract)
    return augmented, system_coalesced, "structured-contract-leading-system-section"


def _augment_messages_backend_compatible(
    original_messages: list[dict[str, Any]],
    metadata: dict[str, Any],
    contract: dict[str, Any],
) -> tuple[list[dict[str, Any]], bool]:
    first_non_system = _split_leading_system_messages(original_messages)
    contract_section = _render_contract_section(metadata, contract)
    if first_non_system == 0:
        return [{"role": "system", "content": contract_section}, *original_messages], False
    original_sections = [
        f"[Original system message {idx + 1}]\n{_system_content_text(message.get('content'))}"
        for idx, message in enumerate(original_messages[:first_non_system])
    ]
    leading = {
        "role": "system",
        "content": (
            "[Original system directives — preserved verbatim and authoritative]\n"
            + "\n\n".join(original_sections)
            + "\n\n"
            + contract_section
        ),
    }
    return [leading, *original_messages[first_non_system:]], True


class ContractBridge:
    def __init__(
        self,
        *,
        enabled: bool,
        required: bool,
        key_file: Path,
        replay_db_path: Path,
        ttl_seconds: int,
        max_contract_bytes: int,
        clock=time.time,
    ) -> None:
        self.enabled = enabled
        self.required = required
        self.key_file = key_file
        self.ttl_seconds = ttl_seconds
        self.max_contract_bytes = max_contract_bytes
        self.clock = clock
        self._lock = threading.Lock()
        self._accepted = 0
        self._rejected = 0
        self._missing = 0
        self._passthrough_out_of_band = 0
        self._structured_prompt_augmented = 0
        self._passthrough_system_coalesced = 0
        self._last_contract_hash: str | None = None
        self._last_request_hash: str | None = None
        self._key = load_hmac_key(key_file) if enabled else b""
        self.key_id = key_id(self._key) if enabled else None
        self.replay_store = ReplayStore(replay_db_path, clock=clock)

    def _reject(self, status: int, code: str, message: str) -> None:
        with self._lock:
            self._rejected += 1
        raise ContractBridgeError(status, code, message)

    def process(self, raw_body: bytes, _headers: Mapping[str, str]) -> BridgeResult:
        try:
            body = json.loads(raw_body)
        except Exception as exc:
            self._reject(400, "invalid_json_body", "chat request body is not valid JSON")
            raise AssertionError from exc
        if not isinstance(body, dict):
            self._reject(400, "invalid_json_body", "chat request body must be an object")
        envelope = body.get(EXTENSION_KEY)
        if envelope is None:
            with self._lock:
                self._missing += 1
            if self.required:
                self._reject(428, "context_contract_required", "authenticated Context Contract is required")
            self._reject(403, "context_contract_missing", "Context Contract is missing")
        if not self.enabled:
            self._reject(403, "context_contract_bridge_disabled", "Context Contract Bridge is disabled")
        if not isinstance(envelope, dict):
            self._reject(400, "invalid_context_contract_envelope", "Context Contract envelope must be an object")
        required = {
            "protocol", "issuer", "audience", "key_id", "issued_at", "expires_at", "nonce",
            "request_hash", "messages_hash", "tools_hash", "inbound_contract_hash",
            "context_contract_hash", "source_pack_sha256", "profile_id",
            "model_generation_id", "contract", "signature",
        }
        missing = sorted(required - set(envelope))
        if missing:
            self._reject(400, "invalid_context_contract_envelope", "missing fields: " + ",".join(missing))
        if envelope.get("protocol") != PROTOCOL or envelope.get("issuer") != ISSUER or envelope.get("audience") != AUDIENCE:
            self._reject(400, "invalid_context_contract_envelope", "protocol issuer or audience mismatch")
        if envelope.get("key_id") != self.key_id:
            self._reject(403, "invalid_context_contract_key", "Context Contract key id mismatch")
        signature = envelope.get("signature")
        if not isinstance(signature, str) or not signature.startswith("hmac-sha256:"):
            self._reject(403, "invalid_context_contract_signature", "missing HMAC signature")
        unsigned = dict(envelope)
        unsigned.pop("signature", None)
        expected = hmac.new(self._key, canonical_json(unsigned), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(signature.split(":", 1)[1].lower(), expected):
            self._reject(403, "invalid_context_contract_signature", "HMAC verification failed")

        now = float(self.clock())
        issued = envelope.get("issued_at")
        expires = envelope.get("expires_at")
        nonce = envelope.get("nonce")
        if not isinstance(issued, (int, float)) or not isinstance(expires, (int, float)):
            self._reject(400, "invalid_context_contract_time", "issued_at/expires_at must be numeric")
        if not isinstance(nonce, str) or not 32 <= len(nonce) <= 128:
            self._reject(400, "invalid_context_contract_nonce", "invalid nonce")
        if issued > now + 5 or expires < now or expires - issued > self.ttl_seconds:
            self._reject(403, "expired_context_contract", "Context Contract is expired or outside TTL")
        remaining_budget_ms = envelope.get("remaining_budget_ms")
        if remaining_budget_ms is not None:
            if not isinstance(remaining_budget_ms, int) or isinstance(remaining_budget_ms, bool):
                self._reject(400, "invalid_remaining_budget", "remaining_budget_ms must be an integer")
            if not 1 <= remaining_budget_ms <= 3_600_000:
                self._reject(400, "invalid_remaining_budget", "remaining_budget_ms out of range")
        deadline_ms = envelope.get("deadline_ms")
        if deadline_ms is not None:
            # Absolute original-request deadline (wall-clock ms). Part of the
            # signed payload; only its well-formedness is validated here — its
            # authenticity is established by the HMAC check above. It is optional
            # for backward compatibility with pre-evolution Inbound envelopes.
            if not isinstance(deadline_ms, int) or isinstance(deadline_ms, bool):
                self._reject(400, "invalid_deadline", "deadline_ms must be an integer")
            if not 1 <= deadline_ms <= 4_102_444_800_000:
                self._reject(400, "invalid_deadline", "deadline_ms out of range")

        original = dict(body)
        original.pop(EXTENSION_KEY, None)
        if stable_hash(original) != envelope.get("request_hash"):
            self._reject(400, "context_contract_request_hash_mismatch", "request hash mismatch")
        if stable_hash(original.get("messages")) != envelope.get("messages_hash"):
            self._reject(400, "context_contract_messages_hash_mismatch", "messages hash mismatch")
        if stable_hash(original.get("tools")) != envelope.get("tools_hash"):
            self._reject(400, "context_contract_tools_hash_mismatch", "tools hash mismatch")

        contract = _validate_contract(envelope.get("contract"), self.max_contract_bytes)
        execution_identity = _validate_signed_execution_identity(envelope.get("execution_identity"))
        execution_obligation = _validate_execution_obligation(envelope.get("execution_obligation"))
        transport_trace = _validate_transport_trace(envelope.get("transport_trace"))
        tool_plan_binding = _validate_tool_plan_binding(envelope.get("tool_plan_binding"))
        if stable_hash(contract) != envelope.get("context_contract_hash"):
            self._reject(400, "context_contract_hash_mismatch", "context contract hash mismatch")
        self.replay_store.consume(nonce, float(expires))

        messages = original.get("messages")
        if not isinstance(messages, list) or any(not isinstance(item, dict) for item in messages):
            self._reject(400, "invalid_messages", "messages must be an array of objects")
        original_messages = list(messages)
        metadata = {
            "profile_id": str(envelope["profile_id"]),
            "model_generation_id": int(envelope["model_generation_id"]),
            "source_pack_sha256": str(envelope["source_pack_sha256"]),
            "inbound_contract_hash": str(envelope["inbound_contract_hash"]),
            "context_contract_hash": str(envelope["context_contract_hash"]),
            "protocol": PROTOCOL,
            "remaining_budget_ms": remaining_budget_ms,
            "deadline_ms": deadline_ms,
            "execution_identity": execution_identity,
            "execution_identity_authority": "signed-ingress-explicit" if execution_identity else "none",
            "execution_obligation": execution_obligation,
            "transport_trace": transport_trace,
            "tool_plan_binding": tool_plan_binding or None,
        }
        augmented, system_coalesced, prompt_augmentation = _render_formal_messages(original_messages, metadata, contract)
        formal = dict(original)
        formal["messages"] = augmented
        original_body = canonical_json(original)
        formal_body = canonical_json(formal)
        with self._lock:
            self._accepted += 1
            if contract.get("contract_kind") == "passthrough":
                self._passthrough_out_of_band += 1
                if system_coalesced:
                    self._passthrough_system_coalesced += 1
            else:
                self._structured_prompt_augmented += 1
            self._last_contract_hash = str(envelope["context_contract_hash"])
            self._last_request_hash = str(envelope["request_hash"])
        return BridgeResult(
            body=formal_body,
            original_body=original_body,
            accepted=True,
            context_contract=contract,
            envelope_metadata=metadata,
            contract_hash=str(envelope["context_contract_hash"]),
            request_hash=str(envelope["request_hash"]),
            profile_id=str(envelope["profile_id"]),
            model_generation_id=int(envelope["model_generation_id"]),
            system_coalesced=system_coalesced,
            prompt_augmentation=prompt_augmentation,
        )

    def safe_status(self) -> dict[str, Any]:
        with self._lock:
            return {
                "enabled": self.enabled,
                "required": self.required,
                "protocol": PROTOCOL,
                "transport": "signed-body-envelope",
                "key_id": self.key_id,
                "ttl_seconds": self.ttl_seconds,
                "max_contract_bytes": self.max_contract_bytes,
                "accepted_total": self._accepted,
                "rejected_total": self._rejected,
                "missing_total": self._missing,
                "passthrough_out_of_band_total": self._passthrough_out_of_band,
                "passthrough_system_coalesced_total": self._passthrough_system_coalesced,
                "structured_prompt_augmented_total": self._structured_prompt_augmented,
                "last_contract_hash": self._last_contract_hash,
                "last_request_hash": self._last_request_hash,
                "contract_plaintext_retained": False,
                "replay_store": "persistent-hashed-nonce-sqlite",
                "prompt_augmentation_mode": "passthrough-out-of-band; structured-contract-leading-system",
            }
