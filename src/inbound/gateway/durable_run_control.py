from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import time
from typing import Any

PROTOCOL = "durable-run/2"
ISSUER = "unified-gateway-inbound"
AUDIENCE = "unified-gateway-primary"
DOMAIN = b"unified-gateway/durable-run-control/2\x00"
MAX_TTL_SECONDS = 30
DETACH_REASONS = {"http_disconnect", "write_failure", "edge_timeout", "edge_shutdown"}


class DurableRunControlError(RuntimeError):
    def __init__(self, status: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status = int(status)
        self.code = str(code)
        self.message = str(message)


def _canonical(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")


def _key_id(key: bytes) -> str:
    return hashlib.sha256(key).hexdigest()


def _unsigned(value: dict[str, Any]) -> dict[str, Any]:
    out = dict(value)
    auth = dict(out.get("signed_authority") or {})
    auth.pop("signature", None)
    out["signed_authority"] = auth
    return out


def _signature(value: dict[str, Any], key: bytes) -> str:
    return "hmac-sha256:" + hmac.new(key, DOMAIN + _canonical(_unsigned(value)), hashlib.sha256).hexdigest()


def _authority(key: bytes, *, ttl_seconds: int, now: float | None) -> dict[str, Any]:
    issued = int(time.time() if now is None else now)
    ttl = max(1, min(int(ttl_seconds), MAX_TTL_SECONDS))
    return {
        "issuer": ISSUER,
        "audience": AUDIENCE,
        "key_id": _key_id(key),
        "issued_at": issued,
        "expires_at": issued + ttl,
        "nonce": secrets.token_hex(24),
    }


def _signed(value: dict[str, Any], key: bytes) -> dict[str, Any]:
    value["signed_authority"]["signature"] = _signature(value, key)
    return value


def create_detach(
    *, key: bytes, agent_run_id: str, run_step_id: str, attachment_id: str,
    attachment_epoch: int, edge_transaction_id: str, reason: str,
    last_delivered_event_offset: int = 0, ttl_seconds: int = 15,
    now: float | None = None,
) -> dict[str, Any]:
    if reason not in DETACH_REASONS:
        raise ValueError("invalid detach reason")
    return _signed({
        "protocol": PROTOCOL,
        "kind": "DETACH",
        "agent_run_id": str(agent_run_id),
        "run_step_id": str(run_step_id),
        "attachment_id": str(attachment_id),
        "attachment_epoch": int(attachment_epoch),
        "edge_transaction_id": str(edge_transaction_id),
        "reason": reason,
        "last_delivered_event_offset": max(0, int(last_delivered_event_offset)),
        "signed_authority": _authority(key, ttl_seconds=ttl_seconds, now=now),
    }, key)


def create_prebind_detach(
    *, key: bytes, edge_transaction_id: str, reason: str,
    ttl_seconds: int = 15, now: float | None = None,
) -> dict[str, Any]:
    if reason not in DETACH_REASONS:
        raise ValueError("invalid detach reason")
    return _signed({
        "protocol": PROTOCOL,
        "kind": "DETACH_BY_EDGE",
        "edge_transaction_id": str(edge_transaction_id),
        "reason": reason,
        "signed_authority": _authority(key, ttl_seconds=ttl_seconds, now=now),
    }, key)


def create_delivery_receipt(
    *, key: bytes, agent_run_id: str, run_step_id: str, attachment_id: str,
    attachment_epoch: int, edge_transaction_id: str, candidate_sha256: str,
    last_delivered_event_offset: int, terminal_observed: bool = True,
    ttl_seconds: int = 15, now: float | None = None,
) -> dict[str, Any]:
    receipt_material = {
        "agent_run_id": str(agent_run_id),
        "run_step_id": str(run_step_id),
        "attachment_id": str(attachment_id),
        "attachment_epoch": int(attachment_epoch),
        "edge_transaction_id": str(edge_transaction_id),
        "candidate_sha256": str(candidate_sha256).lower(),
        "last_delivered_event_offset": max(0, int(last_delivered_event_offset)),
        "terminal_observed": bool(terminal_observed),
    }
    receipt_hash = hashlib.sha256(_canonical(receipt_material)).hexdigest()
    return _signed({
        "protocol": PROTOCOL,
        "kind": "DELIVERY_RECEIPT",
        **receipt_material,
        "receipt_hash": receipt_hash,
        "signed_authority": _authority(key, ttl_seconds=ttl_seconds, now=now),
    }, key)


class DurableRunControlVerifier:
    def __init__(self, *, key: bytes, nonce_store: Any, clock: Any = time.time) -> None:
        self.key = bytes(key)
        self.nonce_store = nonce_store
        self.clock = clock
        self.key_id = _key_id(self.key)

    @staticmethod
    def _required_text(value: Any, label: str, max_bytes: int = 512) -> str:
        if not isinstance(value, str) or not value or len(value.encode("utf-8")) > max_bytes:
            raise DurableRunControlError(400, "invalid_durable_run_control", f"invalid {label}")
        return value

    @staticmethod
    def _required_epoch(value: Any) -> int:
        if not isinstance(value, int) or isinstance(value, bool) or value < 1:
            raise DurableRunControlError(400, "invalid_durable_run_control", "invalid attachment_epoch")
        return int(value)

    @staticmethod
    def _required_offset(value: Any) -> int:
        if not isinstance(value, int) or isinstance(value, bool) or value < 0:
            raise DurableRunControlError(400, "invalid_durable_run_control", "invalid event offset")
        return int(value)

    @staticmethod
    def _required_sha256(value: Any, label: str) -> str:
        if not isinstance(value, str) or len(value) != 64 or any(ch not in "0123456789abcdef" for ch in value.lower()):
            raise DurableRunControlError(400, "invalid_durable_run_control", f"invalid {label}")
        return value.lower()

    def verify(self, value: Any, *, expected_kind: str) -> dict[str, Any]:
        if expected_kind not in {"DETACH", "DETACH_BY_EDGE", "DELIVERY_RECEIPT"}:
            raise DurableRunControlError(400, "invalid_durable_run_control", "unsupported control kind")
        if not isinstance(value, dict):
            raise DurableRunControlError(400, "invalid_durable_run_control", "body must be object")
        if value.get("protocol") != PROTOCOL or value.get("kind") != expected_kind:
            raise DurableRunControlError(400, "invalid_durable_run_control", "protocol/kind mismatch")
        authority = value.get("signed_authority")
        if not isinstance(authority, dict):
            raise DurableRunControlError(403, "invalid_durable_run_signature", "missing signed authority")
        if authority.get("issuer") != ISSUER or authority.get("audience") != AUDIENCE:
            raise DurableRunControlError(403, "invalid_durable_run_signature", "issuer/audience mismatch")
        if authority.get("key_id") != self.key_id:
            raise DurableRunControlError(403, "invalid_durable_run_key", "key id mismatch")
        signature = authority.get("signature")
        if not isinstance(signature, str) or not signature.startswith("hmac-sha256:"):
            raise DurableRunControlError(403, "invalid_durable_run_signature", "missing signature")
        expected = _signature(value, self.key)
        if not hmac.compare_digest(signature.lower(), expected.lower()):
            raise DurableRunControlError(403, "invalid_durable_run_signature", "HMAC verification failed")
        issued = authority.get("issued_at")
        expires = authority.get("expires_at")
        nonce = authority.get("nonce")
        now = float(self.clock())
        if not isinstance(issued, (int, float)) or not isinstance(expires, (int, float)):
            raise DurableRunControlError(400, "invalid_durable_run_time", "issued/expires must be numeric")
        if issued > now + 5 or expires < now or expires - issued > MAX_TTL_SECONDS:
            raise DurableRunControlError(403, "expired_durable_run_control", "control expired or outside TTL")
        if not isinstance(nonce, str) or not 32 <= len(nonce) <= 128:
            raise DurableRunControlError(400, "invalid_durable_run_nonce", "invalid nonce")

        self._required_text(value.get("edge_transaction_id"), "edge_transaction_id", 256)
        if expected_kind == "DETACH_BY_EDGE":
            reason = self._required_text(value.get("reason"), "reason", 128)
            if reason not in DETACH_REASONS:
                raise DurableRunControlError(400, "invalid_durable_run_control", "invalid detach reason")
        else:
            self._required_text(value.get("agent_run_id"), "agent_run_id", 256)
            self._required_text(value.get("run_step_id"), "run_step_id", 256)
            self._required_text(value.get("attachment_id"), "attachment_id", 256)
            self._required_epoch(value.get("attachment_epoch"))
            self._required_offset(value.get("last_delivered_event_offset", 0))
            if expected_kind == "DETACH":
                reason = self._required_text(value.get("reason"), "reason", 128)
                if reason not in DETACH_REASONS:
                    raise DurableRunControlError(400, "invalid_durable_run_control", "invalid detach reason")
            elif expected_kind == "DELIVERY_RECEIPT":
                candidate_sha=self._required_sha256(value.get("candidate_sha256"), "candidate_sha256")
                receipt_sha=self._required_sha256(value.get("receipt_hash"), "receipt_hash")
                if value.get("terminal_observed") is not True:
                    raise DurableRunControlError(400, "invalid_durable_run_control", "terminal_observed must be true")
                material={k:value[k] for k in ("agent_run_id","run_step_id","attachment_id","attachment_epoch","edge_transaction_id","candidate_sha256","last_delivered_event_offset","terminal_observed")}
                if hashlib.sha256(_canonical(material)).hexdigest()!=receipt_sha:
                    raise DurableRunControlError(400, "invalid_durable_run_control", "receipt_hash mismatch")

        try:
            self.nonce_store.consume(str(nonce), float(expires))
        except Exception as exc:
            if getattr(exc, "code", None) == "transport_control_replay":
                raise DurableRunControlError(409, "durable_run_control_replay", "durable run control nonce already consumed") from exc
            raise
        return dict(value)
