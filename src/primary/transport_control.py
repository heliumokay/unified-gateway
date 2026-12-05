from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
import sqlite3
import threading
import time
from contextlib import closing
from pathlib import Path
from typing import Any, Callable

PROTOCOL = "transport-control/1"
ISSUER = "unified-gateway-inbound"
AUDIENCE = "unified-gateway-primary"
DOMAIN = b"unified-gateway/transport-control/1\x00"
MAX_TTL_SECONDS = 30
_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,256}$")
_HASH_RE = re.compile(r"^[0-9a-f]{64}$")


class TransportControlError(RuntimeError):
    def __init__(self, status: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status = int(status)
        self.code = str(code)
        self.message = str(message)


def canonical_json(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")


def key_id(key: bytes) -> str:
    return hashlib.sha256(key).hexdigest()


def load_hmac_key(path: Path) -> bytes:
    raw = path.read_text(encoding="utf-8").strip()
    try:
        key = bytes.fromhex(raw)
    except ValueError as exc:
        raise ValueError("transport HMAC key must be hexadecimal") from exc
    if len(key) != 32:
        raise ValueError("transport HMAC key must be exactly 32 bytes")
    return key


def _signature(unsigned: dict[str, Any], key: bytes) -> str:
    return "hmac-sha256:" + hmac.new(key, DOMAIN + canonical_json(unsigned), hashlib.sha256).hexdigest()


def _base(*, kind: str, key: bytes, ttl_seconds: int, now: float | None) -> dict[str, Any]:
    if kind not in {"cancel", "delivery_receipt"}:
        raise ValueError("unsupported transport control kind")
    ttl = max(1, min(int(ttl_seconds), MAX_TTL_SECONDS))
    issued = int(time.time() if now is None else now)
    return {
        "protocol": PROTOCOL,
        "kind": kind,
        "issuer": ISSUER,
        "audience": AUDIENCE,
        "key_id": key_id(key),
        "issued_at": issued,
        "expires_at": issued + ttl,
        "nonce": secrets.token_hex(24),
    }


def create_cancel(
    *,
    key: bytes,
    edge_transaction_id: str,
    request_hash: str,
    reason: str,
    primary_transaction_id: str | None = None,
    ttl_seconds: int = 15,
    now: float | None = None,
) -> dict[str, Any]:
    unsigned = _base(kind="cancel", key=key, ttl_seconds=ttl_seconds, now=now)
    unsigned.update({
        "edge_transaction_id": str(edge_transaction_id),
        "primary_transaction_id": str(primary_transaction_id) if primary_transaction_id else None,
        "request_hash": str(request_hash).lower(),
        "reason": str(reason)[:128],
    })
    return {**unsigned, "signature": _signature(unsigned, key)}


def create_delivery_receipt(
    *,
    key: bytes,
    edge_transaction_id: str,
    primary_transaction_id: str,
    request_hash: str,
    candidate_sha256: str,
    outcome: str = "DELIVERED_TO_CURSOR",
    ttl_seconds: int = 15,
    now: float | None = None,
) -> dict[str, Any]:
    unsigned = _base(kind="delivery_receipt", key=key, ttl_seconds=ttl_seconds, now=now)
    unsigned.update({
        "edge_transaction_id": str(edge_transaction_id),
        "primary_transaction_id": str(primary_transaction_id),
        "request_hash": str(request_hash).lower(),
        "candidate_sha256": str(candidate_sha256).lower(),
        "outcome": str(outcome),
    })
    return {**unsigned, "signature": _signature(unsigned, key)}


class NonceStore:
    """Persistent anti-replay store. No request or response plaintext is stored."""

    def __init__(self, path: Path, clock: Callable[[], float] = time.time) -> None:
        if not path.is_absolute():
            raise ValueError("transport nonce DB path must be absolute")
        self.path = path
        self.clock = clock
        self._lock = threading.Lock()
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        with closing(self._connect()) as conn:
            conn.execute(
                "CREATE TABLE IF NOT EXISTS transport_nonce ("
                "nonce_hash TEXT PRIMARY KEY, expires_at REAL NOT NULL, consumed_at REAL NOT NULL)"
            )
        try:
            path.chmod(0o600)
        except FileNotFoundError:
            pass

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.path), timeout=10.0, isolation_level=None)
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=FULL")
        conn.execute("PRAGMA busy_timeout=10000")
        return conn

    def consume(self, nonce: str, expires_at: float) -> None:
        now = float(self.clock())
        digest = hashlib.sha256(nonce.encode("utf-8")).hexdigest()
        with self._lock, closing(self._connect()) as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                conn.execute("DELETE FROM transport_nonce WHERE expires_at < ?", (now,))
                conn.execute(
                    "INSERT INTO transport_nonce(nonce_hash, expires_at, consumed_at) VALUES(?,?,?)",
                    (digest, float(expires_at), now),
                )
                conn.execute("COMMIT")
            except sqlite3.IntegrityError as exc:
                conn.execute("ROLLBACK")
                raise TransportControlError(409, "transport_control_replay", "transport control nonce already consumed") from exc
            except Exception:
                conn.execute("ROLLBACK")
                raise


class TransportControlVerifier:
    def __init__(self, *, key: bytes, nonce_store: NonceStore, clock: Callable[[], float] = time.time) -> None:
        self.key = bytes(key)
        self.nonce_store = nonce_store
        self.clock = clock
        self.key_id = key_id(self.key)

    @staticmethod
    def _id(value: Any, label: str, *, optional: bool = False) -> str | None:
        if value is None and optional:
            return None
        if not isinstance(value, str) or not _ID_RE.fullmatch(value):
            raise TransportControlError(400, "invalid_transport_control", f"invalid {label}")
        return value

    @staticmethod
    def _hash(value: Any, label: str) -> str:
        if not isinstance(value, str) or not _HASH_RE.fullmatch(value.lower()):
            raise TransportControlError(400, "invalid_transport_control", f"invalid {label}")
        return value.lower()

    def verify(self, value: Any, *, expected_kind: str) -> dict[str, Any]:
        if not isinstance(value, dict):
            raise TransportControlError(400, "invalid_transport_control", "transport control body must be an object")
        if value.get("protocol") != PROTOCOL or value.get("issuer") != ISSUER or value.get("audience") != AUDIENCE:
            raise TransportControlError(400, "invalid_transport_control", "protocol issuer or audience mismatch")
        if value.get("kind") != expected_kind:
            raise TransportControlError(400, "invalid_transport_control", "transport control kind mismatch")
        if value.get("key_id") != self.key_id:
            raise TransportControlError(403, "invalid_transport_control_key", "transport control key id mismatch")
        signature = value.get("signature")
        if not isinstance(signature, str) or not signature.startswith("hmac-sha256:"):
            raise TransportControlError(403, "invalid_transport_control_signature", "missing HMAC signature")
        unsigned = dict(value)
        unsigned.pop("signature", None)
        expected = _signature(unsigned, self.key)
        if not hmac.compare_digest(signature.lower(), expected.lower()):
            raise TransportControlError(403, "invalid_transport_control_signature", "HMAC verification failed")
        now = float(self.clock())
        issued = value.get("issued_at")
        expires = value.get("expires_at")
        nonce = value.get("nonce")
        if not isinstance(issued, (int, float)) or not isinstance(expires, (int, float)):
            raise TransportControlError(400, "invalid_transport_control_time", "issued_at/expires_at must be numeric")
        if not isinstance(nonce, str) or not 32 <= len(nonce) <= 128:
            raise TransportControlError(400, "invalid_transport_control_nonce", "invalid nonce")
        if issued > now + 5 or expires < now or expires - issued > MAX_TTL_SECONDS:
            raise TransportControlError(403, "expired_transport_control", "transport control is expired or outside TTL")
        edge_id = self._id(value.get("edge_transaction_id"), "edge_transaction_id")
        primary_id = self._id(value.get("primary_transaction_id"), "primary_transaction_id", optional=expected_kind == "cancel")
        request_hash = self._hash(value.get("request_hash"), "request_hash")
        if expected_kind == "cancel":
            reason = value.get("reason")
            if not isinstance(reason, str) or not reason or len(reason.encode("utf-8")) > 256:
                raise TransportControlError(400, "invalid_transport_control", "invalid cancel reason")
        else:
            if primary_id is None:
                raise TransportControlError(400, "invalid_transport_control", "delivery receipt requires primary_transaction_id")
            self._hash(value.get("candidate_sha256"), "candidate_sha256")
            if value.get("outcome") != "DELIVERED_TO_CURSOR":
                raise TransportControlError(400, "invalid_transport_control", "invalid delivery outcome")
        self.nonce_store.consume(nonce, float(expires))
        return dict(value)
