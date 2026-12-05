#!/usr/bin/env python3
from __future__ import annotations

import hashlib
import hmac
import json
import os
import socket
import struct
import threading
import time
from collections import OrderedDict
from pathlib import Path
from typing import Any

SCHEMA = "p2-rpc/2"
MAX_FRAME_BYTES = 524_288
DEFAULT_TTL_SECONDS = 30


class RpcError(RuntimeError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def canonical_json(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def sha256_hex(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def load_key(path: str | Path) -> bytes:
    raw = Path(path).read_bytes()
    if len(raw) < 32:
        raise RpcError("p2_hmac_key_too_short", "P2 HMAC key must be at least 32 bytes")
    return raw


def credential_path(explicit: str | None = None, credential_id: str = "p2-shadow-hmac.key") -> Path:
    if explicit:
        return Path(explicit)
    directory = os.environ.get("CREDENTIALS_DIRECTORY", "").strip()
    if not directory:
        raise RpcError("p2_credential_directory_missing", "CREDENTIALS_DIRECTORY is not available")
    return Path(directory) / credential_id


def _signing_bytes(*, timestamp_ms: int, nonce: str, body_sha256: str) -> bytes:
    return b"\x00".join((SCHEMA.encode(), str(timestamp_ms).encode(), nonce.encode(), body_sha256.encode()))


def build_envelope(payload: dict[str, Any], key: bytes, *, nonce: str | None = None, timestamp_ms: int | None = None) -> dict[str, Any]:
    timestamp_ms = int(time.time() * 1000) if timestamp_ms is None else int(timestamp_ms)
    nonce = os.urandom(18).hex() if nonce is None else str(nonce)
    if not nonce or len(nonce) > 128:
        raise RpcError("p2_invalid_nonce", "invalid P2 RPC nonce")
    body = canonical_json(payload)
    if len(body) > MAX_FRAME_BYTES - 4096:
        raise RpcError("p2_payload_too_large", "P2 RPC payload exceeds the bounded limit")
    body_sha256 = sha256_hex(body)
    signature = hmac.new(key, _signing_bytes(timestamp_ms=timestamp_ms, nonce=nonce, body_sha256=body_sha256), hashlib.sha256).hexdigest()
    return {"schema": SCHEMA, "timestamp_ms": timestamp_ms, "nonce": nonce, "body_sha256": body_sha256, "payload": payload, "signature": signature}


class ReplayWindow:
    def __init__(self, *, ttl_seconds: int = DEFAULT_TTL_SECONDS, max_entries: int = 4096) -> None:
        self.ttl_ms = int(ttl_seconds * 1000)
        self.max_entries = int(max_entries)
        self._lock = threading.Lock()
        self._seen: OrderedDict[str, int] = OrderedDict()

    def claim(self, nonce: str, now_ms: int) -> None:
        with self._lock:
            cutoff = now_ms - self.ttl_ms
            while self._seen:
                first_nonce, first_time = next(iter(self._seen.items()))
                if first_time >= cutoff and len(self._seen) <= self.max_entries:
                    break
                self._seen.pop(first_nonce, None)
            if nonce in self._seen:
                raise RpcError("p2_rpc_replay", "P2 RPC nonce has already been observed")
            self._seen[nonce] = now_ms
            while len(self._seen) > self.max_entries:
                self._seen.popitem(last=False)

    def size(self) -> int:
        with self._lock:
            return len(self._seen)


def verify_envelope(envelope: dict[str, Any], key: bytes, replay: ReplayWindow, *, now_ms: int | None = None, ttl_seconds: int = DEFAULT_TTL_SECONDS) -> dict[str, Any]:
    if not isinstance(envelope, dict) or envelope.get("schema") != SCHEMA:
        raise RpcError("p2_rpc_schema_invalid", "P2 RPC schema is invalid")
    timestamp_ms = envelope.get("timestamp_ms"); nonce = envelope.get("nonce"); body_sha256 = envelope.get("body_sha256"); payload = envelope.get("payload"); signature = envelope.get("signature")
    if not isinstance(timestamp_ms, int) or not isinstance(nonce, str) or not isinstance(body_sha256, str) or not isinstance(payload, dict) or not isinstance(signature, str):
        raise RpcError("p2_rpc_envelope_invalid", "P2 RPC envelope is incomplete")
    now_ms = int(time.time() * 1000) if now_ms is None else int(now_ms)
    if abs(now_ms - timestamp_ms) > int(ttl_seconds * 1000):
        raise RpcError("p2_rpc_timestamp_out_of_window", "P2 RPC timestamp is outside the accepted window")
    actual_body_sha256 = sha256_hex(canonical_json(payload))
    if not hmac.compare_digest(actual_body_sha256, body_sha256):
        raise RpcError("p2_rpc_body_digest_mismatch", "P2 RPC body digest does not match")
    expected = hmac.new(key, _signing_bytes(timestamp_ms=timestamp_ms, nonce=nonce, body_sha256=body_sha256), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, signature):
        raise RpcError("p2_rpc_signature_invalid", "P2 RPC signature is invalid")
    replay.claim(nonce, now_ms)
    return payload


def recv_exact(sock: socket.socket, size: int) -> bytes:
    chunks: list[bytes] = []
    remaining = size
    while remaining:
        chunk = sock.recv(remaining)
        if not chunk:
            raise RpcError("p2_rpc_incomplete_frame", "P2 RPC peer closed before the frame completed")
        chunks.append(chunk); remaining -= len(chunk)
    return b"".join(chunks)


def send_frame(sock: socket.socket, value: dict[str, Any]) -> None:
    body = canonical_json(value)
    if len(body) > MAX_FRAME_BYTES:
        raise RpcError("p2_rpc_frame_too_large", "P2 RPC frame exceeds the bounded limit")
    sock.sendall(struct.pack("!I", len(body)) + body)


def recv_frame(sock: socket.socket) -> dict[str, Any]:
    (size,) = struct.unpack("!I", recv_exact(sock, 4))
    if size <= 0 or size > MAX_FRAME_BYTES:
        raise RpcError("p2_rpc_frame_size_invalid", "P2 RPC frame size is invalid")
    try:
        value = json.loads(recv_exact(sock, size))
    except Exception as exc:
        raise RpcError("p2_rpc_json_invalid", "P2 RPC frame is not valid JSON") from exc
    if not isinstance(value, dict):
        raise RpcError("p2_rpc_object_required", "P2 RPC frame must be a JSON object")
    return value
