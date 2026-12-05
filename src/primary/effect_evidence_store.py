#!/usr/bin/env python3
"""Primary-owned encrypted control evidence for EFFECT_PROGRESS.

Authority:
- ExecutionGraph decides whether a tool result is verified.
- This store holds bounded excerpts + bindings after Graph validation and
  before Graph result commit. Uncommitted prepare files have no effect authority.
- ProgressLedger stores identities, hashes, and object references only.
- Objects cannot execute tools, publish, replay responses, or revive expired RunSteps.
- Observation archives are never a source of control evidence.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import tempfile
import threading
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

BUILD_ID = "unified-gateway-effect-evidence"
FORMAT_VERSION = "effect-evidence/1"
DOMAIN_AESGCM = b"unified-gateway/effect-evidence-aesgcm-v1\x00"
HEX64 = re.compile(r"^[0-9a-f]{64}$")
MAX_RECORD_BYTES = 16 * 1024
DEFAULT_TOTAL_BYTES = 64 * 1024 * 1024
NONCE_BYTES = 12
MAGIC = b"UGEE1\n"


class _PrepareLease:
    """One in-process prepare hold. Not Graph/Progress authority."""

    __slots__ = ("path", "holders")

    def __init__(self, path: Path) -> None:
        self.path = path
        self.holders = 0


class EffectEvidenceError(RuntimeError):
    def __init__(self, code: str, message: str, details: Mapping[str, Any] | None = None) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.details = dict(details or {})


def _canonical(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _sha(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def derive_effect_evidence_key(root_key: bytes) -> bytes:
    if not isinstance(root_key, (bytes, bytearray)) or len(root_key) != 32:
        raise EffectEvidenceError("effect_evidence_root_key_invalid", "effect evidence root key must be exactly 32 bytes")
    return hmac.new(bytes(root_key), DOMAIN_AESGCM, hashlib.sha256).digest()


def _fsync_dir(path: Path) -> None:
    fd = os.open(str(path), os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _atomic_replace_bytes(target: Path, payload: bytes, *, mode: int = 0o600) -> None:
    target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        os.chmod(target.parent, 0o700)
    except OSError:
        pass
    fd, tmp = tempfile.mkstemp(prefix=".ev-", dir=str(target.parent))
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "wb", closefd=True) as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, target)
        _fsync_dir(target.parent)
    finally:
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass


class EffectEvidenceStore:
    def __init__(
        self,
        base_dir: Path,
        *,
        root_key: bytes,
        max_total_bytes: int = DEFAULT_TOTAL_BYTES,
        max_record_bytes: int = MAX_RECORD_BYTES,
    ) -> None:
        if not isinstance(base_dir, Path) or not base_dir.is_absolute():
            raise EffectEvidenceError("effect_evidence_dir_invalid", "effect evidence directory must be an absolute path")
        if not 4096 <= int(max_total_bytes) <= 512 * 1024 * 1024:
            raise EffectEvidenceError("effect_evidence_quota_invalid", "effect evidence total quota out of range")
        if not 256 <= int(max_record_bytes) <= MAX_RECORD_BYTES:
            raise EffectEvidenceError("effect_evidence_record_limit_invalid", "effect evidence record limit out of range")
        self.base_dir = base_dir
        self.max_total_bytes = int(max_total_bytes)
        self.max_record_bytes = int(max_record_bytes)
        self._key = derive_effect_evidence_key(root_key)
        self._lock = threading.RLock()
        self._prepared: dict[str, _PrepareLease] = {}
        self._commit_generation = 0
        self._pins: dict[str, int] = {}
        try:
            self.base_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
            os.chmod(self.base_dir, 0o700)
        except OSError as exc:
            raise EffectEvidenceError("effect_evidence_dir_unavailable", f"cannot create effect evidence directory: {type(exc).__name__}") from exc
        if self.base_dir.is_symlink():
            raise EffectEvidenceError("effect_evidence_dir_symlink", "effect evidence directory must not be a symlink")

    def _object_id(self, binding: Mapping[str, Any]) -> str:
        return _sha(_canonical({
            "format_version": FORMAT_VERSION,
            "branch_key": binding["branch_key"],
            "sample_id": binding["sample_id"],
            "tool_call_id_sha256": binding["tool_call_id_sha256"],
            "result_sha256": binding["result_sha256"],
        }))

    def _branch_dir(self, branch_key: str) -> Path:
        if not HEX64.match(branch_key):
            raise EffectEvidenceError("effect_evidence_branch_key_invalid", "branch key must be a 64-hex digest")
        path = (self.base_dir / branch_key).resolve()
        if path.parent != self.base_dir.resolve():
            raise EffectEvidenceError("effect_evidence_path_escape", "effect evidence path escaped store root")
        return path

    def _object_path(self, branch_key: str, object_id: str) -> Path:
        if not HEX64.match(object_id):
            raise EffectEvidenceError("effect_evidence_object_id_invalid", "object id must be a 64-hex digest")
        path = (self._branch_dir(branch_key) / f"{object_id}.bin").resolve()
        if path.parent.parent != self.base_dir.resolve():
            raise EffectEvidenceError("effect_evidence_path_escape", "effect evidence path escaped store root")
        return path

    def _acquire_prepare_locked(self, object_id: str, path: Path) -> None:
        hold = self._prepared.get(object_id)
        if hold is None:
            hold = _PrepareLease(path)
            self._prepared[object_id] = hold
        hold.holders += 1

    def _release_prepare_locked(self, object_id: str) -> bool:
        hold = self._prepared.get(object_id)
        if hold is None:
            return False
        hold.holders -= 1
        if hold.holders <= 0:
            self._prepared.pop(object_id, None)
        return True

    def prepare_holder_count(self, object_id: str) -> int:
        with self._lock:
            hold = self._prepared.get(str(object_id))
            return 0 if hold is None else int(hold.holders)

    def _used_bytes_locked(self) -> int:
        total = 0
        if not self.base_dir.exists():
            return 0
        for root, dirs, files in os.walk(self.base_dir, followlinks=False):
            dirs[:] = [name for name in dirs if HEX64.match(name)]
            for name in files:
                if not name.endswith(".bin"):
                    continue
                path = Path(root) / name
                if path.is_symlink():
                    continue
                try:
                    total += path.stat().st_size
                except OSError:
                    continue
        return total

    def _seal(self, binding: Mapping[str, Any], plaintext: bytes) -> bytes:
        aad = _canonical({
            "format_version": FORMAT_VERSION,
            "kind": binding.get("kind") or "verified_effect",
            "branch_key": binding["branch_key"],
            "sample_id": binding["sample_id"],
            "tool_call_id_sha256": binding["tool_call_id_sha256"],
            "source_sha256": binding["source_sha256"],
            "excerpt_sha256": binding["excerpt_sha256"],
        })
        nonce = os.urandom(NONCE_BYTES)
        ct = AESGCM(self._key).encrypt(nonce, plaintext, aad)
        envelope = MAGIC + nonce + len(aad).to_bytes(2, "big") + aad + ct
        if len(envelope) > self.max_record_bytes:
            raise EffectEvidenceError("effect_evidence_record_too_large", "encrypted effect evidence exceeds 16 KiB")
        return envelope

    def _open(self, envelope: bytes, expected: Mapping[str, Any]) -> dict[str, Any]:
        if not envelope.startswith(MAGIC):
            raise EffectEvidenceError("effect_evidence_magic_invalid", "effect evidence magic mismatch")
        body = envelope[len(MAGIC):]
        if len(body) < NONCE_BYTES + 2:
            raise EffectEvidenceError("effect_evidence_envelope_truncated", "effect evidence envelope truncated")
        nonce = body[:NONCE_BYTES]
        aad_len = int.from_bytes(body[NONCE_BYTES:NONCE_BYTES + 2], "big")
        rest = body[NONCE_BYTES + 2:]
        if aad_len < 2 or aad_len > len(rest):
            raise EffectEvidenceError("effect_evidence_aad_invalid", "effect evidence AAD length invalid")
        aad = rest[:aad_len]
        ct = rest[aad_len:]
        try:
            plaintext = AESGCM(self._key).decrypt(nonce, ct, aad)
        except Exception as exc:
            raise EffectEvidenceError("effect_evidence_auth_failed", "effect evidence authentication failed") from exc
        try:
            payload = json.loads(plaintext.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
            raise EffectEvidenceError("effect_evidence_payload_invalid", "effect evidence payload is not JSON") from exc
        if not isinstance(payload, dict):
            raise EffectEvidenceError("effect_evidence_payload_invalid", "effect evidence payload must be an object")
        try:
            aad_obj = json.loads(aad.decode("utf-8"))
        except Exception as exc:
            raise EffectEvidenceError("effect_evidence_aad_invalid", "effect evidence AAD is not JSON") from exc
        for key in ("branch_key", "sample_id", "tool_call_id_sha256", "source_sha256", "excerpt_sha256"):
            if expected.get(key) and aad_obj.get(key) != expected.get(key):
                raise EffectEvidenceError("effect_evidence_binding_mismatch", f"effect evidence {key} does not match Graph binding")
            if payload.get(key) and payload.get(key) != aad_obj.get(key):
                raise EffectEvidenceError("effect_evidence_binding_mismatch", f"effect evidence payload {key} does not match AAD")
        return payload

    def prepare(
        self,
        *,
        branch_key: str,
        sample_id: str,
        tool_call_id_sha256: str,
        execution_id: str,
        node_id: str,
        branch_id: str,
        fingerprint_sha256: str,
        name_sha256: str,
        arguments_sha256: str,
        result_sha256: str,
        source_sha256: str,
        excerpt_sha256: str,
        excerpt: Mapping[str, Any],
        truncated: bool,
        kind: str = "verified_effect",
    ) -> dict[str, Any]:
        """Write+fsync an encrypted object. Not Graph-authoritative until Graph persist."""
        if kind not in {"verified_effect", "critic_missing_note", "critic_protocol_failure"}:
            raise EffectEvidenceError("effect_evidence_kind_invalid", "unsupported evidence kind")
        for name, value in {
            "sample_id": sample_id,
            "tool_call_id_sha256": tool_call_id_sha256,
            "fingerprint_sha256": fingerprint_sha256,
            "name_sha256": name_sha256,
            "arguments_sha256": arguments_sha256,
            "result_sha256": result_sha256,
            "source_sha256": source_sha256,
            "excerpt_sha256": excerpt_sha256,
        }.items():
            if not isinstance(value, str) or not HEX64.match(value):
                raise EffectEvidenceError("effect_evidence_hash_invalid", f"{name} must be a 64-hex digest")
        if source_sha256 == excerpt_sha256 and truncated:
            raise EffectEvidenceError("effect_evidence_hash_confused", "truncated excerpt cannot share the original content hash")
        payload = {
            "format_version": FORMAT_VERSION,
            "kind": kind,
            "branch_key": branch_key,
            "sample_id": sample_id,
            "tool_call_id_sha256": tool_call_id_sha256,
            "execution_id": str(execution_id)[:256],
            "node_id": str(node_id)[:256],
            "branch_id": str(branch_id)[:256],
            "fingerprint_sha256": fingerprint_sha256,
            "name_sha256": name_sha256,
            "arguments_sha256": arguments_sha256,
            "result_sha256": result_sha256,
            "source_sha256": source_sha256,
            "excerpt_sha256": excerpt_sha256,
            "truncated": bool(truncated),
            "excerpt": dict(excerpt),
        }
        plaintext = _canonical(payload)
        if len(plaintext) > self.max_record_bytes - 64:
            raise EffectEvidenceError("effect_evidence_plaintext_too_large", "effect evidence plaintext exceeds record budget")
        binding = payload
        object_id = self._object_id(binding)
        path = self._object_path(branch_key, object_id)
        with self._lock:
            if path.exists() and not path.is_symlink():
                loaded = self.load(
                    branch_key=branch_key,
                    object_id=object_id,
                    expected={
                        "branch_key": branch_key,
                        "sample_id": sample_id,
                        "tool_call_id_sha256": tool_call_id_sha256,
                        "source_sha256": source_sha256,
                        "excerpt_sha256": excerpt_sha256,
                    },
                )
                # Crash leftovers and duplicate prepare of the same object
                # acquire another lease. `_prepared` is not effect authority
                # and abort of one lease must not unlink a file other holders
                # or Graph/Progress still name.
                self._acquire_prepare_locked(object_id, path)
                return {
                    "object_id": object_id,
                    "branch_key": branch_key,
                    "sample_id": sample_id,
                    "source_sha256": source_sha256,
                    "excerpt_sha256": excerpt_sha256,
                    "truncated": bool(loaded.get("truncated")),
                    "format_version": FORMAT_VERSION,
                    "idempotent": True,
                }
            envelope = self._seal(binding, plaintext)
            projected = self._used_bytes_locked() + len(envelope)
            if projected > self.max_total_bytes:
                raise EffectEvidenceError(
                    "effect_evidence_store_full",
                    "effect evidence store exceeds 64 MiB; pending identities are not evicted",
                )
            try:
                _atomic_replace_bytes(path, envelope)
            except OSError as exc:
                raise EffectEvidenceError("effect_evidence_disk_failed", f"cannot write effect evidence: {type(exc).__name__}") from exc
            self._acquire_prepare_locked(object_id, path)
            return {
                "object_id": object_id,
                "branch_key": branch_key,
                "sample_id": sample_id,
                "source_sha256": source_sha256,
                "excerpt_sha256": excerpt_sha256,
                "truncated": bool(truncated),
                "format_version": FORMAT_VERSION,
                "idempotent": False,
            }

    def abort_prepared(self, object_ids: Iterable[str]) -> None:
        """Release this prepare lease. Never unlinks.

        Physical delete belongs to generation-checked GC, which can see Graph,
        Progress, pin, and remaining prepare holders. Abort cannot prove those
        refs are absent, so it must not revoke another preparer or a committed
        content-addressed object.
        """
        with self._lock:
            for object_id in object_ids:
                self._release_prepare_locked(str(object_id))

    def mark_committed(self, object_ids: Iterable[str]) -> None:
        with self._lock:
            changed = False
            for object_id in object_ids:
                token = str(object_id)
                if self._release_prepare_locked(token):
                    changed = True
                elif HEX64.match(token):
                    changed = True
            if changed:
                self._commit_generation += 1

    def release_prepared_after_durable_refs(
        self,
        object_ids: Iterable[str],
        persist_refs: Callable[[], Any],
    ) -> Any:
        """Shared publish protocol: persist Graph/Progress refs, then drop prepare.

        Callers must not mark_committed before persist_refs returns.
        persist_refs exceptions leave objects in `_prepared`; they are not
        abort-deleted, because an os.replace may already have named them.
        Uncertain Graph persist after replace uses mark_committed directly
        (keep files). abort_prepared only drops this lease and never unlinks.
        """
        result = persist_refs()
        self.mark_committed(object_ids)
        return result

    def commit_generation(self) -> int:
        with self._lock:
            return int(self._commit_generation)

    def pin(self, object_ids: Iterable[str]) -> None:
        with self._lock:
            for object_id in object_ids:
                token = str(object_id)
                if not HEX64.match(token):
                    continue
                self._pins[token] = int(self._pins.get(token) or 0) + 1

    def unpin(self, object_ids: Iterable[str]) -> None:
        with self._lock:
            for object_id in object_ids:
                token = str(object_id)
                current = int(self._pins.get(token) or 0)
                if current <= 1:
                    self._pins.pop(token, None)
                else:
                    self._pins[token] = current - 1

    def pinned_ids(self) -> list[str]:
        with self._lock:
            return list(self._pins)

    def load(
        self,
        *,
        branch_key: str,
        object_id: str,
        expected: Mapping[str, Any],
    ) -> dict[str, Any]:
        path = self._object_path(branch_key, object_id)
        if path.is_symlink():
            raise EffectEvidenceError("effect_evidence_symlink_rejected", "refusing to follow an evidence symlink")
        if not path.is_file():
            raise EffectEvidenceError("effect_evidence_missing", "effect evidence object is missing")
        flags = os.O_RDONLY
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        try:
            fd = os.open(str(path), flags)
        except OSError as exc:
            raise EffectEvidenceError("effect_evidence_open_failed", f"cannot open effect evidence: {type(exc).__name__}") from exc
        try:
            envelope = os.read(fd, self.max_record_bytes + 1)
        finally:
            os.close(fd)
        if len(envelope) > self.max_record_bytes:
            raise EffectEvidenceError("effect_evidence_record_too_large", "stored effect evidence exceeds 16 KiB")
        payload = self._open(envelope, expected)
        if payload.get("branch_key") != branch_key or payload.get("sample_id") != expected.get("sample_id"):
            raise EffectEvidenceError("effect_evidence_binding_mismatch", "loaded evidence is bound to a different sample")
        return payload

    def gc_unreferenced(self, *, live_object_ids: Iterable[str], epoch: int | None = None) -> int:
        """Delete only objects with no Graph/progress/in-flight reference.

        `epoch` must be `commit_generation()` captured before the live snapshot.
        If a writer committed after that capture, this wave is a no-op.
        Calls without epoch delete nothing: unlocked snapshots are not authority.
        """
        if epoch is None:
            return 0
        live = {str(x) for x in live_object_ids if HEX64.match(str(x))}
        removed = 0
        with self._lock:
            if int(epoch) != int(self._commit_generation):
                return 0
            if not self.base_dir.exists():
                return 0
            for root, dirs, files in os.walk(self.base_dir, followlinks=False):
                dirs[:] = [name for name in dirs if HEX64.match(name)]
                for name in files:
                    if not name.endswith(".bin") or not HEX64.match(name[:-4]):
                        continue
                    object_id = name[:-4]
                    if object_id in live or object_id in self._prepared or object_id in self._pins:
                        continue
                    path = Path(root) / name
                    if path.is_symlink():
                        continue
                    try:
                        os.unlink(path)
                        removed += 1
                    except FileNotFoundError:
                        continue
        return removed

    def reclaim_unreferenced(self, graph: Any, ledger: Any) -> int:
        """Single GC protocol: generation barrier, then Graph+ledger+pin live set.

        Lock order: store generation (brief) → Graph.lock → Ledger.lock → store GC.
        Never hold the store lock while taking Graph or ledger locks.
        """
        epoch = self.commit_generation()
        live: list[str] = []
        if graph is not None:
            live.extend(
                str(item.get("evidence_object_id"))
                for item in graph.committed_effect_records()
                if item.get("evidence_object_id")
            )
        if ledger is not None:
            live.extend(ledger.live_evidence_object_ids())
        live.extend(self.pinned_ids())
        return self.gc_unreferenced(live_object_ids=live, epoch=epoch)

    def public_ref(self, record: Mapping[str, Any]) -> dict[str, Any]:
        return {
            "object_id": record.get("object_id"),
            "sample_id": record.get("sample_id"),
            "format_version": FORMAT_VERSION,
            "source_sha256": record.get("source_sha256"),
            "excerpt_sha256": record.get("excerpt_sha256"),
            "truncated": bool(record.get("truncated")),
        }
