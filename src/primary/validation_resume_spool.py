from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import struct
import subprocess
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Mapping

BUILD_ID = "unified-gateway-validation-resume-spool"
MAX_PAYLOAD_BYTES = 16 * 1024 * 1024
MAX_METADATA_BYTES = 128 * 1024
PREPARED_TTL_SECONDS = 600
COMMITTED_TTL_SECONDS = 600
_DOMAIN_ENC = b"unified-gateway/validation-resume-spool/1/enc\x00"
_DOMAIN_MAC = b"unified-gateway/validation-resume-spool/1/mac\x00"
_MAGIC = b"CGDURABLE_RUNVR1"
_HEADER = struct.Struct("!8s16sI")
_META_LEN = struct.Struct("!I")
_TAG_BYTES = 32
_ID_RE = re.compile(r"^vrs-[0-9a-f]{32}$")


class ValidationResumeSpoolError(RuntimeError):
    pass


class ValidationResumeSpoolIntegrityError(ValidationResumeSpoolError):
    pass


def _canonical(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")


def _fsync_dir(path: Path) -> None:
    fd = os.open(str(path), os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


class ValidationResumeSpoolStore:
    """Encrypted private pre-publication checkpoint store.

    A spool ID has two physical states:
      PREPARED  -> ``<id>.prepared``
      COMMITTED -> ``<id>.bin``

    The file is encrypted AES-256-CTR + HMAC-SHA256 with a key domain distinct
    from AuthorizedSpool.  It has *no* publication authority and load() only
    reads COMMITTED files.  PREPARED is intentionally unusable by a resume
    owner until RunLedger has bound the exact spool ID/hash/generation.
    """

    def __init__(self, base_dir: Path, *, root_key: bytes, openssl_path: str = "/usr/bin/openssl") -> None:
        self.base_dir = Path(base_dir)
        if not self.base_dir.is_absolute():
            raise ValidationResumeSpoolError("validation resume spool path must be absolute")
        if len(root_key) != 32:
            raise ValidationResumeSpoolError("validation resume spool root key must be exactly 32 bytes")
        if not Path(openssl_path).is_file():
            raise ValidationResumeSpoolError(f"openssl not found: {openssl_path}")
        self.openssl_path = str(openssl_path)
        self._root_key = bytes(root_key)
        self._lock = threading.RLock()
        self._metrics: dict[str, int] = {}
        self.base_dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.base_dir, 0o700)
        except OSError:
            pass

    def _inc(self, name: str, amount: int = 1) -> None:
        with self._lock:
            self._metrics[name] = self._metrics.get(name, 0) + int(amount)

    def _path(self, spool_id: str, state: str) -> Path:
        if not _ID_RE.fullmatch(str(spool_id)):
            raise ValidationResumeSpoolError("invalid validation resume spool id")
        suffix = ".prepared" if state == "PREPARED" else ".bin"
        path = self.base_dir / f"{spool_id}{suffix}"
        if path.parent != self.base_dir:
            raise ValidationResumeSpoolError("validation resume spool path escaped base")
        return path

    def _keys(self, spool_id: str) -> tuple[bytes, bytes]:
        ident = spool_id.encode("utf-8")
        return (
            hmac.new(self._root_key, _DOMAIN_ENC + ident, hashlib.sha256).digest(),
            hmac.new(self._root_key, _DOMAIN_MAC + ident, hashlib.sha256).digest(),
        )

    def _crypt(self, payload: bytes, *, key: bytes, iv: bytes, decrypt: bool = False) -> bytes:
        args = [self.openssl_path, "enc", "-aes-256-ctr", "-K", key.hex(), "-iv", iv.hex()]
        if decrypt:
            args.insert(2, "-d")
        proc = subprocess.run(args, input=payload, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
        if proc.returncode != 0:
            raise ValidationResumeSpoolError(
                f"openssl {'decrypt' if decrypt else 'encrypt'} failed: {proc.stderr.decode(errors='replace')[:160]}"
            )
        return proc.stdout

    def prepare(
        self,
        *,
        run_step_id: str,
        suspension_generation: int,
        resume_phase: str,
        payload: bytes,
        metadata: Mapping[str, Any],
        now_ms: int | None = None,
    ) -> dict[str, Any]:
        body = bytes(payload)
        if len(body) > MAX_PAYLOAD_BYTES:
            self._inc("prepare_too_large_total")
            raise ValidationResumeSpoolError("validation_resume_spool_too_large")
        now = int(time.time() * 1000) if now_ms is None else int(now_ms)
        spool_id = f"vrs-{secrets.token_hex(16)}"
        envelope = {
            "schema": "validation-resume-spool/1",
            "run_step_id": str(run_step_id),
            "suspension_generation": int(suspension_generation),
            "resume_phase": str(resume_phase),
            "payload_sha256": hashlib.sha256(body).hexdigest(),
            "payload_bytes": len(body),
            "metadata": dict(metadata),
            "prepared_at_ms": now,
            "expires_at_ms": now + PREPARED_TTL_SECONDS * 1000,
        }
        meta = _canonical(envelope)
        if len(meta) > MAX_METADATA_BYTES:
            raise ValidationResumeSpoolError("validation_resume_spool_metadata_too_large")
        plaintext = _META_LEN.pack(len(meta)) + meta + body
        enc_key, mac_key = self._keys(spool_id)
        iv = secrets.token_bytes(16)
        ciphertext = self._crypt(plaintext, key=enc_key, iv=iv)
        header = _HEADER.pack(_MAGIC, iv, len(ciphertext))
        tag = hmac.new(mac_key, header + ciphertext, hashlib.sha256).digest()
        file_bytes = header + ciphertext + tag
        path = self._path(spool_id, "PREPARED")
        fd, tmp_name = tempfile.mkstemp(prefix=".vresume-", suffix=".tmp", dir=str(self.base_dir))
        try:
            with os.fdopen(fd, "wb", closefd=True) as handle:
                handle.write(file_bytes)
                handle.flush()
                os.fsync(handle.fileno())
            os.chmod(tmp_name, 0o600)
            os.replace(tmp_name, path)
            _fsync_dir(self.base_dir)
        finally:
            try:
                os.unlink(tmp_name)
            except FileNotFoundError:
                pass
        self._inc("prepared_total")
        return {
            "spool_id": spool_id,
            "spool_sha256": hashlib.sha256(file_bytes).hexdigest(),
            "spool_bytes": len(body),
            "expires_at_ms": now + PREPARED_TTL_SECONDS * 1000,
        }

    def commit(self, spool_id: str, *, expected_spool_sha256: str) -> bool:
        prepared = self._path(spool_id, "PREPARED")
        committed = self._path(spool_id, "COMMITTED")
        if committed.exists():
            raw = committed.read_bytes()
            if hashlib.sha256(raw).hexdigest() != str(expected_spool_sha256):
                self._inc("integrity_error_total")
                raise ValidationResumeSpoolIntegrityError("committed validation spool sha256 mismatch")
            return False
        try:
            raw = prepared.read_bytes()
        except FileNotFoundError as exc:
            self._inc("missing_prepared_total")
            raise ValidationResumeSpoolError("prepared validation resume spool missing") from exc
        if hashlib.sha256(raw).hexdigest() != str(expected_spool_sha256):
            self._inc("integrity_error_total")
            raise ValidationResumeSpoolIntegrityError("prepared validation spool sha256 mismatch")
        os.replace(prepared, committed)
        _fsync_dir(self.base_dir)
        self._inc("committed_total")
        return True

    def _decode(self, spool_id: str, file_bytes: bytes) -> dict[str, Any]:
        if len(file_bytes) < _HEADER.size + _TAG_BYTES:
            raise ValidationResumeSpoolIntegrityError("validation resume spool truncated")
        magic, iv, ciphertext_len = _HEADER.unpack(file_bytes[:_HEADER.size])
        if magic != _MAGIC:
            raise ValidationResumeSpoolIntegrityError("validation resume spool magic mismatch")
        expected_total = _HEADER.size + int(ciphertext_len) + _TAG_BYTES
        if expected_total != len(file_bytes):
            raise ValidationResumeSpoolIntegrityError("validation resume spool length mismatch")
        ciphertext = file_bytes[_HEADER.size:_HEADER.size + ciphertext_len]
        tag = file_bytes[-_TAG_BYTES:]
        enc_key, mac_key = self._keys(spool_id)
        expected_tag = hmac.new(mac_key, file_bytes[:_HEADER.size] + ciphertext, hashlib.sha256).digest()
        if not hmac.compare_digest(tag, expected_tag):
            raise ValidationResumeSpoolIntegrityError("validation resume spool HMAC mismatch")
        plaintext = self._crypt(ciphertext, key=enc_key, iv=iv, decrypt=True)
        if len(plaintext) < _META_LEN.size:
            raise ValidationResumeSpoolIntegrityError("validation resume spool plaintext truncated")
        meta_len = _META_LEN.unpack(plaintext[:_META_LEN.size])[0]
        if meta_len > MAX_METADATA_BYTES or _META_LEN.size + meta_len > len(plaintext):
            raise ValidationResumeSpoolIntegrityError("validation resume spool metadata length invalid")
        try:
            envelope = json.loads(plaintext[_META_LEN.size:_META_LEN.size + meta_len])
        except Exception as exc:
            raise ValidationResumeSpoolIntegrityError("validation resume spool metadata invalid") from exc
        if not isinstance(envelope, dict) or envelope.get("schema") != "validation-resume-spool/1":
            raise ValidationResumeSpoolIntegrityError("validation resume spool schema mismatch")
        body = plaintext[_META_LEN.size + meta_len:]
        if len(body) != int(envelope.get("payload_bytes", -1)):
            raise ValidationResumeSpoolIntegrityError("validation resume spool payload length mismatch")
        if hashlib.sha256(body).hexdigest() != str(envelope.get("payload_sha256") or ""):
            raise ValidationResumeSpoolIntegrityError("validation resume spool payload hash mismatch")
        return {**envelope, "payload": body}

    def load(self, spool_id: str, *, expected_spool_sha256: str | None = None) -> dict[str, Any]:
        path = self._path(spool_id, "COMMITTED")
        try:
            raw = path.read_bytes()
        except FileNotFoundError as exc:
            self._inc("missing_committed_total")
            raise ValidationResumeSpoolError("committed validation resume spool missing") from exc
        if expected_spool_sha256 and hashlib.sha256(raw).hexdigest() != str(expected_spool_sha256):
            self._inc("integrity_error_total")
            raise ValidationResumeSpoolIntegrityError("validation resume spool file sha256 mismatch")
        try:
            decoded = self._decode(spool_id, raw)
        except Exception:
            self._inc("integrity_error_total")
            raise
        self._inc("load_total")
        return decoded

    def exists(self, spool_id: str, *, committed_only: bool = False) -> bool:
        try:
            if self._path(spool_id, "COMMITTED").is_file():
                return True
            return False if committed_only else self._path(spool_id, "PREPARED").is_file()
        except ValidationResumeSpoolError:
            return False

    def delete(self, spool_id: str) -> bool:
        removed = False
        for state in ("PREPARED", "COMMITTED"):
            try:
                path = self._path(spool_id, state)
                path.unlink()
                removed = True
            except FileNotFoundError:
                pass
        if removed:
            _fsync_dir(self.base_dir)
            self._inc("scrub_total")
        return removed

    def reconcile_bound(self, *, spool_id: str, expected_spool_sha256: str) -> str:
        """Crash recovery for Ledger-bound PREPARED -> COMMITTED gap."""
        if self._path(spool_id, "COMMITTED").is_file():
            self.commit(spool_id, expected_spool_sha256=expected_spool_sha256)
            return "ALREADY_COMMITTED"
        if self._path(spool_id, "PREPARED").is_file():
            self.commit(spool_id, expected_spool_sha256=expected_spool_sha256)
            self._inc("reconciled_prepared_total")
            return "COMMITTED_FROM_PREPARED"
        self._inc("bound_missing_total")
        return "MISSING"

    def scrub_orphan_prepared(self, *, referenced_spool_ids: set[str], grace_seconds: int = 30) -> int:
        cutoff = time.time() - max(1, int(grace_seconds))
        removed = 0
        for path in self.base_dir.glob("vrs-*.prepared"):
            spool_id = path.name[:-len(".prepared")]
            if spool_id in referenced_spool_ids:
                continue
            try:
                if path.stat().st_mtime > cutoff:
                    continue
                path.unlink()
                removed += 1
            except FileNotFoundError:
                pass
        if removed:
            _fsync_dir(self.base_dir)
            self._inc("orphan_prepared_scrub_total", removed)
        return removed

    def status(self) -> dict[str, Any]:
        prepared = [p for p in self.base_dir.glob("vrs-*.prepared") if p.is_file()]
        committed = [p for p in self.base_dir.glob("vrs-*.bin") if p.is_file()]
        with self._lock:
            return {
                "build_id": BUILD_ID,
                "path": str(self.base_dir),
                "encrypted_at_rest": True,
                "publication_authority": False,
                "cipher": "AES-256-CTR+HMAC-SHA256",
                "prepared_count": len(prepared),
                "committed_count": len(committed),
                "metrics": dict(sorted(self._metrics.items())),
            }
