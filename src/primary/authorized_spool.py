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
from typing import Any, Iterable, Mapping

BUILD_ID = "unified-gateway-authorized-spool"
MAX_PAYLOAD_BYTES = 16 * 1024 * 1024
TTL_SECONDS = 3600
CONFIRMED_SCRUB_GRACE_SECONDS = 300
ORPHAN_SCRUB_GRACE_SECONDS = 300
MAX_METADATA_BYTES = 65536
_FILE_RE = re.compile(r"^spool-[A-Za-z0-9._:-]{1,128}-[0-9a-f]{32}\.bin$")
_DOMAIN_ENC = b"unified-gateway/authorized-spool/1/enc\x00"
_DOMAIN_MAC = b"unified-gateway/authorized-spool/1/mac\x00"
# The on-disk header allocates exactly eight bytes. Keep the format marker the
# same width so commit and load compare the bytes that are actually persisted.
_MAGIC = b"CGRUNSTE"
_HEADER = struct.Struct("!8s16sI")  # magic, IV, ciphertext length
_META_LEN = struct.Struct("!I")
_TAG_BYTES = 32


class AuthorizedSpoolError(RuntimeError):
    pass


class AuthorizedSpoolTooLarge(AuthorizedSpoolError):
    pass


def _canonical(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")


def _fsync_dir(path: Path) -> None:
    fd = os.open(str(path), os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


class AuthorizedSpoolStore:
    """Encrypted durable store for publication-authorized payload only.

    Files are local, mode 0600, and contain no plaintext candidate bytes or
    metadata. A root key is domain-separated into per-spool encryption/MAC keys
    using HMAC-SHA256 over the opaque spool ref. AES-256-CTR is provided by the
    already-required system OpenSSL and integrity is Encrypt-then-MAC.

    Plaintext format (before encryption):

        uint32 metadata_length
        canonical JSON metadata envelope
        raw authorized candidate body

    The body itself is hard-bounded at 16 MiB; metadata is independently bounded
    to 64 KiB so serialization overhead cannot become an unbounded spool vector.
    """

    def __init__(self, base_dir: Path, *, root_key: bytes, openssl_path: str = "/usr/bin/openssl") -> None:
        self.base_dir = Path(base_dir)
        if not self.base_dir.is_absolute():
            raise AuthorizedSpoolError("authorized spool path must be absolute")
        if len(root_key) != 32:
            raise AuthorizedSpoolError("authorized spool root key must be exactly 32 bytes")
        if not Path(openssl_path).is_file():
            raise AuthorizedSpoolError(f"openssl not found: {openssl_path}")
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

    def _keys(self, ref: str) -> tuple[bytes, bytes]:
        ref_bytes = ref.encode("utf-8")
        enc = hmac.new(self._root_key, _DOMAIN_ENC + ref_bytes, hashlib.sha256).digest()
        mac = hmac.new(self._root_key, _DOMAIN_MAC + ref_bytes, hashlib.sha256).digest()
        return enc, mac

    def _crypt(self, payload: bytes, *, key: bytes, iv: bytes, decrypt: bool = False) -> bytes:
        args = [
            self.openssl_path,
            "enc",
            "-aes-256-ctr",
            "-K",
            key.hex(),
            "-iv",
            iv.hex(),
        ]
        if decrypt:
            args.insert(2, "-d")
        proc = subprocess.run(args, input=payload, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
        if proc.returncode != 0:
            op = "decrypt" if decrypt else "encrypt"
            raise AuthorizedSpoolError(f"openssl {op} failed: {proc.stderr.decode(errors='replace')[:160]}")
        return proc.stdout

    def _path_for_ref(self, ref: str) -> Path:
        if not isinstance(ref, str) or not _FILE_RE.fullmatch(ref):
            raise AuthorizedSpoolError("invalid authorized spool ref")
        path = self.base_dir / ref
        if path.parent != self.base_dir:
            raise AuthorizedSpoolError("authorized spool path escaped base")
        return path

    def commit(
        self,
        *,
        run_step_id: str,
        candidate_body: bytes,
        metadata: Mapping[str, Any],
        now_ms: int | None = None,
    ) -> dict[str, Any]:
        body = bytes(candidate_body)
        if len(body) > MAX_PAYLOAD_BYTES:
            self._inc("spool_too_large_total")
            raise AuthorizedSpoolTooLarge("authorized_spool_too_large")
        now = int(time.time() * 1000) if now_ms is None else int(now_ms)
        expires = now + TTL_SECONDS * 1000
        metadata_envelope = {
            "schema": "authorized-spool-metadata/1",
            "run_step_id": str(run_step_id),
            "candidate_body_sha256": hashlib.sha256(body).hexdigest(),
            "candidate_body_bytes": len(body),
            "metadata": dict(metadata),
            "committed_at_ms": now,
            "expires_at_ms": expires,
        }
        meta = _canonical(metadata_envelope)
        if len(meta) > MAX_METADATA_BYTES:
            self._inc("spool_metadata_too_large_total")
            raise AuthorizedSpoolTooLarge("authorized_spool_metadata_too_large")

        safe_step = re.sub(r"[^A-Za-z0-9._:-]", "_", str(run_step_id))[:96] or "step"
        ref = f"spool-{safe_step}-{secrets.token_hex(16)}.bin"
        path = self._path_for_ref(ref)
        enc_key, mac_key = self._keys(ref)
        iv = secrets.token_bytes(16)
        plaintext = _META_LEN.pack(len(meta)) + meta + body
        ciphertext = self._crypt(plaintext, key=enc_key, iv=iv, decrypt=False)
        header = _HEADER.pack(_MAGIC, iv, len(ciphertext))
        tag = hmac.new(mac_key, header + ciphertext, hashlib.sha256).digest()
        file_bytes = header + ciphertext + tag

        fd, tmp_name = tempfile.mkstemp(prefix=".spool-", suffix=".tmp", dir=str(self.base_dir))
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

        self._inc("spool_commit_total")
        self._inc("spool_payload_bytes_total", len(body))
        return {
            "authorized_spool_ref": ref,
            "spool_sha256": hashlib.sha256(file_bytes).hexdigest(),
            "spool_bytes": len(body),
            "expires_at_ms": expires,
        }

    def load(self, ref: str, *, expected_spool_sha256: str | None = None) -> dict[str, Any]:
        path = self._path_for_ref(ref)
        try:
            file_bytes = path.read_bytes()
        except FileNotFoundError as exc:
            self._inc("spool_missing_total")
            raise AuthorizedSpoolError("authorized spool payload missing") from exc
        if expected_spool_sha256 and hashlib.sha256(file_bytes).hexdigest() != str(expected_spool_sha256):
            self._inc("spool_integrity_error_total")
            raise AuthorizedSpoolError("authorized spool file sha256 mismatch")
        if len(file_bytes) < _HEADER.size + _TAG_BYTES:
            self._inc("spool_integrity_error_total")
            raise AuthorizedSpoolError("authorized spool file truncated")
        try:
            magic, iv, ciphertext_len = _HEADER.unpack(file_bytes[:_HEADER.size])
        except struct.error as exc:
            self._inc("spool_integrity_error_total")
            raise AuthorizedSpoolError("invalid authorized spool header") from exc
        if magic != _MAGIC or ciphertext_len < _META_LEN.size:
            self._inc("spool_integrity_error_total")
            raise AuthorizedSpoolError("invalid authorized spool file format")
        expected_total = _HEADER.size + int(ciphertext_len) + _TAG_BYTES
        if expected_total != len(file_bytes):
            self._inc("spool_integrity_error_total")
            raise AuthorizedSpoolError("authorized spool length mismatch")
        ciphertext = file_bytes[_HEADER.size:_HEADER.size + ciphertext_len]
        tag = file_bytes[-_TAG_BYTES:]
        enc_key, mac_key = self._keys(ref)
        expected_tag = hmac.new(mac_key, file_bytes[:_HEADER.size] + ciphertext, hashlib.sha256).digest()
        if not hmac.compare_digest(tag, expected_tag):
            self._inc("spool_integrity_error_total")
            raise AuthorizedSpoolError("authorized spool HMAC mismatch")
        plaintext = self._crypt(ciphertext, key=enc_key, iv=iv, decrypt=True)
        if len(plaintext) < _META_LEN.size:
            self._inc("spool_integrity_error_total")
            raise AuthorizedSpoolError("authorized spool plaintext truncated")
        meta_len = _META_LEN.unpack(plaintext[:_META_LEN.size])[0]
        if meta_len > MAX_METADATA_BYTES or _META_LEN.size + meta_len > len(plaintext):
            self._inc("spool_integrity_error_total")
            raise AuthorizedSpoolError("authorized spool metadata length invalid")
        try:
            envelope = json.loads(plaintext[_META_LEN.size:_META_LEN.size + meta_len])
        except Exception as exc:
            self._inc("spool_integrity_error_total")
            raise AuthorizedSpoolError("invalid authorized spool metadata") from exc
        if not isinstance(envelope, dict) or envelope.get("schema") != "authorized-spool-metadata/1":
            self._inc("spool_integrity_error_total")
            raise AuthorizedSpoolError("authorized spool metadata schema mismatch")
        body = plaintext[_META_LEN.size + meta_len:]
        if len(body) != int(envelope.get("candidate_body_bytes", -1)):
            self._inc("spool_integrity_error_total")
            raise AuthorizedSpoolError("authorized spool body length mismatch")
        if hashlib.sha256(body).hexdigest() != str(envelope.get("candidate_body_sha256") or ""):
            self._inc("spool_integrity_error_total")
            raise AuthorizedSpoolError("authorized spool candidate hash mismatch")
        self._inc("spool_load_total")
        return {**envelope, "candidate_body": body}

    def exists(self, ref: str) -> bool:
        try:
            return self._path_for_ref(ref).is_file()
        except AuthorizedSpoolError:
            return False

    def delete(self, ref: str) -> bool:
        try:
            path = self._path_for_ref(ref)
        except AuthorizedSpoolError:
            return False
        try:
            path.unlink()
        except FileNotFoundError:
            return False
        _fsync_dir(self.base_dir)
        self._inc("spool_scrub_total")
        return True

    def find_committed_for_run_step(
        self, run_step_id: str, *, candidate_hash: str | None = None,
    ) -> list[dict[str, Any]]:
        """Discover publication-authorized files committed before a ledger bind.

        DURABLE_RUN publication dominance treats the encrypted AuthorizedSpool file commit
        as the publication durable point.  This bounded recovery helper is used
        only for a RunStep with an already-persisted POST_GENERATION suspension;
        it never grants publication authority to ValidationResumeSpool bytes.
        Payload decrypt/read occurs outside RunStep coordination locks.
        """
        safe_step = re.sub(r"[^A-Za-z0-9._:-]", "_", str(run_step_id))[:96] or "step"
        wanted = str(candidate_hash or "")
        out: list[dict[str, Any]] = []
        for path in sorted(self.base_dir.glob(f"spool-{safe_step}-*.bin"), key=lambda x: x.stat().st_mtime_ns):
            if not path.is_file():
                continue
            try:
                loaded = self.load(path.name)
            except AuthorizedSpoolError:
                continue
            if str(loaded.get("run_step_id") or "") != str(run_step_id):
                continue
            body = bytes(loaded.get("candidate_body") or b"")
            body_sha = hashlib.sha256(body).hexdigest()
            if wanted and body_sha != wanted:
                continue
            meta = loaded.get("metadata") if isinstance(loaded.get("metadata"), dict) else {}
            raw = path.read_bytes()
            out.append({
                "authorized_spool_ref": path.name,
                "spool_sha256": hashlib.sha256(raw).hexdigest(),
                "spool_bytes": len(body),
                "expires_at_ms": int(loaded.get("expires_at_ms") or 0),
                "candidate_hash": body_sha,
                "metadata": dict(meta),
            })
        return out

    def scrub_orphans(
        self,
        *,
        referenced_refs: Iterable[str],
        now: float | None = None,
        grace_seconds: int = ORPHAN_SCRUB_GRACE_SECONDS,
    ) -> int:
        referenced = {str(x) for x in referenced_refs if isinstance(x, str)}
        cutoff = float(time.time() if now is None else now) - max(1, int(grace_seconds))
        removed = 0
        for path in self.base_dir.glob("spool-*.bin"):
            if not path.is_file() or path.name in referenced:
                continue
            try:
                if path.stat().st_mtime > cutoff:
                    continue
                path.unlink()
                removed += 1
            except FileNotFoundError:
                continue
        if removed:
            _fsync_dir(self.base_dir)
            self._inc("spool_orphan_scrub_total", removed)
        return removed

    def status(self) -> dict[str, Any]:
        with self._lock:
            files = [p for p in self.base_dir.glob("spool-*.bin") if p.is_file()]
            return {
                "build_id": BUILD_ID,
                "path": str(self.base_dir),
                "directory_mode_octal": oct(self.base_dir.stat().st_mode & 0o777),
                "encrypted_at_rest": True,
                "cipher": "AES-256-CTR+HMAC-SHA256",
                "per_spool_domain_separated_keys": True,
                "payload_format": "encrypted-binary-metadata+raw-authorized-body",
                "max_payload_bytes_per_step": MAX_PAYLOAD_BYTES,
                "max_metadata_bytes": MAX_METADATA_BYTES,
                "ttl_seconds": TTL_SECONDS,
                "confirmed_scrub_grace_seconds": CONFIRMED_SCRUB_GRACE_SECONDS,
                "orphan_scrub_grace_seconds": ORPHAN_SCRUB_GRACE_SECONDS,
                "file_count": len(files),
                "encrypted_file_bytes": sum(p.stat().st_size for p in files),
                "metrics": dict(sorted(self._metrics.items())),
            }
