#!/usr/bin/env python3
"""Unified Gateway deterministic transaction core.

This module is model-agnostic and deliberately does not call Inbound/Primary/Outbound.
It provides:
- strict publication barrier;
- bounded ACT / one recovery slot / FINALIZE circuit breaker;
- in-memory IN/current-OUT lifecycle;
- transport settlement and deterministic wiping;
- encrypted 24-hour abnormal promotion;
- bounded receipt store;
- KV lease metadata decoupled from transaction settlement.

Normal request/response plaintext is never persisted by this module.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import subprocess
import tempfile
import threading
import time
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Callable, Iterable
import re

BUILD_ID = "unified-gateway-transaction-core"
IDENTIFIER_RE = re.compile(r"^[A-Za-z0-9._:-]{1,256}$")


def validate_identifier(value: str, label: str) -> str:
    if not IDENTIFIER_RE.fullmatch(value):
        raise ValueError(f"invalid {label}")
    return value


class CoreError(RuntimeError):
    """Base transaction-core error."""


class InvariantError(CoreError):
    """A transaction safety invariant would be violated."""


class NotFoundError(CoreError):
    """Requested transaction or lease was not found."""


class QuotaError(CoreError):
    """A configured bounded resource quota was exceeded."""


class CryptoError(CoreError):
    """Abnormal archive encryption/decryption failed."""


class State(str, Enum):
    RECEIVED = "RECEIVED"
    INBOUND_READY = "INBOUND_READY"
    PRIMARY_RUNNING = "PRIMARY_RUNNING"
    CANDIDATE_READY = "CANDIDATE_READY"
    OUTBOUND_REVIEW = "OUTBOUND_REVIEW"
    REPAIRING = "REPAIRING"
    RECOVERY_REQUIRED = "RECOVERY_REQUIRED"
    FINALIZE_REQUIRED = "FINALIZE_REQUIRED"
    PUBLISHING = "PUBLISHING"
    SETTLED_TRANSPORT = "SETTLED_TRANSPORT"
    ABORTED = "ABORTED"
    UNSETTLED = "UNSETTLED"


class PublicationMode(str, Enum):
    STRICT_GATED = "STRICT_GATED"
    SPECULATIVE_TEXT = "SPECULATIVE_TEXT"


class Verdict(str, Enum):
    ACCEPT = "ACCEPT"
    REPAIR = "REPAIR"
    BLOCK = "BLOCK"


class RunMode(str, Enum):
    ACT = "ACT"
    PROTOCOL_REPAIR = "PROTOCOL_REPAIR"
    REPLAN = "REPLAN"
    FINALIZE = "FINALIZE"


@dataclass(frozen=True)
class CoreConfig:
    runtime_dir: Path
    state_dir: Path
    abnormal_ttl_seconds: int = 86400
    receipt_ttl_seconds: int = 604800
    transaction_timeout_seconds: int = 1800
    janitor_interval_seconds: int = 60
    max_active_transactions: int = 64
    max_in_bytes: int = 67108864
    max_out_bytes: int = 33554432
    max_abnormal_archive_bytes: int = 2147483648
    max_receipts: int = 10000
    allow_speculative_text: bool = False
    live_traffic_attached: bool = False
    openssl_path: str = "/usr/bin/openssl"

    def validate(self) -> None:
        if not self.runtime_dir.is_absolute() or not self.state_dir.is_absolute():
            raise ValueError("runtime_dir and state_dir must be absolute")
        if not (60 <= self.abnormal_ttl_seconds <= 604800):
            raise ValueError("abnormal_ttl_seconds out of range")
        if not (60 <= self.receipt_ttl_seconds <= 2592000):
            raise ValueError("receipt_ttl_seconds out of range")
        if not (10 <= self.transaction_timeout_seconds <= 86400):
            raise ValueError("transaction_timeout_seconds out of range")
        if not (1 <= self.janitor_interval_seconds <= 3600):
            raise ValueError("janitor_interval_seconds out of range")
        if not (1 <= self.max_active_transactions <= 4096):
            raise ValueError("max_active_transactions out of range")
        if not (1024 <= self.max_in_bytes <= 268435456):
            raise ValueError("max_in_bytes out of range")
        if not (1024 <= self.max_out_bytes <= 268435456):
            raise ValueError("max_out_bytes out of range")
        if not (1048576 <= self.max_abnormal_archive_bytes <= 107374182400):
            raise ValueError("max_abnormal_archive_bytes out of range")
        if not (100 <= self.max_receipts <= 1000000):
            raise ValueError("max_receipts out of range")
        if not Path(self.openssl_path).is_file():
            raise ValueError(f"openssl not found: {self.openssl_path}")


class SecureBuffer:
    """Mutable best-effort wipeable byte container."""

    __slots__ = ("_data", "sha256")

    def __init__(self, value: bytes, maximum: int, label: str) -> None:
        if len(value) > maximum:
            raise QuotaError(f"{label} exceeds configured limit")
        self._data = bytearray(value)
        self.sha256 = hashlib.sha256(value).hexdigest()

    @property
    def size(self) -> int:
        return len(self._data)

    def bytes(self) -> bytes:
        return bytes(self._data)

    def wipe(self) -> None:
        for index in range(len(self._data)):
            self._data[index] = 0
        self._data.clear()


@dataclass
class KvLease:
    lease_id: str
    model_generation_id: str
    execution_id: str
    node_id: str
    branch_id: str
    cache_compatibility_key: str
    canonical_prefix_hash: str
    created_at: float
    last_used_at: float
    idle_ttl_seconds: int

    @property
    def expires_at(self) -> float:
        return self.last_used_at + self.idle_ttl_seconds

    def safe_view(self) -> dict[str, Any]:
        return {
            "lease_id": self.lease_id,
            "model_generation_id": self.model_generation_id,
            "execution_id": self.execution_id,
            "node_id": self.node_id,
            "branch_id": self.branch_id,
            "cache_compatibility_key": self.cache_compatibility_key,
            "canonical_prefix_hash": self.canonical_prefix_hash,
            "created_at": self.created_at,
            "last_used_at": self.last_used_at,
            "expires_at": self.expires_at,
        }


@dataclass
class Transaction:
    transaction_id: str
    execution_id: str
    node_id: str
    branch_id: str
    publication_mode: PublicationMode
    raw_in: SecureBuffer
    kv_lease_id: str | None
    created_at: float
    updated_at: float
    state: State = State.RECEIVED
    attempt: int = 0
    primary_calls: int = 0
    recovery_used: bool = False
    secondary_recovery_used: bool = False
    secondary_recovery_pending: bool = False
    finalize_used: bool = False
    run_mode: str = RunMode.ACT.value
    repair_budget: int = 1
    published_bytes: int = 0
    verdict: Verdict | None = None
    terminal_sent: bool = False
    done_sent: bool = False
    error_code: str | None = None
    current_out: SecureBuffer | None = None
    out_hashes: list[str] = field(default_factory=list)
    repair_defect_codes: list[str] = field(default_factory=list)

    def touch(self, now: float) -> None:
        self.updated_at = now

    def safe_view(self) -> dict[str, Any]:
        return {
            "transaction_id": self.transaction_id,
            "execution_id": self.execution_id,
            "node_id": self.node_id,
            "branch_id": self.branch_id,
            "publication_mode": self.publication_mode.value,
            "state": self.state.value,
            "attempt": self.attempt,
            "primary_calls": self.primary_calls,
            "recovery_used": self.recovery_used,
            "secondary_recovery_used": self.secondary_recovery_used,
            "secondary_recovery_pending": self.secondary_recovery_pending,
            "finalize_used": self.finalize_used,
            "run_mode": self.run_mode,
            "repair_budget": self.repair_budget,
            "published_bytes": self.published_bytes,
            "verdict": self.verdict.value if self.verdict else None,
            "terminal_sent": self.terminal_sent,
            "done_sent": self.done_sent,
            "error_code": self.error_code,
            "in_sha256": self.raw_in.sha256,
            "in_bytes": self.raw_in.size,
            "current_out_sha256": self.current_out.sha256 if self.current_out else None,
            "current_out_bytes": self.current_out.size if self.current_out else 0,
            "out_attempt_hashes": list(self.out_hashes),
            "repair_defect_codes": list(self.repair_defect_codes),
            "kv_lease_id": self.kv_lease_id,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }

    def wipe_plaintext(self) -> None:
        self.raw_in.wipe()
        if self.current_out is not None:
            self.current_out.wipe()
            self.current_out = None


class AbnormalArchive:
    """Encrypt-then-MAC abnormal incident archive with separate data keys."""

    def __init__(self, config: CoreConfig) -> None:
        self.config = config
        self.base = config.state_dir / "abnormal"
        self.keys = config.state_dir / "abnormal-keys"
        self.base.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.keys.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(self.base, 0o700)
        os.chmod(self.keys, 0o700)

    @staticmethod
    def _write_atomic(path: Path, data: bytes, mode: int = 0o600) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        fd, temp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
        try:
            os.fchmod(fd, mode)
            with os.fdopen(fd, "wb", closefd=True) as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temp_name, path)
            dir_fd = os.open(str(path.parent), os.O_DIRECTORY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        finally:
            try:
                os.unlink(temp_name)
            except FileNotFoundError:
                pass

    def _current_bytes(self) -> int:
        return sum(path.stat().st_size for path in self.base.glob("*.bin") if path.is_file())

    def _openssl_crypt(self, data: bytes, passphrase: bytes, decrypt: bool = False) -> bytes:
        read_fd, write_fd = os.pipe()
        try:
            os.write(write_fd, passphrase + b"\n")
        finally:
            os.close(write_fd)
        args = [
            self.config.openssl_path,
            "enc",
            "-aes-256-ctr",
            "-pbkdf2",
            "-iter",
            "200000",
            "-pass",
            f"fd:{read_fd}",
        ]
        if decrypt:
            args.insert(2, "-d")
        try:
            proc = subprocess.run(
                args,
                input=data,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                pass_fds=(read_fd,),
                check=False,
            )
        finally:
            os.close(read_fd)
        if proc.returncode != 0:
            operation = "decryption" if decrypt else "encryption"
            raise CryptoError(f"openssl {operation} failed: {proc.stderr.decode(errors='replace')[:200]}")
        return proc.stdout

    def promote(self, tx: Transaction, now: float) -> dict[str, Any]:
        payload = {
            "schema_version": "1.0",
            "build_id": BUILD_ID,
            "transaction": tx.safe_view(),
            "raw_in_b64": base64.b64encode(tx.raw_in.bytes()).decode("ascii"),
            "current_out_b64": base64.b64encode(tx.current_out.bytes()).decode("ascii") if tx.current_out else None,
            "promoted_at": now,
            "expires_at": now + self.config.abnormal_ttl_seconds,
        }
        plaintext = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
        if self._current_bytes() + len(plaintext) > self.config.max_abnormal_archive_bytes:
            raise QuotaError("abnormal archive quota exceeded")

        passphrase = base64.urlsafe_b64encode(secrets.token_bytes(32))
        mac_key = secrets.token_bytes(32)
        txid = validate_identifier(tx.transaction_id, "transaction_id")
        cipher_path = self.base / f"{txid}.bin"
        meta_path = self.base / f"{txid}.json"
        key_path = self.keys / f"{txid}.key"

        ciphertext = self._openssl_crypt(plaintext, passphrase, decrypt=False)
        tag = hmac.new(mac_key, ciphertext, hashlib.sha256).hexdigest()
        key_record = {
            "passphrase_b64": base64.b64encode(passphrase).decode("ascii"),
            "mac_key_b64": base64.b64encode(mac_key).decode("ascii"),
        }
        meta = {
            "schema_version": "1.0",
            "transaction_id": txid,
            "cipher": "AES-256-CTR",
            "kdf": "PBKDF2-SHA256-200000",
            "mac": "HMAC-SHA256",
            "tag_hex": tag,
            "ciphertext_sha256": hashlib.sha256(ciphertext).hexdigest(),
            "created_at": now,
            "expires_at": now + self.config.abnormal_ttl_seconds,
            "ciphertext_bytes": len(ciphertext),
        }
        try:
            self._write_atomic(cipher_path, ciphertext)
            self._write_atomic(meta_path, json.dumps(meta, sort_keys=True, separators=(",", ":")).encode())
            # Key is committed last. A crash before this point leaves no decryptable archive.
            self._write_atomic(key_path, json.dumps(key_record, sort_keys=True, separators=(",", ":")).encode())
        except Exception:
            for path in (key_path, cipher_path, meta_path):
                path.unlink(missing_ok=True)
            raise
        return meta

    def decrypt(self, transaction_id: str) -> dict[str, Any]:
        transaction_id = validate_identifier(transaction_id, "transaction_id")
        cipher_path = self.base / f"{transaction_id}.bin"
        meta_path = self.base / f"{transaction_id}.json"
        key_path = self.keys / f"{transaction_id}.key"
        if not (cipher_path.is_file() and meta_path.is_file() and key_path.is_file()):
            raise NotFoundError("incident archive is incomplete or absent")
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        key_record = json.loads(key_path.read_text(encoding="utf-8"))
        ciphertext = cipher_path.read_bytes()
        passphrase = base64.b64decode(key_record["passphrase_b64"])
        mac_key = base64.b64decode(key_record["mac_key_b64"])
        expected = hmac.new(mac_key, ciphertext, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, meta["tag_hex"]):
            raise CryptoError("incident HMAC verification failed")
        plaintext = self._openssl_crypt(ciphertext, passphrase, decrypt=True)
        return json.loads(plaintext.decode("utf-8"))

    def delete(self, transaction_id: str) -> None:
        transaction_id = validate_identifier(transaction_id, "transaction_id")
        # Crypto-erase first: remove the key before ciphertext and metadata.
        for path in (
            self.keys / f"{transaction_id}.key",
            self.base / f"{transaction_id}.bin",
            self.base / f"{transaction_id}.json",
        ):
            try:
                path.unlink()
            except FileNotFoundError:
                pass

    def janitor(self, now: float) -> int:
        removed = 0
        for meta_path in self.base.glob("*.json"):
            try:
                meta = json.loads(meta_path.read_text(encoding="utf-8"))
                if float(meta.get("expires_at", 0)) <= now:
                    self.delete(str(meta["transaction_id"]))
                    removed += 1
            except Exception:
                # Corrupt metadata cannot justify keeping the key indefinitely.
                self.delete(meta_path.stem)
                removed += 1
        return removed

    def safe_summary(self) -> dict[str, Any]:
        metas = []
        for path in self.base.glob("*.json"):
            try:
                value = json.loads(path.read_text(encoding="utf-8"))
                metas.append({
                    "transaction_id": value.get("transaction_id"),
                    "created_at": value.get("created_at"),
                    "expires_at": value.get("expires_at"),
                    "ciphertext_bytes": value.get("ciphertext_bytes"),
                })
            except Exception:
                metas.append({"transaction_id": path.stem, "corrupt": True})
        return {"count": len(metas), "items": sorted(metas, key=lambda x: str(x.get("transaction_id")))}


class ReceiptStore:
    def __init__(self, config: CoreConfig) -> None:
        self.config = config
        self.base = config.state_dir / "receipts"
        self.base.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(self.base, 0o700)

    def write(self, receipt: dict[str, Any]) -> None:
        path = self.base / f"{receipt['transaction_id']}.json"
        raw = json.dumps(receipt, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
        AbnormalArchive._write_atomic(path, raw)
        self.enforce_bounds(time.time())

    def enforce_bounds(self, now: float) -> int:
        entries: list[tuple[Path, float]] = []
        removed = 0
        for path in self.base.glob("*.json"):
            try:
                value = json.loads(path.read_text(encoding="utf-8"))
                created = float(value.get("closed_at", path.stat().st_mtime))
                if created + self.config.receipt_ttl_seconds <= now:
                    path.unlink()
                    removed += 1
                    continue
                entries.append((path, created))
            except Exception:
                path.unlink(missing_ok=True)
                removed += 1
        if len(entries) > self.config.max_receipts:
            entries.sort(key=lambda item: item[1])
            for path, _ in entries[: len(entries) - self.config.max_receipts]:
                path.unlink(missing_ok=True)
                removed += 1
        return removed

    def list_safe(self, limit: int = 100) -> list[dict[str, Any]]:
        values: list[dict[str, Any]] = []
        for path in self.base.glob("*.json"):
            try:
                values.append(json.loads(path.read_text(encoding="utf-8")))
            except Exception:
                continue
        values.sort(key=lambda item: float(item.get("closed_at", 0)), reverse=True)
        return values[: max(1, min(limit, 1000))]


class TransactionCore:
    def __init__(self, config: CoreConfig, clock: Callable[[], float] = time.time) -> None:
        config.validate()
        self.config = config
        self.clock = clock
        self.lock = threading.RLock()
        self.transactions: dict[str, Transaction] = {}
        self.kv_leases: dict[str, KvLease] = {}
        self.archive = AbnormalArchive(config)
        self.receipts = ReceiptStore(config)
        self.metrics: dict[str, int] = {}
        self.config.runtime_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(self.config.runtime_dir, 0o700)

    def _inc(self, name: str, amount: int = 1) -> None:
        self.metrics[name] = self.metrics.get(name, 0) + amount

    def _get(self, transaction_id: str) -> Transaction:
        try:
            return self.transactions[transaction_id]
        except KeyError as exc:
            raise NotFoundError("transaction not found") from exc

    @staticmethod
    def _require(tx: Transaction, expected: State) -> None:
        if tx.state is not expected:
            raise InvariantError(f"expected {expected.value}, got {tx.state.value}")

    def open_transaction(
        self,
        *,
        transaction_id: str,
        execution_id: str,
        node_id: str,
        branch_id: str,
        raw_in: bytes,
        publication_mode: PublicationMode = PublicationMode.STRICT_GATED,
        kv_lease_id: str | None = None,
    ) -> dict[str, Any]:
        transaction_id = validate_identifier(transaction_id, "transaction_id")
        execution_id = validate_identifier(execution_id, "execution_id")
        node_id = validate_identifier(node_id, "node_id")
        branch_id = validate_identifier(branch_id, "branch_id")
        if kv_lease_id is not None:
            kv_lease_id = validate_identifier(kv_lease_id, "kv_lease_id")
        now = self.clock()
        with self.lock:
            if transaction_id in self.transactions:
                raise InvariantError("duplicate transaction_id")
            if len(self.transactions) >= self.config.max_active_transactions:
                raise QuotaError("active transaction quota exceeded")
            if publication_mode is PublicationMode.SPECULATIVE_TEXT and not self.config.allow_speculative_text:
                raise InvariantError("SPECULATIVE_TEXT is disabled in Phase 1")
            if kv_lease_id is not None:
                lease = self.kv_leases.get(kv_lease_id)
                if lease is None:
                    raise NotFoundError("kv lease not found")
                if (lease.execution_id, lease.node_id, lease.branch_id) != (execution_id, node_id, branch_id):
                    self._inc("kv_namespace_mismatch_total")
                    raise InvariantError("kv lease execution/node/branch namespace mismatch")
            tx = Transaction(
                transaction_id=transaction_id,
                execution_id=execution_id,
                node_id=node_id,
                branch_id=branch_id,
                publication_mode=publication_mode,
                raw_in=SecureBuffer(raw_in, self.config.max_in_bytes, "IN"),
                kv_lease_id=kv_lease_id,
                created_at=now,
                updated_at=now,
            )
            self.transactions[transaction_id] = tx
            self._inc("transactions_opened_total")
            return tx.safe_view()

    def inbound_ready(self, transaction_id: str) -> dict[str, Any]:
        with self.lock:
            tx = self._get(transaction_id)
            self._require(tx, State.RECEIVED)
            tx.state = State.INBOUND_READY
            tx.touch(self.clock())
            return tx.safe_view()

    def start_primary(self, transaction_id: str, mode: RunMode | str = RunMode.ACT) -> dict[str, Any]:
        mode = RunMode(mode)
        with self.lock:
            tx = self._get(transaction_id)
            if mode is RunMode.ACT:
                if tx.state is not State.INBOUND_READY or tx.primary_calls != 0:
                    raise InvariantError(f"cannot start ACT from {tx.state.value}")
            elif mode in {RunMode.PROTOCOL_REPAIR, RunMode.REPLAN}:
                resumed = tx.state is State.INBOUND_READY and tx.primary_calls == 0
                if resumed:
                    tx.recovery_used = True
                    tx.repair_budget = 0
                    self._inc("progress_recovery_resumed_new_transaction_total")
                elif tx.state is not State.RECOVERY_REQUIRED:
                    raise InvariantError(f"cannot start recovery from {tx.state.value}")
                elif tx.secondary_recovery_pending:
                    if tx.secondary_recovery_used:
                        raise InvariantError("secondary recovery slot exhausted")
                    tx.secondary_recovery_pending = False
                    tx.secondary_recovery_used = True
                    self._inc("secondary_recovery_started_total")
                else:
                    if tx.recovery_used:
                        raise InvariantError("recovery slot exhausted")
                    tx.recovery_used = True
                    tx.repair_budget = 0
            elif mode is RunMode.FINALIZE:
                resumed = tx.state is State.INBOUND_READY and tx.primary_calls == 0
                if not resumed and (tx.state is not State.FINALIZE_REQUIRED or tx.finalize_used):
                    raise InvariantError(f"cannot start FINALIZE from {tx.state.value}")
                tx.finalize_used = True
                if resumed:
                    tx.recovery_used = True
                    tx.repair_budget = 0
                    self._inc("progress_finalize_resumed_new_transaction_total")
            if tx.primary_calls >= 4:
                raise InvariantError("Primary model call budget exhausted")
            tx.primary_calls += 1
            tx.attempt = tx.primary_calls
            tx.run_mode = mode.value
            tx.state = State.PRIMARY_RUNNING
            tx.verdict = None
            tx.touch(self.clock())
            self._inc("primary_attempts_total")
            self._inc(f"primary_mode_{mode.value.lower()}_total")
            return tx.safe_view()

    def request_recovery_from_generation_stall(
        self, transaction_id: str, defect_codes: Iterable[str] = ()
    ) -> dict[str, Any]:
        """Consume the one recovery slot after an ACT produced only private reasoning.

        This transition is legal only before candidate/publication state exists. It
        changes no RunLedger schema and creates no Cursor-visible output or tool
        authority; it merely permits one thinking-disabled recovery call inside the
        same bounded transaction.
        """
        with self.lock:
            tx = self._get(transaction_id)
            self._require(tx, State.PRIMARY_RUNNING)
            if tx.run_mode != RunMode.ACT.value or tx.primary_calls != 1:
                raise InvariantError("generation-stall recovery requires first ACT")
            if tx.published_bytes > 0 or tx.current_out is not None:
                raise InvariantError("generation-stall recovery forbidden after candidate/publication")
            if tx.recovery_used or tx.repair_budget <= 0:
                raise InvariantError("recovery slot exhausted")
            tx.repair_defect_codes = sorted(
                {str(code)[:128] for code in defect_codes if str(code)}
            )[:32]
            tx.secondary_recovery_pending = False
            tx.state = State.RECOVERY_REQUIRED
            tx.touch(self.clock())
            self._inc("generation_stall_recovery_required_total")
            return tx.safe_view()

    def request_recovery(self, transaction_id: str, defect_codes: Iterable[str] = ()) -> dict[str, Any]:
        with self.lock:
            tx = self._get(transaction_id)
            self._require(tx, State.OUTBOUND_REVIEW)
            if tx.published_bytes > 0:
                raise InvariantError("recovery forbidden after publication")
            if tx.recovery_used or tx.primary_calls >= 2:
                raise InvariantError("recovery slot exhausted")
            tx.repair_defect_codes = sorted({str(code)[:128] for code in defect_codes if str(code)})[:32]
            if tx.current_out is not None:
                tx.current_out.wipe(); tx.current_out = None
            tx.secondary_recovery_pending = False
            tx.state = State.RECOVERY_REQUIRED
            tx.touch(self.clock())
            self._inc("recovery_required_total")
            return tx.safe_view()

    def request_secondary_recovery(self, transaction_id: str, defect_codes: Iterable[str] = ()) -> dict[str, Any]:
        """One conditional secondary semantic recovery.

        Eligibility is decided by the Primary controller from Kernel-grounded semantic
        evidence. TransactionCore only enforces the hard quota and publication fence.
        """
        with self.lock:
            tx = self._get(transaction_id)
            self._require(tx, State.OUTBOUND_REVIEW)
            if tx.published_bytes > 0:
                raise InvariantError("secondary recovery forbidden after publication")
            if not tx.recovery_used or tx.secondary_recovery_used or tx.secondary_recovery_pending:
                raise InvariantError("secondary recovery slot unavailable")
            if tx.primary_calls >= 3:
                raise InvariantError("secondary recovery call budget exhausted")
            tx.repair_defect_codes = sorted({str(code)[:128] for code in defect_codes if str(code)})[:32]
            if tx.current_out is not None:
                tx.current_out.wipe(); tx.current_out = None
            tx.secondary_recovery_pending = True
            tx.state = State.RECOVERY_REQUIRED
            tx.touch(self.clock())
            self._inc("secondary_recovery_required_total")
            return tx.safe_view()

    def request_finalize(self, transaction_id: str, reason_codes: Iterable[str] = ()) -> dict[str, Any]:
        with self.lock:
            tx = self._get(transaction_id)
            self._require(tx, State.OUTBOUND_REVIEW)
            if tx.published_bytes > 0:
                raise InvariantError("finalize forbidden after publication")
            if tx.finalize_used or tx.primary_calls >= 4:
                raise InvariantError("finalize slot exhausted")
            tx.repair_defect_codes = sorted({str(code)[:128] for code in reason_codes if str(code)})[:32]
            if tx.current_out is not None:
                tx.current_out.wipe(); tx.current_out = None
            tx.state = State.FINALIZE_REQUIRED
            tx.touch(self.clock())
            self._inc("finalize_required_total")
            return tx.safe_view()

    def request_finalize_from_primary_liveness(
        self, transaction_id: str, reason_codes: Iterable[str] = ()
    ) -> dict[str, Any]:
        """Bounded liveness escape when a Primary call yields no candidate.

        This is intentionally narrower than semantic recovery: there is no candidate
        to review or repair.  The current Primary transport has already been aborted
        request-locally; the only legal next model call is FINALIZE.
        """
        with self.lock:
            tx = self._get(transaction_id)
            self._require(tx, State.PRIMARY_RUNNING)
            if tx.published_bytes > 0:
                raise InvariantError("liveness finalize forbidden after publication")
            if tx.finalize_used or tx.primary_calls >= 4:
                raise InvariantError("finalize slot exhausted")
            tx.repair_defect_codes = sorted({str(code)[:128] for code in reason_codes if str(code)})[:32]
            if tx.current_out is not None:
                tx.current_out.wipe(); tx.current_out = None
            tx.state = State.FINALIZE_REQUIRED
            tx.touch(self.clock())
            self._inc("primary_liveness_finalize_required_total")
            return tx.safe_view()

    def candidate_ready(self, transaction_id: str, candidate: bytes) -> dict[str, Any]:
        with self.lock:
            tx = self._get(transaction_id)
            self._require(tx, State.PRIMARY_RUNNING)
            if tx.current_out is not None:
                tx.current_out.wipe()
            tx.current_out = SecureBuffer(candidate, self.config.max_out_bytes, "OUT")
            tx.out_hashes.append(tx.current_out.sha256)
            tx.state = State.CANDIDATE_READY
            tx.touch(self.clock())
            self._inc("candidates_total")
            return tx.safe_view()

    def start_review(self, transaction_id: str) -> dict[str, Any]:
        with self.lock:
            tx = self._get(transaction_id)
            self._require(tx, State.CANDIDATE_READY)
            if tx.current_out is None:
                raise InvariantError("review requires current OUT")
            tx.state = State.OUTBOUND_REVIEW
            tx.touch(self.clock())
            return tx.safe_view()

    def replace_review_candidate_with_kernel_projection(self, transaction_id: str, candidate: bytes) -> dict[str, Any]:
        """Replace an unpublishable reviewed candidate with deterministic Kernel output.

        This is not a Primary retry/replan and consumes no model budget. It is used
        only for typed safe-finalization after critic infrastructure failure.
        """
        with self.lock:
            tx = self._get(transaction_id)
            self._require(tx, State.OUTBOUND_REVIEW)
            if tx.published_bytes > 0:
                raise InvariantError("kernel projection replacement forbidden after publication")
            if tx.current_out is not None:
                tx.current_out.wipe()
            tx.current_out = SecureBuffer(candidate, self.config.max_out_bytes, "OUT")
            tx.out_hashes.append(tx.current_out.sha256)
            tx.touch(self.clock())
            self._inc("kernel_projection_candidate_replacement_total")
            return tx.safe_view()

    def apply_verdict(self, transaction_id: str, verdict: Verdict, defect_codes: Iterable[str] = ()) -> dict[str, Any]:
        with self.lock:
            tx = self._get(transaction_id)
            self._require(tx, State.OUTBOUND_REVIEW)
            tx.verdict = verdict
            tx.touch(self.clock())
            if verdict is Verdict.ACCEPT:
                if tx.current_out is None:
                    raise InvariantError("ACCEPT requires current OUT")
                tx.state = State.PUBLISHING
                self._inc("verdict_accept_total")
                return tx.safe_view()
            if verdict is Verdict.REPAIR:
                self._inc("verdict_repair_total")
                # Candidate disposition does not imply task terminality.
                # The controller must explicitly request normal recovery, conditional
                # secondary recovery, or return a typed nonterminal failure.
                raise InvariantError("REPAIR requires explicit recovery disposition")
            self._inc("verdict_block_total")
            # BLOCK is a candidate-publication decision only. It never changes the
            # transaction into FINALIZE_REQUIRED without an independent verified
            # terminal predicate and an explicit request_finalize() call.
            raise InvariantError("BLOCK does not imply task FINALIZE")

    def publish_bytes(self, transaction_id: str, count: int) -> dict[str, Any]:
        if count < 0:
            raise ValueError("count must be non-negative")
        with self.lock:
            tx = self._get(transaction_id)
            if tx.state not in {State.PUBLISHING, State.OUTBOUND_REVIEW}:
                raise InvariantError(f"cannot publish from {tx.state.value}")
            if tx.state is State.OUTBOUND_REVIEW:
                if tx.publication_mode is not PublicationMode.SPECULATIVE_TEXT:
                    raise InvariantError("strict mode cannot publish before ACCEPT")
                tx.repair_budget = 0
            tx.published_bytes += count
            tx.touch(self.clock())
            return tx.safe_view()

    def mark_terminal(self, transaction_id: str) -> dict[str, Any]:
        with self.lock:
            tx = self._get(transaction_id)
            self._require(tx, State.PUBLISHING)
            if tx.verdict is not Verdict.ACCEPT:
                raise InvariantError("terminal requires ACCEPT")
            if tx.terminal_sent:
                raise InvariantError("duplicate terminal")
            tx.terminal_sent = True
            tx.touch(self.clock())
            return tx.safe_view()

    def mark_done(self, transaction_id: str) -> dict[str, Any]:
        with self.lock:
            tx = self._get(transaction_id)
            self._require(tx, State.PUBLISHING)
            if not tx.terminal_sent:
                raise InvariantError("DONE requires terminal")
            if tx.done_sent:
                raise InvariantError("duplicate DONE")
            tx.done_sent = True
            tx.touch(self.clock())
            return tx.safe_view()

    def settle(self, transaction_id: str) -> dict[str, Any]:
        with self.lock:
            tx = self._get(transaction_id)
            self._require(tx, State.PUBLISHING)
            if tx.verdict is not Verdict.ACCEPT:
                raise InvariantError("settlement requires ACCEPT")
            if not (tx.terminal_sent and tx.done_sent):
                raise InvariantError("settlement requires terminal and DONE")
            tx.state = State.SETTLED_TRANSPORT
            tx.touch(self.clock())
            receipt = self._receipt(tx)
            try:
                self.receipts.write(receipt)
                receipt["receipt_persisted"] = True
            except Exception as exc:
                self._inc("receipt_write_failed_total")
                receipt["receipt_persisted"] = False
                receipt["receipt_error"] = type(exc).__name__
            finally:
                tx.wipe_plaintext()
                del self.transactions[transaction_id]
            self._inc("transactions_settled_total")
            return receipt

    def abort(self, transaction_id: str, error_code: str) -> dict[str, Any]:
        """Close a transaction whose failure is confirmed before transport settlement."""
        with self.lock:
            tx = self._get(transaction_id)
            return self._close_abnormal_locked(tx, State.ABORTED, error_code)

    def unsettle(self, transaction_id: str, error_code: str) -> dict[str, Any]:
        """Close a transaction when terminal/DONE delivery cannot be confirmed.

        UNSETTLED is deliberately distinct from ABORTED: bytes may have reached the
        downstream transport boundary, but the Gateway cannot prove that the unique
        terminal and [DONE] were submitted completely.  The same bounded encrypted
        24-hour abnormal archive policy applies to both states.
        """
        with self.lock:
            tx = self._get(transaction_id)
            return self._close_abnormal_locked(tx, State.UNSETTLED, error_code)

    def _abort_locked(self, tx: Transaction, error_code: str) -> dict[str, Any]:
        # Backward-compatible internal helper used by verdict and janitor paths.
        return self._close_abnormal_locked(tx, State.ABORTED, error_code)

    def _close_abnormal_locked(self, tx: Transaction, final_state: State, error_code: str) -> dict[str, Any]:
        if final_state not in {State.ABORTED, State.UNSETTLED}:
            raise ValueError("abnormal final state must be ABORTED or UNSETTLED")
        if tx.state in {State.SETTLED_TRANSPORT, State.ABORTED, State.UNSETTLED}:
            raise InvariantError(f"terminal transaction cannot transition from {tx.state.value}")
        tx.error_code = str(error_code)[:256] or (
            "gateway_transport_unsettled" if final_state is State.UNSETTLED else "gateway_transaction_aborted"
        )
        tx.state = final_state
        tx.touch(self.clock())
        receipt = self._receipt(tx)
        archive_error: Exception | None = None
        try:
            archive_meta = self.archive.promote(tx, tx.updated_at)
            receipt["abnormal_archive"] = {
                "expires_at": archive_meta["expires_at"],
                "ciphertext_sha256": archive_meta["ciphertext_sha256"],
            }
            receipt["archive_persisted"] = True
        except Exception as exc:
            archive_error = exc
            receipt["archive_persisted"] = False
            receipt["archive_error"] = type(exc).__name__
            self._inc("abnormal_archive_failed_total")
        try:
            self.receipts.write(receipt)
            receipt["receipt_persisted"] = True
        except Exception as exc:
            receipt["receipt_persisted"] = False
            receipt["receipt_error"] = type(exc).__name__
            self._inc("receipt_write_failed_total")
        finally:
            tx.wipe_plaintext()
            self.transactions.pop(tx.transaction_id, None)
        self._inc(
            "transactions_unsettled_total" if final_state is State.UNSETTLED else "transactions_aborted_total"
        )
        if archive_error is not None:
            raise archive_error
        return receipt

    def _receipt(self, tx: Transaction) -> dict[str, Any]:
        return {
            "schema_version": "1.0",
            "build_id": BUILD_ID,
            "transaction_id": tx.transaction_id,
            "execution_id": tx.execution_id,
            "node_id": tx.node_id,
            "branch_id": tx.branch_id,
            "publication_mode": tx.publication_mode.value,
            "final_state": tx.state.value,
            "attempt_count": tx.attempt,
            "primary_calls": tx.primary_calls,
            "run_mode": tx.run_mode,
            "recovery_used": tx.recovery_used,
            "finalize_used": tx.finalize_used,
            "verdict": tx.verdict.value if tx.verdict else None,
            "error_code": tx.error_code,
            "in_sha256": tx.raw_in.sha256,
            "out_attempt_hashes": list(tx.out_hashes),
            "published_bytes": tx.published_bytes,
            "terminal_sent": tx.terminal_sent,
            "done_sent": tx.done_sent,
            "kv_lease_id": tx.kv_lease_id,
            "created_at": tx.created_at,
            "closed_at": tx.updated_at,
            "plaintext_persisted": False,
        }

    def create_kv_lease(
        self,
        *,
        lease_id: str,
        model_generation_id: str,
        execution_id: str,
        node_id: str,
        branch_id: str,
        cache_compatibility_key: str,
        canonical_prefix_hash: str,
        idle_ttl_seconds: int = 1800,
    ) -> dict[str, Any]:
        lease_id = validate_identifier(lease_id, "lease_id")
        model_generation_id = validate_identifier(model_generation_id, "model_generation_id")
        execution_id = validate_identifier(execution_id, "execution_id")
        node_id = validate_identifier(node_id, "node_id")
        branch_id = validate_identifier(branch_id, "branch_id")
        if not (60 <= idle_ttl_seconds <= 86400):
            raise ValueError("idle_ttl_seconds out of range")
        now = self.clock()
        with self.lock:
            if lease_id in self.kv_leases:
                raise InvariantError("duplicate lease_id")
            lease = KvLease(
                lease_id=lease_id,
                model_generation_id=model_generation_id,
                execution_id=execution_id,
                node_id=node_id,
                branch_id=branch_id,
                cache_compatibility_key=cache_compatibility_key,
                canonical_prefix_hash=canonical_prefix_hash,
                created_at=now,
                last_used_at=now,
                idle_ttl_seconds=idle_ttl_seconds,
            )
            self.kv_leases[lease_id] = lease
            self._inc("kv_leases_created_total")
            return lease.safe_view()

    def renew_kv_lease(self, lease_id: str, cache_compatibility_key: str, canonical_prefix_hash: str) -> dict[str, Any]:
        lease_id = validate_identifier(lease_id, "lease_id")
        now = self.clock()
        with self.lock:
            try:
                lease = self.kv_leases[lease_id]
            except KeyError as exc:
                raise NotFoundError("kv lease not found") from exc
            if lease.cache_compatibility_key != cache_compatibility_key:
                del self.kv_leases[lease_id]
                self._inc("kv_leases_incompatible_total")
                raise InvariantError("cache compatibility key mismatch; lease invalidated")
            if lease.canonical_prefix_hash != canonical_prefix_hash:
                del self.kv_leases[lease_id]
                self._inc("kv_leases_prefix_mismatch_total")
                raise InvariantError("canonical prefix mismatch; lease invalidated")
            lease.last_used_at = now
            self._inc("kv_leases_renewed_total")
            return lease.safe_view()

    def has_transaction(self, transaction_id: str) -> bool:
        """Return whether a live transaction still owns in-memory resources.

        This deliberately exposes only existence, not plaintext.  The Request
        Supervisor uses it after a terminal-operation exception to distinguish
        "persistence failed after scrub/removal" from "terminal transition never
        removed the active transaction".
        """
        transaction_id = validate_identifier(transaction_id, "transaction_id")
        with self.lock:
            return transaction_id in self.transactions

    def get_transaction(self, transaction_id: str) -> dict[str, Any]:
        transaction_id = validate_identifier(transaction_id, "transaction_id")
        with self.lock:
            return self._get(transaction_id).safe_view()

    def get_kv_lease(self, lease_id: str) -> dict[str, Any]:
        lease_id = validate_identifier(lease_id, "lease_id")
        with self.lock:
            try:
                return self.kv_leases[lease_id].safe_view()
            except KeyError as exc:
                raise NotFoundError("kv lease not found") from exc

    def janitor(self) -> dict[str, int]:
        now = self.clock()
        timed_out: list[str] = []
        with self.lock:
            for txid, tx in self.transactions.items():
                if tx.updated_at + self.config.transaction_timeout_seconds <= now:
                    timed_out.append(txid)
            for txid in timed_out:
                tx = self.transactions.get(txid)
                if tx is not None:
                    if tx.state is State.PUBLISHING:
                        self._close_abnormal_locked(tx, State.UNSETTLED, "gateway_transport_timeout")
                    else:
                        self._abort_locked(tx, "gateway_transaction_timeout")
            expired_leases = [lease_id for lease_id, lease in self.kv_leases.items() if lease.expires_at <= now]
            for lease_id in expired_leases:
                del self.kv_leases[lease_id]
                self._inc("kv_leases_expired_total")
        abnormal_removed = self.archive.janitor(now)
        receipts_removed = self.receipts.enforce_bounds(now)
        return {
            "transactions_timed_out": len(timed_out),
            "kv_leases_expired": len(expired_leases),
            "abnormal_removed": abnormal_removed,
            "receipts_removed": receipts_removed,
        }

    def status(self) -> dict[str, Any]:
        with self.lock:
            states: dict[str, int] = {}
            for tx in self.transactions.values():
                states[tx.state.value] = states.get(tx.state.value, 0) + 1
            return {
                "ok": True,
                "build_id": BUILD_ID,
                "mode": "live" if self.config.live_traffic_attached else "unattached",
                "live_traffic_attached": self.config.live_traffic_attached,
                "active_transactions": len(self.transactions),
                "transaction_states": states,
                "kv_leases": len(self.kv_leases),
                "metrics": dict(sorted(self.metrics.items())),
                "abnormal_archive": self.archive.safe_summary(),
                "receipt_count": len(self.receipts.list_safe(limit=self.config.max_receipts)),
                "policy": {
                    "publication_mode": "STRICT_GATED",
                    "one_recovery_slot_max": True,
                    "conditional_secondary_semantic_recovery_max": 1,
                    "max_primary_model_calls_per_transaction": 4,
                    "candidate_disposition_task_terminality_decoupled": True,
                    "finalize_requires_verified_terminal_predicate": True,
                    "speculative_text_enabled": self.config.allow_speculative_text,
                    "abnormal_ttl_seconds": self.config.abnormal_ttl_seconds,
                    "normal_plaintext_persistence": False,
                    "abnormal_final_states": ["ABORTED", "UNSETTLED"],
                    "kv_settlement_decoupled": True,
                },
            }
