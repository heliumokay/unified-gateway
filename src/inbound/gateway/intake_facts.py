"""Persist transport observations without granting them control authority.

Boundary:
    Intake facts describe observations; they do not own task state.
    INTAKE_CLOSED is Inbound's final observation of its own transport
    boundary. It never represents payload lifecycle authority, terminal
    proof, or control input.

Invariants:
- No identity derivation. Only identifiers already present on EdgeRecord
  are persisted; agent_run_id/run_step_id are observed echoes from Primary
  responses (source_authority=sideband_observation downstream).
- No semantic interpretation. terminal_reason is the tracker's own enum.
- Write-only from the request path. This module exposes no read/query API;
  the lifecycle collector opens the database file read-only, never via Inbound.
- Persistence failure never alters the edge lifecycle: every public
  entry point swallows all exceptions into counters.
- Snapshot is an explicit field whitelist. Reflection copies (vars/asdict)
  are forbidden so future EdgeRecord fields cannot leak into the fact layer.

Public surface is exactly: IntakeFactSink, edge_record_snapshot,
intake_fact_sink (module singleton). Nothing else.
"""
from __future__ import annotations

import json as _json
import os as _os
import queue
import re as _re
import sqlite3
import threading
import tempfile as _tempfile
import time
import uuid as _uuid
from pathlib import Path
from typing import Any

BUILD_ID = "unified-gateway-intake-facts"
SCHEMA_VERSION = "intake-fact/2"
_REQUEST_ID = _re.compile(r"[A-Za-z0-9._:-]{1,128}")
_REQUEST_ID_ORIGINS = frozenset({"client_supplied", "gateway_generated", "unknown"})
FACT_OPENED = "INTAKE_OPENED"
FACT_CLOSED = "INTAKE_CLOSED"
HOP_OPENED = 0
HOP_CLOSED = 1
TERMINAL_REASONS = frozenset({"settled", "disconnected", "write_failed", "app_aborted", "deadline"})

# Only the following keys may be persisted.
FACT_FIELDS = (
    "edge_transaction_id",
    "hop_ordinal",
    "fact_type",
    "schema_version",
    "recorded_at_ms",
    "request_id",
    "request_id_origin",
    "opened_at_ms",
    "closed_at_ms",
    "terminal_reason",
    "response_status",
    "request_hash",
    "primary_transaction_id",
    "agent_run_id",
    "run_step_id",
    "attachment_id",
    "attachment_epoch",
    "candidate_sha256",
    "last_delivered_event_offset",
    "authorized_event_offset",
    "reattached",
)

_DDL = """
CREATE TABLE IF NOT EXISTS intake_facts (
    edge_transaction_id TEXT NOT NULL,
    hop_ordinal         INTEGER NOT NULL,
    fact_type           TEXT NOT NULL,
    schema_version      TEXT NOT NULL,
    recorded_at_ms      INTEGER NOT NULL,
    request_id          TEXT,
    request_id_origin   TEXT,
    opened_at_ms        INTEGER,
    closed_at_ms        INTEGER,
    terminal_reason     TEXT,
    response_status     INTEGER,
    request_hash        TEXT,
    primary_transaction_id TEXT,
    agent_run_id        TEXT,
    run_step_id         TEXT,
    attachment_id       TEXT,
    attachment_epoch    INTEGER,
    candidate_sha256    TEXT,
    last_delivered_event_offset INTEGER,
    authorized_event_offset     INTEGER,
    reattached          INTEGER,
    UNIQUE(edge_transaction_id, hop_ordinal)
)
"""

_INSERT = (
    "INSERT INTO intake_facts("
    + ",".join(FACT_FIELDS)
    + ") VALUES("
    + ",".join(":" + name for name in FACT_FIELDS)
    + ") ON CONFLICT(edge_transaction_id, hop_ordinal) DO NOTHING"
)
_MAX_BATCH = 256
_POLL_SECONDS = 0.1
_CONNECT_BUSY_SECONDS = 0.1
_CONNECT_RETRY_SECONDS = 0.2
_STATUS_INTERVAL_SECONDS = 2.0
_STATUS_MAX_BYTES = 4096


def _now_ms() -> int:
    return int(time.time() * 1000)


def _correlation_reference(request_id: Any, origin: Any) -> tuple[str, str]:
    # Explicit metadata exception: retain the existing bounded correlation
    # identifier, never copy arbitrary headers, credentials or business text.
    if not isinstance(request_id, str) or _REQUEST_ID.fullmatch(request_id) is None:
        raise ValueError("invalid intake request correlation identifier")
    if not isinstance(origin, str) or origin not in _REQUEST_ID_ORIGINS:
        raise ValueError("invalid intake request correlation origin")
    return request_id, origin


def edge_record_snapshot(record: Any, terminal_reason: str) -> dict[str, Any]:
    """Select the approved terminal-record fields explicitly so new tracker attributes
    stay private."""
    reason = str(terminal_reason)
    if reason not in TERMINAL_REASONS:
        # Missing observations carry no evidence of an abort.
        raise ValueError("unknown intake terminal reason")
    epoch = getattr(record, "attachment_epoch", None)
    status = getattr(record, "response_status", None)
    request_id, origin = _correlation_reference(record.request_id, getattr(record, "request_id_origin", "unknown"))
    return {
        "edge_transaction_id": str(record.edge_transaction_id),
        "hop_ordinal": HOP_CLOSED,
        "fact_type": FACT_CLOSED,
        "schema_version": SCHEMA_VERSION,
        "recorded_at_ms": _now_ms(),
        "request_id": request_id,
        "request_id_origin": origin,
        "opened_at_ms": int(record.opened_at * 1000),
        "closed_at_ms": _now_ms(),
        "terminal_reason": reason,
        "response_status": int(status) if isinstance(status, int) and not isinstance(status, bool) else None,
        "request_hash": record.request_hash,
        "primary_transaction_id": record.primary_transaction_id,
        "agent_run_id": record.agent_run_id,
        "run_step_id": record.run_step_id,
        "attachment_id": record.attachment_id,
        "attachment_epoch": int(epoch) if isinstance(epoch, int) and not isinstance(epoch, bool) else None,
        "candidate_sha256": record.candidate_sha256,
        "last_delivered_event_offset": int(record.last_delivered_event_offset),
        "authorized_event_offset": int(record.authorized_event_offset),
        "reattached": 1 if record.reattached else 0,
    }


def _opened_fact(edge_transaction_id: str, request_id: str, opened_at_ms: int,
                 request_id_origin: str = "unknown") -> dict[str, Any]:
    request_id, origin = _correlation_reference(request_id, request_id_origin)
    fact: dict[str, Any] = {name: None for name in FACT_FIELDS}
    fact.update(
        edge_transaction_id=str(edge_transaction_id),
        hop_ordinal=HOP_OPENED,
        fact_type=FACT_OPENED,
        schema_version=SCHEMA_VERSION,
        recorded_at_ms=_now_ms(),
        request_id=request_id,
        request_id_origin=origin,
        opened_at_ms=int(opened_at_ms),
    )
    return fact


class IntakeFactSink:
    """Bounded, non-blocking, write-only sideband intake fact buffer.

    Request calls do no disk I/O and never wait for queue capacity. Short
    in-memory locks still have scheduling cost; there is no zero-latency claim.
    close() stops admission and requests drainage. Its bounded join is not
    a durability guarantee if the worker is blocked in storage I/O.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._enabled = False
        self._db_path: Path | None = None
        self._queue: queue.Queue[dict[str, Any]] | None = None
        self._worker: threading.Thread | None = None
        self._stop = threading.Event()
        self._written_total = 0
        self._duplicates_total = 0
        self._dropped_total = 0
        self._write_error_total = 0
        self._enqueue_error_total = 0
        # This session identity scopes diagnostic counters only. It is never
        # a Payload, Edge, execution, source-file or fact identity.
        self._producer_instance_id = _uuid.uuid4().hex
        self._started_at_ms = _now_ms()
        self._last_successful_commit_at_ms: int | None = None
        self._status_write_error_total = 0
        self._next_status_at = 0.0

    # -- lifecycle -----------------------------------------------------------
    def configure(self, *, db_path: Path | str, enabled: bool, max_queue: int = 4096) -> None:
        with self._lock:
            if self._worker is not None:
                return  # configure is one-shot per process
            self._enabled = bool(enabled)
            if not self._enabled:
                return
            self._db_path = Path(db_path)
            self._queue = queue.Queue(maxsize=max(64, int(max_queue)))
            self._stop.clear()
            self._worker = threading.Thread(
                target=self._run, name="unified-gateway-intake-facts", daemon=True
            )
            self._worker.start()

    def close(self, timeout_seconds: float = 2.0) -> None:
        with self._lock:
            worker = self._worker
            self._enabled = False
            self._stop.set()
        if worker is not None:
            worker.join(timeout=max(0.1, timeout_seconds))

    def record_opened(self, edge_transaction_id: str, request_id: str, opened_at_ms: int,
                      *, request_id_origin: str = "unknown") -> None:
        try:
            self._enqueue(_opened_fact(edge_transaction_id, request_id, opened_at_ms, request_id_origin))
        except Exception:
            with self._lock:
                self._enqueue_error_total += 1

    def record_closed(self, snapshot: dict[str, Any]) -> None:
        try:
            fact = {name: snapshot.get(name) for name in FACT_FIELDS}
            fact["request_id"], fact["request_id_origin"] = _correlation_reference(
                fact["request_id"], fact["request_id_origin"])
            self._enqueue(fact)
        except Exception:
            with self._lock:
                self._enqueue_error_total += 1

    # -- internals ------------------------------------------------------------
    def _enqueue(self, fact: dict[str, Any]) -> None:
        with self._lock:
            q = self._queue
            if not self._enabled or q is None:
                return
            # Linearize admission with close(): no writer can put a fact
            # after the stop flag has been set and the queue found empty.
            try:
                q.put_nowait(fact)
            except queue.Full:
                self._dropped_total += 1

    def _connect(self) -> sqlite3.Connection:
        assert self._db_path is not None
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self._db_path), timeout=_CONNECT_BUSY_SECONDS)
        try:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=NORMAL")
            conn.execute(_DDL)
            conn.commit()
            # The short initialization wait must not reduce the existing
            # five-second SQLite busy allowance for later fact batches.
            conn.execute("PRAGMA busy_timeout=5000")
        except Exception:
            conn.close()
            raise
        return conn

    def _run(self) -> None:
        conn: sqlite3.Connection | None = None
        while True:
            q = self._queue
            if q is None:
                return
            # Keep WAL/SHM available to the existing read-only Collector even
            # before the first fact after a process restart. Initialization
            # and retry are worker-only; no transaction remains open at idle.
            if conn is None and not self._stop.is_set():
                try:
                    conn = self._connect()
                except Exception:
                    # No queued fact has been consumed, so this is not a lost
                    # fact/write count. Bounded queue admission stays live.
                    self._maybe_write_status()
                    self._stop.wait(_CONNECT_RETRY_SECONDS)
            self._maybe_write_status()
            try:
                item = q.get(timeout=_POLL_SECONDS)
            except queue.Empty:
                if self._stop.is_set():
                    break
                continue
            batch = [item]
            while len(batch) < _MAX_BATCH:
                try:
                    extra = q.get_nowait()
                except queue.Empty:
                    break
                batch.append(extra)
            try:
                if conn is None:
                    # Do not reconnect here, including during shutdown. Keep
                    # the existing best-effort treatment of an actual batch
                    # whose store is unavailable; idle retries count no facts.
                    raise RuntimeError("intake store unavailable")
                before_changes = conn.total_changes
                with conn:
                    conn.executemany(_INSERT, batch)
                inserted = conn.total_changes - before_changes
                with self._lock:
                    self._written_total += inserted
                    self._duplicates_total += len(batch) - inserted
                    self._last_successful_commit_at_ms = _now_ms()
            except Exception:
                with self._lock:
                    self._write_error_total += len(batch)
                try:
                    if conn is not None:
                        conn.close()
                except Exception:
                    pass
                conn = None  # rebuild connection with backoff; facts in batch are lost (best effort)
                self._stop.wait(0.2)
        try:
            if conn is not None:
                conn.close()
        except Exception:
            pass
        self._maybe_write_status(stopped=True)

    def _maybe_write_status(self, *, stopped: bool = False) -> None:
        """Worker-only health observation; never called from fact admission.

        Atomic replacement prevents partial JSON reads. This best-effort file
        is not a durable journal or a control input. Failure or stalled I/O
        cannot raise into the request path; a stale/missing file is itself an
        observation gap. No database opens, source writes or checkpoints occur.
        """
        temporary: str | None = None
        fd: int | None = None
        try:
            now = time.monotonic()
            if not stopped and now < self._next_status_at:
                return
            self._next_status_at = now + _STATUS_INTERVAL_SECONDS
            with self._lock:
                q = self._queue
                value = {
                    "schema": "intake-producer-status/1",
                    "producer_instance_id": self._producer_instance_id,
                    "pid": _os.getpid(),
                    "started_at_ms": self._started_at_ms,
                    "generated_at_ms": _now_ms(),
                    "producer_state": "stopped" if stopped else "running",
                    "enabled": self._enabled,
                    "worker_alive": not stopped,
                    "queue_depth": q.qsize() if q is not None else 0,
                    "last_successful_commit_at_ms": self._last_successful_commit_at_ms,
                    "intake_facts_written_total": self._written_total,
                    "intake_facts_duplicates_total": self._duplicates_total,
                    "intake_facts_dropped_total": self._dropped_total,
                    "intake_facts_write_error_total": self._write_error_total,
                    "intake_facts_enqueue_error_total": self._enqueue_error_total,
                    "status_write_error_total": self._status_write_error_total,
                }
            body = (_json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")
            if len(body) > _STATUS_MAX_BYTES or self._db_path is None:
                raise ValueError("invalid producer status")
            # mkstemp creates an exclusive private file; fchmod is explicit so
            # the service's restrictive umask does not remove group read.
            # A hard crash may leave this small private temporary file behind.
            fd, temporary = _tempfile.mkstemp(prefix=".intake-status-", dir=self._db_path.parent)
            if self._db_path.exists():
                _os.fchown(fd, -1, self._db_path.stat().st_gid)
            _os.fchmod(fd, 0o640)
            with _os.fdopen(fd, "wb") as output:
                fd = None
                output.write(body)
            _os.replace(temporary, str(self._db_path) + ".status.json")
            temporary = None
        except Exception:
            with self._lock:
                self._status_write_error_total += 1
        finally:
            if fd is not None:
                try:
                    _os.close(fd)
                except Exception:
                    pass
            if temporary is not None:
                try:
                    _os.unlink(temporary)
                except Exception:
                    pass

    # -- self-attestation ------------------------------------------------------
    def safe_status(self) -> dict[str, Any]:
        with self._lock:
            return {
                "build_id": BUILD_ID,
                "schema_version": SCHEMA_VERSION,
                "mode": "sideband-intake-fact-buffer; write-only; best-effort",
                "behavior_authority": False,
                "control_read_path": False,
                "read_api": False,
                "enabled": self._enabled,
                "intake_facts_written_total": self._written_total,
                "intake_facts_duplicates_total": self._duplicates_total,
                "intake_facts_dropped_total": self._dropped_total,
                "intake_facts_write_error_total": self._write_error_total,
                "intake_facts_enqueue_error_total": self._enqueue_error_total,
            }


intake_fact_sink = IntakeFactSink()
