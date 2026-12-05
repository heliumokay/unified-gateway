from __future__ import annotations

import hashlib
import json
import os
import tempfile
import threading
import time
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Any, Mapping

BUILD_ID = "unified-gateway-progress-ledger"
SCHEMA_VERSION = "progress-ledger/2-effect-evidence"
READER_REQUIRED = "effect-evidence/1"
TERMINAL_CATALOG_SCHEMA = "task-terminals/1"
TERMINAL_RECORD_SCHEMA = "task-terminal-record/2"
TERMINAL_DISPOSITIONS = {"COMPLETED", "BLOCKED", "USER_INPUT_REQUIRED", "UNKNOWN"}
MAX_REVIEW_WINDOW = 6
PROGRESS_CODES = {
    "REPEATED_ACTION",
    "FALSE_COMPLETION",
    "UNJUSTIFIED_REFUSAL",
    "EVIDENCE_CONTRADICTION",
    "ARTIFACT_INCOMPLETE",
    "INCOMPLETE_ARTIFACT",
    "NO_PROGRESS",
}
TERMINAL = {"RESOLVED", "SUPERSEDED", "FINALIZED"}
ACTIVE = {"DETECTED", "REPLAN_ISSUED", "FINALIZE_ISSUED"}


def _canonical(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")


def _sha(value: Any) -> str:
    return hashlib.sha256(_canonical(value)).hexdigest()


def _strict_canonical(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _strict_sha(value: Any) -> str:
    return hashlib.sha256(_strict_canonical(value)).hexdigest()


def _request_obj(value: bytes | bytearray | memoryview | Mapping[str, Any]) -> dict[str, Any]:
    if isinstance(value, Mapping):
        return dict(value)
    obj = json.loads(bytes(value))
    if not isinstance(obj, dict):
        raise ValueError("request must be an object")
    return obj


def logical_user_turn_anchor(
    request_body: bytes | bytearray | memoryview | Mapping[str, Any],
    *, execution_id: str,
    node_id: str,
    branch_id: str,
) -> str:
    request = _request_obj(request_body)
    messages = request.get("messages")
    if not isinstance(messages, list):
        messages = []
    latest = -1
    for idx, message in enumerate(messages):
        if isinstance(message, dict) and message.get("role") == "user":
            latest = idx
    prefix = messages[: latest + 1] if latest >= 0 else []
    return _sha({
        "execution_id": execution_id,
        "node_id": node_id,
        "branch_id": branch_id,
        "transcript_through_latest_user": prefix,
    })


def action_fingerprints(graph_signals: Mapping[str, Any]) -> list[str]:
    values: list[str] = []
    graph = graph_signals.get("graph") if isinstance(graph_signals.get("graph"), dict) else graph_signals
    for item in graph.get("repeated_action_evidence", []) if isinstance(graph, dict) else []:
        if isinstance(item, dict):
            fp = item.get("fingerprint_sha256")
            if isinstance(fp, str) and len(fp) == 64:
                values.append(fp.lower())
    return sorted(set(values))[:16]


@dataclass
class GainSample:
    action_fingerprint: str
    result_sha256: str
    novel_verified_ref: bool
    artifact_mutated: bool
    blocker_state_changed: bool
    observed_at: float

    @property
    def low_gain(self) -> bool:
        return not self.novel_verified_ref and not self.artifact_mutated and not self.blocker_state_changed


@dataclass
class Incident:
    incident_id: str
    progress_run_id: str
    branch_key: str
    logical_user_turn_anchor: str
    state: str
    reason_codes: list[str]
    action_fingerprints: list[str]
    evidence_generation: int
    replan_count: int
    created_at: float
    updated_at: float
    last_directive_hash: str | None = None
    last_candidate_hash: str | None = None
    context_epoch_seen: str | None = None
    last_assessment: str | None = None
    verified_evidence_refs: list[str] | None = None
    candidate_action_refs: list[str] | None = None


class ProgressLedger:
    """Durable hash-only Agent Progress state; never stores transcript plaintext."""

    def __init__(self, state_dir: Path, *, ttl_seconds: int = 604800, clock=time.time) -> None:
        if not state_dir.is_absolute():
            raise ValueError("progress ledger state_dir must be absolute")
        self.state_dir = state_dir
        self.state_file = state_dir / "state.json"
        self.state_file_v2 = state_dir / "state.v2.json"
        self.terminal_catalog_file = state_dir / "task-terminals.v1.json"
        self.ttl_seconds = int(ttl_seconds)
        self.clock = clock
        self.lock = threading.RLock()
        self.incidents: dict[str, Incident] = {}
        self.gain_windows: dict[str, list[GainSample]] = {}
        self.gain_review_due: set[str] = set()
        self.expiry_reconciliation_markers: dict[str, dict[str, Any]] = {}
        self.baseline_unbound_expiry_markers: dict[str, dict[str, Any]] = {}
        # CRITIC_RECOVERY additive top-level sidecar. Older SEMANTIC_RECOVERY readers ignore this key, so
        # activation rollback can reopen a pre-live migrated state.
        self.critic_validation_pending: dict[str, dict[str, Any]] = {}
        # EFFECT_PROGRESS hash-only branch-scoped effect debt. New RunSteps, frontier advance,
        # retry/replay, restart, or a user Continue do not clear this state.
        self.effect_progress: dict[str, dict[str, Any]] = {}
        # Accepted task-terminal records. The versioned catalog file is durable.
        # state.v2.json may repeat them for a current reader; an older writer may
        # drop that inline field. Loading never invents a record.
        self.task_terminals: dict[str, list[dict[str, Any]]] = {}
        self.metrics: dict[str, int] = {}
        self.gain_window_size = 6
        self.low_gain_review_threshold = 3
        state_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(state_dir, 0o700)
        self._load()

    def _inc(self, name: str, amount: int = 1) -> None:
        self.metrics[name] = self.metrics.get(name, 0) + int(amount)

    def commit_task_terminal(self, branch_key: str, record: Mapping[str, Any]) -> dict[str, Any]:
        """Append one scoped record. The same scope and digest is idempotent.

        A different digest for that scope is a conflict. A new goal, step, or
        frontier is a new scope and does not erase older records.
        """
        key = str(branch_key)[:256]
        digest = str(record.get("digest") or "")
        scope = str(record.get("scope_id") or "")
        if record.get("schema") != TERMINAL_RECORD_SCHEMA or len(digest) != 64 or len(scope) != 64:
            raise RuntimeError("task terminal record is not an accepted review")
        accepted = self._validated_terminal_record(key, record)
        with self.lock:
            rows = list(self.task_terminals.get(key) or [])
            for current in rows:
                if str(current.get("scope_id") or "") != scope:
                    continue
                if str(current.get("digest") or "") != digest:
                    raise RuntimeError("task terminal record conflicts with the committed review")
                return dict(current)
            previous = list(rows)
            rows.append(accepted)
            self.task_terminals[key] = rows
            try:
                self._persist_locked()
            except Exception:
                if previous:
                    self.task_terminals[key] = previous
                else:
                    self.task_terminals.pop(key, None)
                raise
            return dict(accepted)

    def task_terminals_for_branch(self, branch_key: str) -> list[dict[str, Any]]:
        with self.lock:
            rows = self.task_terminals.get(str(branch_key)[:256]) or []
            return [dict(row) for row in rows if isinstance(row, dict)]

    def _load(self) -> None:
        inline_terminals: dict[str, list[dict[str, Any]]] = {}
        source = self.state_file_v2 if self.state_file_v2.exists() else self.state_file
        if not source.exists():
            self._install_terminal_catalog_locked(inline_terminals)
            return
        try:
            raw = json.loads(source.read_text(encoding="utf-8"))
            if not isinstance(raw, dict):
                raise RuntimeError("progress ledger state is invalid")
            schema = raw.get("schema_version")
            if source == self.state_file_v2 and schema != SCHEMA_VERSION:
                raise RuntimeError("incompatible progress ledger schema")
            if source == self.state_file:
                if raw.get("reader_required") == READER_REQUIRED or not isinstance(raw.get("incidents"), list):
                    raise RuntimeError("incompatible progress ledger reader; effect-evidence v2 required")
            for value in raw.get("incidents", []) if isinstance(raw.get("incidents"), list) else []:
                item = Incident(**value)
                self.incidents[item.incident_id] = item
            windows = raw.get("gain_windows", {}) if isinstance(raw, dict) else {}
            if isinstance(windows, dict):
                for run_id, values in windows.items():
                    if not isinstance(run_id, str) or not isinstance(values, list):
                        continue
                    samples: list[GainSample] = []
                    for value in values[-self.gain_window_size:]:
                        if not isinstance(value, dict):
                            continue
                        try:
                            samples.append(GainSample(**value))
                        except Exception:
                            continue
                    if samples:
                        self.gain_windows[run_id] = samples
            due = raw.get("gain_review_due", []) if isinstance(raw, dict) else []
            if isinstance(due, list):
                self.gain_review_due = {str(x) for x in due if isinstance(x, str)}
            markers = raw.get("expiry_reconciliation_markers", {}) if isinstance(raw, dict) else {}
            if isinstance(markers, dict):
                for run_id, value in markers.items():
                    if not isinstance(run_id, str) or not isinstance(value, dict):
                        continue
                    try:
                        generation = int(value.get("expiry_generation"))
                    except Exception:
                        continue
                    intent_id = value.get("reconciliation_intent_id")
                    if generation < 0 or not isinstance(intent_id, str) or not intent_id:
                        continue
                    self.expiry_reconciliation_markers[run_id] = {
                        "reconciliation_intent_id": intent_id[:256],
                        "expiry_generation": generation,
                    }
            baseline_markers = raw.get("baseline_unbound_expiry_markers", {}) if isinstance(raw, dict) else {}
            if isinstance(baseline_markers, dict):
                for marker_key, value in baseline_markers.items():
                    if not isinstance(marker_key, str) or not isinstance(value, dict):
                        continue
                    agent_run_id = value.get("agent_run_id")
                    intent_id = value.get("reconciliation_intent_id")
                    try:
                        generation = int(value.get("expiry_generation"))
                    except Exception:
                        continue
                    if not isinstance(agent_run_id, str) or not agent_run_id or not isinstance(intent_id, str) or not intent_id or generation < 0:
                        continue
                    self.baseline_unbound_expiry_markers[marker_key[:768]] = {
                        "agent_run_id": agent_run_id[:256],
                        "reconciliation_intent_id": intent_id[:256],
                        "expiry_generation": generation,
                    }
            pending = raw.get("critic_validation_pending", {}) if isinstance(raw, dict) else {}
            if isinstance(pending, dict):
                for incident_id, value in pending.items():
                    if not isinstance(incident_id, str) or not isinstance(value, dict):
                        continue
                    branch_key = value.get("branch_key")
                    progress_run_id = value.get("progress_run_id")
                    failure_class = value.get("critic_failure_class")
                    try:
                        evidence_generation = int(value.get("credit_evidence_generation"))
                        reserved_at = float(value.get("reserved_at"))
                    except Exception:
                        continue
                    if (
                        incident_id not in self.incidents
                        or not isinstance(branch_key, str) or not branch_key
                        or not isinstance(progress_run_id, str) or not progress_run_id
                        or not isinstance(failure_class, str) or not failure_class
                        or evidence_generation < 0
                    ):
                        continue
                    self.critic_validation_pending[incident_id[:768]] = {
                        "branch_key": branch_key[:256],
                        "progress_run_id": progress_run_id[:256],
                        "critic_failure_class": failure_class[:128],
                        "credit_evidence_generation": evidence_generation,
                        "credit_consumed": True,
                        "reserved_at": reserved_at,
                    }
            effect_progress = raw.get("effect_progress", {}) if isinstance(raw, dict) else {}
            if isinstance(effect_progress, dict):
                for branch_key, value in effect_progress.items():
                    if not isinstance(branch_key, str) or not branch_key or not isinstance(value, dict):
                        continue
                    samples = []
                    for sample in value.get("samples", []) if isinstance(value.get("samples"), list) else []:
                        if not isinstance(sample, dict):
                            continue
                        sid = sample.get("sample_id"); call = sample.get("tool_call_id_sha256")
                        rh = sample.get("result_sha256"); fp = sample.get("fingerprint_sha256")
                        if all(isinstance(x, str) and len(x) == 64 for x in (sid, call, rh, fp)):
                            row = {
                                "sample_id": sid.lower(), "tool_call_id_sha256": call.lower(),
                                "result_sha256": rh.lower(), "fingerprint_sha256": fp.lower(),
                                "evidence_generation": max(0, int(sample.get("evidence_generation") or 0)),
                            }
                            for extra, width in (
                                ("evidence_object_id", 64),
                                ("excerpt_sha256", 64),
                                ("source_sha256", 64),
                            ):
                                val = sample.get(extra)
                                if isinstance(val, str) and len(val) == width:
                                    row[extra] = val.lower() if extra != "evidence_object_id" else val.lower()
                            if sample.get("truncated") is not None:
                                row["truncated"] = bool(sample.get("truncated"))
                            samples.append(row)
                    seen = [str(x).lower() for x in value.get("seen_sample_ids", []) if isinstance(x, str) and len(x) == 64]
                    settled_ids = None
                    if "settled_sample_ids" in value:
                        raw_settled = value.get("settled_sample_ids")
                        if not isinstance(raw_settled, list):
                            raise RuntimeError("progress ledger settled_sample_ids is not a list")
                        # Empty list is legal migrated state: all recoverable
                        # identities were pending, and unresolved_debt holds the
                        # irrecoverable remainder. Truthiness must not drop it.
                        settled_ids = sorted({
                            str(x).lower() for x in raw_settled
                            if isinstance(x, str) and len(x) == 64
                        })
                    registered = []
                    if isinstance(value.get("registered_sample_ids"), list):
                        registered = sorted({
                            str(x).lower() for x in value.get("registered_sample_ids", [])
                            if isinstance(x, str) and len(x) == 64
                        })
                    else:
                        registered = sorted(set(seen) | {str(s["sample_id"]) for s in samples} | set(settled_ids or ()))
                    debt = max(0, int(value.get("unvalidated_debt") or 0))
                    loaded = {
                        "last_progress_run_id": str(value.get("last_progress_run_id") or "")[:256],
                        # Pending obligations are identity-preserving; settlement,
                        # not loading, is the only place a sample may leave.
                        "samples": samples[:512],
                        "seen_sample_ids": sorted(set(seen))[-256:],
                        "registered_sample_ids": registered,
                        "unvalidated_debt": debt,
                        "review_due": bool(value.get("review_due")) or debt >= 3,
                        "last_semantic_outcome": str(value.get("last_semantic_outcome") or "")[:64] or None,
                    }
                    if settled_ids is not None:
                        loaded["settled_sample_ids"] = settled_ids
                        if "unresolved_debt" not in value:
                            raise RuntimeError("progress ledger migrated state missing unresolved_debt")
                        raw_unresolved = value.get("unresolved_debt")
                        if (
                            isinstance(raw_unresolved, bool)
                            or not isinstance(raw_unresolved, int)
                            or raw_unresolved < 0
                        ):
                            raise RuntimeError("progress ledger unresolved_debt is invalid")
                        loaded["unresolved_debt"] = raw_unresolved
                    loaded["review_queue"] = [
                        str(x).lower() for x in (value.get("review_queue") or [s["sample_id"] for s in samples])
                        if isinstance(x, str) and len(x) == 64
                    ]
                    loaded["review_snapshot_version"] = max(0, int(value.get("review_snapshot_version") or 0))
                    loaded["review_snapshot_ids"] = [
                        str(x).lower() for x in (value.get("review_snapshot_ids") or [])
                        if isinstance(x, str) and len(x) == 64
                    ][:MAX_REVIEW_WINDOW]
                    loaded["reviewed_inputs"] = {
                        str(k): dict(v) for k, v in (value.get("reviewed_inputs") or {}).items()
                        if isinstance(k, str) and len(k) == 64 and isinstance(v, dict)
                    }
                    loaded["related_due"] = [
                        str(x).lower() for x in (value.get("related_due") or [])
                        if isinstance(x, str) and len(x) == 64
                    ]
                    loaded["critic_note_objects"] = [
                        dict(x) for x in (value.get("critic_note_objects") or [])
                        if isinstance(x, dict) and isinstance(x.get("object_id"), str) and len(str(x.get("object_id"))) == 64
                    ]
                    loaded["critic_failure_objects"] = [
                        dict(x) for x in (value.get("critic_failure_objects") or [])
                        if isinstance(x, dict) and isinstance(x.get("object_id"), str) and len(str(x.get("object_id"))) == 64
                    ]
                    self.effect_progress[branch_key[:256]] = loaded
            inline_terminals = self._inline_terminal_records(raw)
        except Exception:
            # Corrupt progress state must fail safe at startup, not silently erase
            # active stall incidents.
            raise RuntimeError("progress ledger state is invalid")
        self._install_terminal_catalog_locked(inline_terminals)

    def _terminal_identity(self, groups: Mapping[str, list[Mapping[str, Any]]]) -> list[tuple[str, str, str]]:
        return sorted(
            (str(branch), str(row.get("scope_id") or ""), str(row.get("digest") or ""))
            for branch, rows in groups.items()
            for row in rows
        )

    def _validated_terminal_record(self, branch_key: str, item: Mapping[str, Any]) -> dict[str, Any]:
        if not isinstance(item, Mapping):
            raise RuntimeError("task terminal catalog record is invalid")
        record = dict(item)
        key = str(branch_key)[:256]
        if record.get("schema") != TERMINAL_RECORD_SCHEMA:
            raise RuntimeError("task terminal catalog record schema is invalid")
        if str(record.get("branch_key") or "")[:256] != key:
            raise RuntimeError("task terminal catalog record source does not match its branch")
        digest = str(record.get("digest") or "")
        scope = str(record.get("scope_id") or "")
        if len(digest) != 64 or len(scope) != 64:
            raise RuntimeError("task terminal catalog record identity is invalid")
        if str(record.get("disposition") or "") not in TERMINAL_DISPOSITIONS:
            raise RuntimeError("task terminal catalog record disposition is invalid")
        try:
            expected_scope = _strict_sha({
                "branch_key": key,
                "run_step_id": str(record.get("run_step_id") or "")[:256],
                "goal_revision": str(record.get("goal_revision") or ""),
                "evidence_generation": int(record.get("evidence_generation")),
                "review_identity": str(record.get("review_identity") or "")[:128],
            })
        except (TypeError, ValueError) as exc:
            raise RuntimeError("task terminal catalog record source is invalid") from exc
        if scope != expected_scope:
            raise RuntimeError("task terminal catalog record source does not match its scope")
        body = {name: record[name] for name in record if name != "digest"}
        if _strict_sha(body) != digest:
            raise RuntimeError("task terminal catalog record digest does not match its source")
        return record

    def _inline_terminal_records(self, raw: Mapping[str, Any]) -> dict[str, list[dict[str, Any]]]:
        if "task_terminals" not in raw:
            return {}
        terminals = raw.get("task_terminals")
        if not isinstance(terminals, dict):
            raise RuntimeError("inline task terminal catalog is invalid")
        loaded: dict[str, list[dict[str, Any]]] = {}
        for key, value in terminals.items():
            if not isinstance(key, str) or not key or not isinstance(value, list):
                raise RuntimeError("inline task terminal catalog is invalid")
            rows = [self._validated_terminal_record(key, item) for item in value]
            if rows:
                loaded[key[:256]] = rows
        return loaded

    def _read_terminal_catalog_locked(self) -> dict[str, list[dict[str, Any]]] | None:
        path = self.terminal_catalog_file
        if not path.exists():
            return None
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise RuntimeError("task terminal catalog is invalid") from exc
        if not isinstance(raw, dict) or raw.get("schema_version") != TERMINAL_CATALOG_SCHEMA:
            raise RuntimeError("task terminal catalog source is invalid")
        records = raw.get("records")
        if not isinstance(records, dict):
            raise RuntimeError("task terminal catalog is invalid")
        loaded: dict[str, list[dict[str, Any]]] = {}
        for key, value in records.items():
            if not isinstance(key, str) or not key or not isinstance(value, list):
                raise RuntimeError("task terminal catalog is invalid")
            rows = [self._validated_terminal_record(key, item) for item in value]
            if rows:
                loaded[key[:256]] = rows
        return loaded

    def _fsync_directory_locked(self) -> None:
        directory_fd = os.open(self.state_dir, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)

    def _write_terminal_catalog_locked(self) -> None:
        """Replace the catalog only after its temp file is durable.

        A write that would omit a record already in the file fails closed.
        The effect ledger is not modified here.
        """
        existing = self._read_terminal_catalog_locked()
        if existing:
            for branch, rows in existing.items():
                current = {
                    str(row.get("scope_id") or ""): str(row.get("digest") or "")
                    for row in self.task_terminals.get(branch, [])
                }
                for row in rows:
                    digest = current.get(str(row.get("scope_id") or ""))
                    if digest is None:
                        raise RuntimeError("task terminal catalog write would drop a durable record")
                    if digest != str(row.get("digest") or ""):
                        raise RuntimeError("task terminal catalog conflicts with the durable review")
        if not self.task_terminals and existing is None:
            return
        payload = {
            "schema_version": TERMINAL_CATALOG_SCHEMA,
            "records": {
                branch: [dict(row) for row in rows]
                for branch, rows in sorted(self.task_terminals.items())
            },
        }
        fd, tmp = tempfile.mkstemp(prefix=".task-terminals.", dir=str(self.state_dir))
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "wb", closefd=True) as handle:
                handle.write(_strict_canonical(payload))
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp, self.terminal_catalog_file)
            os.chmod(self.terminal_catalog_file, 0o600)
            self._fsync_directory_locked()
        finally:
            try:
                os.unlink(tmp)
            except FileNotFoundError:
                pass

    def _install_terminal_catalog_locked(self, inline: Mapping[str, list[dict[str, Any]]]) -> None:
        stored = self._read_terminal_catalog_locked()
        inline_rows = {branch: [dict(row) for row in rows] for branch, rows in inline.items()}
        if stored is None:
            self.task_terminals = inline_rows
            if self.task_terminals:
                self._write_terminal_catalog_locked()
            return
        if not stored and inline_rows:
            raise RuntimeError("task terminal catalog is empty while inline records exist")
        merged: dict[str, dict[str, dict[str, Any]]] = {}
        for source in (stored, inline_rows):
            for branch, rows in source.items():
                bucket = merged.setdefault(branch, {})
                for record in rows:
                    scope = str(record.get("scope_id") or "")
                    current = bucket.get(scope)
                    if current is None:
                        bucket[scope] = dict(record)
                        continue
                    if str(current.get("digest") or "") != str(record.get("digest") or ""):
                        raise RuntimeError("task terminal catalog conflicts with the inline review")
        self.task_terminals = {branch: list(rows.values()) for branch, rows in merged.items() if rows}
        if self._terminal_identity(self.task_terminals) != self._terminal_identity(stored):
            self._write_terminal_catalog_locked()

    def _persist_locked(self) -> None:
        # The catalog replace finishes before state.v2.json is replaced.
        # The inline field is still present in the previous effect file until then.
        self._write_terminal_catalog_locked()
        payload = {
            "schema_version": SCHEMA_VERSION,
            "build_id": BUILD_ID,
            "reader_required": READER_REQUIRED,
            "incidents": [asdict(item) for item in sorted(self.incidents.values(), key=lambda x: x.created_at)],
            "gain_windows": {
                run_id: [asdict(sample) for sample in samples[-self.gain_window_size:]]
                for run_id, samples in sorted(self.gain_windows.items())
            },
            "gain_review_due": sorted(self.gain_review_due),
            "expiry_reconciliation_markers": dict(sorted(self.expiry_reconciliation_markers.items())),
            "baseline_unbound_expiry_markers": dict(sorted(self.baseline_unbound_expiry_markers.items())),
            "critic_validation_pending": dict(sorted(self.critic_validation_pending.items())),
            "effect_progress": dict(sorted(self.effect_progress.items())),
            "task_terminals": dict(sorted(self.task_terminals.items())),
        }
        fd, tmp = tempfile.mkstemp(prefix=".progress.", dir=str(self.state_dir))
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "wb", closefd=True) as f:
                f.write(_canonical(payload)); f.flush(); os.fsync(f.fileno())
            os.replace(tmp, self.state_file_v2)
            poison = {
                "schema_version": "progress-ledger/1",
                "build_id": BUILD_ID,
                "reader_required": READER_REQUIRED,
                "incidents": "effect-evidence-v2-reader-required",
            }
            pfd, ptmp = tempfile.mkstemp(prefix=".progress-poison.", dir=str(self.state_dir))
            try:
                os.fchmod(pfd, 0o600)
                with os.fdopen(pfd, "wb", closefd=True) as handle:
                    handle.write(_canonical(poison)); handle.flush(); os.fsync(handle.fileno())
                os.replace(ptmp, self.state_file)
            finally:
                try: os.unlink(ptmp)
                except FileNotFoundError: pass
            directory_fd = os.open(self.state_dir, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
        finally:
            try: os.unlink(tmp)
            except FileNotFoundError: pass

    @staticmethod
    def _branch_key(execution_id: str, node_id: str, branch_id: str) -> str:
        return _sha({"execution_id": execution_id, "node_id": node_id, "branch_id": branch_id})

    def observe_turn(
        self,
        *,
        execution_id: str,
        node_id: str,
        branch_id: str,
        request_body: bytes | Mapping[str, Any],
    ) -> dict[str, str]:
        anchor = logical_user_turn_anchor(
            request_body, execution_id=execution_id, node_id=node_id, branch_id=branch_id,
        )
        branch_key = self._branch_key(execution_id, node_id, branch_id)
        run_id = _sha({"branch_key": branch_key, "logical_user_turn_anchor": anchor})
        now = float(self.clock())
        with self.lock:
            changed = False
            for item in self.incidents.values():
                if item.branch_key == branch_key and item.logical_user_turn_anchor != anchor and item.state in ACTIVE:
                    # CRITIC_RECOVERY: a pending degraded-credit validation cannot be cleared
                    # by a new user Continue/new logical turn. Only valid semantic
                    # closure or expiry may release this lock.
                    if item.incident_id in self.critic_validation_pending:
                        self._inc("critic_validation_pending_user_turn_preserved_total")
                        continue
                    item.state = "SUPERSEDED"
                    item.updated_at = now
                    changed = True
                    self._inc("incidents_superseded_total")
            if changed:
                self._persist_locked()
        return {"logical_user_turn_anchor": anchor, "progress_run_id": run_id, "branch_key": branch_key}

    def observe_verified_evidence_gain(
        self,
        *,
        progress_run_id: str,
        verified_tool_results: list[Mapping[str, Any]],
        artifact_mutated: bool = False,
        blocker_state_changed: bool = False,
    ) -> dict[str, Any]:
        """Maintain a bounded hash-only evidence-gain window.

        Novelty is deterministic and scoped to the same action fingerprint. A
        repeated action returning the same result hash contributes zero novel
        verified evidence. The Kernel schedules review; it never infers semantic
        no-progress from this quantity alone.
        """
        now = float(self.clock())
        with self.lock:
            window = list(self.gain_windows.get(progress_run_id, []))[-self.gain_window_size:]
            added = 0
            for item in verified_tool_results[:24]:
                if not isinstance(item, Mapping):
                    continue
                fp = item.get("fingerprint_sha256")
                result_hash = item.get("result_sha256")
                if not (isinstance(fp, str) and len(fp) == 64 and isinstance(result_hash, str) and len(result_hash) == 64):
                    continue
                prior_same = [sample for sample in window if sample.action_fingerprint == fp]
                novel = not prior_same or prior_same[-1].result_sha256 != result_hash
                sample = GainSample(
                    action_fingerprint=fp.lower(),
                    result_sha256=result_hash.lower(),
                    novel_verified_ref=bool(novel),
                    artifact_mutated=bool(artifact_mutated),
                    blocker_state_changed=bool(blocker_state_changed),
                    observed_at=now,
                )
                window.append(sample)
                window = window[-self.gain_window_size:]
                added += 1
                self._inc("evidence_gain_samples_total")
                if sample.low_gain:
                    self._inc("evidence_gain_low_total")
                else:
                    self._inc("evidence_gain_material_total")
            if added:
                self.gain_windows[progress_run_id] = window
                streak = 0
                for sample in reversed(window):
                    if sample.low_gain:
                        streak += 1
                    else:
                        break
                if streak >= self.low_gain_review_threshold:
                    if progress_run_id not in self.gain_review_due:
                        self._inc("evidence_gain_early_review_scheduled_total")
                    self.gain_review_due.add(progress_run_id)
                self._persist_locked()
            else:
                streak = 0
                for sample in reversed(window):
                    if sample.low_gain:
                        streak += 1
                    else:
                        break
            return {
                "samples_added": added,
                "window_size": len(window),
                "low_gain_streak": streak,
                "early_review_due": progress_run_id in self.gain_review_due,
            }

    def _migrated_effect_state_locked(self, branch_key: str) -> dict[str, Any]:
        """EFFECT_PROGRESS settlement migration.

        Pre-settlement schema kept semantically reviewed samples inside the
        mandatory projection window forever; once the formal transcript later
        shrank, those settled samples became permanently non-reconstructible and
        blocked every subsequent checkpoint. Under the write order samples
        are appended chronologically and `unvalidated_debt` counts samples added
        since the last debt-clearing review, so the trailing `debt` retained
        samples are pending obligations; everything before them was covered by a
        completed semantic review and is settled.

        Unreviewed samples that were evicted past six while remaining in the
        debt counter lost their identity permanently; they can never be
        projected, reviewed, or settled, and they are never auto-released.
        They are registered as `unresolved_debt`: an explicit unresolved
        obligation that the controller must treat as release-blocking for the
        whole branch until an explicitly adjudicated disposition (no automatic
        release path exists). No fabricated sample identities, no ledger
        clearing; migration drops no recoverable identity.
        """
        state = dict(self.effect_progress.get(str(branch_key)) or {})
        if not state or isinstance(state.get("settled_sample_ids"), list):
            return state
        samples = [dict(x) for x in state.get("samples", []) if isinstance(x, dict)]
        debt = max(0, int(state.get("unvalidated_debt") or 0))
        pending = samples[len(samples) - min(debt, len(samples)):]
        settled = samples[: len(samples) - len(pending)]
        unresolved = max(0, debt - len(pending))
        state["samples"] = pending
        state["settled_sample_ids"] = sorted({
            str(x.get("sample_id")) for x in settled
            if isinstance(x.get("sample_id"), str) and len(str(x.get("sample_id"))) == 64
        })
        state["unresolved_debt"] = unresolved
        state["unvalidated_debt"] = len(pending)
        state["review_due"] = len(pending) >= 3 or bool(state.get("review_due")) and len(pending) > 0
        self._ensure_review_fields_locked(state)
        if settled:
            self._inc("effect_progress_settled_migrated_total", len(settled))
        if unresolved:
            self._inc("effect_progress_unresolved_migrated_total", unresolved)
        self.effect_progress[str(branch_key)] = state
        self._persist_locked()
        return state

    def _ensure_review_fields_locked(self, state: dict[str, Any]) -> None:
        samples = [dict(x) for x in state.get("samples", []) if isinstance(x, dict)]
        pending_ids = [str(x.get("sample_id")) for x in samples if isinstance(x.get("sample_id"), str)]
        queue = [str(x) for x in (state.get("review_queue") or []) if str(x) in set(pending_ids)]
        for sid in pending_ids:
            if sid not in queue:
                queue.append(sid)
        state["review_queue"] = queue
        state.setdefault("review_snapshot_version", 0)
        state.setdefault("review_snapshot_ids", [])
        state.setdefault("reviewed_inputs", {})
        state.setdefault("related_due", [])
        state.setdefault("settled_sample_ids", list(state.get("settled_sample_ids") or []))
        state.setdefault("unresolved_debt", max(0, int(state.get("unresolved_debt") or 0)))
        registered = {
            str(x).lower() for x in (state.get("registered_sample_ids") or [])
            if isinstance(x, str) and len(x) == 64
        }
        registered.update(pending_ids)
        registered.update(str(x).lower() for x in (state.get("settled_sample_ids") or []) if isinstance(x, str) and len(x) == 64)
        state["registered_sample_ids"] = sorted(registered)
        state.setdefault("critic_note_objects", list(state.get("critic_note_objects") or []))
        state.setdefault("critic_failure_objects", list(state.get("critic_failure_objects") or []))

    def observe_verified_effects(
        self,
        *,
        branch_key: str,
        progress_run_id: str,
        evidence_generation: int,
        verified_tool_results: list[Mapping[str, Any]],
    ) -> dict[str, Any]:
        """EFFECT_PROGRESS: record execution novelty as effect debt, never task progress.

        The durable sample identity is branch + verified tool owner + result hash.
        Plaintext never enters this store.
        """
        branch_key = str(branch_key)[:256]
        progress_run_id = str(progress_run_id)[:256]
        generation = max(0, int(evidence_generation))
        with self.lock:
            state = self._migrated_effect_state_locked(branch_key)
            # Pending obligations keep their identity until a completed semantic
            # review settles them; nothing is evicted here. `unvalidated_debt`
            # is therefore always exactly len(samples) for migrated states.
            samples = [dict(x) for x in state.get("samples", []) if isinstance(x, dict)]
            pending_ids = {str(x.get("sample_id")) for x in samples}
            registered = {
                str(x) for x in state.get("registered_sample_ids", []) if isinstance(x, str) and len(x) == 64
            } | pending_ids | {
                str(x) for x in state.get("settled_sample_ids", []) if isinstance(x, str) and len(x) == 64
            }
            added = 0
            duplicates = 0
            for item in verified_tool_results[:256]:
                if not isinstance(item, Mapping):
                    continue
                call = str(item.get("tool_call_id_sha256") or "").lower()
                result = str(item.get("result_sha256") or "").lower()
                fp = str(item.get("fingerprint_sha256") or "").lower()
                if not all(len(x) == 64 for x in (call, result, fp)):
                    continue
                sample_id = _sha({
                    "branch_key": branch_key,
                    "tool_call_id_sha256": call,
                    "result_sha256": result,
                })
                if sample_id in registered:
                    duplicates += 1
                    self._inc("verified_effect_duplicate_total")
                    if sample_id in pending_ids:
                        for row in samples:
                            if row.get("sample_id") != sample_id:
                                continue
                            if not row.get("evidence_object_id") and item.get("evidence_object_id"):
                                row["evidence_object_id"] = str(item.get("evidence_object_id")).lower()
                                row["excerpt_sha256"] = str(item.get("excerpt_sha256") or "").lower() or None
                                row["source_sha256"] = str(item.get("source_sha256") or result).lower()
                                row["truncated"] = bool(item.get("truncated"))
                    continue
                if len(samples) >= 512:
                    # Fail stop rather than silently dropping an obligation's
                    # identity. Unreachable in practice: review is due at three
                    # pending samples and the checkpoint precedes the next
                    # Primary generation.
                    raise RuntimeError("effect_progress_pending_overflow")
                registered.add(sample_id)
                pending_ids.add(sample_id)
                row = {
                    "sample_id": sample_id,
                    "tool_call_id_sha256": call,
                    "result_sha256": result,
                    "fingerprint_sha256": fp,
                    "evidence_generation": generation,
                }
                if isinstance(item.get("evidence_object_id"), str) and len(str(item.get("evidence_object_id"))) == 64:
                    row["evidence_object_id"] = str(item.get("evidence_object_id")).lower()
                    row["excerpt_sha256"] = str(item.get("excerpt_sha256") or "").lower()
                    row["source_sha256"] = str(item.get("source_sha256") or result).lower()
                    row["truncated"] = bool(item.get("truncated"))
                samples.append(row)
                added += 1
                self._inc("verified_effect_sample_total")
                # Explicitly prove that novelty was not promoted as progress.
                self._inc("execution_novelty_observed_total")
            debt = len(samples)
            due_before = bool(state.get("review_due"))
            due = debt >= 3
            if due and not due_before:
                self._inc("effect_progress_checkpoint_due_total")
            if debt > int(self.metrics.get("effect_progress_debt_max", 0)):
                self.metrics["effect_progress_debt_max"] = debt
            state.update({
                "last_progress_run_id": progress_run_id,
                "samples": samples,
                "seen_sample_ids": sorted(registered)[-256:],
                "registered_sample_ids": sorted(registered),
                "unvalidated_debt": debt,
                "review_due": due,
                "last_semantic_outcome": state.get("last_semantic_outcome"),
            })
            self._ensure_review_fields_locked(state)
            self.effect_progress[branch_key] = state
            if added or duplicates:
                self._persist_locked()
            return {
                "samples_added": added,
                "duplicates": duplicates,
                "unvalidated_debt": debt,
                "review_due": due,
                # Unresolved pre-migration obligations (identity lost by the old
                # code) are release-blocking; the controller must not admit a
                # Primary generation on this branch while any remain.
                "unresolved_debt": max(0, int(state.get("unresolved_debt") or 0)),
                # Oldest pending first: obligations settle in arrival order and
                # can never be starved by newer samples.
                "sample_records": [dict(x) for x in samples[:6]],
                "pending_total": len(samples),
            }

    def effect_progress_snapshot(self, branch_key: str) -> dict[str, Any]:
        with self.lock:
            state = self._migrated_effect_state_locked(branch_key)
            self._ensure_review_fields_locked(state)
            pending = [dict(x) for x in state.get("samples", []) if isinstance(x, dict)]
            snapshot_ids = [str(x) for x in (state.get("review_snapshot_ids") or [])]
            by_id = {str(x.get("sample_id")): dict(x) for x in pending}
            window = [by_id[sid] for sid in snapshot_ids if sid in by_id][:MAX_REVIEW_WINDOW]
            if not window:
                window = pending[:MAX_REVIEW_WINDOW]
            return {
                "unvalidated_debt": max(0, int(state.get("unvalidated_debt") or 0)),
                "review_due": bool(state.get("review_due")),
                "sample_records": window,
                "pending_total": len(pending),
                "unreviewed_total": max(0, len(pending) - len(window)),
                "review_snapshot_version": int(state.get("review_snapshot_version") or 0),
                "review_snapshot_ids": [str(x.get("sample_id")) for x in window],
                "last_semantic_outcome": state.get("last_semantic_outcome"),
                "settled_sample_count": len(state.get("settled_sample_ids") or []),
                "unresolved_debt": max(0, int(state.get("unresolved_debt") or 0)),
                "reviewed_inputs": dict(state.get("reviewed_inputs") or {}),
            }

    def begin_effect_review(self, branch_key: str) -> dict[str, Any]:
        """Form a versioned ≤6 snapshot under the branch lock. Does not settle."""
        with self.lock:
            key = str(branch_key)
            state = self._migrated_effect_state_locked(key)
            if not state:
                raise RuntimeError("effect progress state missing")
            self._ensure_review_fields_locked(state)
            pending = [dict(x) for x in state.get("samples", []) if isinstance(x, dict)]
            pending_ids = [str(x.get("sample_id")) for x in pending]
            pending_set = set(pending_ids)
            queue = [sid for sid in state.get("review_queue") or [] if sid in pending_set]
            for sid in pending_ids:
                if sid not in queue:
                    queue.append(sid)
            related = [sid for sid in state.get("related_due") or [] if sid in pending_set]
            window: list[str] = []
            if related:
                window.append(related[0])
            for sid in queue:
                if sid in window:
                    continue
                if len(window) >= MAX_REVIEW_WINDOW:
                    break
                window.append(sid)
            version = int(state.get("review_snapshot_version") or 0) + 1
            state["review_queue"] = queue
            state["review_snapshot_version"] = version
            state["review_snapshot_ids"] = window
            self.effect_progress[key] = state
            self._persist_locked()
            by_id = {str(x.get("sample_id")): dict(x) for x in pending}
            records = [by_id[sid] for sid in window if sid in by_id]
            return {
                "review_snapshot_version": version,
                "sample_records": records,
                "review_snapshot_ids": window,
                "pending_total": len(pending),
                "unreviewed_total": max(0, len(pending) - len(window)),
                "unvalidated_debt": len(pending),
                "review_due": bool(state.get("review_due")),
                "unresolved_debt": max(0, int(state.get("unresolved_debt") or 0)),
            }

    def live_evidence_object_ids(self) -> list[str]:
        with self.lock:
            out: list[str] = []
            for state in self.effect_progress.values():
                for sample in state.get("samples") or []:
                    if isinstance(sample, dict) and isinstance(sample.get("evidence_object_id"), str):
                        out.append(str(sample.get("evidence_object_id")))
                for rec in (state.get("reviewed_inputs") or {}).values():
                    if isinstance(rec, dict) and isinstance(rec.get("note_object_id"), str):
                        out.append(str(rec.get("note_object_id")))
                for rec in state.get("critic_note_objects") or []:
                    if isinstance(rec, dict) and isinstance(rec.get("object_id"), str):
                        out.append(str(rec.get("object_id")))
                for rec in state.get("critic_failure_objects") or []:
                    if isinstance(rec, dict) and isinstance(rec.get("object_id"), str):
                        out.append(str(rec.get("object_id")))
            return out

    def attach_critic_missing_note(
        self,
        branch_key: str,
        *,
        input_sha256: str,
        object_id: str,
        note_sha256: str,
        kinds: list[str],
        count: int,
    ) -> None:
        with self.lock:
            key = str(branch_key)
            state = self._migrated_effect_state_locked(key)
            if not state:
                raise RuntimeError("effect progress state missing")
            inputs = dict(state.get("reviewed_inputs") or {})
            record = dict(inputs.get(str(input_sha256)) or {})
            record["note_object_id"] = str(object_id).lower()
            record["note_sha256"] = str(note_sha256).lower()
            record["missing_kinds"] = [str(x) for x in kinds][:6]
            record["missing_count"] = max(0, int(count))
            if str(input_sha256) in inputs or len(str(input_sha256)) == 64:
                inputs[str(input_sha256)] = record
            state["reviewed_inputs"] = inputs
            notes = [dict(x) for x in (state.get("critic_note_objects") or []) if isinstance(x, dict)]
            notes = [x for x in notes if str(x.get("object_id")) != str(object_id).lower()]
            notes.append({
                "object_id": str(object_id).lower(),
                "input_sha256": str(input_sha256).lower(),
                "note_sha256": str(note_sha256).lower(),
            })
            state["critic_note_objects"] = notes[-64:]
            self.effect_progress[key] = state
            self._persist_locked()

    def attach_critic_failure_object(
        self,
        branch_key: str,
        *,
        input_sha256: str,
        object_id: str,
        excerpt_sha256: str,
        codes: list[str],
    ) -> None:
        """Durable reference for an encrypted critic protocol-failure record.

        Bounded to the last 8 objects per branch: eviction drops the reference and
        the existing live-reference GC reclaims the encrypted object.  Only hashes
        and stable codes are persisted here; failed content stays encrypted in the
        evidence store."""
        with self.lock:
            key = str(branch_key)
            state = self._migrated_effect_state_locked(key)
            if not state:
                raise RuntimeError("effect progress state missing")
            failures = [dict(x) for x in (state.get("critic_failure_objects") or []) if isinstance(x, dict)]
            failures = [x for x in failures if str(x.get("object_id")) != str(object_id).lower()]
            failures.append({
                "object_id": str(object_id).lower(),
                "input_sha256": str(input_sha256).lower(),
                "excerpt_sha256": str(excerpt_sha256).lower(),
                "codes": [str(x)[:64] for x in codes][:8],
            })
            state["critic_failure_objects"] = failures[-8:]
            self.effect_progress[key] = state
            self._persist_locked()

    def lookup_review_reuse(self, branch_key: str, input_sha256: str) -> dict[str, Any] | None:
        with self.lock:
            state = self.effect_progress.get(str(branch_key)) or {}
            record = (state.get("reviewed_inputs") or {}).get(str(input_sha256))
            if not isinstance(record, dict):
                return None
            return dict(record)

    def backfill_from_graph(self, records: list[Mapping[str, Any]], *, progress_run_id: str = "") -> dict[str, Any]:
        """Idempotent restart recovery: Graph-committed refs become progress samples."""
        added = 0
        attached = 0
        with self.lock:
            by_branch: dict[str, list[Mapping[str, Any]]] = {}
            for item in records:
                if not isinstance(item, Mapping):
                    continue
                key = str(item.get("branch_key") or "")
                if len(key) != 64:
                    continue
                by_branch.setdefault(key, []).append(item)
            for branch_key, items in by_branch.items():
                run_id = progress_run_id or str((self.effect_progress.get(branch_key) or {}).get("last_progress_run_id") or "graph-backfill")
                gen = max(int(x.get("evidence_generation") or 0) for x in items)
                for offset in range(0, len(items), 256):
                    result = self.observe_verified_effects(
                        branch_key=branch_key,
                        progress_run_id=run_id,
                        evidence_generation=gen,
                        verified_tool_results=list(items[offset:offset + 256]),
                    )
                    added += int(result.get("samples_added") or 0)
                    attached += int(result.get("duplicates") or 0)
        return {"samples_added": added, "duplicates": attached}

    def apply_effect_progress_outcome(
        self, branch_key: str, outcome: str, *, reviewed_sample_ids,
        snapshot_version: int | None = None,
        input_sha256: str | None = None,
        related_effect_refs: list[str] | None = None,
        reused: bool = False,
        checkpoint_hash: str | None = None,
    ) -> dict[str, Any]:
        valid = {
            "EFFECT_PROGRESS_ADVANCE", "EFFECT_PROGRESS_STALL",
            "EFFECT_PROGRESS_CONTRADICTION", "EFFECT_PROGRESS_INSUFFICIENT_EVIDENCE",
        }
        if outcome not in valid:
            raise RuntimeError("invalid effect progress outcome")
        # Settlement coverage is mandatory and must be the fixed projection
        # snapshot the completed review actually saw. There is deliberately no
        # default: a caller can never degrade into settling "whatever samples
        # exist at call time".
        if not isinstance(reviewed_sample_ids, (list, tuple)):
            raise RuntimeError("effect progress review coverage required")
        with self.lock:
            key = str(branch_key)
            state = self._migrated_effect_state_locked(key)
            if not state:
                raise RuntimeError("effect progress state missing")
            self._ensure_review_fields_locked(state)
            if snapshot_version is not None and int(state.get("review_snapshot_version") or 0) != int(snapshot_version):
                raise RuntimeError("effect_progress_review_snapshot_conflict")
            snapshot_ids = [str(x) for x in (state.get("review_snapshot_ids") or [])]
            coverage = {
                str(x).lower() for x in reviewed_sample_ids
                if isinstance(x, str) and len(x) == 64
            }
            # Late apply may only settle the versioned snapshot, never samples
            # added after the snapshot was formed and never related-only context.
            if coverage and snapshot_ids:
                coverage &= set(snapshot_ids)
            before = max(0, int(state.get("unvalidated_debt") or 0))
            self._inc("effect_progress_checkpoint_review_total")
            if reused:
                self._inc("effect_progress_review_reused_total")
            else:
                self._inc("effect_progress_review_llm_total")
            metric = {
                "EFFECT_PROGRESS_ADVANCE": "effect_progress_semantic_advance_total",
                "EFFECT_PROGRESS_STALL": "effect_progress_semantic_stall_total",
                "EFFECT_PROGRESS_CONTRADICTION": "effect_progress_semantic_contradiction_total",
                "EFFECT_PROGRESS_INSUFFICIENT_EVIDENCE": "effect_progress_insufficient_evidence_total",
            }[outcome]
            self._inc(metric)
            state["last_semantic_outcome"] = outcome
            if isinstance(input_sha256, str) and len(input_sha256) == 64:
                inputs = dict(state.get("reviewed_inputs") or {})
                inputs[input_sha256] = {
                    "outcome": outcome,
                    "sample_ids": list(snapshot_ids),
                    "reused": bool(reused),
                    "checkpoint_hash": checkpoint_hash if isinstance(checkpoint_hash, str) and len(checkpoint_hash) == 64 else None,
                }
                # Bound the reuse table; identity of pending samples is not stored here.
                if len(inputs) > 64:
                    extra = list(inputs)[:-64]
                    for old in extra:
                        inputs.pop(old, None)
                state["reviewed_inputs"] = inputs
            settled_now = 0
            samples = [dict(x) for x in state.get("samples", []) if isinstance(x, dict)]
            pending_ids = [str(x.get("sample_id")) for x in samples]
            pending_set = set(pending_ids)
            queue = [sid for sid in (state.get("review_queue") or []) if sid in pending_set]
            if outcome != "EFFECT_PROGRESS_INSUFFICIENT_EVIDENCE":
                settled = [x for x in samples if str(x.get("sample_id")) in coverage]
                remaining = [x for x in samples if str(x.get("sample_id")) not in coverage]
                settled_now = len(settled)
                state["samples"] = remaining
                state["settled_sample_ids"] = sorted(set(
                    [str(x) for x in state.get("settled_sample_ids", []) if isinstance(x, str)]
                    + [str(x.get("sample_id")) for x in settled]
                ))
                registered = {
                    str(x) for x in state.get("registered_sample_ids", []) if isinstance(x, str)
                } | {str(x.get("sample_id")) for x in settled} | {str(x.get("sample_id")) for x in remaining}
                state["registered_sample_ids"] = sorted(registered)
                state["seen_sample_ids"] = sorted(registered)[-256:]
                state["unvalidated_debt"] = len(remaining)
                state["review_due"] = len(remaining) >= 3
                remaining_ids = {str(x.get("sample_id")) for x in remaining}
                queue = [sid for sid in queue if sid in remaining_ids]
                if settled_now:
                    self._inc("effect_progress_samples_settled_total", settled_now)
            else:
                rotated = [sid for sid in snapshot_ids if sid in pending_set]
                queue = [sid for sid in queue if sid not in set(rotated)] + rotated
                state["review_due"] = before >= 3
                related = []
                for ref in related_effect_refs or []:
                    token = str(ref)
                    sid = token.split("effect:", 1)[-1] if token.startswith("effect:") else token
                    if sid in pending_set and sid not in related:
                        related.append(sid)
                # At most a bounded related hint list; fairness is enforced at window select.
                state["related_due"] = related[:MAX_REVIEW_WINDOW]
            state["review_queue"] = queue
            state["review_snapshot_ids"] = []
            self.effect_progress[key] = state
            self._persist_locked()
            pending = [dict(x) for x in state.get("samples", []) if isinstance(x, dict)]
            return {
                "previous_debt": before,
                "unvalidated_debt": int(state.get("unvalidated_debt") or 0),
                "review_due": bool(state.get("review_due")),
                "settled_samples": settled_now,
                "sample_records": pending[:MAX_REVIEW_WINDOW],
                "pending_total": len(pending),
                "review_snapshot_version": int(state.get("review_snapshot_version") or 0),
                "reused": bool(reused),
            }

    def acknowledge_evidence_gain_review(self, progress_run_id: str) -> None:
        """Clear the scheduled review after Outbound has made the semantic decision."""
        with self.lock:
            if progress_run_id in self.gain_review_due:
                self.gain_review_due.discard(progress_run_id)
                self.gain_windows[progress_run_id] = []
                self._inc("evidence_gain_early_review_completed_total")
                self._persist_locked()

    def _incident_id(self, *, progress_run_id: str, reason_codes: list[str], action_fps: list[str], evidence_generation: int) -> str:
        return _sha({
            "progress_run_id": progress_run_id,
            "reason_codes": sorted(reason_codes),
            "action_fingerprints": sorted(action_fps),
            "evidence_generation": int(evidence_generation),
        })

    def active_for_run(self, progress_run_id: str) -> Incident | None:
        with self.lock:
            active = [
                item for item in self.incidents.values()
                if item.progress_run_id == progress_run_id and item.state in ACTIVE
            ]
            if not active:
                return None
            return max(active, key=lambda item: (item.updated_at, item.created_at))

    def get_incident(self, incident_id: str) -> Incident | None:
        with self.lock:
            return self.incidents.get(str(incident_id))

    def is_critic_validation_pending(self, incident_id: str) -> bool:
        with self.lock:
            item = self.incidents.get(str(incident_id))
            return bool(
                item is not None
                and item.state in ACTIVE
                and str(incident_id) in self.critic_validation_pending
            )

    def active_critic_validation_pending_for_branch(self, branch_key: str) -> Incident | None:
        with self.lock:
            active: list[Incident] = []
            for incident_id, meta in self.critic_validation_pending.items():
                if meta.get("branch_key") != branch_key:
                    continue
                item = self.incidents.get(incident_id)
                if item is not None and item.state in ACTIVE:
                    active.append(item)
            if not active:
                return None
            return max(active, key=lambda item: (item.updated_at, item.created_at))


    def semantic_incident_lineage_id(self, turn: Mapping[str, str], active_incident_id: str | None = None) -> str:
        """Stable DURABLE_RUN cross-RunStep semantic lineage identity.

        Existing ProgressIncident identity dominates.  When a pre-generation
        checkpoint has no incident yet, derive a branch/logical-turn lineage
        without persisting plaintext.
        """
        with self.lock:
            if active_incident_id:
                item=self.incidents.get(str(active_incident_id))
                if item is not None:
                    return item.incident_id
        return _sha({
            "schema":"semantic-incident-lineage/1",
            "branch_key":str(turn["branch_key"]),
            "logical_user_turn_anchor":str(turn["logical_user_turn_anchor"]),
        })

    def mark_critic_lineage_step_expired(self, incident_id: str, *, run_step_id: str) -> bool:
        """Clear only RunStep-local suspension influence; never re-arm CRITIC_RECOVERY credit."""
        now=float(self.clock())
        with self.lock:
            item=self.incidents.get(str(incident_id))
            meta=self.critic_validation_pending.get(str(incident_id))
            if item is None or meta is None:
                return False
            expired=meta.get("expired_run_step_ids")
            if not isinstance(expired,list):
                expired=[]
            sid=str(run_step_id)
            if sid not in expired:
                expired=(expired+[sid])[-16:]
            meta["expired_run_step_ids"]=expired
            meta["last_runstep_expired_at"]=now
            meta["credit_consumed"]=True
            item.updated_at=now
            self._inc("critic_validation_pending_runstep_expired_total")
            self._persist_locked()
            return True

    def reserve_critic_degraded_credit(
        self,
        *,
        turn: Mapping[str, str],
        graph_signals: Mapping[str, Any],
        candidate_hash: str,
        critic_failure_class: str,
    ) -> tuple[bool, Incident | None]:
        """Atomically reserve CRITIC_RECOVERY's single degraded semantic publication credit.

        Reservation is persisted before the caller may authorize publication. Any
        active semantic incident on the branch denies a new credit. Exact replay
        of a previously consumed credit also denies. No transcript plaintext is
        stored.
        """
        branch_key = str(turn["branch_key"])
        progress_run_id = str(turn["progress_run_id"])
        anchor = str(turn["logical_user_turn_anchor"])
        evidence_generation = int(graph_signals.get("evidence_generation") or 0)
        fps = action_fingerprints(graph_signals)
        now = float(self.clock())
        with self.lock:
            active = [
                item for item in self.incidents.values()
                if item.branch_key == branch_key and item.state in ACTIVE
            ]
            if active:
                item = max(active, key=lambda x: (x.updated_at, x.created_at))
                self._inc("critic_degraded_credit_denied_active_incident_total")
                return False, item

            incident_id = _sha({
                "progress_run_id": progress_run_id,
                "branch_key": branch_key,
                "reason": "CRITIC_VALIDATION_PENDING",
                "evidence_generation": evidence_generation,
                "candidate_hash": str(candidate_hash),
            })
            existing = self.incidents.get(incident_id)
            if existing is not None:
                # Exact retry/replay or a previously resolved identical degraded
                # candidate never earns a second credit.
                self._inc("critic_degraded_credit_replay_denied_total")
                return False, existing

            item = Incident(
                incident_id=incident_id,
                progress_run_id=progress_run_id,
                branch_key=branch_key,
                logical_user_turn_anchor=anchor,
                state="DETECTED",
                reason_codes=["CRITIC_VALIDATION_PENDING"],
                action_fingerprints=fps,
                evidence_generation=evidence_generation,
                replan_count=0,
                created_at=now,
                updated_at=now,
                last_candidate_hash=str(candidate_hash),
                last_assessment="CRITIC_VALIDATION_PENDING",
            )
            self.incidents[incident_id] = item
            self.critic_validation_pending[incident_id] = {
                "branch_key": branch_key[:256],
                "progress_run_id": progress_run_id[:256],
                "critic_failure_class": str(critic_failure_class)[:128],
                "credit_evidence_generation": evidence_generation,
                "credit_consumed": True,
                "reserved_at": now,
            }
            self._inc("incidents_created_total")
            self._inc("critic_degraded_credit_reserved_total")
            self._persist_locked()
            return True, item

    def resolve_incident(self, incident_id: str) -> bool:
        now = float(self.clock())
        with self.lock:
            item = self.incidents.get(str(incident_id))
            if item is None or item.state not in ACTIVE:
                return False
            item.state = "RESOLVED"
            item.updated_at = now
            self.critic_validation_pending.pop(item.incident_id, None)
            self._inc("incidents_resolved_total")
            self._inc("critic_validation_pending_resolved_total")
            self._persist_locked()
            return True

    def note_content_quarantine(
        self,
        *,
        turn: Mapping[str, str],
        active_incident_id: str | None,
        graph_signals: Mapping[str, Any],
        candidate_hash: str,
        progress_evidence: Mapping[str, Any] | None = None,
    ) -> Incident:
        """Persist SEMANTIC_QUARANTINE content-only contradiction as validation-pending, no REPLAN."""
        codes = ["EVIDENCE_CONTRADICTION"]
        fps = action_fingerprints(graph_signals)
        evidence_generation = int(graph_signals.get("evidence_generation") or 0)
        pe = dict(progress_evidence or {})
        verified_refs = [str(x) for x in pe.get("verified_evidence_refs", []) if isinstance(x, str)][:24]
        action_refs = [str(x) for x in pe.get("candidate_action_refs", []) if isinstance(x, str)][:16]
        assessment = "CONTENT_CONTRADICTION_QUARANTINED"
        now = float(self.clock())
        with self.lock:
            item = self.incidents.get(str(active_incident_id)) if active_incident_id else None
            if item is None:
                incident_id = self._incident_id(
                    progress_run_id=turn["progress_run_id"], reason_codes=codes,
                    action_fps=fps, evidence_generation=evidence_generation,
                )
                item = self.incidents.get(incident_id)
                if item is None:
                    item = Incident(
                        incident_id=incident_id,
                        progress_run_id=turn["progress_run_id"],
                        branch_key=turn["branch_key"],
                        logical_user_turn_anchor=turn["logical_user_turn_anchor"],
                        state="DETECTED",
                        reason_codes=codes,
                        action_fingerprints=fps,
                        evidence_generation=evidence_generation,
                        replan_count=0,
                        created_at=now,
                        updated_at=now,
                        last_candidate_hash=candidate_hash,
                        last_assessment=assessment,
                        verified_evidence_refs=verified_refs,
                        candidate_action_refs=action_refs,
                    )
                    self.incidents[incident_id] = item
                    self._inc("incidents_created_total")
                    self._inc("content_quarantine_incidents_detected_total")
                elif item.state not in ACTIVE:
                    self._inc("incident_state_regression_blocked_total")
                    return item
            if item.state in ACTIVE:
                item.reason_codes = codes
                item.action_fingerprints = fps
                item.evidence_generation = max(int(item.evidence_generation), evidence_generation)
                item.updated_at = now
                item.last_candidate_hash = candidate_hash
                item.last_assessment = assessment
                if verified_refs:
                    item.verified_evidence_refs = verified_refs
                if action_refs:
                    item.candidate_action_refs = action_refs
                self._inc("content_quarantine_validation_pending_total")
                self._persist_locked()
            return item

    def issue_effect_progress_replan(
        self,
        *,
        turn: Mapping[str, str],
        reason_codes: list[str],
        graph_signals: Mapping[str, Any],
        checkpoint_hash: str,
        effect_refs: list[str],
        outcome: str,
    ) -> Incident:
        """EFFECT_PROGRESS: create/promote one branch semantic incident from post-result effects.

        This is a semantic checkpoint over effects that already occurred, not a
        candidate rejection. It may therefore promote a DETECTED validation-pending
        incident to REPLAN at the same evidence generation. Historical replan_count
        remains audit-only; RunLedger/TransactionCore retain recovery quota authority.
        """
        codes = sorted({str(x) for x in reason_codes if str(x) in PROGRESS_CODES}) or ["NO_PROGRESS"]
        fps = action_fingerprints(graph_signals)
        evidence_generation = int(graph_signals.get("evidence_generation") or 0)
        refs = [str(x)[:256] for x in effect_refs if isinstance(x, str) and str(x)][:6]
        now = float(self.clock())
        branch_key = str(turn["branch_key"])
        with self.lock:
            active = [
                item for item in self.incidents.values()
                if item.branch_key == branch_key and item.state in ACTIVE
            ]
            item = max(active, key=lambda x: (x.updated_at, x.created_at)) if active else None
            if item is None:
                incident_id = self._incident_id(
                    progress_run_id=turn["progress_run_id"], reason_codes=codes,
                    action_fps=fps, evidence_generation=evidence_generation,
                )
                item = Incident(
                    incident_id=incident_id,
                    progress_run_id=str(turn["progress_run_id"]),
                    branch_key=branch_key,
                    logical_user_turn_anchor=str(turn["logical_user_turn_anchor"]),
                    state="REPLAN_ISSUED",
                    reason_codes=codes,
                    action_fingerprints=fps,
                    evidence_generation=evidence_generation,
                    replan_count=1,
                    created_at=now, updated_at=now,
                    last_candidate_hash=str(checkpoint_hash),
                    last_assessment=str(outcome)[:128],
                    verified_evidence_refs=refs,
                    candidate_action_refs=[],
                )
                self.incidents[item.incident_id] = item
                self._inc("incidents_created_total")
            elif item.state in {"DETECTED", "REPLAN_ISSUED"}:
                item.state = "REPLAN_ISSUED"
                item.reason_codes = codes
                item.action_fingerprints = fps
                item.evidence_generation = max(int(item.evidence_generation), evidence_generation)
                item.replan_count = max(1, int(item.replan_count))
                item.updated_at = now
                item.last_candidate_hash = str(checkpoint_hash)
                item.last_assessment = str(outcome)[:128]
                item.verified_evidence_refs = refs
                item.candidate_action_refs = []
            else:
                raise RuntimeError(f"illegal effect progress transition {item.state}->REPLAN_ISSUED")
            self._inc("replan_issued_total")
            self._inc("effect_progress_replan_issued_total")
            self._persist_locked()
            return item

    def record_incident_directive_hash(self, incident_id: str, directive_hash: str) -> None:
        with self.lock:
            item = self.incidents.get(str(incident_id))
            if item is None or item.state not in ACTIVE:
                raise RuntimeError("progress incident is not active")
            item.last_directive_hash = str(directive_hash)[:128]
            item.updated_at = float(self.clock())
            self._persist_locked()

    def issue_replan(
        self,
        *,
        turn: Mapping[str, str],
        reason_codes: list[str],
        graph_signals: Mapping[str, Any],
        candidate_hash: str,
        directive_hash: str,
        progress_evidence: Mapping[str, Any] | None = None,
    ) -> Incident:
        codes = sorted({str(x) for x in reason_codes if str(x) in PROGRESS_CODES}) or ["PROGRESS_REPLAN_REQUIRED"]
        fps = action_fingerprints(graph_signals)
        evidence_generation = int(graph_signals.get("evidence_generation") or 0)
        pe = dict(progress_evidence or {})
        verified_refs = [str(x) for x in pe.get("verified_evidence_refs", []) if isinstance(x, str)][:24]
        action_refs = [str(x) for x in pe.get("candidate_action_refs", []) if isinstance(x, str)][:16]
        assessment = str(pe.get("assessment"))[:128] if pe.get("assessment") else None
        incident_id = self._incident_id(
            progress_run_id=turn["progress_run_id"], reason_codes=codes,
            action_fps=fps, evidence_generation=evidence_generation,
        )
        now = float(self.clock())
        with self.lock:
            item = self.incidents.get(incident_id)
            if item is None:
                item = Incident(
                    incident_id=incident_id,
                    progress_run_id=turn["progress_run_id"],
                    branch_key=turn["branch_key"],
                    logical_user_turn_anchor=turn["logical_user_turn_anchor"],
                    state="REPLAN_ISSUED",
                    reason_codes=codes,
                    action_fingerprints=fps,
                    evidence_generation=evidence_generation,
                    replan_count=1,
                    created_at=now,
                    updated_at=now,
                    last_directive_hash=directive_hash,
                    last_candidate_hash=candidate_hash,
                    last_assessment=assessment,
                    verified_evidence_refs=verified_refs,
                    candidate_action_refs=action_refs,
                )
                self.incidents[incident_id] = item
                self._inc("incidents_created_total")
            else:
                # Progress state is monotonic.  Once FINALIZE has been issued or the
                # incident is terminal, a later same-identity signal cannot regress it
                # back to REPLAN.  Exact transport retry should never reach this path;
                # if it does, preserve the stronger state rather than resurrect work.
                if item.state == "REPLAN_ISSUED":
                    item.replan_count = max(1, item.replan_count)
                    item.updated_at = now
                    item.last_directive_hash = directive_hash
                    item.last_candidate_hash = candidate_hash
                    if assessment: item.last_assessment = assessment
                    if verified_refs: item.verified_evidence_refs = verified_refs
                    if action_refs: item.candidate_action_refs = action_refs
                    self._inc("incident_replay_reused_total")
                else:
                    self._inc("incident_state_regression_blocked_total")
                    return item
            self._inc("replan_issued_total")
            self._persist_locked()
            return item

    def reissue_replan_after_verified_frontier(
        self,
        incident_id: str,
        *,
        reason_codes: list[str],
        graph_signals: Mapping[str, Any],
        candidate_hash: str,
        directive_hash: str,
        progress_evidence: Mapping[str, Any] | None = None,
    ) -> Incident:
        """Reuse the same AgentRun-scoped incident on a newer verified frontier.

        This does not create a second recovery inside one RunStep. The caller may use
        it only after deterministic verified-frontier advancement has created a new
        RunStep. The strictly increasing evidence_generation fence prevents a same-
        frontier retry/replay from re-arming recovery.
        """
        codes = sorted({str(x) for x in reason_codes if str(x) in PROGRESS_CODES}) or ["PROGRESS_REPLAN_REQUIRED"]
        fps = action_fingerprints(graph_signals)
        evidence_generation = int(graph_signals.get("evidence_generation") or 0)
        pe = dict(progress_evidence or {})
        verified_refs = [str(x) for x in pe.get("verified_evidence_refs", []) if isinstance(x, str)][:24]
        action_refs = [str(x) for x in pe.get("candidate_action_refs", []) if isinstance(x, str)][:16]
        assessment = str(pe.get("assessment"))[:128] if pe.get("assessment") else None
        now = float(self.clock())
        with self.lock:
            item = self.incidents[incident_id]
            if item.state == "DETECTED" and incident_id in self.critic_validation_pending:
                # CRITIC_RECOVERY first degraded action creates a DETECTED validation-pending
                # incident without consuming Primary recovery. Once the resulting
                # verified tool frontier is reviewed successfully and Outbound requests
                # REPAIR, transition that same incident into its first REPLAN.
                if evidence_generation <= int(item.evidence_generation):
                    self._inc("incident_same_frontier_replan_blocked_total")
                    raise RuntimeError("verified frontier did not advance for CRITIC_RECOVERY validation recovery")
                item.state = "REPLAN_ISSUED"
                item.replan_count = 1
                self._inc("critic_validation_pending_replan_started_total")
            elif item.state == "REPLAN_ISSUED":
                if evidence_generation <= int(item.evidence_generation):
                    self._inc("incident_same_frontier_replan_blocked_total")
                    raise RuntimeError("verified frontier did not advance for ProgressIncident recovery")
                item.replan_count = max(1, int(item.replan_count)) + 1
            else:
                raise RuntimeError(f"illegal progress transition {item.state}->REPLAN_ISSUED")
            item.reason_codes = codes
            item.action_fingerprints = fps
            item.evidence_generation = evidence_generation
            item.updated_at = now
            item.last_directive_hash = directive_hash
            item.last_candidate_hash = candidate_hash
            if assessment:
                item.last_assessment = assessment
            if verified_refs:
                item.verified_evidence_refs = verified_refs
            if action_refs:
                item.candidate_action_refs = action_refs
            self._inc("replan_issued_total")
            self._inc("incident_new_frontier_replan_total")
            self._persist_locked()
            return item

    def issue_finalize(self, incident_id: str, *, candidate_hash: str | None = None) -> Incident:
        now = float(self.clock())
        with self.lock:
            item = self.incidents[incident_id]
            if item.state == "FINALIZE_ISSUED":
                self._inc("finalize_issue_idempotent_total")
                return item
            if item.state in TERMINAL:
                self._inc("incident_state_regression_blocked_total")
                return item
            if item.state not in {"DETECTED", "REPLAN_ISSUED"}:
                raise RuntimeError(f"illegal progress transition {item.state}->FINALIZE_ISSUED")
            item.state = "FINALIZE_ISSUED"
            item.updated_at = now
            if candidate_hash:
                item.last_candidate_hash = candidate_hash
            self._inc("finalize_issued_total")
            self._persist_locked()
            return item

    def resolve_run(self, progress_run_id: str) -> int:
        now = float(self.clock())
        count = 0
        with self.lock:
            for item in self.incidents.values():
                if item.progress_run_id == progress_run_id and item.state in ACTIVE:
                    item.state = "RESOLVED"; item.updated_at = now; count += 1
                    self.critic_validation_pending.pop(item.incident_id, None)
            if count:
                self._inc("incidents_resolved_total", count)
                self._persist_locked()
        return count

    def finalized(self, incident_id: str) -> None:
        now = float(self.clock())
        with self.lock:
            item = self.incidents.get(incident_id)
            if item is None:
                return
            if item.state == "FINALIZED":
                self._inc("incident_finalize_idempotent_total")
                return
            if item.state in {"RESOLVED", "SUPERSEDED"}:
                self._inc("incident_finalize_after_other_terminal_total")
                return
            if item.state != "FINALIZE_ISSUED":
                raise RuntimeError(f"illegal progress transition {item.state}->FINALIZED")
            item.state = "FINALIZED"
            item.updated_at = now
            self.critic_validation_pending.pop(item.incident_id, None)
            self._inc("incidents_finalized_total")
            self._persist_locked()

    def apply_expiry_reconciliation(
        self,
        *,
        progress_run_id: str,
        reconciliation_intent_id: str,
        expiry_generation: int,
    ) -> dict[str, Any]:
        """Idempotently finalize the exact logical-turn ProgressIncident.

        The RunLedger expiry commit is already authoritative before this method
        runs.  This JSON-domain application cannot resurrect authority and is
        safe under at-least-once janitor replay.
        """
        run_id = str(progress_run_id)
        intent_id = str(reconciliation_intent_id)[:256]
        generation = int(expiry_generation)
        if not run_id or not intent_id or generation < 0:
            raise RuntimeError("invalid expiry reconciliation intent")
        now = float(self.clock())
        with self.lock:
            marker = self.expiry_reconciliation_markers.get(run_id)
            if marker is not None and int(marker.get("expiry_generation", -1)) >= generation:
                self._inc("expiry_reconciliation_duplicate_total")
                return {"changed_incidents": 0, "duplicate": True, "expiry_generation": generation}
            changed = 0
            for item in self.incidents.values():
                if item.progress_run_id != run_id or item.state not in ACTIVE:
                    continue
                item.state = "FINALIZED"
                item.updated_at = now
                item.last_assessment = "AGENT_RUN_CONTINUATION_EXPIRED"
                self.critic_validation_pending.pop(item.incident_id, None)
                changed += 1
            self.gain_windows.pop(run_id, None)
            self.gain_review_due.discard(run_id)
            self.expiry_reconciliation_markers[run_id] = {
                "reconciliation_intent_id": intent_id,
                "expiry_generation": generation,
            }
            self._persist_locked()
            self._inc("expiry_reconciliation_applied_total")
            if changed:
                self._inc("incidents_finalized_by_expiry_total", changed)
            return {"changed_incidents": changed, "duplicate": False, "expiry_generation": generation}

    def apply_baseline_unbound_expiry_reconciliation(
        self,
        *,
        agent_run_id: str,
        reconciliation_intent_id: str,
        expiry_generation: int,
    ) -> dict[str, Any]:
        """Persist a bounded audit marker without guessing a historical ProgressRun."""
        aid=str(agent_run_id)[:256]
        intent_id=str(reconciliation_intent_id)[:256]
        generation=int(expiry_generation)
        if not aid or not intent_id or generation < 0:
            raise RuntimeError("invalid baseline-unbound expiry reconciliation intent")
        marker_key=f"{aid}:{generation}:{intent_id}"[:768]
        with self.lock:
            existing=self.baseline_unbound_expiry_markers.get(marker_key)
            if existing is not None:
                self._inc("baseline_unbound_expiry_reconciliation_duplicate_total")
                return {"duplicate": True, "expiry_generation": generation}
            self.baseline_unbound_expiry_markers[marker_key] = {
                "agent_run_id": aid,
                "reconciliation_intent_id": intent_id,
                "expiry_generation": generation,
            }
            self._persist_locked()
            self._inc("baseline_unbound_expiry_reconciliation_applied_total")
            return {"duplicate": False, "expiry_generation": generation}

    def janitor(self) -> int:
        now = float(self.clock())
        removed = 0
        with self.lock:
            for incident_id in [
                k for k, v in self.incidents.items()
                if v.state in TERMINAL and v.updated_at + self.ttl_seconds <= now
            ]:
                self.incidents.pop(incident_id, None); removed += 1
            active_run_ids = {item.progress_run_id for item in self.incidents.values() if item.state in ACTIVE}
            stale_gain_runs = [run_id for run_id, samples in self.gain_windows.items() if run_id not in active_run_ids and samples and samples[-1].observed_at + self.ttl_seconds <= now]
            for run_id in stale_gain_runs:
                self.gain_windows.pop(run_id, None)
                self.gain_review_due.discard(run_id)
            if removed or stale_gain_runs:
                if removed:
                    self._inc("incidents_evicted_total", removed)
                if stale_gain_runs:
                    self._inc("evidence_gain_windows_evicted_total", len(stale_gain_runs))
                self._persist_locked()
        return removed

    def status(self) -> dict[str, Any]:
        with self.lock:
            states: dict[str, int] = {}
            for item in self.incidents.values():
                states[item.state] = states.get(item.state, 0) + 1
            return {
                "build_id": BUILD_ID,
                "active_incidents": sum(v for k, v in states.items() if k in ACTIVE),
                "critic_validation_pending_count": sum(
                    1 for incident_id in self.critic_validation_pending
                    if incident_id in self.incidents and self.incidents[incident_id].state in ACTIVE
                ),
                "states": states,
                "metrics": dict(sorted(self.metrics.items())),
                "evidence_gain": {
                    "window_size": self.gain_window_size,
                    "low_gain_review_threshold": self.low_gain_review_threshold,
                    "tracked_runs": len(self.gain_windows),
                    "review_due_runs": len(self.gain_review_due),
                    "semantic_authority": False,
                },
                "effect_progress": {
                    "window_size": 6,
                    "max_unvalidated_effect_debt": 3,
                    "tracked_branches": len(self.effect_progress),
                    "review_due_branches": sum(1 for x in self.effect_progress.values() if bool(x.get("review_due"))),
                    "effect_progress_debt_current": sum(max(0, int(x.get("unvalidated_debt") or 0)) for x in self.effect_progress.values()),
                },
                "expiry_reconciliation": {
                    "marker_count": len(self.expiry_reconciliation_markers),
                    "baseline_unbound_marker_count": len(self.baseline_unbound_expiry_markers),
                    "store_bytes": int(self.state_file.stat().st_size) if self.state_file.exists() else 0,
                },
                "policy": {
                    "scope": "logical-user-turn-not-context-epoch",
                    "active_incident_ttl_eviction": False,
                    "evidence_gain_semantic_authority": False,
                    "execution_novelty_task_progress_authority": False,
                    "effect_progress_authority": "post-result-typed-semantic-review",
                    "replan_count_authority": "audit-history-only; runstep-ledger-recovery-count-authoritative",
                    "critic_degraded_credit": "one-durable-credit; branch-lock-until-valid-semantic-closure-or-expiry",
                    "critic_credit_reset_by_transport_or_frontier": False,
                    "plaintext_persisted": False,
                },
            }
