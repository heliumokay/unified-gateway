"""Optional bounded read-only ledger export. No collector or control imports.

This module never opens a writer connection, checkpoints, or alters the source.
Call only for the reserved admin URL, behind the local bearer boundary.
"""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import os
from pathlib import Path
import re
import sqlite3
import threading
import time
from urllib.parse import parse_qs, urlsplit

PROTOCOL = "run-event-export/1"
MAX_ROWS = 64
MAX_BODY = 512 * 1024
MAX_CELL = 32768
READ_SECONDS = 0.1
TOKEN = re.compile(r"[A-Za-z0-9._:/-]{1,256}")
HASH = re.compile(r"[a-f0-9]{64}")
_READ_SLOT = threading.BoundedSemaphore(1)
META_KEYS = frozenset("""
attachment_id attachment_epoch edge_transaction_id fenced_by_epoch
execution_owner_epoch previous_execution_owner_epoch candidate_hash spool_sha256
spool_bytes publication_id execution_id node_id branch_id parent_node_id
identity_authority candidate_tool_call_count candidate_is_stream
publication_authorized_event_offset last_delivered_event_offset receipt_hash
rollover_id from_run_step_id to_run_step_id child_deadline_ms
agent_run_retention_deadline_ms continuation_idle_deadline_ms
authority protocol phase kind deadline_policy mode terminal_state permanent_execution_proof
primary_call_count secondary_semantic_repair replayable after_primary_inbound_close
delivery_state control_id typed_error_code retry_scope migrated
suspension_id suspension_kind suspension_generation resume_phase
semantic_incident_lineage_id projection_hash validation_spool_id
failure_class validation_spool_sha256 resume_owner_epoch resume_attempt_ordinal
stale_owner_reclaimed control_replay_retained semantic_credit_rearmed
primary_call_consumed deferred_until_primary baseline_unpinned
upstream_binding_generation upstream_binding_sha256
""".split())


class SourceError(Exception):
    """Source read/continuity failure; callers expose only a fixed error code."""


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def digest(value):
    return hashlib.sha256(canonical(value).encode()).hexdigest()


def bounded_text(value, *, nullable=False):
    if value is None and nullable:
        return None
    if not isinstance(value, str) or TOKEN.fullmatch(value) is None:
        raise SourceError("invalid_identifier")
    return value


def project_metadata(raw):
    if not isinstance(raw, str) or len(raw.encode()) > MAX_CELL:
        raise SourceError("metadata_oversize")
    obj = json.loads(raw)
    if not isinstance(obj, dict):
        raise SourceError("metadata_shape")
    selected = {}
    for key, value in obj.items():
        if key not in META_KEYS:
            continue
        # Typed permanent-control proof is metadata, not a free-text reason.
        # Unknown proof schemas remain omitted, with the omission count intact.
        if key == "permanent_execution_proof" and value is not None:
            if not isinstance(value, str) or value not in (
                "deterministic_execution_correctness_violation",
                "primary_permanent_protocol_rejection", "upstream_generation_decommissioned",
            ):
                continue
        if value is None or type(value) is bool:
            selected[key] = value
        elif type(value) is int and -(2**63) < value < 2**63:
            selected[key] = value
        elif isinstance(value, str) and TOKEN.fullmatch(value):
            selected[key] = value
    return selected, len(obj) - len(selected)


def project_row(row):
    raw = dict(row)
    # The full source digest detects even a change to an excluded field. Raw
    # paths and free text never leave the export endpoint.
    source_sha = digest(raw)
    meta, omitted = project_metadata(raw["metadata_json"])
    payload_sha = raw["payload_sha256"]
    if payload_sha is not None and (not isinstance(payload_sha, str) or not HASH.fullmatch(payload_sha)):
        raise SourceError("invalid_hash")
    return {
        "rowid": int(raw["rowid"]),
        "run_step_id": bounded_text(raw["run_step_id"]),
        "event_offset": int(raw["event_offset"]),
        "event_type": bounded_text(raw["event_type"]),
        "event_class": bounded_text(raw["event_class"]),
        "created_at_ms": int(raw["created_at_ms"]),
        "payload_sha256": payload_sha,
        "agent_run_id": bounded_text(raw["agent_run_id"]),
        "metadata": meta,
        "metadata_omitted_fields": omitted,
        "source_sha256": source_sha,
    }


SQL = """SELECT e.rowid,e.run_step_id,e.event_offset,e.event_type,e.event_class,
e.created_at_ms,e.payload_ref,e.payload_sha256,e.metadata_json,s.agent_run_id
FROM run_events e JOIN run_steps s ON s.run_step_id=e.run_step_id """


def read_page(db_path, epoch, after_cursor=0, limit=MAX_ROWS, anchor=None):
    if type(after_cursor) is not int or not 0 <= after_cursor < 2**63:
        raise SourceError("cursor_range")
    if type(limit) is not int or not 1 <= limit <= MAX_ROWS:
        raise SourceError("limit_range")
    bounded_text(epoch)
    path = Path(db_path).resolve(strict=True)
    st = path.stat()
    source_id = digest({"epoch": epoch, "device": st.st_dev, "inode": st.st_ino})
    deadline = time.monotonic() + READ_SECONDS
    conn = sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=0.025, isolation_level=None)
    conn.row_factory = sqlite3.Row
    try:
        conn.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, MAX_CELL * 4)
        conn.execute("PRAGMA query_only=ON")
        conn.set_progress_handler(lambda: int(time.monotonic() >= deadline), 500)
        conn.execute("BEGIN")
        if conn.execute("PRAGMA application_id").fetchone()[0] != 0x43524731:
            raise SourceError("application_id")
        if conn.execute("PRAGMA user_version").fetchone()[0] != 3:
            raise SourceError("schema_version")
        high = int(conn.execute("SELECT COALESCE(MAX(rowid),0) FROM run_events").fetchone()[0])
        if after_cursor > high:
            raise SourceError("source_rewound")
        if after_cursor:
            previous = conn.execute(SQL + "WHERE e.rowid=?", (after_cursor,)).fetchone()
            if previous is None or not anchor or project_row(previous)["source_sha256"] != anchor:
                raise SourceError("anchor_mismatch")
        rows = [project_row(r) for r in conn.execute(
            SQL + "WHERE e.rowid>? ORDER BY e.rowid LIMIT ?", (after_cursor, limit))]
        conn.execute("COMMIT")
    finally:
        conn.close()
    current = path.stat()
    if (current.st_dev, current.st_ino) != (st.st_dev, st.st_ino):
        raise SourceError("source_replaced")
    result = {"protocol": PROTOCOL, "source_id": source_id, "rows": rows,
              "after_cursor": after_cursor, "high_watermark": high,
              "next_cursor": rows[-1]["rowid"] if rows else after_cursor,
              "next_anchor": rows[-1]["source_sha256"] if rows else anchor}
    if len(canonical(result).encode()) > MAX_BODY or time.monotonic() > deadline:
        raise SourceError("read_budget")
    return result


def response(method, target, peer, headers, db_path, environ=None):
    env = os.environ if environ is None else environ
    # Disabled/method/auth/forwarded requests all look like a missing endpoint.
    denied = (404, {"error": "not_found"})
    try:
        if method != "GET" or not ipaddress.ip_address(peer).is_loopback:
            return denied
        if any(k.lower() in {"forwarded", "x-real-ip"} or k.lower().startswith("x-forwarded-") for k in headers):
            return denied
        token_path = env.get("GATEWAY_LEDGER_EXPORT_TOKEN_FILE")
        epoch = env.get("GATEWAY_LEDGER_EXPORT_EPOCH")
        if not token_path or not epoch:
            return denied
        with open(token_path, "rb") as f:
            token = f.read(130).strip().decode("ascii")
        if re.fullmatch(r"[a-f0-9]{64}", token) is None:
            return denied
        auth = headers.get("Authorization", "")
        if not isinstance(auth, str) or not hmac.compare_digest(auth, "Bearer " + token):
            return denied
    except Exception:
        return denied
    if urlsplit(target).path == "/admin/run-snapshot":
        try:
            query = parse_qs(urlsplit(target).query, strict_parsing=True, keep_blank_values=True, max_num_fields=1)
            if set(query) != {"run_step_id"} or len(query["run_step_id"]) != 1 or not TOKEN.fullmatch(query["run_step_id"][0]):
                return 400, {"error": "invalid_query"}
        except (ValueError, TypeError):
            return 400, {"error": "invalid_query"}
        if not _READ_SLOT.acquire(blocking=False):
            return 503, {"error": "source_unavailable"}
        try:
            from run_state_snapshot import read_snapshot
            return 200, read_snapshot(db_path, epoch, query["run_step_id"][0])
        except Exception:
            return 503, {"error": "source_unavailable"}
        finally:
            _READ_SLOT.release()
    try:
        query = parse_qs(urlsplit(target).query, strict_parsing=True, keep_blank_values=True, max_num_fields=3)
        if set(query) - {"after_cursor", "limit", "anchor"} or any(len(v) != 1 for v in query.values()):
            return 400, {"error": "invalid_query"}
        after = query.get("after_cursor", ["0"])[0]
        limit = query.get("limit", [str(MAX_ROWS)])[0]
        if not re.fullmatch(r"[0-9]{1,19}", after) or not re.fullmatch(r"[0-9]{1,2}", limit):
            return 400, {"error": "invalid_query"}
        if not 0 <= int(after) < 2**63 or not 1 <= int(limit) <= MAX_ROWS:
            return 400, {"error": "invalid_query"}
        anchor = query.get("anchor", [None])[0]
        if anchor is not None and not HASH.fullmatch(anchor):
            return 400, {"error": "invalid_query"}
    except (ValueError, TypeError):
        return 400, {"error": "invalid_query"}
    if not _READ_SLOT.acquire(blocking=False):
        return 503, {"error": "source_unavailable"}
    try:
        try:
            return 200, read_page(db_path, epoch, int(after), int(limit), anchor)
        except Exception:
            return 503, {"error": "source_unavailable"}
    finally:
        _READ_SLOT.release()
