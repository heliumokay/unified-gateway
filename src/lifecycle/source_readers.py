"""Collector-side adapters. Only the Intake adapter opens a source file."""
import http.client
import hashlib
import json
from pathlib import Path
import re
import sqlite3
import tempfile
import time
from urllib.parse import urlencode

from run_event_export import MAX_BODY, MAX_ROWS, SourceError, canonical, digest, bounded_text

INTAKE_FIELDS = """edge_transaction_id hop_ordinal fact_type schema_version
recorded_at_ms request_id request_id_origin opened_at_ms closed_at_ms terminal_reason
response_status request_hash primary_transaction_id agent_run_id run_step_id
attachment_id attachment_epoch candidate_sha256 last_delivered_event_offset
authorized_event_offset reattached""".split()
INT_FIELDS = frozenset("""hop_ordinal recorded_at_ms opened_at_ms closed_at_ms
response_status attachment_epoch last_delivered_event_offset authorized_event_offset reattached""".split())


def file_digest(path, maximum, destination=None):
    h = hashlib.sha256()
    with path.open('rb') as f:
        size = 0
        for chunk in iter(lambda: f.read(65536), b''):
            size += len(chunk)
            if size > maximum:
                raise SourceError("sealed_source_oversize")
            h.update(chunk)
            if destination is not None:
                destination.write(chunk)
    return h.hexdigest()


def check_sealed_snapshot(path, expected, expected_wal=None):
    # Immutable is ONLY for an explicitly pinned, offline Intake snapshot,
    # never for the live ledger or the default live Intake reader. Re-enabling
    # its producer invalidates this source until the read contract is updated.
    if not isinstance(expected, str) or not re.fullmatch(r"[a-f0-9]{64}", expected):
        raise SourceError("sealed_hash")
    journal = Path(str(path)+'-journal')
    if journal.exists() and journal.stat().st_size:
        raise SourceError("sealed_source_has_journal")
    wal = Path(str(path)+'-wal')
    if expected_wal is None:
        if wal.exists() and wal.stat().st_size:
            raise SourceError("sealed_source_changed")
    elif (not isinstance(expected_wal, str) or not re.fullmatch(r"[a-f0-9]{64}", expected_wal)
          or not wal.is_file() or file_digest(wal, 32*1024*1024) != expected_wal):
        raise SourceError("sealed_wal_changed")
    if file_digest(path, 8*1024*1024) != expected:
        raise SourceError("sealed_source_changed")


def intake_row(row, columns):
    raw = dict(row)
    version = raw.get("schema_version")
    if version not in {"intake-fact/1", "intake-fact/2"}:
        raise SourceError("intake_schema")
    expected = set(INTAKE_FIELDS) - ({"request_id_origin"} if version == "intake-fact/1" else set())
    if not expected.issubset(columns):
        raise SourceError("intake_columns")
    fact = {k: raw[k] for k in INTAKE_FIELDS if k in raw}
    if version == "intake-fact/1":
        # Preserve absence; do not synthesize provenance or mutate old facts.
        fact.pop("request_id_origin", None)
    for key, val in fact.items():
        if val is None:
            continue
        if key in INT_FIELDS:
            if type(val) is not int or not -(2**63) < val < 2**63:
                raise SourceError("intake_integer")
        else:
            bounded_text(val)
    if fact["hop_ordinal"] not in (0, 1) or fact["fact_type"] != ("INTAKE_OPENED", "INTAKE_CLOSED")[fact["hop_ordinal"]]:
        raise SourceError("intake_hop")
    if fact.get("terminal_reason") not in {None, "settled", "disconnected", "write_failed", "app_aborted", "deadline"}:
        raise SourceError("intake_terminal")
    rid = fact.get("request_id")
    if rid is not None and not re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", rid):
        raise SourceError("intake_request_id")
    if version == "intake-fact/2" and fact.get("request_id_origin") not in {"client_supplied", "gateway_generated", "unknown"}:
        raise SourceError("intake_origin")
    return {"rowid": int(raw["rowid"]), "fact": fact, "source_sha256": digest(raw)}


def read_intake(config, after, anchor):
    result = _read_intake(config, after, anchor)
    if "producer_status_path" in config:
        from producer_observation import observe
        result["producer_observation"] = observe(config["path"], config["producer_status_path"])
    if len(canonical(result).encode()) > MAX_BODY:
        raise SourceError("intake_page_size")
    return result


def _read_intake(config, after, anchor):
    if config.get("sealed_wal_sha256") is not None:
        path = Path(config["path"]).resolve(strict=True)
        check_sealed_snapshot(path, config.get("sealed_sha256"), config["sealed_wal_sha256"])
        # A closed producer may leave committed records in WAL. SQLite reads
        # the pinned DB+WAL pair in a private disposable workspace, rebuilding
        # its own SHM there. No source connection, checkpoint or sidecar write.
        with tempfile.TemporaryDirectory(prefix="intake-wal-", dir=config.get("_scratch_parent")) as tmp:
            local = Path(tmp)/"intake.db"
            for src, dst, expected, maximum in (
                (path, local, config["sealed_sha256"], 8*1024*1024),
                (Path(str(path)+'-wal'), Path(str(local)+'-wal'), config["sealed_wal_sha256"], 32*1024*1024)):
                with dst.open('xb') as output:
                    if file_digest(src, maximum, output) != expected:
                        raise SourceError("sealed_copy_changed")
            return _read_intake_database(config, after, anchor, read_path=local)
    return _read_intake_database(config, after, anchor)


def _read_intake_database(config, after, anchor, read_path=None):
    path = Path(config["path"]).resolve(strict=True)
    st = path.stat()
    sealed = config.get("sealed_sha256")
    if sealed is not None:
        check_sealed_snapshot(path, sealed, config.get("sealed_wal_sha256"))
    source_id = digest({"epoch": config["epoch"], "device": st.st_dev, "inode": st.st_ino})
    end = time.monotonic() + 0.1
    uri = (read_path or path).as_uri() + "?mode=ro" + ("&immutable=1" if sealed is not None and read_path is None else "")
    c = sqlite3.connect(uri, uri=True, timeout=0.025, isolation_level=None)
    c.row_factory = sqlite3.Row
    try:
        c.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 131072)
        c.execute("PRAGMA query_only=ON")
        c.set_progress_handler(lambda: int(time.monotonic() > end), 500)
        c.execute("BEGIN")
        columns = {r[1] for r in c.execute("PRAGMA table_info(intake_facts)")}
        # Unknown future columns are not silently copied or reinterpreted.
        if not columns or columns - set(INTAKE_FIELDS):
            raise SourceError("intake_columns")
        high = int(c.execute("SELECT COALESCE(MAX(rowid),0) FROM intake_facts").fetchone()[0])
        if after > high:
            raise SourceError("source_rewound")
        if after:
            prev = c.execute("SELECT rowid,* FROM intake_facts WHERE rowid=?", (after,)).fetchone()
            if prev is None or intake_row(prev, columns)["source_sha256"] != anchor:
                raise SourceError("anchor_mismatch")
        rows = [intake_row(r, columns) for r in c.execute(
            "SELECT rowid,* FROM intake_facts WHERE rowid>? ORDER BY rowid LIMIT ?", (after, MAX_ROWS))]
        c.execute("COMMIT")
    finally:
        c.close()
    now = path.stat()
    if sealed is not None:
        check_sealed_snapshot(path, sealed, config.get("sealed_wal_sha256"))
    if (st.st_dev, st.st_ino) != (now.st_dev, now.st_ino) or time.monotonic() > end:
        raise SourceError("source_changed_or_budget")
    result = {"protocol": "intake-export/1", "source_id": source_id, "rows": rows,
              "after_cursor": after, "high_watermark": high,
              "next_cursor": rows[-1]["rowid"] if rows else after,
              "next_anchor": rows[-1]["source_sha256"] if rows else anchor}
    if len(canonical(result).encode()) > MAX_BODY:
        raise SourceError("intake_page_size")
    return result


def read_primary(config, after, anchor):
    # Numeric loopback only, fixed endpoint, no DNS/proxy/redirect handling.
    with open(config["token_file"], "rt") as f:
        token = f.read(130).strip()
    if not re.fullmatch(r"[a-f0-9]{64}", token):
        raise SourceError("token_shape")
    q = {"after_cursor": after, "limit": MAX_ROWS}
    if anchor:
        q["anchor"] = anchor
    port = config.get('port',8081)
    if type(port) is not int or not 1<=port<=65535:
        raise SourceError('primary_port')
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=1)
    try:
        conn.request("GET", "/admin/run-events?" + urlencode(q), headers={"Authorization": "Bearer " + token})
        response = conn.getresponse()
        if response.status != 200:
            raise SourceError("export_unavailable")
        raw = response.read(MAX_BODY + 1)
        if len(raw) > MAX_BODY:
            raise SourceError("export_oversize")
        return json.loads(raw)
    finally:
        conn.close()
