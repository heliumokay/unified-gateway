"""Independent single writer projection; never sends a control request.

Every source page and its cursor commit together. Periodic bounded full sweeps
detect old-row changes/deletions and backfill omissions. Source epoch changes
and conflicts stop this source, never fix the authoritative ledger.
"""
from __future__ import annotations

import argparse
import fcntl
import json
from pathlib import Path
import re
import sqlite3
import subprocess
import sys
import tempfile
import time

# A coherent release installs this module at src/lifecycle beside src/shared.
# Worker subprocesses use the same release path, never an older tools directory.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from run_event_export import MAX_BODY, MAX_ROWS, canonical, digest, bounded_text, META_KEYS
from source_readers import read_primary, read_intake, INTAKE_FIELDS
from gate_reader import read_gate, query_for
from gate_store import GateStore, GateProjectionError
from component_reader import read_component, query_for as component_query
from component_store import ComponentStore

SCHEMA = """
CREATE TABLE IF NOT EXISTS facts (
 fact_seq INTEGER PRIMARY KEY, fact_id TEXT NOT NULL UNIQUE,
 source TEXT NOT NULL, source_id TEXT NOT NULL, source_rowid INTEGER NOT NULL,
 idempotency_key TEXT NOT NULL, source_sha256 TEXT NOT NULL,
 projection_sha256 TEXT NOT NULL, fact_class TEXT NOT NULL, fact_type TEXT NOT NULL,
 source_component TEXT NOT NULL, source_authority TEXT NOT NULL,
 occurred_at_ms INTEGER NOT NULL, recorded_at_ms INTEGER NOT NULL,
 edge_transaction_id TEXT, request_id TEXT, request_id_origin TEXT,
 request_hash TEXT, agent_run_id TEXT, run_step_id TEXT, attachment_id TEXT,
 attachment_epoch INTEGER, ledger_event_offset INTEGER, payload_sha256 TEXT,
 metadata_json TEXT NOT NULL, schema_version TEXT NOT NULL,
 UNIQUE(source,source_id,source_rowid), UNIQUE(source,source_id,idempotency_key)
);
CREATE TABLE IF NOT EXISTS collector_cursors (
 source TEXT PRIMARY KEY, state_json TEXT NOT NULL
);
"""


class ProjectionError(Exception):
    pass


class SourceReadFailure(subprocess.CalledProcessError):
    """Failed source read with an independent, bounded worker observation."""
    def __init__(self, command, observation):
        super().__init__(2, command)
        self.producer_observation = observation


def live_intake_health(config):
    return (isinstance(config, dict) and config.get("kind") == "intake"
            and "sealed_sha256" not in config and "sealed_wal_sha256" not in config
            and isinstance(config.get("path"), str)
            and isinstance(config.get("producer_status_path"), str))


def failed_read_observation(config):
    # Called only inside the original read worker. The parent's existing total
    # deadline includes this I/O; there is no second call or fallback budget.
    if not live_intake_health(config):
        return None
    try:
        from producer_observation import observe, sanitize
        observation = sanitize(observe(config["path"], config["producer_status_path"]))
        value = {"protocol": "collector-read-failure/1", "error": "source_read_failed",
                 "producer_observation": observation}
        return value if len(canonical(value).encode()) <= MAX_BODY else None
    except Exception:
        # No completed diagnostic observation: retain the old observation and
        # its old timestamp, allowing the query to report staleness honestly.
        return None


def observed_read_failure(config, failure):
    if not live_intake_health(config) or failure.returncode != 2:
        return None
    try:
        raw = failure.stdout
        if not isinstance(raw, str) or len(raw.encode()) > MAX_BODY:
            return None
        def pairs(items):
            value = {}
            for key, item in items:
                if key in value:
                    raise ValueError("duplicate_key")
                value[key] = item
            return value
        value = json.loads(raw, object_pairs_hook=pairs)
        if (not isinstance(value, dict)
                or set(value) != {"protocol", "error", "producer_observation"}
                or value["protocol"] != "collector-read-failure/1"
                or value["error"] != "source_read_failed"):
            return None
        from producer_observation import sanitize
        return SourceReadFailure(failure.cmd, sanitize(value["producer_observation"]))
    except Exception:
        return None


def require(condition, code):
    if not condition:
        raise ProjectionError(code)


def fact_from_row(kind, row):
    if kind == "primary":
        require(set(row) == {"rowid", "run_step_id", "event_offset", "event_type", "event_class",
                            "created_at_ms", "payload_sha256", "agent_run_id", "metadata",
                            "metadata_omitted_fields", "source_sha256"}, "row_shape")
        m = row["metadata"]
        require(isinstance(m, dict) and not set(m) - META_KEYS, "metadata_fields")
        for value in m.values():
            require(value is None or type(value) in (bool, int) or (isinstance(value, str) and len(value) <= 256), "metadata_value")
        event = bounded_text(row["event_type"])
        # Classification is an advisory projection. Keep original event_class
        # verbatim; its current CONTROL default is not an event domain taxonomy.
        domain = ("delivery" if event.startswith(("DELIVERY_", "AUTHORIZED_PAYLOAD_"))
                  else "control" if event.startswith("CONTROL_")
                  else "review" if event.startswith(("REVIEW_", "PUBLICATION_", "VALIDATION_"))
                  else "execution")
        fact = dict(fact_class=domain, fact_type=event, source_component="primary_ledger",
                    source_authority="ledger_replica", occurred_at_ms=row["created_at_ms"],
                    agent_run_id=bounded_text(row["agent_run_id"]), run_step_id=bounded_text(row["run_step_id"]),
                    ledger_event_offset=row["event_offset"], payload_sha256=row["payload_sha256"],
                    metadata_json=canonical({"event_class": row["event_class"], "fields": m,
                        "omitted_fields": row["metadata_omitted_fields"], "classification_authority": "projection_only"}),
                    schema_version="lifecycle-projection/1")
        for key in ("edge_transaction_id", "attachment_id", "attachment_epoch"):
            if key in m:
                fact[key] = m[key]
        require(type(row["event_offset"]) is int and row["event_offset"] > 0, "event_offset")
        key = canonical([row["run_step_id"], row["event_offset"]])
    else:
        require(set(row) == {"rowid", "fact", "source_sha256"}, "row_shape")
        m = row["fact"]
        require(isinstance(m, dict) and not set(m) - set(INTAKE_FIELDS), "intake_fields")
        fact = dict(fact_class="intake", fact_type=m["fact_type"], source_component="inbound",
                    source_authority="sideband_observation", occurred_at_ms=m["recorded_at_ms"],
                    payload_sha256=m.get("candidate_sha256"), metadata_json=canonical(m),
                    schema_version=m["schema_version"])
        for field in ("edge_transaction_id", "request_id", "request_id_origin", "request_hash",
                      "agent_run_id", "run_step_id", "attachment_id", "attachment_epoch"):
            fact[field] = m.get(field)
        key = canonical([m["edge_transaction_id"], m["hop_ordinal"]])
    require(type(fact["occurred_at_ms"]) is int, "timestamp")
    require(isinstance(row["source_sha256"], str) and re.fullmatch(r"[a-f0-9]{64}", row["source_sha256"]), "source_hash")
    return key, fact


class Store:
    def __init__(self, path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.c = sqlite3.connect(self.path, timeout=0.1, isolation_level=None)
        self.c.row_factory = sqlite3.Row
        self.c.execute("PRAGMA journal_mode=WAL")
        self.c.execute("PRAGMA synchronous=FULL")
        self.c.executescript(SCHEMA)

    def state(self, name):
        row = self.c.execute("SELECT state_json FROM collector_cursors WHERE source=?", (name,)).fetchone()
        state = json.loads(row[0]) if row else {"source_id": None, "cursor": 0, "anchor": None,
            "mode": "tail", "scan_cursor": 0, "scan_anchor": None, "scan_target": None,
            "scan_seen": 0, "last_reconciled_ms": 0, "last_success_ms": 0,
            "pages": 0, "facts_written": 0, "duplicates_skipped": 0, "failures": 0,
            "status": "new"}
        state.setdefault("next_lane", "tail")
        state.setdefault("retry_lane", None)
        return state

    def save(self, name, value):
        self.c.execute("INSERT INTO collector_cursors VALUES(?,?) ON CONFLICT(source) DO UPDATE SET state_json=excluded.state_json",
                       (name, canonical(value)))

    @staticmethod
    def lane(state):
        require(state.get("mode") in ("tail", "scan"), "schedule_mode")
        require(state.get("next_lane", "tail") in ("tail", "scan"), "schedule_next_lane")
        require(state.get("retry_lane") in (None, "tail", "scan"), "schedule_retry_lane")
        retry = state.get("retry_lane")
        if retry is not None:
            require(retry != "scan" or state["mode"] == "scan", "schedule_retry_inactive")
            return retry
        # A legacy reader failure belongs to its old mode. Do not let a new
        # tail page clear an unverified legacy scan failure on upgrade.
        if state.get("status") == "unavailable":
            return state["mode"]
        return state.get("next_lane", "tail") if state["mode"] == "scan" else "tail"

    @staticmethod
    def position(state, lane=None):
        selected = Store.lane(state)
        require(lane is None or lane == selected, "schedule_lane_mismatch")
        return ((state["scan_cursor"], state["scan_anchor"]) if selected == "scan"
                else (state["cursor"], state["anchor"]))

    def apply(self, name, kind, page, *, now_ms=None, source_mode="live", lane=None):
        now = int(time.time() * 1000) if now_ms is None else now_ms
        state = self.state(name)
        require(source_mode in {"live", "sealed_snapshot"}, "source_mode")
        selected = self.lane(state)
        require(lane is None or lane == selected, "schedule_lane_mismatch")
        lane = selected
        after, anchor = self.position(state, lane)
        require(isinstance(page, dict) and set(page) - ({"producer_observation"} if kind == "intake" else set()) == {"protocol", "source_id", "rows", "after_cursor", "high_watermark", "next_cursor", "next_anchor"}, "page_shape")
        require(page["protocol"] == ("run-event-export/1" if kind == "primary" else "intake-export/1"), "protocol")
        source_id = page["source_id"]
        require(isinstance(source_id, str) and re.fullmatch(r"[a-f0-9]{64}", source_id), "source_identity")
        require(state["source_id"] in (None, source_id), "source_changed_requires_review")
        require(page["after_cursor"] == after, "cursor_position")
        high = page["high_watermark"]
        require(type(high) is int and max(after, state["cursor"]) <= high < 2**63, "source_rewound")
        rows = page["rows"]
        require(isinstance(rows, list) and len(rows) <= MAX_ROWS, "page_limit")
        prev = after
        for row in rows:
            require(type(row["rowid"]) is int and prev < row["rowid"] <= high, "row_order")
            prev = row["rowid"]
        require(page["next_cursor"] == prev and page["next_anchor"] == (rows[-1]["source_sha256"] if rows else anchor), "next_cursor")
        require(bool(rows) or after == high, "empty_page_before_high")
        require(len(canonical(page).encode()) <= MAX_BODY, "page_bytes")
        state["source_id"] = source_id
        state["source_mode"] = source_mode
        if "producer_observation" in page:
            from producer_observation import sanitize
            state["producer_observation"] = sanitize(page["producer_observation"])
        target = state["scan_target"]
        if state["mode"] == "scan":
            if target is None:
                target = high
                state["scan_target"] = target
            require(high >= target, "scan_source_rewound")
            if lane == "scan":
                rows = [r for r in rows if r["rowid"] <= target]
        try:
            self.c.execute("BEGIN IMMEDIATE")
            for row in rows:
                key, fact = fact_from_row(kind, row)
                projected = digest(fact)
                old = self.c.execute("SELECT source_rowid,source_sha256,projection_sha256 FROM facts WHERE source=? AND source_id=? AND idempotency_key=?",
                                     (name, source_id, key)).fetchone()
                if old:
                    require(tuple(old) == (row["rowid"], row["source_sha256"], projected), "source_fact_conflict")
                    state["duplicates_skipped"] += 1
                else:
                    values = dict(fact, fact_id=digest([name, source_id, key]), source=name,
                        source_id=source_id, source_rowid=row["rowid"], idempotency_key=key,
                        source_sha256=row["source_sha256"], projection_sha256=projected, recorded_at_ms=now)
                    self.c.execute("INSERT INTO facts(" + ",".join(values) + ") VALUES(" + ",".join("?" for _ in values) + ")", tuple(values.values()))
                    state["facts_written"] += 1
            if lane == "scan":
                state["scan_seen"] += len(rows)
                if rows:
                    state["scan_cursor"], state["scan_anchor"] = rows[-1]["rowid"], rows[-1]["source_sha256"]
                if page["next_cursor"] >= target:
                    stored = self.c.execute("SELECT COUNT(*) FROM facts WHERE source=? AND source_id=? AND source_rowid<=?", (name, source_id, target)).fetchone()[0]
                    require(stored == state["scan_seen"], "source_rows_missing")
                    state.update(mode="tail", last_reconciled_ms=now, scan_target=None,
                                 scan_cursor=0, scan_anchor=None, scan_seen=0)
                state["next_lane"] = "tail"
            else:
                state["cursor"], state["anchor"] = page["next_cursor"], page["next_anchor"]
                # A continuously growing tail cannot postpone reconciliation
                # forever. Freeze the observed target even while tail lags.
                if state["mode"] != "scan" and now - state["last_reconciled_ms"] >= 300000:
                    state.update(mode="scan", scan_cursor=0, scan_anchor=None, scan_target=high, scan_seen=0)
                state["next_lane"] = "scan" if state["mode"] == "scan" else "tail"
            state["retry_lane"] = None
            state.update(last_success_ms=now, status="ok", last_error=None, high_watermark=high)
            state["pages"] += 1
            self.save(name, state)
            self.c.execute("COMMIT")
        except BaseException:
            if self.c.in_transaction:
                self.c.execute("ROLLBACK")
            raise
        return state

    def error(self, name, exc, *, lane=None):
        state = self.state(name)
        selected = self.lane(state)
        require(lane is None or lane == selected, "schedule_lane_mismatch")
        state["retry_lane"] = selected
        if name == "primary_gate":
            state.update(source_mode="ephemeral", mode="tail", next_lane="tail", retry_lane=None)
            state.setdefault("high_watermark", 0)
        state["failures"] += 1
        state["status"] = "unavailable"
        # Never put an exception message containing request data/paths/tokens
        # into logs. Only locally defined ProjectionError codes are retained.
        state["last_error"] = str(exc) if isinstance(exc, (ProjectionError, GateProjectionError)) else "source_read_failed"
        if type(exc) is SourceReadFailure:
            state["producer_observation"] = exc.producer_observation
        self.save(name, state)

    def safe_status(self):
        return {"behavior_authority": False, "control_read_path": False, "persistence": True,
                "fact_count": self.c.execute("SELECT COUNT(*) FROM facts").fetchone()[0],
                "sources": {r[0]: json.loads(r[1]) for r in self.c.execute("SELECT * FROM collector_cursors")}}


def fetch(config, after, anchor):
    # The child imposes a total deadline even on stalled body reads/filesystem
    # calls. Its fixed adapters separately bound response and SQLite sizes.
    # Parent owns cleanup even when the read worker is killed on deadline.
    with tempfile.TemporaryDirectory(prefix="lifecycle-read-") as scratch:
        try:
            result = subprocess.run([sys.executable, "-B", __file__, "--worker"],
                input=canonical({"config": dict(config, _scratch_parent=scratch), "after": after, "anchor": anchor}),
                text=True, capture_output=True, timeout=3, check=True)
        except subprocess.CalledProcessError as failure:
            observed = observed_read_failure(config, failure)
            if observed is not None:
                raise observed from None
            raise
    require(len(result.stdout.encode()) <= MAX_BODY, "worker_output")
    return json.loads(result.stdout)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--worker", action="store_true")
    parser.add_argument("--config")
    parser.add_argument("--once", action="store_true")
    args = parser.parse_args()
    if args.worker:
        config = None
        try:
            value = json.loads(sys.stdin.read(16385))
            config = value["config"]
            result = {"primary": read_primary, "intake": read_intake, "gate_observation": read_gate, "component_observation": read_component}[config["kind"]](config, value["after"], value["anchor"])
            print(canonical(result))
            return
        except Exception:
            observation = failed_read_observation(config)
            if observation is not None:
                print(canonical(observation))
            raise SystemExit(2)  # fixed code, no source content or credential
    config = json.loads(Path(args.config).read_text())
    require(set(config) == {"db_path", "sources"}, "config_fields")
    require(isinstance(config["sources"], list) and 1 <= len(config["sources"]) <= 8, "sources_limit")
    require(len({s["name"] for s in config["sources"]}) == len(config["sources"]), "duplicate_sources")
    for source in config["sources"]:
        bounded_text(source["name"])
        require(source["kind"] in {"primary", "intake", "gate_observation", "component_observation"}, "source_kind")
        require((source["name"] == "primary_gate") == (source["kind"] == "gate_observation"), "gate_source_name")
    path = Path(config["db_path"])
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(str(path) + ".lock", "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        store = Store(path)
        gate = GateStore(store) if any(s["kind"] == "gate_observation" for s in config["sources"]) else None
        components = ComponentStore(store) if any(s["kind"] == "component_observation" for s in config["sources"]) else None
        while True:
            for source in config["sources"]:
                try:
                    state = store.state(source["name"])
                    lane = store.lane(state)
                    after, anchor = store.position(state, lane)
                    if source["kind"] == "component_observation":
                        page = fetch(dict(source, _component_query=component_query(state)), after, anchor)
                        components.apply(source["name"], source["component"], page)
                    elif source["kind"] == "gate_observation":
                        page = fetch(dict(source, _gate_query=query_for(state)), after, anchor)
                        gate.apply(page)
                    else:
                        page = fetch(source, after, anchor)
                        store.apply(source["name"], source["kind"], page,
                                    source_mode="sealed_snapshot" if "sealed_sha256" in source else "live", lane=lane)
                except Exception as exc:
                    store.error(source["name"], exc)
            status = store.safe_status()
            print(canonical(status), flush=True)
            if args.once:
                return
            backlog = any(s["status"] == "ok" and
                          (s["mode"] == "scan" or s["cursor"] < s.get("high_watermark", 0))
                          for s in status["sources"].values())
            time.sleep(0.25 if backlog else 2)


if __name__ == "__main__":
    main()
