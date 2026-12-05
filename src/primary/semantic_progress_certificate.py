from __future__ import annotations

import argparse
import hashlib
import json
import os
import sqlite3
import time
from contextlib import closing
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

POLICY_ID = "p3-v1.0.5-semantic-progress-field-integrity"
MAPPING_SCHEMA = "p3-semantic-progress-mapping/2"
CORRECTIVE_MODES = frozenset({"PROTOCOL_REPAIR", "REPLAN", "SEMANTIC_REPAIR", "P2_REPAIR", "P3_REPAIR"})
INITIAL_MODES = frozenset({"ACT", "INITIAL_ACT"})
KNOWN_MODES = INITIAL_MODES | CORRECTIVE_MODES | frozenset({"FINALIZE"})
DECISION_ALLOW_INITIAL = "ALLOW_INITIAL_ACT"
DECISION_ALLOW_CORRECTIVE = "ALLOW_ONE_MATERIAL_CORRECTIVE"
DECISION_OBSERVE_NO_PROGRESS = "OBSERVE_NO_PROGRESS_REPEAT"
DECISION_NO_PROGRESS = "NO_PROGRESS_REPEAT"
DECISION_BUDGET_EXHAUSTED = "SEMANTIC_CORRECTIVE_BUDGET_EXHAUSTED"
DECISION_INVALID = "INVALID_PROGRESS_EVENT"


def canonical_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)


def sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


EMPTY_SHA256 = sha256_text("")
NO_REPAIR_CONSTRAINT_HASH = sha256_text("p3:no-repair-constraint")
NO_RUN_STEP_ID_HASH = sha256_text("p3:no-run-step-id")


class ProgressEventError(ValueError):
    def __init__(self, code: str, field: str) -> None:
        super().__init__(f"{code}:{field}")
        self.code = code
        self.field = field


def _strict_digest(value: Any, field: str) -> str:
    if not isinstance(value, str) or len(value) != 64:
        raise ProgressEventError("progress_hash_missing_or_invalid", field)
    try:
        int(value, 16)
    except ValueError as exc:
        raise ProgressEventError("progress_hash_missing_or_invalid", field) from exc
    result = value.lower()
    if result == EMPTY_SHA256:
        raise ProgressEventError("progress_empty_hash_forbidden", field)
    return result


def _identity_hash(value: Any, *, sentinel: str) -> str:
    if value in (None, ""):
        return sentinel
    if isinstance(value, str) and len(value) == 64:
        try:
            int(value, 16)
            return value.lower()
        except ValueError:
            pass
    return sha256_text(canonical_json(value) if not isinstance(value, str) else value)


def canonicalize_tool_arguments(arguments: Any) -> Any:
    if isinstance(arguments, str):
        try:
            return json.loads(arguments)
        except json.JSONDecodeError:
            return {"_raw_sha256": sha256_text(arguments), "_valid_json": False}
    return arguments


def tool_action_signature(tool_calls: Sequence[Mapping[str, Any]], frontier_hash: str) -> str:
    frontier_hash = _strict_digest(frontier_hash, "frontier_hash")
    normalized: list[dict[str, Any]] = []
    for call in tool_calls:
        fn = call.get("function") if isinstance(call.get("function"), Mapping) else {}
        custom = call.get("custom") if isinstance(call.get("custom"), Mapping) else {}
        name = str(fn.get("name") or custom.get("name") or call.get("name") or "")
        raw_args = fn.get("arguments") if fn else custom.get("input") if custom else call.get("arguments")
        args = canonicalize_tool_arguments(raw_args)
        normalized.append({"name": name, "arguments_sha256": sha256_text(canonical_json(args))})
    if not normalized:
        raise ProgressEventError("progress_tool_action_missing", "tool_calls")
    return sha256_text(canonical_json({"kind": "tool", "frontier_hash": frontier_hash, "calls": normalized}))


def text_action_signature(action_class: str, defect_codes: Sequence[str], evidence_hash: str) -> str:
    evidence_hash = _strict_digest(evidence_hash, "evidence_hash")
    return sha256_text(
        canonical_json(
            {
                "kind": "text",
                "action_class": str(action_class or "UNKNOWN_TEXT_ACTION").upper(),
                "defect_codes": sorted({str(x).upper() for x in defect_codes if x}),
                "evidence_hash": evidence_hash,
            }
        )
    )


def defect_signature(defect_codes: Sequence[str]) -> str:
    return sha256_text(canonical_json(sorted({str(x).upper() for x in defect_codes if x})))


@dataclass(frozen=True)
class SemanticProgressCertificate:
    policy: str
    mapping_schema: str
    turn_key: str
    run_step_id_hash: str
    mode: str
    frontier_hash: str
    evidence_hash: str
    candidate_hash: str
    action_signature: str
    defect_signature: str
    repair_constraint_hash: str
    source: str
    source_record_sha256: str
    created_ms: int

    @classmethod
    def from_event(cls, event: Mapping[str, Any]) -> "SemanticProgressCertificate":
        mode = str(event.get("mode") or event.get("run_mode") or event.get("attempt_mode") or "").upper()
        if mode not in KNOWN_MODES:
            raise ProgressEventError("progress_attempt_mode_invalid", "mode")

        frontier_hash = _strict_digest(event.get("frontier_hash") or event.get("current_frontier_hash"), "frontier_hash")
        evidence_hash = _strict_digest(event.get("evidence_hash") or event.get("review_context_hash"), "evidence_hash")
        candidate_hash = _strict_digest(event.get("candidate_hash"), "candidate_hash")

        defects_raw = event.get("defect_codes") or event.get("defects") or []
        if isinstance(defects_raw, str):
            defects = [defects_raw]
        elif isinstance(defects_raw, Sequence):
            defects = [str(x.get("code") if isinstance(x, Mapping) else x) for x in defects_raw]
        else:
            defects = []

        calls = event.get("tool_calls")
        if isinstance(calls, Sequence) and not isinstance(calls, (str, bytes)) and calls:
            action_sig = tool_action_signature([x for x in calls if isinstance(x, Mapping)], frontier_hash)
        else:
            raw_action = event.get("normalized_action_signature") or event.get("action_signature")
            if raw_action:
                action_sig = _strict_digest(raw_action, "normalized_action_signature")
            else:
                action_sig = text_action_signature(
                    str(event.get("candidate_action_class") or event.get("action_class") or "UNKNOWN_TEXT_ACTION"),
                    defects,
                    evidence_hash,
                )

        direct_turn_hash = event.get("turn_key_sha256")
        if direct_turn_hash:
            turn_key = _strict_digest(direct_turn_hash, "turn_key_sha256")
        else:
            raw_turn_key = str(event.get("turn_key") or event.get("gateway_turn_id") or event.get("run_step_id") or "")
            if raw_turn_key:
                turn_key = sha256_text(raw_turn_key)
            else:
                request_hash = _strict_digest(event.get("request_hash"), "request_hash")
                turn_key = sha256_text(canonical_json({"request_hash": request_hash, "frontier_hash": frontier_hash}))

        source_record = event.get("source_record_sha256")
        if source_record:
            source_record_sha256 = _strict_digest(source_record, "source_record_sha256")
        else:
            source_record_sha256 = sha256_text(canonical_json(dict(event)))

        repair_constraint_hash = _identity_hash(
            event.get("repair_constraint_hash"), sentinel=NO_REPAIR_CONSTRAINT_HASH
        )
        if repair_constraint_hash == EMPTY_SHA256:
            raise ProgressEventError("progress_empty_hash_forbidden", "repair_constraint_hash")

        return cls(
            policy=POLICY_ID,
            mapping_schema=MAPPING_SCHEMA,
            turn_key=turn_key,
            run_step_id_hash=_identity_hash(event.get("run_step_id"), sentinel=NO_RUN_STEP_ID_HASH),
            mode=mode,
            frontier_hash=frontier_hash,
            evidence_hash=evidence_hash,
            candidate_hash=candidate_hash,
            action_signature=action_sig,
            defect_signature=defect_signature(defects),
            repair_constraint_hash=repair_constraint_hash,
            source=str(event.get("source") or "unknown"),
            source_record_sha256=source_record_sha256,
            created_ms=int(event.get("created_ms") or time.time() * 1000),
        )


@dataclass(frozen=True)
class ProgressDecision:
    policy: str
    turn_key: str
    allowed: bool
    authoritative: bool
    code: str
    corrective_attempts_before: int
    corrective_attempts_after: int
    material_delta: bool
    delta_flags: Mapping[str, bool]
    certificate_sha256: str
    duplicate_source_record: bool = False

    def safe_dict(self) -> dict[str, Any]:
        return asdict(self)


class SemanticProgressLedger:
    """Hash-only WAL ledger, independent from the production RunLedger.

    The observer rejects absent/empty semantic hashes instead of converting them
    into SHA256("").  Ordinary traffic remains observe-only.
    """

    def __init__(self, path: str | os.PathLike[str], *, max_corrective_attempts: int = 1) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.max_corrective_attempts = max(0, int(max_corrective_attempts))
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.path, timeout=30.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=FULL")
        conn.execute("PRAGMA busy_timeout=30000")
        return conn

    def _init_db(self) -> None:
        with closing(self._connect()) as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS semantic_turn_budget (
                    turn_key TEXT PRIMARY KEY,
                    corrective_attempts_total INTEGER NOT NULL DEFAULT 0,
                    stopped INTEGER NOT NULL DEFAULT 0,
                    stop_code TEXT,
                    first_seen_ms INTEGER NOT NULL,
                    last_seen_ms INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS semantic_certificates (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    source_record_sha256 TEXT UNIQUE NOT NULL,
                    mapping_schema TEXT NOT NULL,
                    turn_key TEXT NOT NULL,
                    mode TEXT NOT NULL,
                    frontier_hash TEXT NOT NULL,
                    evidence_hash TEXT NOT NULL,
                    candidate_hash TEXT NOT NULL,
                    action_signature TEXT NOT NULL,
                    defect_signature TEXT NOT NULL,
                    repair_constraint_hash TEXT NOT NULL,
                    source TEXT NOT NULL,
                    decision_code TEXT NOT NULL,
                    allowed INTEGER NOT NULL,
                    authoritative INTEGER NOT NULL,
                    material_delta INTEGER NOT NULL,
                    delta_flags_json TEXT NOT NULL,
                    certificate_sha256 TEXT NOT NULL,
                    created_ms INTEGER NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_semantic_cert_turn_id
                    ON semantic_certificates(turn_key, id);
                """
            )
            conn.commit()

    @staticmethod
    def _certificate_sha(cert: SemanticProgressCertificate) -> str:
        return sha256_text(canonical_json(asdict(cert)))

    @staticmethod
    def _delta_flags(previous: sqlite3.Row | None, cert: SemanticProgressCertificate) -> dict[str, bool]:
        if previous is None:
            return {
                "frontier_changed": True,
                "evidence_changed": True,
                "action_changed": True,
                "defect_changed": True,
                "repair_constraint_changed": cert.repair_constraint_hash != NO_REPAIR_CONSTRAINT_HASH,
            }
        return {
            "frontier_changed": previous["frontier_hash"] != cert.frontier_hash,
            "evidence_changed": previous["evidence_hash"] != cert.evidence_hash,
            "action_changed": previous["action_signature"] != cert.action_signature,
            "defect_changed": previous["defect_signature"] != cert.defect_signature,
            "repair_constraint_changed": previous["repair_constraint_hash"] != cert.repair_constraint_hash,
        }

    def evaluate(self, cert: SemanticProgressCertificate, *, authoritative: bool = False) -> ProgressDecision:
        cert_sha = self._certificate_sha(cert)
        with closing(self._connect()) as conn:
            conn.execute("BEGIN IMMEDIATE")
            duplicate = conn.execute(
                "SELECT * FROM semantic_certificates WHERE source_record_sha256=?",
                (cert.source_record_sha256,),
            ).fetchone()
            if duplicate is not None:
                flags = json.loads(str(duplicate["delta_flags_json"]))
                return ProgressDecision(
                    policy=POLICY_ID,
                    turn_key=str(duplicate["turn_key"]),
                    allowed=bool(duplicate["allowed"]),
                    authoritative=bool(duplicate["authoritative"]),
                    code=str(duplicate["decision_code"]),
                    corrective_attempts_before=0,
                    corrective_attempts_after=0,
                    material_delta=bool(duplicate["material_delta"]),
                    delta_flags=flags if isinstance(flags, dict) else {},
                    certificate_sha256=str(duplicate["certificate_sha256"]),
                    duplicate_source_record=True,
                )

            budget = conn.execute(
                "SELECT * FROM semantic_turn_budget WHERE turn_key=?", (cert.turn_key,)
            ).fetchone()
            if budget is None:
                conn.execute(
                    "INSERT INTO semantic_turn_budget(turn_key,corrective_attempts_total,stopped,stop_code,first_seen_ms,last_seen_ms) VALUES(?,?,?,?,?,?)",
                    (cert.turn_key, 0, 0, None, cert.created_ms, cert.created_ms),
                )
                corrective_before = 0
                stopped = False
            else:
                corrective_before = int(budget["corrective_attempts_total"])
                stopped = bool(budget["stopped"])

            previous = conn.execute(
                "SELECT * FROM semantic_certificates WHERE turn_key=? ORDER BY id DESC LIMIT 1",
                (cert.turn_key,),
            ).fetchone()
            flags = self._delta_flags(previous, cert)
            material_delta = any(flags.values())
            is_corrective = cert.mode in CORRECTIVE_MODES

            if stopped:
                code = str(budget["stop_code"] or DECISION_BUDGET_EXHAUSTED)
                allowed = False
                corrective_after = corrective_before
            elif previous is None and cert.mode in INITIAL_MODES:
                code = DECISION_ALLOW_INITIAL
                allowed = True
                corrective_after = corrective_before
            elif not material_delta:
                code = DECISION_NO_PROGRESS if authoritative else DECISION_OBSERVE_NO_PROGRESS
                allowed = not authoritative
                corrective_after = corrective_before
                if authoritative:
                    conn.execute(
                        "UPDATE semantic_turn_budget SET stopped=1,stop_code=?,last_seen_ms=? WHERE turn_key=?",
                        (DECISION_NO_PROGRESS, cert.created_ms, cert.turn_key),
                    )
            elif is_corrective and corrective_before >= self.max_corrective_attempts:
                code = DECISION_BUDGET_EXHAUSTED
                allowed = False
                corrective_after = corrective_before
                if authoritative:
                    conn.execute(
                        "UPDATE semantic_turn_budget SET stopped=1,stop_code=?,last_seen_ms=? WHERE turn_key=?",
                        (code, cert.created_ms, cert.turn_key),
                    )
            elif is_corrective:
                code = DECISION_ALLOW_CORRECTIVE
                allowed = True
                corrective_after = corrective_before + 1
                if authoritative:
                    conn.execute(
                        "UPDATE semantic_turn_budget SET corrective_attempts_total=?,last_seen_ms=? WHERE turn_key=?",
                        (corrective_after, cert.created_ms, cert.turn_key),
                    )
            else:
                code = DECISION_ALLOW_INITIAL
                allowed = True
                corrective_after = corrective_before

            if not authoritative:
                corrective_after = corrective_before

            conn.execute(
                """
                INSERT INTO semantic_certificates(
                    source_record_sha256,mapping_schema,turn_key,mode,frontier_hash,
                    evidence_hash,candidate_hash,action_signature,defect_signature,
                    repair_constraint_hash,source,decision_code,allowed,authoritative,
                    material_delta,delta_flags_json,certificate_sha256,created_ms
                ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                """,
                (
                    cert.source_record_sha256,
                    cert.mapping_schema,
                    cert.turn_key,
                    cert.mode,
                    cert.frontier_hash,
                    cert.evidence_hash,
                    cert.candidate_hash,
                    cert.action_signature,
                    cert.defect_signature,
                    cert.repair_constraint_hash,
                    cert.source,
                    code,
                    int(allowed),
                    int(authoritative),
                    int(material_delta),
                    canonical_json(flags),
                    cert_sha,
                    cert.created_ms,
                ),
            )
            conn.execute(
                "UPDATE semantic_turn_budget SET last_seen_ms=? WHERE turn_key=?",
                (cert.created_ms, cert.turn_key),
            )
            conn.commit()

        return ProgressDecision(
            policy=POLICY_ID,
            turn_key=cert.turn_key,
            allowed=allowed,
            authoritative=authoritative,
            code=code,
            corrective_attempts_before=corrective_before,
            corrective_attempts_after=corrective_after,
            material_delta=material_delta,
            delta_flags=flags,
            certificate_sha256=cert_sha,
        )

    def status(self) -> dict[str, Any]:
        with closing(self._connect()) as conn:
            turns = int(conn.execute("SELECT COUNT(*) FROM semantic_turn_budget").fetchone()[0])
            certs = int(conn.execute("SELECT COUNT(*) FROM semantic_certificates").fetchone()[0])
            no_progress = int(
                conn.execute(
                    "SELECT COUNT(*) FROM semantic_certificates WHERE decision_code IN (?,?)",
                    (DECISION_NO_PROGRESS, DECISION_OBSERVE_NO_PROGRESS),
                ).fetchone()[0]
            )
            corrective_allowed = int(
                conn.execute(
                    "SELECT COUNT(*) FROM semantic_certificates WHERE decision_code=?",
                    (DECISION_ALLOW_CORRECTIVE,),
                ).fetchone()[0]
            )
            empty_hash_rows = int(
                conn.execute(
                    "SELECT COUNT(*) FROM semantic_certificates WHERE frontier_hash=? OR evidence_hash=? OR candidate_hash=? OR action_signature=?",
                    (EMPTY_SHA256, EMPTY_SHA256, EMPTY_SHA256, EMPTY_SHA256),
                ).fetchone()[0]
            )
        return {
            "policy": POLICY_ID,
            "mapping_schema": MAPPING_SCHEMA,
            "turns": turns,
            "certificates": certs,
            "no_progress_observed": no_progress,
            "corrective_allowed": corrective_allowed,
            "empty_hash_rows": empty_hash_rows,
            "max_corrective_attempts_per_turn": self.max_corrective_attempts,
            "plaintext_persisted": False,
            "runledger_schema_modified": False,
            "option_d_modified": False,
            "publication_authority": False,
            "tool_execution_authority": False,
            "cursor_task_authority": False,
        }


def replay_events(events: Iterable[Mapping[str, Any]], db_path: str, *, authoritative: bool) -> list[dict[str, Any]]:
    ledger = SemanticProgressLedger(db_path)
    out: list[dict[str, Any]] = []
    for event in events:
        cert = SemanticProgressCertificate.from_event(event)
        out.append(ledger.evaluate(cert, authoritative=authoritative).safe_dict())
    return out


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--db", required=True)
    parser.add_argument("--events", required=True)
    parser.add_argument("--authoritative", action="store_true")
    args = parser.parse_args()
    data = json.loads(Path(args.events).read_text(encoding="utf-8"))
    events = data.get("events") if isinstance(data, Mapping) else data
    if not isinstance(events, list):
        raise SystemExit("events must be a list")
    result = replay_events(events, args.db, authoritative=args.authoritative)
    print(json.dumps({"policy": POLICY_ID, "decisions": result}, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
