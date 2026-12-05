from __future__ import annotations

import hashlib
import json
import os
import signal
import time
from pathlib import Path
from typing import Any, Mapping, Sequence

from semantic_progress_certificate import (
    EMPTY_SHA256,
    MAPPING_SCHEMA,
    POLICY_ID,
    ProgressEventError,
    SemanticProgressCertificate,
    SemanticProgressLedger,
    canonical_json,
    sha256_text,
)

POLL_SECONDS = max(0.2, float(os.getenv("P3_PROGRESS_POLL_SECONDS", "1.0")))
DB_PATH = Path(os.getenv("GATEWAY_PROGRESS_OBSERVER_DB", "/var/lib/unified-gateway/primary/progress-observer.sqlite3"))
STATUS_PATH = Path(os.getenv("GATEWAY_PROGRESS_OBSERVER_STATUS", "/run/unified-gateway/primary/progress-status.json"))
TELEMETRY_PATH = Path(os.getenv("GATEWAY_PROGRESS_OBSERVER_TELEMETRY", "/run/unified-gateway/primary/progress-certificates.jsonl"))
STATE_PATH = Path(os.getenv("GATEWAY_PROGRESS_OBSERVER_STATE", "/var/lib/unified-gateway/primary/progress-observer.json"))
P3_REVIEWS_PATH = Path(os.getenv("P3_REVIEW_TELEMETRY", "/run/unified-gateway/primary/p3-risk-reviews.jsonl"))
SEMANTIC_EVENTS_PATH = Path(os.getenv("P3_SEMANTIC_EVENTS", "/run/unified-gateway/primary/p3-semantic-events.jsonl"))
MODE = os.getenv("P3_PROGRESS_ENFORCEMENT_MODE", "observe").strip().lower()
PARENT_PID = int(os.getenv("P3_PROGRESS_PARENT_PID", "0") or 0)
MAX_CORRECTIVE = max(0, int(os.getenv("P3_GLOBAL_SEMANTIC_CORRECTIVE_ATTEMPTS", "1")))
REPLAY_EXISTING = os.getenv("P3_PROGRESS_REPLAY_EXISTING", "0").strip().lower() in {"1", "true", "yes", "on"}
RUN_ONCE = os.getenv("P3_PROGRESS_RUN_ONCE", "0").strip().lower() in {"1", "true", "yes", "on"}

_STOP = False


class MappingError(ValueError):
    def __init__(self, code: str, field: str) -> None:
        super().__init__(f"{code}:{field}")
        self.code = code
        self.field = field


class SkipRecord(RuntimeError):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def _stop(*_: Any) -> None:
    global _STOP
    _STOP = True


def _atomic_json(path: Path, value: Mapping[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    os.chmod(tmp, 0o640)
    os.replace(tmp, path)


def _append_safe(value: Mapping[str, Any]) -> None:
    TELEMETRY_PATH.parent.mkdir(parents=True, exist_ok=True)
    with TELEMETRY_PATH.open("a", encoding="utf-8") as handle:
        handle.write(canonical_json(value) + "\n")
    os.chmod(TELEMETRY_PATH, 0o640)


def _is_hex64(value: Any) -> bool:
    if not isinstance(value, str) or len(value) != 64:
        return False
    try:
        int(value, 16)
    except ValueError:
        return False
    return True


def _alias_digest(record: Mapping[str, Any], field: str, aliases: Sequence[str], *, required: bool = True) -> str | None:
    values: list[tuple[str, str]] = []
    invalid: list[str] = []
    for alias in aliases:
        raw = record.get(alias)
        if raw in (None, ""):
            continue
        if not _is_hex64(raw):
            invalid.append(alias)
            continue
        values.append((alias, str(raw).lower()))
    if invalid:
        raise MappingError("progress_hash_alias_invalid", field)
    unique = {value for _, value in values}
    if len(unique) > 1:
        raise MappingError("progress_hash_alias_conflict", field)
    if not unique:
        if required:
            raise MappingError("progress_hash_alias_missing", field)
        return None
    value = next(iter(unique))
    if value == EMPTY_SHA256:
        raise MappingError("progress_empty_hash_forbidden", field)
    return value


def _attempt_mode(record: Mapping[str, Any]) -> str:
    for name in ("attempt_mode", "run_mode", "semantic_attempt_mode"):
        value = str(record.get(name) or "").upper()
        if value:
            return value
    # `mode` on p3-risk-review-telemetry is the risk-review deployment mode (observe),
    # not the Primary semantic attempt. Never reinterpret it as ACT.
    raise MappingError("progress_attempt_mode_missing", "attempt_mode")


def _normalize(record: Mapping[str, Any], source: str, source_record_sha256: str) -> dict[str, Any]:
    if bool(record.get("review_error")):
        raise SkipRecord("review_error_record_skipped")
    if record.get("progress_mapping_schema") != "p3-semantic-progress-source/2":
        raise MappingError("progress_mapping_schema_invalid", "progress_mapping_schema")

    defects = record.get("defect_codes") or record.get("defects") or []
    if isinstance(defects, str):
        defects = [defects]
    elif not isinstance(defects, Sequence) or isinstance(defects, (bytes, bytearray)):
        defects = []

    frontier_hash = _alias_digest(
        record,
        "frontier_hash",
        ("frontier_hash", "frontier_sha256", "current_frontier_hash", "current_frontier_sha256"),
    )
    evidence_hash = _alias_digest(
        record,
        "evidence_hash",
        ("evidence_hash", "evidence_sha256", "review_context_hash", "review_context_sha256"),
    )
    candidate_hash = _alias_digest(record, "candidate_hash", ("candidate_hash", "candidate_sha256"))
    request_hash = _alias_digest(record, "request_hash", ("request_hash", "request_sha256"))
    action_signature = _alias_digest(
        record,
        "normalized_action_signature",
        (
            "normalized_action_signature",
            "normalized_action_signature_sha256",
            "action_signature",
            "action_signature_sha256",
        ),
        required=False,
    )
    if bool(record.get("tool_candidate")) and not action_signature:
        raise MappingError("progress_tool_action_signature_missing", "normalized_action_signature")

    turn_key_hash = _alias_digest(
        record,
        "turn_key_sha256",
        ("turn_key_sha256", "gateway_turn_sha256"),
        required=False,
    )
    turn_key = None if turn_key_hash else f"{request_hash}:{frontier_hash}"

    repair_constraint = _alias_digest(
        record,
        "repair_constraint_hash",
        ("repair_constraint_hash", "repair_constraint_sha256"),
        required=False,
    )

    return {
        "source": source,
        "source_record_sha256": source_record_sha256,
        "turn_key_sha256": turn_key_hash,
        "turn_key": turn_key,
        "run_step_id": record.get("run_step_id"),
        "request_hash": request_hash,
        "mode": _attempt_mode(record),
        "frontier_hash": frontier_hash,
        "evidence_hash": evidence_hash,
        "candidate_hash": candidate_hash,
        "normalized_action_signature": action_signature,
        "candidate_action_class": record.get("candidate_action_class") or record.get("risk_class") or "UNKNOWN_TEXT_ACTION",
        "defect_codes": [str(x.get("code") if isinstance(x, Mapping) else x) for x in defects],
        "repair_constraint_hash": repair_constraint,
        "created_ms": record.get("created_ms") or record.get("timestamp_ms") or record.get("ts_ms"),
    }


def _initial_state(paths: Sequence[Path]) -> dict[str, Any]:
    offsets = {
        str(path): (0 if REPLAY_EXISTING else path.stat().st_size if path.exists() else 0)
        for path in paths
    }
    return {
        "policy": POLICY_ID,
        "mapping_schema": MAPPING_SCHEMA,
        "offsets": offsets,
        "baseline_initialized": True,
        "replay_existing": REPLAY_EXISTING,
        "generation_started_ms": int(time.time() * 1000),
        "updated_ms": int(time.time() * 1000),
    }


def _load_state(paths: Sequence[Path]) -> dict[str, Any]:
    try:
        raw = json.loads(STATE_PATH.read_text(encoding="utf-8"))
        if raw.get("policy") != POLICY_ID or raw.get("mapping_schema") != MAPPING_SCHEMA:
            raise ValueError("observer state policy mismatch")
        offsets = {str(k): max(0, int(v)) for k, v in raw.get("offsets", {}).items()}
        raw["offsets"] = {str(path): offsets.get(str(path), path.stat().st_size if path.exists() else 0) for path in paths}
        return raw
    except FileNotFoundError:
        return _initial_state(paths)
    except Exception:
        # Corrupt observer state cannot safely replay or skip records.
        # Move it aside and baseline at current EOF; the error is reflected in status.
        try:
            bad = STATE_PATH.with_name(STATE_PATH.name + f".corrupt.{int(time.time())}")
            os.replace(STATE_PATH, bad)
        except Exception:
            pass
        state = _initial_state(paths)
        state["state_recovered_from_corruption"] = True
        return state


def _tail_file(
    path: Path,
    offset: int,
    ledger: SemanticProgressLedger,
    counters: dict[str, int],
) -> int:
    if not path.exists():
        return offset
    size = path.stat().st_size
    if size < offset:
        offset = 0
        counters["source_rotation_total"] += 1
    with path.open("r", encoding="utf-8", errors="replace") as handle:
        handle.seek(offset)
        for line in handle:
            raw_line = line.strip()
            if not raw_line:
                continue
            counters["records_seen_total"] += 1
            source_record_sha256 = sha256_text(raw_line)
            try:
                raw = json.loads(raw_line)
                if not isinstance(raw, Mapping):
                    raise MappingError("progress_record_not_object", "record")
                event = _normalize(raw, path.name, source_record_sha256)
                cert = SemanticProgressCertificate.from_event(event)
                explicit = bool(raw.get("progress_canary") or raw.get("p3_progress_canary"))
                authoritative = MODE == "explicit_canary" and explicit
                decision = ledger.evaluate(cert, authoritative=authoritative)
                _append_safe(
                    {
                        **decision.safe_dict(),
                        "mapping_schema": MAPPING_SCHEMA,
                        "mode": cert.mode,
                        "source": path.name,
                        "source_record_sha256": cert.source_record_sha256,
                        "frontier_hash": cert.frontier_hash,
                        "evidence_hash": cert.evidence_hash,
                        "candidate_hash": cert.candidate_hash,
                        "action_signature": cert.action_signature,
                        "defect_signature": cert.defect_signature,
                        "repair_constraint_hash": cert.repair_constraint_hash,
                        "plaintext_persisted": False,
                    }
                )
                counters["records_mapped_total"] += 1
                if decision.duplicate_source_record:
                    counters["duplicate_source_record_total"] += 1
            except SkipRecord:
                counters["review_error_skipped_total"] += 1
            except (MappingError, ProgressEventError) as exc:
                counters["mapping_error_total"] += 1
                code = getattr(exc, "code", type(exc).__name__)
                if code == "progress_hash_alias_conflict":
                    counters["alias_conflict_total"] += 1
                if code == "progress_mapping_schema_invalid":
                    counters["schema_invalid_total"] += 1
                if code in {"progress_hash_alias_missing", "progress_attempt_mode_missing", "progress_tool_action_signature_missing"}:
                    counters["required_field_missing_total"] += 1
                if code == "progress_empty_hash_forbidden":
                    counters["empty_hash_rejected_total"] += 1
                _append_safe(
                    {
                        "policy": POLICY_ID,
                        "mapping_schema": MAPPING_SCHEMA,
                        "source": path.name,
                        "source_record_sha256": source_record_sha256,
                        "error_code": str(code),
                        "error_field_sha256": sha256_text(str(getattr(exc, "field", ""))),
                        "plaintext_persisted": False,
                    }
                )
            except Exception as exc:
                counters["observer_error_total"] += 1
                _append_safe(
                    {
                        "policy": POLICY_ID,
                        "mapping_schema": MAPPING_SCHEMA,
                        "source": path.name,
                        "source_record_sha256": source_record_sha256,
                        "error_type": type(exc).__name__,
                        "error_sha256": hashlib.sha256(str(exc).encode()).hexdigest(),
                        "plaintext_persisted": False,
                    }
                )
        return handle.tell()


def _parent_alive() -> bool:
    if PARENT_PID <= 0:
        return True
    try:
        os.kill(PARENT_PID, 0)
        return True
    except OSError:
        return False


def main() -> int:
    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    STATUS_PATH.parent.mkdir(parents=True, exist_ok=True)
    STATE_PATH.parent.mkdir(parents=True, exist_ok=True)
    paths = (P3_REVIEWS_PATH, SEMANTIC_EVENTS_PATH)
    state = _load_state(paths)
    offsets = {str(k): int(v) for k, v in state.get("offsets", {}).items()}
    _atomic_json(STATE_PATH, state)

    ledger = SemanticProgressLedger(DB_PATH, max_corrective_attempts=MAX_CORRECTIVE)
    counters = {
        "records_seen_total": 0,
        "records_mapped_total": 0,
        "mapping_error_total": 0,
        "observer_error_total": 0,
        "review_error_skipped_total": 0,
        "alias_conflict_total": 0,
        "schema_invalid_total": 0,
        "required_field_missing_total": 0,
        "empty_hash_rejected_total": 0,
        "duplicate_source_record_total": 0,
        "source_rotation_total": 0,
    }
    started_ms = int(time.time() * 1000)

    while not _STOP and _parent_alive():
        for path in paths:
            offsets[str(path)] = _tail_file(path, offsets.get(str(path), 0), ledger, counters)
        state.update({"offsets": offsets, "updated_ms": int(time.time() * 1000)})
        _atomic_json(STATE_PATH, state)
        _atomic_json(
            STATUS_PATH,
            {
                **ledger.status(),
                "ready": True,
                "observer_pid": os.getpid(),
                "parent_pid": PARENT_PID,
                "observer_started_ms": started_ms,
                "generation_started_ms": int(state.get("generation_started_ms") or started_ms),
                "baseline_initialized": bool(state.get("baseline_initialized")),
                "replay_existing": bool(state.get("replay_existing")),
                "run_once": RUN_ONCE,
                "updated_ms": int(time.time() * 1000),
                "enforcement_mode": MODE,
                "ordinary_traffic_authoritative": False,
                "explicit_canary_authoritative": MODE == "explicit_canary",
                "source_paths": [str(x) for x in paths],
                "migration_state": "canonical_field_mapping_observe",
                "legacy_invalid_progress_files_preserved": True,
                "legacy_local_counters_still_authoritative": True,
                "cutover_requires_code_pruning": True,
                "counters": counters,
            },
        )
        if RUN_ONCE:
            break
        time.sleep(POLL_SECONDS)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
