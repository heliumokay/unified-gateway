from __future__ import annotations

import json
import hashlib
import os
import re
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any, Iterable, Mapping
from uuid import uuid4

from single_writer import acquire_primary_writer

BUILD_ID = "unified-gateway-durable-run-ledger"
PROTOCOL = "durable-run/2"
TARGET_PROTOCOL = "durable-run/2"
PHASE = "primary-single-writer"
TARGET_DEADLINE_POLICY = "deadline-authority/2"
SCHEMA_USER_VERSION = 3
APPLICATION_ID = 0x43524731
DEFAULT_RUN_DEADLINE_SECONDS = 600
TARGET_RUN_STEP_COMPUTE_DEADLINE_SECONDS = 600
TARGET_AGENT_RUN_CONTINUATION_IDLE_TTL_SECONDS = 86400
AUTHORIZED_SPOOL_MAX_BYTES = 16 * 1024 * 1024
AUTHORIZED_SPOOL_TTL_SECONDS = 3600
CONFIRMED_SPOOL_SCRUB_GRACE_SECONDS = 300
EXPECTED_JOURNAL_MODE = "wal"
EXPECTED_SYNCHRONOUS = 2
EXPECTED_FOREIGN_KEYS = 1
COMPUTE_STATES = {"ACTING", "REVIEWING", "REPLANNING", "FINALIZING"}
REATTACHABLE_STATES = {"CREATED", "ACTING", "REVIEWING", "REPLANNING", "FINALIZING", "AUTHORIZED", "COMPLETED"}
CONTROL_STATES = {"CONTROL_AVAILABLE"}
TERMINAL_STATES = {"COMPLETED", "CANCELLED", "FAILED", "INTERRUPTED_OWNER_LOST"}
# FAILED requires an explicit permanent execution-correctness proof.
PERMANENT_EXECUTION_PROOFS = {
    "deterministic_execution_correctness_violation",
    "primary_permanent_protocol_rejection",
    "upstream_generation_decommissioned",
}
_HEX64 = re.compile(r"^[0-9a-f]{64}$")

SCHEMA_SQL = r"""
CREATE TABLE IF NOT EXISTS agent_runs (
    agent_run_id TEXT PRIMARY KEY,
    agent_run_anchor TEXT NOT NULL UNIQUE,
    branch_identity TEXT NOT NULL,
    actor_identity TEXT NOT NULL,
    state TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    absolute_deadline_ms INTEGER NOT NULL,
    latest_step_ordinal INTEGER NOT NULL DEFAULT 0,
    superseded_by_agent_run_id TEXT,
    terminal_reason TEXT
);
CREATE TABLE IF NOT EXISTS run_steps (
    run_step_id TEXT PRIMARY KEY,
    agent_run_id TEXT NOT NULL REFERENCES agent_runs(agent_run_id),
    step_ordinal INTEGER NOT NULL,
    run_step_key TEXT NOT NULL UNIQUE,
    canonical_input_snapshot_hash TEXT NOT NULL,
    verified_tool_frontier_digest TEXT NOT NULL,
    evidence_generation INTEGER NOT NULL,
    generation_parameters_digest TEXT NOT NULL,
    model_adapter_compatibility_identity TEXT NOT NULL,
    execution_state TEXT NOT NULL,
    execution_owner_epoch INTEGER NOT NULL DEFAULT 0,
    primary_call_count INTEGER NOT NULL DEFAULT 0,
    act_start_count INTEGER NOT NULL DEFAULT 0,
    recovery_count INTEGER NOT NULL DEFAULT 0,
    candidate_hash TEXT,
    authorized_spool_ref TEXT,
    active_attachment_epoch INTEGER NOT NULL DEFAULT 0,
    detach_grace_deadline_ms INTEGER,
    absolute_deadline_ms INTEGER NOT NULL,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    terminal_reason TEXT,
    lease_state TEXT NOT NULL DEFAULT 'COMPUTE_HELD',
    UNIQUE(agent_run_id, step_ordinal)
);
CREATE TABLE IF NOT EXISTS attachments (
    attachment_id TEXT PRIMARY KEY,
    run_step_id TEXT NOT NULL REFERENCES run_steps(run_step_id),
    attachment_epoch INTEGER NOT NULL,
    state TEXT NOT NULL,
    edge_transaction_id TEXT NOT NULL,
    attached_at_ms INTEGER NOT NULL,
    detached_at_ms INTEGER,
    closed_at_ms INTEGER,
    last_delivered_event_offset INTEGER NOT NULL DEFAULT 0,
    fenced_by_epoch INTEGER,
    UNIQUE(run_step_id, attachment_epoch)
);
CREATE TABLE IF NOT EXISTS run_events (
    run_step_id TEXT NOT NULL REFERENCES run_steps(run_step_id),
    event_offset INTEGER NOT NULL,
    event_type TEXT NOT NULL,
    event_class TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL,
    payload_ref TEXT,
    payload_sha256 TEXT,
    metadata_json TEXT NOT NULL DEFAULT '{}',
    PRIMARY KEY(run_step_id, event_offset)
);
CREATE TABLE IF NOT EXISTS run_step_rollovers (
    rollover_id TEXT PRIMARY KEY,
    agent_run_id TEXT NOT NULL REFERENCES agent_runs(agent_run_id),
    from_run_step_id TEXT NOT NULL UNIQUE REFERENCES run_steps(run_step_id),
    to_run_step_id TEXT UNIQUE REFERENCES run_steps(run_step_id),
    expected_from_owner_epoch INTEGER NOT NULL,
    rollover_state TEXT NOT NULL,
    parent_deadline_ms INTEGER NOT NULL,
    child_deadline_ms INTEGER,
    async_attach_deadline_ms INTEGER NOT NULL,
    lineage_sha256 TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    reason TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS delivery_records (
    run_step_id TEXT PRIMARY KEY REFERENCES run_steps(run_step_id),
    candidate_hash TEXT NOT NULL,
    delivery_state TEXT NOT NULL,
    authorized_spool_ref TEXT NOT NULL,
    spool_sha256 TEXT NOT NULL,
    spool_bytes INTEGER NOT NULL,
    active_attachment_epoch INTEGER NOT NULL,
    started_at_ms INTEGER,
    confirmed_at_ms INTEGER,
    uncertain_at_ms INTEGER,
    receipt_hash TEXT,
    expires_at_ms INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS agent_run_reconciliation_state (
    agent_run_id TEXT PRIMARY KEY REFERENCES agent_runs(agent_run_id),
    semantic_progress_generation INTEGER NOT NULL DEFAULT 0,
    expiry_generation INTEGER
);
CREATE TABLE IF NOT EXISTS agent_run_reconciliation_bindings (
    agent_run_id TEXT PRIMARY KEY REFERENCES agent_runs(agent_run_id),
    progress_run_id TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS reconciliation_intents (
    reconciliation_intent_id TEXT PRIMARY KEY,
    agent_run_id TEXT NOT NULL REFERENCES agent_runs(agent_run_id),
    expiry_generation INTEGER NOT NULL,
    state TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    completed_at_ms INTEGER,
    retry_count INTEGER NOT NULL DEFAULT 0,
    last_error_code TEXT,
    UNIQUE(agent_run_id, expiry_generation)
);
CREATE TABLE IF NOT EXISTS reconciliation_intent_completion_dispositions (
    reconciliation_intent_id TEXT PRIMARY KEY REFERENCES reconciliation_intents(reconciliation_intent_id),
    completion_disposition TEXT NOT NULL,
    recorded_at_ms INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS runtime_metadata_runtime_metadata (
    metadata_key TEXT PRIMARY KEY,
    integer_value INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS validation_suspensions (
    run_step_id TEXT PRIMARY KEY REFERENCES run_steps(run_step_id),
    suspension_id TEXT NOT NULL UNIQUE,
    semantic_incident_lineage_id TEXT NOT NULL,
    suspension_kind TEXT NOT NULL,
    suspension_generation INTEGER NOT NULL,
    resume_owner_epoch INTEGER NOT NULL DEFAULT 0,
    resume_owner_active INTEGER NOT NULL DEFAULT 0,
    resume_owner_claimed_at_ms INTEGER,
    resume_attempt_count INTEGER NOT NULL DEFAULT 0,
    resume_phase TEXT NOT NULL,
    candidate_hash TEXT,
    validation_spool_id TEXT,
    validation_spool_sha256 TEXT,
    validation_spool_committed INTEGER NOT NULL DEFAULT 0,
    projection_hash TEXT,
    control_disposition TEXT NOT NULL,
    typed_error_code TEXT,
    failure_class TEXT,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    expires_at_ms INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS control_publications (
    run_step_id TEXT PRIMARY KEY REFERENCES run_steps(run_step_id),
    control_id TEXT NOT NULL UNIQUE,
    suspension_generation INTEGER NOT NULL,
    typed_error_code TEXT NOT NULL,
    http_status INTEGER NOT NULL,
    message TEXT NOT NULL,
    resume_phase TEXT NOT NULL,
    retry_scope TEXT NOT NULL,
    retry_after_hint_ms INTEGER,
    delivery_state TEXT NOT NULL,
    active_attachment_epoch INTEGER NOT NULL,
    event_offset INTEGER NOT NULL,
    started_at_ms INTEGER,
    delivered_at_ms INTEGER,
    uncertain_at_ms INTEGER,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_validation_suspensions_disposition ON validation_suspensions(control_disposition, expires_at_ms);
CREATE INDEX IF NOT EXISTS idx_run_steps_agent_run ON run_steps(agent_run_id, step_ordinal);
CREATE INDEX IF NOT EXISTS idx_attachments_step_state ON attachments(run_step_id, state);
CREATE INDEX IF NOT EXISTS idx_run_events_step_offset ON run_events(run_step_id, event_offset);
CREATE INDEX IF NOT EXISTS idx_runs_state_deadline ON agent_runs(state, absolute_deadline_ms);
CREATE INDEX IF NOT EXISTS idx_steps_state_deadline ON run_steps(execution_state, absolute_deadline_ms);
CREATE INDEX IF NOT EXISTS idx_rollovers_waiting ON run_step_rollovers(agent_run_id, rollover_state, async_attach_deadline_ms);
CREATE INDEX IF NOT EXISTS idx_reconciliation_intents_state ON reconciliation_intents(state, created_at_ms);
"""

_REQUIRED_COLUMNS = {
 "agent_runs":{"agent_run_id","agent_run_anchor","branch_identity","actor_identity","state","created_at_ms","updated_at_ms","absolute_deadline_ms","latest_step_ordinal","superseded_by_agent_run_id","terminal_reason"},
 "run_steps":{"run_step_id","agent_run_id","step_ordinal","run_step_key","canonical_input_snapshot_hash","verified_tool_frontier_digest","evidence_generation","generation_parameters_digest","model_adapter_compatibility_identity","execution_state","execution_owner_epoch","primary_call_count","act_start_count","recovery_count","candidate_hash","authorized_spool_ref","active_attachment_epoch","detach_grace_deadline_ms","absolute_deadline_ms","created_at_ms","updated_at_ms","terminal_reason","lease_state"},
 "attachments":{"attachment_id","run_step_id","attachment_epoch","state","edge_transaction_id","attached_at_ms","detached_at_ms","closed_at_ms","last_delivered_event_offset","fenced_by_epoch"},
 "run_events":{"run_step_id","event_offset","event_type","event_class","created_at_ms","payload_ref","payload_sha256","metadata_json"},
 "run_step_rollovers":{"rollover_id","agent_run_id","from_run_step_id","to_run_step_id","expected_from_owner_epoch","rollover_state","parent_deadline_ms","child_deadline_ms","async_attach_deadline_ms","lineage_sha256","created_at_ms","updated_at_ms","reason"},
 "delivery_records":{"run_step_id","candidate_hash","delivery_state","authorized_spool_ref","spool_sha256","spool_bytes","active_attachment_epoch","started_at_ms","confirmed_at_ms","uncertain_at_ms","receipt_hash","expires_at_ms"},
 "agent_run_reconciliation_state":{"agent_run_id","semantic_progress_generation","expiry_generation"},
 "agent_run_reconciliation_bindings":{"agent_run_id","progress_run_id","created_at_ms","updated_at_ms"},
 "reconciliation_intents":{"reconciliation_intent_id","agent_run_id","expiry_generation","state","created_at_ms","updated_at_ms","completed_at_ms","retry_count","last_error_code"},
 "reconciliation_intent_completion_dispositions":{"reconciliation_intent_id","completion_disposition","recorded_at_ms"},
 "runtime_metadata_runtime_metadata":{"metadata_key","integer_value","updated_at_ms"},
 "validation_suspensions":{"run_step_id","suspension_id","semantic_incident_lineage_id","suspension_kind","suspension_generation","resume_owner_epoch","resume_owner_active","resume_owner_claimed_at_ms","resume_attempt_count","resume_phase","candidate_hash","validation_spool_id","validation_spool_sha256","validation_spool_committed","projection_hash","control_disposition","typed_error_code","failure_class","created_at_ms","updated_at_ms","expires_at_ms"},
 "control_publications":{"run_step_id","control_id","suspension_generation","typed_error_code","http_status","message","resume_phase","retry_scope","retry_after_hint_ms","delivery_state","active_attachment_epoch","event_offset","started_at_ms","delivered_at_ms","uncertain_at_ms","created_at_ms","updated_at_ms"},
}

_OPTIONAL_DEADLINE_COLUMNS = {
    "agent_runs": {"last_semantic_progress_at_ms", "continuation_idle_deadline_ms"},
    "run_steps": {"compute_deadline_ms"},
}

EXPIRY_INTENT_STATES = {"PREPARED", "APPLYING", "COMPLETED", "RETRYABLE_ERROR"}
# Conservative lower bound for binding authority. Using an earlier bound is
# fail-closed because ambiguous rows are never assigned stronger authority.
RUNTIME_METADATA_BINDING_ACTIVATION_WATERMARK_MS = 1786598265000
EXPIRY_COMPLETION_DISPOSITIONS = {"FULL_APPLIED", "BASELINE_UNBOUND_PROGRESS_BINDING"}
AGENT_RUN_RETIREMENT_REASONS = {
    "agent_run_continuation_expired",
}

class RunLedgerError(RuntimeError): pass
class RunIdentityConflict(RunLedgerError): pass
class ClosedReceiptNotLive(RunLedgerError):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.closed_receipt_reason = reason
class RunOwnerConflict(RunLedgerError): pass
class RunAttachmentConflict(RunLedgerError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message); self.code=code; self.message=message

def _now_ms()->int: return int(time.time()*1000)
def _require_hex64(name:str,value:Any)->str:
    text=str(value or "")
    if not _HEX64.fullmatch(text): raise RunLedgerError(f"{name} must be lowercase sha256 hex")
    return text
def _safe_int(name:str,value:Any,minimum:int=0)->int:
    try: parsed=int(value)
    except Exception as exc: raise RunLedgerError(f"{name} must be integer") from exc
    if parsed<minimum: raise RunLedgerError(f"{name} below minimum")
    return parsed


class AgentRunContinuationExpired(RunLedgerError):
    code = "agent_run_continuation_expired"

class RunStepExpired(RunLedgerError):
    code = "run_step_expired"

class ProgressBindingMissingPostCutover(RunLedgerError):
    code = "PROGRESS_BINDING_MISSING_POST_CUTOVER"


class DurableRunLedger:
    """RUNSTEP authoritative RunStep + Attachment + Delivery/Event ledger.

    Only publication-authorized payload may be referenced by durable delivery
    records. Payload bytes live in the encrypted AuthorizedSpoolStore; SQLite
    stores hashes, offsets, states and bounded metadata only.
    """

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        self._initialize_runtime(*args, **kwargs)
        self._activate_deadline_authority()
        self._binding_authority_activate_binding_pin_schema()

    def close(self) -> None:
        lease=getattr(self,"_primary_writer_lease",None)
        if lease is not None and not lease.closed:
            lease.close()

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass

    def _initialize_runtime(
        self,
        db_path:Path,
        *,
        timeout_seconds:float=1.0,
        agent_run_retention_seconds:float=604800.0,
        continuation_idle_ttl_seconds:float=86400.0,
        phase_max_lease_seconds:float=1200.0,
        mandatory_tail_reserve_seconds:float=120.0,
        transport_guard_seconds:float=15.0,
    )->None:
        self.db_path=Path(db_path)
        if not self.db_path.is_absolute(): raise RunLedgerError("RUNSTEP ledger path must be absolute")
        self._primary_writer_lease=acquire_primary_writer(self.db_path)
        self.timeout_seconds=max(0.05,min(float(timeout_seconds),5.0))
        self.agent_run_retention_seconds=max(1.0,float(agent_run_retention_seconds))
        self.continuation_idle_ttl_seconds=max(
            1.0,min(float(continuation_idle_ttl_seconds),self.agent_run_retention_seconds)
        )
        self.phase_max_lease_seconds=max(
            1.0,min(float(phase_max_lease_seconds),self.agent_run_retention_seconds)
        )
        self.mandatory_tail_reserve_seconds=max(0.0,float(mandatory_tail_reserve_seconds))
        self.transport_guard_seconds=max(0.0,float(transport_guard_seconds))
        self._write_lock=threading.Lock(); self._metrics_lock=threading.Lock()
        self._process_seen_runs:set[str]=set(); self._process_seen_steps:set[str]=set()
        self._owner_loss_fenced_steps:set[str]=set()
        self._owner_loss_scan_failed=False
        names=(
          "ensure_total","agent_run_created_total","agent_run_reused_total","run_step_created_total","run_step_reused_total","ensure_error_total",
          "owner_acquire_total","owner_acquire_won_total","owner_acquire_lost_active_total","owner_acquire_lost_terminal_total","owner_acquire_error_total",
          "primary_act_start_total","primary_additional_call_total","primary_recovery_start_total","primary_finalize_start_total","exact_retry_reused_step_total","exact_retry_induced_act_start_total",
          "owner_state_transition_total","owner_state_transition_error_total","owner_terminal_total","owner_terminal_error_total","stale_owner_terminal_ignored_total",
          "attachments_created_total","attachments_reattached_total","attachments_detached_total","attachments_fenced_total","attachments_closed_total","detach_idempotent_total","detach_stale_total",
          "eligible_reattach_total","eligible_reattach_success_total","stale_attachment_delivery_fenced_total","run_cancel_after_detach_grace_total","authorized_detach_grace_preserved_total","prebind_detach_resolved_total",
          "authorized_spool_commit_total","authorized_spool_commit_error_total","authorized_spool_too_large_total","authorized_payload_event_total",
          "delivery_started_total","delivery_uncertain_total","delivery_confirmed_total","delivery_receipt_idempotent_total","delivery_receipt_conflict_total","delivery_receipt_stale_epoch_total","delivery_inbound_complete_after_receipt_idempotent_total",
          "authorized_spool_scrub_due_total","authorized_spool_scrubbed_total","authorized_spool_expired_attach_total","event_replay_total",
          "ensure_latency_us_total","ensure_latency_us_max","owner_acquire_latency_us_total","owner_acquire_latency_us_max",
          "execution_owner_acquire_without_primary_total","initial_primary_call_start_total",
          "validation_suspension_created_total","validation_suspension_resolved_total","validation_suspension_expired_total",
          "validation_resume_owner_acquired_total","validation_resume_owner_denied_total","validation_resume_stale_result_fenced_total",
          "validation_resume_duplicate_owner_total","validation_resume_candidate_regeneration_total",
          "validation_resume_authorized_after_deadline_total","validation_resume_spool_missing_regeneration_total",
          "authorized_spool_shadowed_by_suspension_total","runstep_expiry_rearmed_semantic_credit_total",
          "cross_step_suspension_leak_total","transient_run_step_terminalized_total","validation_suspension_failed_state_total",
          "run_step_failed_without_permanent_proof_total","run_step_permanent_failed_total",
          "baseline_reject_unstarted_step_redirected_total",
          "exact_retry_induced_primary_call_total","exact_retry_induced_critic_call_total",
          "control_publication_created_total","control_delivery_started_total",
          "control_delivery_completed_total","control_delivery_uncertain_total",
          "control_replay_without_attachment_total","control_run_step_expired_total"
        )
        self._metrics={n:0 for n in names}; self._last=None; self._last_error=None
        self._initialize()
    def _inc(self,name:str,n:int=1)->None:
        with self._metrics_lock: self._metrics[name]=self._metrics.get(name,0)+int(n)

    # Deadline authority is maintained by the single-writer ledger.
    def _deadline_metric_defaults(self) -> None:
        defaults = {
            "run_step_compute_lease_created_total": 0,
            "semantic_new_step_compute_lease_total": 0,
            "retry_run_step_deadline_extension_total": 0,
            "attachment_run_step_deadline_extension_total": 0,
            "agent_run_continuation_lease_initialized_total": 0,
            "agent_run_continuation_lease_renewed_total": 0,
            "agent_run_continuation_renewed_by_frontier_total": 0,
            "agent_run_continuation_renewed_by_tool_publication_total": 0,
            "agent_run_continuation_renewed_by_transport_total": 0,
            "agent_run_continuation_expired_total": 0,
            "run_step_compute_expired_total": 0,
            "long_tool_continuation_accepted_total": 0,
            "deadline_backfilled_agent_runs_total": 0,
            "deadline_backfilled_agent_runs_fenced_total": 0,
            "deadline_backfilled_run_steps_total": 0,
            "expiry_intent_created_total": 0,
            "expiry_intent_completed_total": 0,
            "expiry_intent_retry_total": 0,
            "expiry_intent_apply_started_total": 0,
            "expiry_intent_duplicate_commit_total": 0,
            "expiry_preflight_commit_total": 0,
            "expiry_generation_fence_reject_total": 0,
            "agent_run_reconciliation_binding_total": 0,
            "expiry_intent_full_completed_total": 0,
            "expiry_intent_baseline_unbound_completed_total": 0,
            "expiry_intent_missing_binding_post_cutover_total": 0,
        }
        with self._metrics_lock:
            for key,value in defaults.items():
                self._metrics.setdefault(key,value)

    def _deadline_metric_inc(self, key: str, amount: int = 1) -> None:
        with self._metrics_lock:
            self._metrics[key] = int(self._metrics.get(key,0)) + int(amount)

    def _activate_deadline_authority(self) -> None:
        self._deadline_metric_defaults()
        with self._write_lock:
            conn=self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                acols={str(r[1]) for r in conn.execute("PRAGMA table_info(agent_runs)")}
                scols={str(r[1]) for r in conn.execute("PRAGMA table_info(run_steps)")}
                if "last_semantic_progress_at_ms" not in acols:
                    conn.execute("ALTER TABLE agent_runs ADD COLUMN last_semantic_progress_at_ms INTEGER")
                if "continuation_idle_deadline_ms" not in acols:
                    conn.execute("ALTER TABLE agent_runs ADD COLUMN continuation_idle_deadline_ms INTEGER")
                if "compute_deadline_ms" not in scols:
                    conn.execute("ALTER TABLE run_steps ADD COLUMN compute_deadline_ms INTEGER")
                ar_before=int(conn.execute("SELECT COUNT(*) FROM agent_runs WHERE last_semantic_progress_at_ms IS NULL OR continuation_idle_deadline_ms IS NULL").fetchone()[0])
                rs_before=int(conn.execute("SELECT COUNT(*) FROM run_steps WHERE compute_deadline_ms IS NULL").fetchone()[0])
                # Historical rows derive their lease from durable historical timestamps.
                # Deployment time itself never grants a fresh logical lease.
                phase_ms=int(self.phase_max_lease_seconds*1000)
                continuation_ttl_ms=int(self.continuation_idle_ttl_seconds*1000)
                conn.execute(
                    "UPDATE run_steps SET compute_deadline_ms=MIN(created_at_ms+?,"
                    "(SELECT absolute_deadline_ms FROM agent_runs WHERE agent_run_id=run_steps.agent_run_id)) "
                    "WHERE compute_deadline_ms IS NULL",
                    (phase_ms,),
                )
                conn.execute("""
                    UPDATE agent_runs
                       SET last_semantic_progress_at_ms=COALESCE(
                             (SELECT MAX(rs.created_at_ms) FROM run_steps rs WHERE rs.agent_run_id=agent_runs.agent_run_id),
                             created_at_ms),
                           continuation_idle_deadline_ms=MIN(
                             COALESCE(
                               (SELECT MAX(rs.created_at_ms) FROM run_steps rs WHERE rs.agent_run_id=agent_runs.agent_run_id),
                               created_at_ms
                             ) + ?,
                             absolute_deadline_ms
                           )
                     WHERE last_semantic_progress_at_ms IS NULL OR continuation_idle_deadline_ms IS NULL
                """,(continuation_ttl_ms,))
                conn.execute(
                    "INSERT OR IGNORE INTO agent_run_reconciliation_state(agent_run_id,semantic_progress_generation,expiry_generation) "
                    "SELECT agent_run_id,0,NULL FROM agent_runs"
                )
                conn.execute("CREATE INDEX IF NOT EXISTS idx_runs_continuation_idle ON agent_runs(state,continuation_idle_deadline_ms)")
                conn.execute("CREATE INDEX IF NOT EXISTS idx_steps_compute_deadline ON run_steps(execution_state,compute_deadline_ms)")
                _wm_key="runtime_metadata_binding_activation_watermark_ms"
                _wm_row=conn.execute(
                    "SELECT integer_value FROM runtime_metadata_runtime_metadata WHERE metadata_key=?",
                    (_wm_key,),
                ).fetchone()
                if _wm_row is None:
                    conn.execute(
                        "INSERT INTO runtime_metadata_runtime_metadata(metadata_key,integer_value,updated_at_ms) VALUES(?,?,?)",
                        (_wm_key,RUNTIME_METADATA_BINDING_ACTIVATION_WATERMARK_MS,_now_ms()),
                    )
                elif int(_wm_row[0]) != RUNTIME_METADATA_BINDING_ACTIVATION_WATERMARK_MS:
                    raise RunLedgerError("RUNTIME_METADATA binding activation watermark mismatch")
                trigger_names = [
                    str(row[0])
                    for row in conn.execute(
                        "SELECT name FROM sqlite_master WHERE type='trigger' "
                        "AND tbl_name IN ('agent_runs','run_steps') AND name LIKE 'trg_%'"
                    )
                ]
                for name in trigger_names:
                    conn.execute(f"DROP TRIGGER IF EXISTS {name}")
                trigger_sql = (
                    f"""CREATE TRIGGER trg_deadline_agent_run_init
                    AFTER INSERT ON agent_runs
                    BEGIN
                      UPDATE agent_runs
                         SET last_semantic_progress_at_ms=NEW.created_at_ms,
                             continuation_idle_deadline_ms=MIN(NEW.created_at_ms+{continuation_ttl_ms},NEW.absolute_deadline_ms)
                       WHERE agent_run_id=NEW.agent_run_id;
                      INSERT OR IGNORE INTO agent_run_reconciliation_state(
                        agent_run_id,semantic_progress_generation,expiry_generation
                      ) VALUES(NEW.agent_run_id,0,NULL);
                    END""",
                    f"""CREATE TRIGGER trg_deadline_step_guard_agent_idle
                    BEFORE INSERT ON run_steps
                    BEGIN
                      SELECT CASE WHEN
                        (SELECT state FROM agent_runs WHERE agent_run_id=NEW.agent_run_id) <> 'OPEN'
                        OR
                        (SELECT continuation_idle_deadline_ms FROM agent_runs WHERE agent_run_id=NEW.agent_run_id) IS NULL
                        OR (SELECT continuation_idle_deadline_ms FROM agent_runs WHERE agent_run_id=NEW.agent_run_id) <= gateway_now_ms()
                        OR (SELECT absolute_deadline_ms FROM agent_runs WHERE agent_run_id=NEW.agent_run_id) <= gateway_now_ms()
                      THEN RAISE(ABORT,'agent_run_continuation_expired') END;
                    END""",
                    f"""CREATE TRIGGER trg_deadline_step_init_deadline
                    AFTER INSERT ON run_steps
                    BEGIN
                      UPDATE run_steps
                         SET compute_deadline_ms=MIN(
                               NEW.absolute_deadline_ms,
                               (SELECT absolute_deadline_ms FROM agent_runs WHERE agent_run_id=NEW.agent_run_id)
                             ),
                             absolute_deadline_ms=MIN(
                               NEW.absolute_deadline_ms,
                               (SELECT absolute_deadline_ms FROM agent_runs WHERE agent_run_id=NEW.agent_run_id)
                             )
                       WHERE run_step_id=NEW.run_step_id;
                      UPDATE agent_runs
                         SET last_semantic_progress_at_ms=NEW.created_at_ms,
                             continuation_idle_deadline_ms=MIN(NEW.created_at_ms+{continuation_ttl_ms},absolute_deadline_ms)
                       WHERE agent_run_id=NEW.agent_run_id
                         AND EXISTS (
                           SELECT 1 FROM run_steps prev
                            WHERE prev.agent_run_id=NEW.agent_run_id
                              AND prev.step_ordinal=NEW.step_ordinal-1
                              AND prev.verified_tool_frontier_digest<>NEW.verified_tool_frontier_digest
                         );
                      UPDATE agent_run_reconciliation_state
                         SET semantic_progress_generation=semantic_progress_generation+1,
                             expiry_generation=NULL
                       WHERE agent_run_id=NEW.agent_run_id
                         AND EXISTS (
                           SELECT 1 FROM run_steps prev
                            WHERE prev.agent_run_id=NEW.agent_run_id
                              AND prev.step_ordinal=NEW.step_ordinal-1
                              AND prev.verified_tool_frontier_digest<>NEW.verified_tool_frontier_digest
                         );
                    END""",
                    """CREATE TRIGGER trg_deadline_step_owner_deadline
                    BEFORE UPDATE OF execution_state ON run_steps
                    WHEN OLD.execution_state='CREATED' AND NEW.execution_state IN ('ACTING','REVIEWING')
                    BEGIN
                      SELECT CASE WHEN OLD.compute_deadline_ms IS NULL OR OLD.compute_deadline_ms <= gateway_now_ms()
                      THEN RAISE(ABORT,'run_step_expired') END;
                    END""",
                )
                for stmt in trigger_sql:
                    conn.execute(stmt)
                conn.execute("COMMIT")
            except Exception:
                try: conn.execute("ROLLBACK")
                except Exception: pass
                raise
            finally:
                conn.close()
        if ar_before:
            self._deadline_metric_inc("deadline_backfilled_agent_runs_total",ar_before)
            self._deadline_metric_inc("deadline_backfilled_agent_runs_fenced_total",ar_before)
        if rs_before: self._deadline_metric_inc("deadline_backfilled_run_steps_total",rs_before)

    def _binding_authority_activate_binding_pin_schema(self) -> None:
        """Create the immutable RunStep binding authority table."""
        with self._write_lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS runstep_binding_pins (
                        run_step_id TEXT PRIMARY KEY
                            REFERENCES run_steps(run_step_id) ON DELETE CASCADE,
                        upstream_binding_generation INTEGER NOT NULL
                            CHECK(upstream_binding_generation >= 1),
                        upstream_binding_sha256 TEXT NOT NULL
                            CHECK(length(upstream_binding_sha256) = 64),
                        created_at_ms INTEGER NOT NULL
                    )
                    """
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS "
                    "idx_runstep_binding_generation "
                    "ON runstep_binding_pins(upstream_binding_generation)"
                )
                conn.execute("COMMIT")
            except Exception:
                try:
                    conn.execute("ROLLBACK")
                except Exception:
                    pass
                raise
            finally:
                conn.close()
        self._binding_authority_verify_binding_pin_schema()

    def _binding_authority_verify_binding_pin_schema(self) -> None:
        conn = self._connect()
        try:
            columns = {
                str(r[1])
                for r in conn.execute(
                    "PRAGMA table_info(runstep_binding_pins)"
                )
            }
            expected = {
                "run_step_id",
                "upstream_binding_generation",
                "upstream_binding_sha256",
                "created_at_ms",
            }
            if columns != expected:
                raise RunLedgerError(
                    "binding-pin companion-table schema mismatch"
                )
        finally:
            conn.close()

    @staticmethod
    def _binding_authority_binding_pin(
        generation: Any,
        binding_sha256: Any,
        *,
        required: bool,
    ) -> tuple[int | None, str | None]:
        gen = None if generation is None else _safe_int(
            "upstream_binding_generation", generation, 1
        )
        digest = None if binding_sha256 is None else _require_hex64(
            "upstream_binding_sha256", binding_sha256
        )
        if (gen is None) != (digest is None):
            raise RunLedgerError(
                "upstream binding generation and digest must be supplied together"
            )
        if required and gen is None:
            raise RunLedgerError("BINDING_AUTHORITY RunStep creation requires upstream binding pin")
        return gen, digest

    def peek_existing_binding_pin(
        self, identity: Mapping[str, Any]
    ) -> dict[str, Any] | None:
        """Read-only exact identity lookup before any config reload."""
        f = self._identity_fields(identity)
        c = self._connect()
        try:
            ar = c.execute(
                "SELECT * FROM agent_runs WHERE agent_run_anchor=?",
                (f["agent_run_anchor"],),
            ).fetchone()
            if ar is None:
                return None
            self._validate_agent_row(ar, f)
            sr = c.execute(
                "SELECT * FROM run_steps WHERE run_step_key=?",
                (f["run_step_key"],),
            ).fetchone()
            if sr is None:
                return None
            self._validate_step_row(sr, f, str(ar["agent_run_id"]))
            pin = c.execute(
                "SELECT upstream_binding_generation,upstream_binding_sha256 "
                "FROM runstep_binding_pins WHERE run_step_id=?",
                (str(sr["run_step_id"]),),
            ).fetchone()
            return {
                "run_step_id": str(sr["run_step_id"]),
                "execution_state": str(sr["execution_state"]),
                "upstream_binding_generation": (
                    None if pin is None
                    else int(pin["upstream_binding_generation"])
                ),
                "upstream_binding_sha256": (
                    None if pin is None
                    else str(pin["upstream_binding_sha256"])
                ),
                "baseline_unpinned": pin is None,
            }
        finally:
            c.close()

    def pinned_upstream_binding(self, run_step_id: str) -> dict[str, Any]:
        c = self._connect()
        try:
            exists = c.execute(
                "SELECT 1 FROM run_steps WHERE run_step_id=?",
                (str(run_step_id),),
            ).fetchone()
            if exists is None:
                raise RunLedgerError("RunStep not found")
            row = c.execute(
                "SELECT upstream_binding_generation,upstream_binding_sha256 "
                "FROM runstep_binding_pins WHERE run_step_id=?",
                (str(run_step_id),),
            ).fetchone()
            if row is None:
                return {
                    "run_step_id": str(run_step_id),
                    "upstream_binding_generation": None,
                    "upstream_binding_sha256": None,
                    "baseline_unpinned": True,
                }
            return {
                "run_step_id": str(run_step_id),
                "upstream_binding_generation": int(
                    row["upstream_binding_generation"]
                ),
                "upstream_binding_sha256": str(
                    row["upstream_binding_sha256"]
                ),
                "baseline_unpinned": False,
            }
        finally:
            c.close()

    def _deadline_snapshot(self, run_step_id: str) -> dict[str,Any]:
        conn=self._connect()
        try:
            row=conn.execute("""
                SELECT rs.compute_deadline_ms,ar.continuation_idle_deadline_ms,
                       rs.step_ordinal,rs.verified_tool_frontier_digest,rs.agent_run_id
                  FROM run_steps rs JOIN agent_runs ar ON ar.agent_run_id=rs.agent_run_id
                 WHERE rs.run_step_id=?
            """,(run_step_id,)).fetchone()
            if row is None: raise RunLedgerError("run_step missing during deadline snapshot")
            return {"compute_deadline_ms":int(row["compute_deadline_ms"]),"agent_run_continuation_idle_deadline_ms":int(row["continuation_idle_deadline_ms"]),"step_ordinal":int(row["step_ordinal"]),"agent_run_id":str(row["agent_run_id"])}
        finally: conn.close()

    def _step_frontier_advance_info(self, run_step_id: str) -> tuple[bool,int|None]:
        conn=self._connect()
        try:
            row=conn.execute("SELECT agent_run_id,step_ordinal,verified_tool_frontier_digest FROM run_steps WHERE run_step_id=?",(run_step_id,)).fetchone()
            if row is None: return False,None
            prev=conn.execute("SELECT verified_tool_frontier_digest,updated_at_ms FROM run_steps WHERE agent_run_id=? AND step_ordinal=?",(str(row["agent_run_id"]),int(row["step_ordinal"])-1)).fetchone()
            if prev is None: return False,None
            return str(prev["verified_tool_frontier_digest"])!=str(row["verified_tool_frontier_digest"]),int(prev["updated_at_ms"])
        finally: conn.close()

    def require_agent_run_continuation_live(self, run_step_id: str) -> None:
        snap=self._deadline_snapshot(run_step_id)
        conn=self._connect()
        try:
            row=conn.execute("SELECT state,terminal_reason FROM agent_runs WHERE agent_run_id=?",(snap["agent_run_id"],)).fetchone()
        finally:
            conn.close()
        retirement_reason = str(row["terminal_reason"] or "") if row is not None else ""
        if retirement_reason in AGENT_RUN_RETIREMENT_REASONS:
            self._deadline_metric_inc("agent_run_continuation_expired_total")
            raise AgentRunContinuationExpired("AgentRun authority epoch has been retired")
        if int(snap["agent_run_continuation_idle_deadline_ms"]) <= _now_ms():
            self._deadline_metric_inc("agent_run_continuation_expired_total")
            raise AgentRunContinuationExpired("AgentRun semantic continuation idle lease expired")

    @staticmethod
    def _expiry_intent_id(agent_run_id: str, expiry_generation: int) -> str:
        raw=f"unified-gateway:expiry-reconciliation:{agent_run_id}:{int(expiry_generation)}".encode("utf-8")
        return "eri-"+hashlib.sha256(raw).hexdigest()[:48]

    @staticmethod
    def _publication_ids_for_agent_run_tx(c: sqlite3.Connection, agent_run_id: str) -> list[str]:
        rows=c.execute(
            """
            SELECT e.metadata_json
              FROM run_events e
              JOIN run_steps rs ON rs.run_step_id=e.run_step_id
             WHERE rs.agent_run_id=? AND e.event_type='PUBLICATION_AUTHORIZED'
             ORDER BY rs.step_ordinal,e.event_offset
            """,
            (agent_run_id,),
        ).fetchall()
        values:list[str]=[]
        for row in rows:
            try:
                meta=json.loads(str(row["metadata_json"] or "{}"))
            except Exception:
                continue
            publication_id=meta.get("publication_id") if isinstance(meta,dict) else None
            if isinstance(publication_id,str) and publication_id and publication_id not in values:
                values.append(publication_id[:256])
        return values

    def bind_progress_run(self, agent_run_id: str, progress_run_id: str) -> None:
        aid=str(agent_run_id); prid=str(progress_run_id)
        if not aid or not prid:
            raise RunLedgerError("agent/progress run binding is empty")
        now=_now_ms()
        with self._write_lock:
            c=self._connect()
            try:
                c.execute("BEGIN IMMEDIATE")
                existing=c.execute("SELECT progress_run_id FROM agent_run_reconciliation_bindings WHERE agent_run_id=?",(aid,)).fetchone()
                if existing is None:
                    c.execute(
                        "INSERT INTO agent_run_reconciliation_bindings(agent_run_id,progress_run_id,created_at_ms,updated_at_ms) VALUES(?,?,?,?)",
                        (aid,prid,now,now),
                    )
                    created=True
                elif str(existing["progress_run_id"]) != prid:
                    raise RunIdentityConflict("AgentRun ProgressLedger binding conflict")
                else:
                    c.execute("UPDATE agent_run_reconciliation_bindings SET updated_at_ms=? WHERE agent_run_id=?",(now,aid))
                    created=False
                c.execute("COMMIT")
            except Exception:
                try:c.execute("ROLLBACK")
                except Exception:pass
                raise
            finally:c.close()
        if created:
            self._deadline_metric_inc("agent_run_reconciliation_binding_total")

    def _commit_agent_run_expiry_tx(
        self,
        c: sqlite3.Connection,
        *,
        agent_run_id: str,
        now_ms: int,
        expected_generation: int | None,
    ) -> dict[str,Any] | None:
        row=c.execute("SELECT * FROM agent_runs WHERE agent_run_id=?",(agent_run_id,)).fetchone()
        if row is None:
            return None
        gen_row=c.execute(
            "SELECT semantic_progress_generation,expiry_generation FROM agent_run_reconciliation_state WHERE agent_run_id=?",
            (agent_run_id,),
        ).fetchone()
        if gen_row is None:
            raise RunLedgerError("AgentRun reconciliation generation state missing")
        retirement_reason = "agent_run_continuation_expired"
        if str(row["terminal_reason"] or "") == retirement_reason:
            generation=int(gen_row["expiry_generation"] if gen_row["expiry_generation"] is not None else gen_row["semantic_progress_generation"] or 0)
            intent=c.execute("SELECT reconciliation_intent_id FROM reconciliation_intents WHERE agent_run_id=? AND expiry_generation=?",(agent_run_id,generation)).fetchone()
            self._deadline_metric_inc("expiry_intent_duplicate_commit_total")
            return {
                "reconciliation_intent_id": str(intent[0]) if intent else self._expiry_intent_id(agent_run_id,generation),
                "agent_run_id":agent_run_id,"expiry_generation":generation,"cancelled_step_ids":[],"duplicate":True,
            }
        if str(row["state"]) != "OPEN":
            return None
        deadline=row["continuation_idle_deadline_ms"]
        if deadline is None or int(deadline)>int(now_ms):
            return None
        generation=int(gen_row["semantic_progress_generation"] or 0)
        if expected_generation is not None and int(expected_generation)!=generation:
            self._deadline_metric_inc("expiry_generation_fence_reject_total")
            return None

        cur=c.execute(
            """
            UPDATE agent_runs
               SET state='CANCELLED',updated_at_ms=?,terminal_reason=?
             WHERE agent_run_id=? AND state='OPEN'
               AND continuation_idle_deadline_ms<=?
               AND EXISTS (
                 SELECT 1 FROM agent_run_reconciliation_state g
                  WHERE g.agent_run_id=agent_runs.agent_run_id
                    AND g.semantic_progress_generation=?
               )
            """,
            (
                int(now_ms),retirement_reason,agent_run_id,int(now_ms),generation,
            ),
        )
        if cur.rowcount!=1:
            self._deadline_metric_inc("expiry_generation_fence_reject_total")
            return None
        c.execute(
            "UPDATE agent_run_reconciliation_state SET expiry_generation=? WHERE agent_run_id=? AND semantic_progress_generation=?",
            (generation,agent_run_id,generation),
        )

        active_rows=c.execute(
            "SELECT run_step_id,execution_owner_epoch FROM run_steps WHERE agent_run_id=? AND execution_state NOT IN ('COMPLETED','CANCELLED','FAILED','INTERRUPTED_OWNER_LOST') ORDER BY step_ordinal",
            (agent_run_id,),
        ).fetchall()
        cancelled:list[str]=[]
        for step in active_rows:
            step_id=str(step["run_step_id"]); old_epoch=int(step["execution_owner_epoch"]); new_epoch=old_epoch+1
            c.execute(
                "UPDATE run_steps SET execution_state='CANCELLED',execution_owner_epoch=?,detach_grace_deadline_ms=NULL,updated_at_ms=?,terminal_reason=? WHERE run_step_id=?",
                (new_epoch,int(now_ms),retirement_reason,step_id),
            )
            c.execute("UPDATE attachments SET state='CLOSED',closed_at_ms=? WHERE run_step_id=? AND state IN ('ATTACHED','DETACHED')",(int(now_ms),step_id))
            self._append(c,step_id,"STEP_CANCELLED",int(now_ms),{
                "authority":retirement_reason,"expiry_generation":generation,
                "previous_execution_owner_epoch":old_epoch,"execution_owner_epoch":new_epoch,
            })
            cancelled.append(step_id)

        latest=c.execute("SELECT run_step_id FROM run_steps WHERE agent_run_id=? ORDER BY step_ordinal DESC LIMIT 1",(agent_run_id,)).fetchone()
        if latest is not None:
            self._append(c,str(latest["run_step_id"]),"AGENT_RUN_CONTINUATION_EXPIRED",int(now_ms),{
                "authority":retirement_reason,"expiry_generation":generation,
            })

        intent_id=self._expiry_intent_id(agent_run_id,generation)
        c.execute(
            """
            INSERT OR IGNORE INTO reconciliation_intents(
                reconciliation_intent_id,agent_run_id,expiry_generation,state,created_at_ms,updated_at_ms,completed_at_ms,retry_count,last_error_code
            ) VALUES(?,?,?,'PREPARED',?,?,NULL,0,NULL)
            """,
            (intent_id,agent_run_id,generation,int(now_ms),int(now_ms)),
        )
        return {
            "reconciliation_intent_id":intent_id,"agent_run_id":agent_run_id,"expiry_generation":generation,
            "cancelled_step_ids":cancelled,"duplicate":False,
        }

    def commit_agent_run_expiry(
        self,
        agent_run_id: str,
        *,
        expected_generation: int | None=None,
        now_ms: int | None=None,
    ) -> dict[str,Any] | None:
        now=_now_ms() if now_ms is None else int(now_ms)
        with self._write_lock:
            c=self._connect()
            try:
                c.execute("BEGIN IMMEDIATE")
                result=self._commit_agent_run_expiry_tx(
                    c,agent_run_id=str(agent_run_id),now_ms=now,expected_generation=expected_generation,
                )
                c.execute("COMMIT")
            except Exception:
                try:c.execute("ROLLBACK")
                except Exception:pass
                raise
            finally:c.close()
        if result is not None and not bool(result.get("duplicate")):
            self._deadline_metric_inc("expiry_intent_created_total")
            self._deadline_metric_inc("agent_run_continuation_expired_total")
        return result

    def preflight_agent_run_anchor(self, agent_run_anchor: str, *, now_ms: int | None=None) -> None:
        """Fence an expired AgentRun before Execution Graph can consume a tool result."""
        anchor=_require_hex64("agent_run_anchor",agent_run_anchor)
        now=_now_ms() if now_ms is None else int(now_ms)
        committed=False
        with self._write_lock:
            c=self._connect()
            try:
                c.execute("BEGIN IMMEDIATE")
                row=c.execute("SELECT * FROM agent_runs WHERE agent_run_anchor=?",(anchor,)).fetchone()
                if row is None:
                    c.execute("COMMIT"); return
                if str(row["terminal_reason"] or "") in AGENT_RUN_RETIREMENT_REASONS:
                    c.execute("COMMIT")
                    raise AgentRunContinuationExpired("AgentRun authority epoch has been retired")
                if str(row["state"]) == "OPEN" and row["continuation_idle_deadline_ms"] is not None and int(row["continuation_idle_deadline_ms"])<=now:
                    gen=c.execute(
                        "SELECT semantic_progress_generation FROM agent_run_reconciliation_state WHERE agent_run_id=?",
                        (str(row["agent_run_id"]),),
                    ).fetchone()
                    if gen is None:
                        raise RunLedgerError("AgentRun reconciliation generation state missing")
                    result=self._commit_agent_run_expiry_tx(
                        c,agent_run_id=str(row["agent_run_id"]),now_ms=now,
                        expected_generation=int(gen["semantic_progress_generation"] or 0),
                    )
                    committed=result is not None
                c.execute("COMMIT")
            except AgentRunContinuationExpired:
                try:c.execute("ROLLBACK")
                except Exception:pass
                raise
            except Exception:
                try:c.execute("ROLLBACK")
                except Exception:pass
                raise
            finally:c.close()
        if committed:
            self._deadline_metric_inc("expiry_intent_created_total")
            self._deadline_metric_inc("agent_run_continuation_expired_total")
            self._deadline_metric_inc("expiry_preflight_commit_total")
            raise AgentRunContinuationExpired("AgentRun semantic continuation idle lease expired")

    def resolve_agent_run_anchor(
        self,
        agent_run_anchor: str,
        *,
        permit_successor: bool,
        now_ms: int | None = None,
    ) -> dict[str, Any]:
        """Resolve a live authority epoch without reviving an expired AgentRun.

        Tool continuations are fenced to the original AgentRun. A fresh client
        invocation without recovered tool authority may advance to one
        deterministic successor after the predecessor is atomically expired.
        Concurrent retries resolve to the same successor anchor.
        """
        base_anchor = _require_hex64("agent_run_anchor", agent_run_anchor)
        candidate_anchor = base_anchor
        now = _now_ms() if now_ms is None else int(now_ms)
        predecessor_agent_run_id: str | None = None
        superseded_agent_run_ids: list[str] = []
        current_agent_run_id: str | None = None
        expiry_commits = 0
        reject_expired = False
        with self._write_lock:
            c = self._connect()
            try:
                c.execute("BEGIN IMMEDIATE")
                for _ in range(64):
                    row = c.execute(
                        "SELECT * FROM agent_runs WHERE agent_run_anchor=?",
                        (candidate_anchor,),
                    ).fetchone()
                    if row is None:
                        current_agent_run_id = None
                        break
                    if (
                        str(row["state"]) == "OPEN"
                        and row["continuation_idle_deadline_ms"] is not None
                        and int(row["continuation_idle_deadline_ms"]) <= now
                    ):
                        generation = c.execute(
                            "SELECT semantic_progress_generation FROM agent_run_reconciliation_state WHERE agent_run_id=?",
                            (str(row["agent_run_id"]),),
                        ).fetchone()
                        if generation is None:
                            raise RunLedgerError("AgentRun reconciliation generation state missing")
                        committed = self._commit_agent_run_expiry_tx(
                            c,
                            agent_run_id=str(row["agent_run_id"]),
                            now_ms=now,
                            expected_generation=int(generation["semantic_progress_generation"] or 0),
                        )
                        expiry_commits += int(committed is not None)
                        row = c.execute(
                            "SELECT * FROM agent_runs WHERE agent_run_anchor=?",
                            (candidate_anchor,),
                        ).fetchone()
                        if row is None:
                            raise RunLedgerError("expired AgentRun disappeared during anchor resolution")
                    expired = (
                        str(row["state"]) == "CANCELLED"
                        and str(row["terminal_reason"] or "") in AGENT_RUN_RETIREMENT_REASONS
                    )
                    if not expired:
                        current_agent_run_id = str(row["agent_run_id"])
                        break
                    if not permit_successor:
                        reject_expired = True
                        break
                    predecessor_agent_run_id = str(row["agent_run_id"])
                    superseded_agent_run_ids.append(predecessor_agent_run_id)
                    successor_anchor = hashlib.sha256(
                        (
                            "agent-run-successor\0"
                            + candidate_anchor
                            + "\0"
                            + predecessor_agent_run_id
                        ).encode("utf-8")
                    ).hexdigest()
                    linked_successor_id = str(row["superseded_by_agent_run_id"] or "")
                    if linked_successor_id:
                        linked = c.execute(
                            "SELECT agent_run_anchor FROM agent_runs WHERE agent_run_id=?",
                            (linked_successor_id,),
                        ).fetchone()
                        if linked is None or str(linked["agent_run_anchor"]) != successor_anchor:
                            raise RunIdentityConflict("AgentRun successor lineage conflict")
                    candidate_anchor = successor_anchor
                else:
                    raise RunLedgerError("AgentRun successor chain exceeds safety bound")
                c.execute("COMMIT")
            except Exception:
                try:
                    c.execute("ROLLBACK")
                except Exception:
                    pass
                raise
            finally:
                c.close()
        for _ in range(expiry_commits):
            self._deadline_metric_inc("expiry_intent_created_total")
            self._deadline_metric_inc("agent_run_continuation_expired_total")
            self._deadline_metric_inc("expiry_preflight_commit_total")
        if reject_expired:
            raise AgentRunContinuationExpired("AgentRun semantic continuation idle lease expired")
        return {
            "agent_run_anchor": candidate_anchor,
            "base_agent_run_anchor": base_anchor,
            "predecessor_agent_run_id": predecessor_agent_run_id,
            "superseded_agent_run_ids": superseded_agent_run_ids,
            "current_agent_run_id": current_agent_run_id,
            "superseded": candidate_anchor != base_anchor,
        }

    def resolve_authorized_publication_owner(
        self,
        publication_ids: Iterable[str],
    ) -> dict[str, Any] | None:
        """Resolve tool publication provenance through the SQLite authority.

        Execution Graph owns opaque tool-call matching, but it must not decide
        whether a matched call belongs to a live or expired AgentRun merely from
        the conversation anchor.  PUBLICATION_AUTHORIZED is the atomic durable
        point that binds a publication to one RunStep and therefore one
        AgentRun.  All publications in one result frontier must resolve to the
        same AgentRun lifecycle.
        """
        requested = {str(value) for value in publication_ids if isinstance(value, str) and value}
        if not requested:
            return None
        if len(requested) > 64 or any(len(value.encode("utf-8")) > 256 for value in requested):
            raise RunIdentityConflict("invalid publication provenance set")
        matches: dict[str, tuple[str, str]] = {}
        c = self._connect()
        try:
            rows = c.execute(
                "SELECT re.run_step_id,rs.agent_run_id,re.metadata_json "
                "FROM run_events re JOIN run_steps rs ON rs.run_step_id=re.run_step_id "
                "WHERE re.event_type='PUBLICATION_AUTHORIZED'"
            ).fetchall()
            for row in rows:
                try:
                    metadata = json.loads(str(row["metadata_json"] or "{}"))
                except (TypeError, ValueError, json.JSONDecodeError):
                    continue
                publication_id = metadata.get("publication_id")
                if publication_id not in requested:
                    continue
                owner = (str(row["run_step_id"]), str(row["agent_run_id"]))
                previous = matches.get(str(publication_id))
                if previous is not None and previous != owner:
                    raise RunIdentityConflict("publication provenance is not unique")
                matches[str(publication_id)] = owner
        finally:
            c.close()
        if set(matches) != requested:
            return None
        agent_run_ids = {owner[1] for owner in matches.values()}
        if len(agent_run_ids) != 1:
            raise RunIdentityConflict("tool result frontier crosses AgentRun lifecycles")
        return {
            "agent_run_id": next(iter(agent_run_ids)),
            "run_step_ids": sorted({owner[0] for owner in matches.values()}),
            "publication_ids": sorted(requested),
        }

    def bound_progress_run_id(self, agent_run_id: str) -> str | None:
        """Return the progress run already bound to an AgentRun, if one exists."""
        c = self._connect()
        try:
            row = c.execute(
                "SELECT progress_run_id FROM agent_run_reconciliation_bindings WHERE agent_run_id=?",
                (str(agent_run_id),),
            ).fetchone()
        finally:
            c.close()
        if row is None or not row["progress_run_id"]:
            return None
        return str(row["progress_run_id"])

    def admit_closed_tool_receipt(
        self,
        graph: Any,
        *,
        publication_ids: Iterable[str],
        request_body: Mapping[str, Any] | bytes | bytearray | memoryview,
        plan: Mapping[str, Any],
        expected_generation: int | None = None,
        identity_constraint: Mapping[str, str] | None = None,
    ) -> dict[str, Any]:
        """Serialize closed-receipt admission against cancel and expiry.

        The linearization point is this connection's BEGIN IMMEDIATE, held
        through the Graph replace. A cancel or expiry that committed before
        the barrier is re-read and rejected. A receipt whose Graph replace
        finishes first remains the collected fact; a later cancel does not
        retract it. This is not a joint SQLite and Graph-file transaction.
        After replace, a later barrier, connection, or directory failure must
        not be reported as a Graph rollback.

        The method does not renew continuation, generation, lease, or request
        activity, and it does not acquire an ACT owner. The only caller is the
        controller wiring; publication ids come from the Graph peek, not from
        the client.
        """
        with self._write_lock:
            c = self._connect()
            try:
                c.execute("BEGIN IMMEDIATE")
                supplied = sorted({str(value) for value in publication_ids if isinstance(value, str) and value})
                bound = graph.bind_closed_tool_receipt(
                    request_body, plan, identity_constraint=identity_constraint,
                )
                if not isinstance(bound, dict) or bound.get("admissible") is not True:
                    c.execute("ROLLBACK")
                    return {
                        "admitted": False,
                        "reason": str((bound or {}).get("reason") or "closed_receipt_unknown"),
                        "graph_persisted": False,
                    }
                verified_ids = list(bound.get("publication_ids") or [])
                if supplied != verified_ids:
                    c.execute("ROLLBACK")
                    return {"admitted": False, "reason": "closed_receipt_stale_plan", "graph_persisted": False}
                verdict = self._read_closed_receipt_lifecycle(
                    c, verified_ids, expected_generation, raise_not_live=False,
                )
                if not verdict["live"]:
                    c.execute("ROLLBACK")
                    return {"admitted": False, "reason": verdict["reason"], "graph_persisted": False}
                result = graph.commit_closed_tool_receipt(
                    plan=plan,
                    request_body=request_body,
                    lifecycle_assert=lambda: self._read_closed_receipt_lifecycle(
                        c, verified_ids, int(verdict["semantic_progress_generation"]), raise_not_live=True,
                    ),
                    identity_constraint=identity_constraint,
                )
                c.execute("COMMIT")
                if isinstance(result, dict):
                    result["agent_run_id"] = verdict["agent_run_id"]
                    result["confirming_attachment_epochs"] = verdict.get("confirming_attachment_epochs") or []
                return result
            except Exception:
                try:
                    c.execute("ROLLBACK")
                except Exception:
                    pass
                raise
            finally:
                c.close()

    def _read_closed_receipt_lifecycle(
        self,
        c: sqlite3.Connection,
        publication_ids: Iterable[str],
        expected_generation: int | None,
        *,
        raise_not_live: bool,
    ) -> dict[str, Any]:
        now = _now_ms()
        requested = {str(value) for value in publication_ids if isinstance(value, str) and value}
        reason = None
        agent_run_id = None
        generation = None
        epochs: list[int] = []
        if not requested:
            reason = "publication_owner_missing"
        else:
            matches: dict[str, tuple[str, str]] = {}
            rows = c.execute(
                "SELECT re.run_step_id,rs.agent_run_id,re.metadata_json "
                "FROM run_events re JOIN run_steps rs ON rs.run_step_id=re.run_step_id "
                "WHERE re.event_type='PUBLICATION_AUTHORIZED'"
            ).fetchall()
            for row in rows:
                try:
                    metadata = json.loads(str(row["metadata_json"] or "{}"))
                except (TypeError, ValueError, json.JSONDecodeError):
                    continue
                publication_id = metadata.get("publication_id")
                if publication_id not in requested:
                    continue
                owner = (str(row["run_step_id"]), str(row["agent_run_id"]))
                previous = matches.get(str(publication_id))
                if previous is not None and previous != owner:
                    reason = "publication_owner_not_unique"
                    break
                matches[str(publication_id)] = owner
            if reason is None and set(matches) != requested:
                reason = "publication_owner_missing"
            if reason is None:
                agent_ids = {item[1] for item in matches.values()}
                if len(agent_ids) != 1:
                    reason = "publication_owner_mixed"
                else:
                    agent_run_id = next(iter(agent_ids))
                    run = c.execute(
                        "SELECT state,terminal_reason,continuation_idle_deadline_ms,absolute_deadline_ms "
                        "FROM agent_runs WHERE agent_run_id=?",
                        (agent_run_id,),
                    ).fetchone()
                    gen_row = c.execute(
                        "SELECT semantic_progress_generation FROM agent_run_reconciliation_state WHERE agent_run_id=?",
                        (agent_run_id,),
                    ).fetchone()
                    if run is None or gen_row is None:
                        reason = "agent_run_not_live"
                    else:
                        generation = int(gen_row["semantic_progress_generation"] or 0)
                        if expected_generation is not None and int(expected_generation) != generation:
                            reason = "stale_generation"
                        elif str(run["state"]) != "OPEN" or str(run["terminal_reason"] or "") in AGENT_RUN_RETIREMENT_REASONS:
                            reason = "agent_run_not_live"
                        elif run["continuation_idle_deadline_ms"] is None or int(run["continuation_idle_deadline_ms"]) <= now:
                            reason = "deadline_passed"
                        elif run["absolute_deadline_ms"] is None or int(run["absolute_deadline_ms"]) <= now:
                            reason = "deadline_passed"
                        else:
                            for step_id in sorted({item[0] for item in matches.values()}):
                                step = c.execute(
                                    "SELECT execution_state FROM run_steps WHERE run_step_id=?",
                                    (step_id,),
                                ).fetchone()
                                delivery = c.execute(
                                    "SELECT delivery_state,receipt_hash,active_attachment_epoch "
                                    "FROM delivery_records WHERE run_step_id=?",
                                    (step_id,),
                                ).fetchone()
                                if step is None or str(step["execution_state"]) in {"CANCELLED", "FAILED", "INTERRUPTED_OWNER_LOST"}:
                                    reason = "step_cancelled"
                                    break
                                if delivery is None or str(delivery["delivery_state"]) != "CONFIRMED" or not delivery["receipt_hash"]:
                                    reason = "delivery_unconfirmed"
                                    break
                                epoch = int(delivery["active_attachment_epoch"] or 0)
                                attachment = c.execute(
                                    "SELECT state FROM attachments WHERE run_step_id=? AND attachment_epoch=?",
                                    (step_id, epoch),
                                ).fetchone()
                                if attachment is None or str(attachment["state"]) != "CLOSED":
                                    reason = "attachment_epoch_not_confirmed"
                                    break
                                epochs.append(epoch)
        verdict = {
            "live": reason is None,
            "reason": reason,
            "agent_run_id": agent_run_id,
            "semantic_progress_generation": generation,
            "confirming_attachment_epochs": epochs,
            "checked_at_ms": now,
        }
        if raise_not_live and reason is not None:
            raise ClosedReceiptNotLive(reason)
        return verdict

    def expired_agent_runs(self, *, now_ms: int | None=None, limit: int=128) -> list[dict[str,Any]]:
        now=_now_ms() if now_ms is None else int(now_ms)
        c=self._connect()
        try:
            rows=c.execute(
                """
                SELECT ar.agent_run_id,g.semantic_progress_generation,ar.continuation_idle_deadline_ms
                  FROM agent_runs ar
                  JOIN agent_run_reconciliation_state g ON g.agent_run_id=ar.agent_run_id
                 WHERE ar.state='OPEN' AND ar.continuation_idle_deadline_ms IS NOT NULL AND ar.continuation_idle_deadline_ms<=?
                 ORDER BY ar.continuation_idle_deadline_ms,ar.agent_run_id LIMIT ?
                """,
                (now,max(1,min(int(limit),1024))),
            ).fetchall()
            return [
                {"agent_run_id":str(r["agent_run_id"]),"semantic_progress_generation":int(r["semantic_progress_generation"] or 0),"continuation_idle_deadline_ms":int(r["continuation_idle_deadline_ms"])}
                for r in rows
            ]
        finally:c.close()

    def unfinished_expiry_intents(
        self,
        *,
        limit: int = 128,
        agent_run_id: str | None = None,
    ) -> list[dict[str,Any]]:
        c=self._connect()
        try:
            rows=c.execute(
                """
                SELECT i.*,b.progress_run_id,ar.created_at_ms AS agent_run_created_at_ms,
                       d.completion_disposition
                  FROM reconciliation_intents i
                  JOIN agent_runs ar ON ar.agent_run_id=i.agent_run_id
                  LEFT JOIN agent_run_reconciliation_bindings b ON b.agent_run_id=i.agent_run_id
                  LEFT JOIN reconciliation_intent_completion_dispositions d
                    ON d.reconciliation_intent_id=i.reconciliation_intent_id
                 WHERE i.state<>'COMPLETED'
                   AND (? IS NULL OR i.agent_run_id=?)
                 ORDER BY i.created_at_ms,i.reconciliation_intent_id LIMIT ?
                """,
                (
                    str(agent_run_id) if agent_run_id is not None else None,
                    str(agent_run_id) if agent_run_id is not None else None,
                    max(1,min(int(limit),1024)),
                ),
            ).fetchall()
            out=[]
            for row in rows:
                item={k:row[k] for k in row.keys()}
                item["publication_ids"]=self._publication_ids_for_agent_run_tx(c,str(row["agent_run_id"]))
                out.append(item)
            return out
        finally:c.close()

    def mark_expiry_intent_applying(self, reconciliation_intent_id: str, *, now_ms: int | None=None) -> None:
        now=_now_ms() if now_ms is None else int(now_ms)
        with self._write_lock:
            c=self._connect()
            try:
                c.execute("BEGIN IMMEDIATE")
                c.execute("UPDATE reconciliation_intents SET state='APPLYING',updated_at_ms=?,last_error_code=NULL WHERE reconciliation_intent_id=? AND state<>'COMPLETED'",(now,str(reconciliation_intent_id)))
                c.execute("COMMIT")
            except Exception:
                try:c.execute("ROLLBACK")
                except Exception:pass
                raise
            finally:c.close()
        self._deadline_metric_inc("expiry_intent_apply_started_total")

    def mark_expiry_intent_completed(
        self,
        reconciliation_intent_id: str,
        *,
        disposition: str = "FULL_APPLIED",
        now_ms: int | None = None,
    ) -> None:
        now=_now_ms() if now_ms is None else int(now_ms)
        disp=str(disposition or "")
        if disp not in EXPIRY_COMPLETION_DISPOSITIONS:
            raise RunLedgerError("invalid expiry completion disposition")
        changed=False
        with self._write_lock:
            c=self._connect()
            try:
                c.execute("BEGIN IMMEDIATE")
                row=c.execute(
                    "SELECT state FROM reconciliation_intents WHERE reconciliation_intent_id=?",
                    (str(reconciliation_intent_id),),
                ).fetchone()
                if row is None:
                    raise RunLedgerError("expiry reconciliation intent missing")
                existing=c.execute(
                    "SELECT completion_disposition FROM reconciliation_intent_completion_dispositions "
                    "WHERE reconciliation_intent_id=?",
                    (str(reconciliation_intent_id),),
                ).fetchone()
                if existing is not None and str(existing[0]) != disp:
                    raise RunLedgerError("expiry completion disposition conflict")
                c.execute(
                    "INSERT OR IGNORE INTO reconciliation_intent_completion_dispositions("
                    "reconciliation_intent_id,completion_disposition,recorded_at_ms) VALUES(?,?,?)",
                    (str(reconciliation_intent_id),disp,now),
                )
                cur=c.execute(
                    "UPDATE reconciliation_intents SET state='COMPLETED',updated_at_ms=?,completed_at_ms=?,"
                    "last_error_code=NULL WHERE reconciliation_intent_id=? AND state<>'COMPLETED'",
                    (now,now,str(reconciliation_intent_id)),
                )
                changed=bool(cur.rowcount)
                c.execute("COMMIT")
            except Exception:
                try:c.execute("ROLLBACK")
                except Exception:pass
                raise
            finally:c.close()
        if changed:
            self._deadline_metric_inc("expiry_intent_completed_total")
            if disp == "FULL_APPLIED":
                self._deadline_metric_inc("expiry_intent_full_completed_total")
            elif disp == "BASELINE_UNBOUND_PROGRESS_BINDING":
                self._deadline_metric_inc("expiry_intent_baseline_unbound_completed_total")

    def runtime_metadata_binding_activation_watermark_ms(self) -> int:
        c=self._connect()
        try:
            row=c.execute(
                "SELECT integer_value FROM runtime_metadata_runtime_metadata "
                "WHERE metadata_key='runtime_metadata_binding_activation_watermark_ms'"
            ).fetchone()
            if row is None:
                raise RunLedgerError("RUNTIME_METADATA binding activation watermark missing")
            return int(row[0])
        finally:
            c.close()

    def classify_missing_progress_binding(self, agent_run_created_at_ms: int) -> str:
        created=int(agent_run_created_at_ms)
        watermark=self.runtime_metadata_binding_activation_watermark_ms()
        if created <= 0 or created >= watermark:
            self._deadline_metric_inc("expiry_intent_missing_binding_post_cutover_total")
            raise ProgressBindingMissingPostCutover(
                "post-cutover AgentRun is missing exact ProgressRun binding"
            )
        return "BASELINE_UNBOUND_PROGRESS_BINDING"

    def mark_expiry_intent_retryable(self, reconciliation_intent_id: str, error_code: str, *, now_ms: int | None=None) -> None:
        now=_now_ms() if now_ms is None else int(now_ms)
        code=str(error_code or "RECONCILIATION_APPLY_FAILED")[:128]
        with self._write_lock:
            c=self._connect()
            try:
                c.execute("BEGIN IMMEDIATE")
                c.execute("UPDATE reconciliation_intents SET state='RETRYABLE_ERROR',updated_at_ms=?,retry_count=retry_count+1,last_error_code=? WHERE reconciliation_intent_id=? AND state<>'COMPLETED'",(now,code,str(reconciliation_intent_id)))
                c.execute("COMMIT")
            except Exception:
                try:c.execute("ROLLBACK")
                except Exception:pass
                raise
            finally:c.close()
        self._deadline_metric_inc("expiry_intent_retry_total")

    def expiry_pressure_status(self, *, now_ms: int | None=None) -> dict[str,Any]:
        now=_now_ms() if now_ms is None else int(now_ms)
        c=self._connect()
        try:
            open_runs=int(c.execute("SELECT COUNT(*) FROM agent_runs WHERE state='OPEN'").fetchone()[0])
            per_actor={str(r[0]):int(r[1]) for r in c.execute("SELECT actor_identity,COUNT(*) FROM agent_runs WHERE state='OPEN' GROUP BY actor_identity")}
            backlog=int(c.execute("SELECT COUNT(*) FROM reconciliation_intents WHERE state<>'COMPLETED'").fetchone()[0])
            oldest=c.execute("SELECT MIN(created_at_ms) FROM reconciliation_intents WHERE state<>'COMPLETED'").fetchone()[0]
            completed_lag=c.execute("SELECT MAX(completed_at_ms-created_at_ms) FROM reconciliation_intents WHERE state='COMPLETED' AND completed_at_ms IS NOT NULL").fetchone()[0]
            retries=int(c.execute("SELECT COALESCE(SUM(retry_count),0) FROM reconciliation_intents").fetchone()[0])
            errors=int(c.execute("SELECT COUNT(*) FROM reconciliation_intents WHERE last_error_code IS NOT NULL").fetchone()[0])
            full_completed=int(c.execute(
                "SELECT COUNT(*) FROM reconciliation_intent_completion_dispositions WHERE completion_disposition='FULL_APPLIED'"
            ).fetchone()[0])
            baseline_completed=int(c.execute(
                "SELECT COUNT(*) FROM reconciliation_intent_completion_dispositions WHERE completion_disposition='BASELINE_UNBOUND_PROGRESS_BINDING'"
            ).fetchone()[0])
            post_cutover_missing=int(c.execute(
                "SELECT COUNT(*) FROM reconciliation_intents WHERE last_error_code='PROGRESS_BINDING_MISSING_POST_CUTOVER'"
            ).fetchone()[0])
            watermark_row=c.execute(
                "SELECT integer_value FROM runtime_metadata_runtime_metadata WHERE metadata_key='runtime_metadata_binding_activation_watermark_ms'"
            ).fetchone()
            watermark=0 if watermark_row is None else int(watermark_row[0])
        finally:c.close()
        db_bytes=self.db_path.stat().st_size if self.db_path.exists() else 0
        wal=Path(str(self.db_path)+"-wal")
        wal_bytes=wal.stat().st_size if wal.exists() else 0
        return {
            "open_runs":open_runs,
            "per_actor_open_run_count":dict(sorted(per_actor.items())),
            "expiry_intent_backlog":backlog,
            "expiry_intent_oldest_age_ms":0 if oldest is None else max(0,now-int(oldest)),
            "expiry_intent_completion_lag_ms_max":0 if completed_lag is None else max(0,int(completed_lag)),
            "expiry_intent_retry_total":retries,
            "expiry_intent_error_total":errors,
            "expiry_intent_full_completed_total":full_completed,
            "expiry_intent_baseline_unbound_completed_total":baseline_completed,
            "expiry_intent_missing_binding_post_cutover_total":post_cutover_missing,
            "runtime_metadata_binding_activation_watermark_ms":watermark,
            "run_ledger_db_bytes":int(db_bytes),
            "run_ledger_wal_bytes":int(wal_bytes),
            "wal_store_bytes":int(db_bytes+wal_bytes),
        }

    def commit_authorized_spool(
        self,run_step_id:str,execution_owner_epoch:int,*,candidate_hash:str,
        authorized_spool_ref:str,spool_sha256:str,spool_bytes:int,expires_at_ms:int,
        publication_metadata:Mapping[str,Any],
    )->dict[str,Any]:
        """Commit authorization with atomic semantic-continuation renewal.

        For a tool-bearing candidate, PUBLICATION_AUTHORIZED, durable delivery
        metadata, Step completion, and the AgentRun 24h continuation renewal
        commit in one SQLite transaction. Text-only authorization never renews.
        """
        # entered_at_ms only validates the caller-supplied spool expiry floor.
        # It is not the authorization event clock: the Python writer lock and
        # SQLite BEGIN IMMEDIATE can both outlive the Step deadline.
        entered_at_ms=_now_ms(); cand=_require_hex64("candidate_hash",candidate_hash); spool_sha=_require_hex64("spool_sha256",spool_sha256)
        nbytes=_safe_int("spool_bytes",spool_bytes,0); expires=_safe_int("expires_at_ms",expires_at_ms,entered_at_ms+1)
        if nbytes>AUTHORIZED_SPOOL_MAX_BYTES:
            self._inc("authorized_spool_too_large_total"); raise RunOwnerConflict("authorized_spool_too_large")
        ref=str(authorized_spool_ref or "")
        if not ref or len(ref.encode("utf-8"))>512: raise RunOwnerConflict("invalid authorized spool ref")
        bounded_meta={k:publication_metadata.get(k) for k in ("publication_id","execution_id","node_id","branch_id","parent_node_id","identity_authority","candidate_tool_call_count","candidate_is_stream") if k in publication_metadata}
        tool_count=_safe_int("candidate_tool_call_count",publication_metadata.get("candidate_tool_call_count",0),0)
        renewed=False; renewed_deadline=None; expired=False
        with self._write_lock:
            c=self._connect()
            try:
                c.execute("BEGIN IMMEDIATE")
                # Authorization clock: read only after this connection holds the
                # SQLite write transaction.  The deadline check and the new
                # authorization writes share that transaction.  COMMIT is the
                # durable point.  This does not promise a millisecond fsync,
                # thread preemption, or a GPU stop.
                authorization_now_ms=_now_ms()
                # A completed delivery is a replay, not a new authorization.
                # _owner_row rejects every terminal state, so this identity check
                # has to happen first.  It writes no timestamp and does not
                # consult the Step deadline.  replay_snapshot is the read path
                # used after this commit.
                preview=c.execute("SELECT * FROM run_steps WHERE run_step_id=?",(run_step_id,)).fetchone()
                if preview is None: raise RunLedgerError("run_step missing")
                existing=c.execute("SELECT * FROM delivery_records WHERE run_step_id=?",(run_step_id,)).fetchone()
                if str(preview["execution_state"])=="COMPLETED" and existing is not None:
                    if int(preview["execution_owner_epoch"])!=int(execution_owner_epoch):
                        raise RunOwnerConflict("stale execution_owner_epoch")
                    if str(preview["candidate_hash"] or "")!=cand or str(existing["spool_sha256"])!=spool_sha:
                        raise RunOwnerConflict("conflicting authorized spool")
                    c.execute("COMMIT")
                    return {"idempotent":True,"payload_event_offset":self.authorized_payload_event_offset(run_step_id),"agent_run_continuation_renewed":False}
                r=self._owner_row(c,run_step_id,execution_owner_epoch); state=str(r["execution_state"])
                deadline=int(r["compute_deadline_ms"] or r["absolute_deadline_ms"] or 0)
                # The immutable RunStep deadline is fenced
                # inside the publication durable-point transaction, against the
                # post-lock clock.  Expiry rejects a new authorization.
                # trg_deadline_step_owner_deadline fences CREATED to
                # ACTING/REVIEWING only, so this check is the publication fence.
                if deadline<=authorization_now_ms:
                    raise RunStepExpired("RunStep compute deadline expired before publication durable point")
                if state!="REVIEWING": raise RunOwnerConflict(f"authorization requires REVIEWING state, actual={state}")
                if existing is not None: raise RunOwnerConflict("delivery record already exists before authorization")
                if tool_count>0:
                    ar=c.execute("SELECT state,continuation_idle_deadline_ms,absolute_deadline_ms FROM agent_runs WHERE agent_run_id=?",(str(r["agent_run_id"]),)).fetchone()
                    if ar is None: raise RunLedgerError("AgentRun missing during tool publication authorization")
                    if str(ar["state"])!="OPEN": raise RunLedgerError("AgentRun is terminal during tool publication authorization")
                    if ar["continuation_idle_deadline_ms"] is None or int(ar["continuation_idle_deadline_ms"])<=authorization_now_ms:
                        expired=True
                        raise AgentRunContinuationExpired("AgentRun semantic continuation idle lease expired")
                c.execute("UPDATE run_steps SET execution_state='AUTHORIZED',candidate_hash=?,authorized_spool_ref=?,detach_grace_deadline_ms=NULL,updated_at_ms=?,terminal_reason=NULL WHERE run_step_id=?",(cand,ref,authorization_now_ms,run_step_id))
                c.execute("INSERT INTO delivery_records(run_step_id,candidate_hash,delivery_state,authorized_spool_ref,spool_sha256,spool_bytes,active_attachment_epoch,started_at_ms,confirmed_at_ms,uncertain_at_ms,receipt_hash,expires_at_ms) VALUES(?,?, 'NOT_STARTED',?,?,?,?,NULL,NULL,NULL,NULL,?)",(run_step_id,cand,ref,spool_sha,nbytes,int(r["active_attachment_epoch"]),expires))
                auth_off=self._append(c,run_step_id,"PUBLICATION_AUTHORIZED",authorization_now_ms,{"execution_owner_epoch":int(execution_owner_epoch),"candidate_hash":cand,"authorized_spool_ref":ref,"spool_sha256":spool_sha,"spool_bytes":nbytes,**bounded_meta})
                if tool_count>0:
                    renewed_deadline=min(
                        authorization_now_ms+int(self.continuation_idle_ttl_seconds*1000),
                        int(ar["absolute_deadline_ms"]),
                    )
                    cur=c.execute(
                        "UPDATE agent_runs SET last_semantic_progress_at_ms=?,continuation_idle_deadline_ms=?,updated_at_ms=MAX(updated_at_ms,?) WHERE agent_run_id=? AND state='OPEN'",
                        (authorization_now_ms,renewed_deadline,authorization_now_ms,str(r["agent_run_id"])),
                    )
                    if cur.rowcount!=1:
                        expired=True
                        raise AgentRunContinuationExpired("AgentRun semantic continuation idle lease expired")
                    c.execute(
                        "UPDATE agent_run_reconciliation_state SET semantic_progress_generation=semantic_progress_generation+1,expiry_generation=NULL WHERE agent_run_id=?",
                        (str(r["agent_run_id"]),),
                    )
                    self._append(c,run_step_id,"AUDIT_NOTICE",authorization_now_ms,{"kind":"AGENT_RUN_CONTINUATION_RENEWED_TOOL_PUBLICATION","authority":"authorized-open-tool-call","deadline_policy":"deadline-authority/2","continuation_idle_deadline_ms":renewed_deadline})
                    lineage=hashlib.sha256(json.dumps({
                        "agent_run_id":str(r["agent_run_id"]),
                        "from_run_step_id":run_step_id,
                        "owner_epoch":int(execution_owner_epoch),
                        "candidate_hash":cand,
                    },sort_keys=True,separators=(",",":")).encode("utf-8")).hexdigest()
                    c.execute(
                        "INSERT INTO run_step_rollovers(rollover_id,agent_run_id,from_run_step_id,to_run_step_id,expected_from_owner_epoch,rollover_state,parent_deadline_ms,child_deadline_ms,async_attach_deadline_ms,lineage_sha256,created_at_ms,updated_at_ms,reason) "
                        "VALUES(?,?,?,NULL,?,'LEASE_RELEASED_WAITING_ATTACH',?,NULL,?,?,?,?,?)",
                        ("ro-"+uuid4().hex,str(r["agent_run_id"]),run_step_id,int(execution_owner_epoch),int(ar["absolute_deadline_ms"]),renewed_deadline,lineage,authorization_now_ms,authorization_now_ms,"AUTHORIZED_TOOL_CALL"),
                    )
                    renewed=True
                payload_off=self._append(c,run_step_id,"AUTHORIZED_PAYLOAD_READY",authorization_now_ms,{"candidate_hash":cand,"authorized_spool_ref":ref,"spool_sha256":spool_sha,"spool_bytes":nbytes,"publication_authorized_event_offset":auth_off})
                c.execute("UPDATE run_events SET event_class='AUTHORIZED_DELIVERY',payload_ref=?,payload_sha256=? WHERE run_step_id=? AND event_offset=?",(ref,cand,run_step_id,payload_off))
                lease_state="LEASE_RELEASED_WAITING_ATTACH" if tool_count>0 else "RELEASED_TERMINAL"
                c.execute("UPDATE run_steps SET execution_state='COMPLETED',lease_state=?,updated_at_ms=? WHERE run_step_id=?",(lease_state,authorization_now_ms,run_step_id))
                self._append(c,run_step_id,"STEP_COMPLETED",authorization_now_ms,{"execution_owner_epoch":int(execution_owner_epoch),"candidate_hash":cand,"delivery_state":"NOT_STARTED"})
                c.execute("COMMIT")
            except Exception:
                try:c.execute("ROLLBACK")
                except Exception:pass
                self._inc("authorized_spool_commit_error_total"); self._inc("owner_state_transition_error_total")
                if expired: self._deadline_metric_inc("agent_run_continuation_expired_total")
                raise
            finally:c.close()
        self._inc("authorized_spool_commit_total"); self._inc("authorized_payload_event_total"); self._inc("owner_state_transition_total"); self._inc("owner_terminal_total")
        if renewed:
            self._deadline_metric_inc("agent_run_continuation_lease_renewed_total")
            self._deadline_metric_inc("agent_run_continuation_renewed_by_tool_publication_total")
        return {"idempotent":False,"payload_event_offset":payload_off,"delivery_state":"NOT_STARTED","execution_state":"COMPLETED","agent_run_continuation_renewed":renewed,"agent_run_continuation_idle_deadline_ms":renewed_deadline}



    def _connect(self) -> sqlite3.Connection:
        conn=self._connect_inner()
        conn.create_function("gateway_now_ms",0,lambda: int(_now_ms()))
        return conn

    def _connect_inner(self)->sqlite3.Connection:
        c=sqlite3.connect(str(self.db_path),timeout=self.timeout_seconds,isolation_level=None,check_same_thread=False); c.row_factory=sqlite3.Row
        c.execute("PRAGMA foreign_keys=ON"); c.execute(f"PRAGMA busy_timeout={int(self.timeout_seconds*1000)}"); return c
    def _initialize(self)->None:
        self.db_path.parent.mkdir(parents=True,exist_ok=True)
        c=self._connect()
        try:
            uv=int(c.execute("PRAGMA user_version").fetchone()[0]); tables={str(r[0]) for r in c.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")}
            if uv not in {0,1,2,SCHEMA_USER_VERSION}: raise RunLedgerError(f"unsupported ledger user_version={uv}")
            if uv==0 and tables: raise RunLedgerError("unversioned non-empty RUNSTEP ledger database")
            if str(c.execute("PRAGMA journal_mode=WAL").fetchone()[0]).lower()!=EXPECTED_JOURNAL_MODE: raise RunLedgerError("journal_mode must be WAL")
            c.execute("PRAGMA synchronous=FULL"); c.execute(f"PRAGMA application_id={APPLICATION_ID}"); c.executescript(SCHEMA_SQL)
            step_columns={str(row[1]) for row in c.execute("PRAGMA table_info(run_steps)")}
            if "lease_state" not in step_columns:
                c.execute("ALTER TABLE run_steps ADD COLUMN lease_state TEXT NOT NULL DEFAULT 'COMPUTE_HELD'")
            previous_control = c.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='transient_control_outcomes'"
            ).fetchone()
            if previous_control is not None:
                c.execute("BEGIN IMMEDIATE")
                try:
                    rows=list(c.execute("SELECT * FROM transient_control_outcomes"))
                    for row in rows:
                        step=str(row["run_step_id"]); code=str(row["typed_error_code"])
                        phase=str(row["resume_phase"]); generation=int(row["suspension_generation"])
                        created=int(row["created_at_ms"]); updated=int(row["updated_at_ms"])
                        control_id="ctl-"+hashlib.sha256(
                            f"{step}:{generation}:{code}:{phase}".encode("utf-8")
                        ).hexdigest()[:32]
                        step_row=c.execute(
                            "SELECT active_attachment_epoch,execution_state FROM run_steps WHERE run_step_id=?",
                            (step,),
                        ).fetchone()
                        if step_row is None:
                            continue
                        event_offset=self._append(c,step,"CONTROL_PUBLISHED",updated,{
                            "control_id":control_id,"typed_error_code":code,
                            "retry_scope":"NEW_FRONTIER_ONLY","migrated":True,
                        })
                        c.execute(
                            "INSERT OR IGNORE INTO control_publications("
                            "run_step_id,control_id,suspension_generation,typed_error_code,http_status,message,resume_phase,retry_scope,retry_after_hint_ms,delivery_state,active_attachment_epoch,event_offset,started_at_ms,delivered_at_ms,uncertain_at_ms,created_at_ms,updated_at_ms"
                            ") VALUES(?,?,?,?,409,?,?,'NEW_FRONTIER_ONLY',?,'AVAILABLE',?,?,NULL,NULL,NULL,?,?)",
                            (step,control_id,generation,code,
                             "The request reached a durable control outcome; identical input cannot reacquire compute.",
                             phase,row["retry_after_hint_ms"],int(step_row["active_attachment_epoch"]),
                             event_offset,created,updated),
                        )
                        if str(step_row["execution_state"]) not in TERMINAL_STATES:
                            c.execute(
                                "UPDATE run_steps SET execution_state='CONTROL_AVAILABLE',detach_grace_deadline_ms=NULL,updated_at_ms=? WHERE run_step_id=?",
                                (updated,step),
                            )
                        c.execute(
                            "UPDATE validation_suspensions SET control_disposition='CONTROL_AVAILABLE',resume_owner_active=0,resume_owner_claimed_at_ms=NULL,updated_at_ms=? WHERE run_step_id=?",
                            (updated,step),
                        )
                    c.execute("DROP TABLE transient_control_outcomes")
                    c.execute("COMMIT")
                except Exception:
                    try:c.execute("ROLLBACK")
                    except Exception:pass
                    raise
            c.execute(f"PRAGMA user_version={SCHEMA_USER_VERSION}")
            self._verify_schema(c)
            try: os.chmod(self.db_path,0o600)
            except OSError: pass
        finally: c.close()
    def _verify_schema(self,c:sqlite3.Connection)->None:
        if int(c.execute("PRAGMA user_version").fetchone()[0])!=SCHEMA_USER_VERSION: raise RunLedgerError("schema user_version mismatch")
        if int(c.execute("PRAGMA application_id").fetchone()[0])!=APPLICATION_ID: raise RunLedgerError("application_id mismatch")
        if int(c.execute("PRAGMA synchronous").fetchone()[0])!=EXPECTED_SYNCHRONOUS: raise RunLedgerError("synchronous must be FULL")
        if int(c.execute("PRAGMA foreign_keys").fetchone()[0])!=EXPECTED_FOREIGN_KEYS: raise RunLedgerError("foreign_keys must be ON")
        if str(c.execute("PRAGMA journal_mode").fetchone()[0]).lower()!=EXPECTED_JOURNAL_MODE: raise RunLedgerError("journal_mode must be WAL")
        for table,required in _REQUIRED_COLUMNS.items():
            actual={str(r[1]) for r in c.execute(f"PRAGMA table_info({table})")}
            optional=_OPTIONAL_DEADLINE_COLUMNS.get(table,set())
            # Startup accepts the known additive deadline columns long enough
            # for activation to fill them transactionally. Unknown columns or
            # missing base columns still fail closed.
            if not required.issubset(actual) or bool(actual-(required|optional)):
                raise RunLedgerError(
                    f"schema mismatch table={table} "
                    f"missing={sorted(required-actual)} "
                    f"extra={sorted(actual-(required|optional))} "
                    f"known_optional_present={sorted(actual&optional) if optional else []}"
                )
    @staticmethod
    def _deadline_schema_ready(c: sqlite3.Connection) -> bool:
        for table, optional in _OPTIONAL_DEADLINE_COLUMNS.items():
            actual={str(r[1]) for r in c.execute(f"PRAGMA table_info({table})")}
            if not optional.issubset(actual):
                return False
        return True

    @staticmethod
    def _identity_fields(identity:Mapping[str,Any])->dict[str,Any]:
        return {"agent_run_anchor":_require_hex64("agent_run_anchor",identity.get("agent_run_anchor")),"branch_identity":_require_hex64("branch_identity",identity.get("branch_identity_sha256")),"actor_identity":_require_hex64("actor_identity",identity.get("actor_identity_sha256")),"run_step_key":_require_hex64("run_step_key",identity.get("run_step_key")),"canonical_input_snapshot_hash":_require_hex64("canonical_input_snapshot_hash",identity.get("canonical_input_snapshot_hash")),"verified_tool_frontier_digest":_require_hex64("verified_tool_frontier_digest",identity.get("verified_tool_frontier_digest")),"evidence_generation":_safe_int("evidence_generation",identity.get("evidence_generation"),0),"generation_parameters_digest":_require_hex64("generation_parameters_digest",identity.get("canonical_generation_parameters_digest")),"model_adapter_compatibility_identity":_require_hex64("model_adapter_compatibility_identity",identity.get("model_adapter_compatibility_identity"))}
    @staticmethod
    def _validate_agent_row(row:sqlite3.Row,f:Mapping[str,Any])->None:
        if str(row["agent_run_anchor"])!=f["agent_run_anchor"] or str(row["branch_identity"])!=f["branch_identity"] or str(row["actor_identity"])!=f["actor_identity"]: raise RunIdentityConflict("agent_run identity metadata conflict")
    @staticmethod
    def _validate_step_row(row:sqlite3.Row,f:Mapping[str,Any],agent_run_id:str)->None:
        expected={"agent_run_id":agent_run_id,"run_step_key":f["run_step_key"],"canonical_input_snapshot_hash":f["canonical_input_snapshot_hash"],"verified_tool_frontier_digest":f["verified_tool_frontier_digest"],"evidence_generation":f["evidence_generation"],"generation_parameters_digest":f["generation_parameters_digest"],"model_adapter_compatibility_identity":f["model_adapter_compatibility_identity"]}
        for k,v in expected.items():
            a=int(row[k]) if isinstance(v,int) else str(row[k])
            if a!=v: raise RunIdentityConflict(f"run_step identity metadata conflict field={k}")
    @staticmethod
    def _next_offset(c:sqlite3.Connection,step:str)->int: return int(c.execute("SELECT COALESCE(MAX(event_offset),0)+1 FROM run_events WHERE run_step_id=?",(step,)).fetchone()[0])
    @staticmethod
    def _append(c:sqlite3.Connection,step:str,event:str,now:int,meta:Mapping[str,Any]|None=None)->int:
        off=DurableRunLedger._next_offset(c,step); mj=json.dumps(dict(meta or {}),sort_keys=True,separators=(",",":"))
        c.execute("INSERT INTO run_events(run_step_id,event_offset,event_type,event_class,created_at_ms,payload_ref,payload_sha256,metadata_json) VALUES(?,?,?,'CONTROL',?,NULL,NULL,?)",(step,off,event,now,mj)); return off

    def ensure(
        self,
        identity: Mapping[str, Any],
        *,
        step_budget_seconds: float | None = None,
        deadline_cap_ms: int | None = None,
        active_upstream_binding_generation: int | None = None,
        active_upstream_binding_sha256: str | None = None,
        require_upstream_binding_pin: bool = False,
        predecessor_agent_run_id: str | None = None,
    ) -> dict[str, Any]:
        try:
            result=self._ensure_inner(
                identity,
                step_budget_seconds=step_budget_seconds,
                deadline_cap_ms=deadline_cap_ms,
                active_upstream_binding_generation=active_upstream_binding_generation,
                active_upstream_binding_sha256=active_upstream_binding_sha256,
                require_upstream_binding_pin=require_upstream_binding_pin,
                predecessor_agent_run_id=predecessor_agent_run_id,
            )
        except sqlite3.IntegrityError as exc:
            if "agent_run_continuation_expired" in str(exc):
                self._deadline_metric_inc("agent_run_continuation_expired_total")
                raise AgentRunContinuationExpired("AgentRun semantic continuation idle lease expired") from exc
            raise
        snap=self._deadline_snapshot(str(result["run_step_id"]))
        result["compute_deadline_ms"]=int(snap["compute_deadline_ms"])
        result["absolute_deadline_ms"]=int(snap["compute_deadline_ms"])
        result["agent_run_continuation_idle_deadline_ms"]=int(snap["agent_run_continuation_idle_deadline_ms"])
        if bool(result.get("run_step_created")):
            self._deadline_metric_inc("run_step_compute_lease_created_total")
            if bool(result.get("agent_run_created")):
                self._deadline_metric_inc("agent_run_continuation_lease_initialized_total")
            else:
                advanced,prev_updated=self._step_frontier_advance_info(str(result["run_step_id"]))
                if advanced:
                    self._deadline_metric_inc("semantic_new_step_compute_lease_total")
                    self._deadline_metric_inc("agent_run_continuation_lease_renewed_total")
                    self._deadline_metric_inc("agent_run_continuation_renewed_by_frontier_total")
                    if prev_updated is not None and _now_ms()-int(prev_updated)>=3600000:
                        self._deadline_metric_inc("long_tool_continuation_accepted_total")
        return result

    def _ensure_inner(
        self,
        identity: Mapping[str, Any],
        *,
        step_budget_seconds: float | None,
        deadline_cap_ms: int | None,
        active_upstream_binding_generation: int | None,
        active_upstream_binding_sha256: str | None,
        require_upstream_binding_pin: bool,
        predecessor_agent_run_id: str | None,
    ) -> dict[str, Any]:
        start=time.perf_counter_ns(); f=self._identity_fields(identity); now=_now_ms()
        requested_step=max(0.0,float(
            step_budget_seconds if step_budget_seconds is not None else self.phase_max_lease_seconds
        ))
        effective_step=min(requested_step,self.phase_max_lease_seconds)
        requested_step_deadline=now+int(effective_step*1000)
        # Absolute hard cap for the Step's persistent compute deadline, applied at
        # this authoritative write boundary (not in the caller). When present, the
        # Step deadline can never exceed it, so queuing/transport time between the
        # caller reading a signed absolute deadline and this write is never
        # re-granted. Only caps NEW step creation; exact retries reuse the existing
        # row and are unaffected.
        if deadline_cap_ms is not None:
            if isinstance(deadline_cap_ms, bool) or not isinstance(deadline_cap_ms, int) or not 1 <= deadline_cap_ms <= 4_102_444_800_000:
                raise RunLedgerError("deadline_cap_ms must be an integer ms value")
            requested_step_deadline=min(requested_step_deadline, int(deadline_cap_ms))
        retention_deadline=now+int(self.agent_run_retention_seconds*1000)
        binding_authority_generation, binding_authority_binding_sha256 = self._binding_authority_binding_pin(
            active_upstream_binding_generation,
            active_upstream_binding_sha256,
            required=bool(require_upstream_binding_pin),
        )
        with self._metrics_lock: run_seen=f["agent_run_anchor"] in self._process_seen_runs; step_seen=f["run_step_key"] in self._process_seen_steps
        ac=sc=False
        with self._write_lock:
            c=self._connect()
            try:
                c.execute("BEGIN IMMEDIATE")
                ar=c.execute("SELECT * FROM agent_runs WHERE agent_run_anchor=?",(f["agent_run_anchor"],)).fetchone()
                if ar is None:
                    aid="ar-"+uuid4().hex; c.execute("INSERT INTO agent_runs(agent_run_id,agent_run_anchor,branch_identity,actor_identity,state,created_at_ms,updated_at_ms,absolute_deadline_ms,latest_step_ordinal,superseded_by_agent_run_id,terminal_reason) VALUES(?,?,?,?, 'OPEN', ?,?,?,0,NULL,NULL)",(aid,f["agent_run_anchor"],f["branch_identity"],f["actor_identity"],now,now,retention_deadline)); latest=0; ac=True
                else:
                    self._validate_agent_row(ar,f)
                    if str(ar["terminal_reason"] or "") in AGENT_RUN_RETIREMENT_REASONS:
                        raise AgentRunContinuationExpired("AgentRun authority epoch has been retired")
                    aid=str(ar["agent_run_id"]); latest=int(ar["latest_step_ordinal"]); retention_deadline=int(ar["absolute_deadline_ms"])
                if predecessor_agent_run_id is not None:
                    predecessor = str(predecessor_agent_run_id)
                    if not predecessor or predecessor == aid:
                        raise RunIdentityConflict("invalid AgentRun successor lineage")
                    previous = c.execute(
                        "SELECT state,terminal_reason,superseded_by_agent_run_id FROM agent_runs WHERE agent_run_id=?",
                        (predecessor,),
                    ).fetchone()
                    if previous is None:
                        raise RunIdentityConflict("AgentRun predecessor missing")
                    if (
                        str(previous["state"]) != "CANCELLED"
                        or str(previous["terminal_reason"] or "") not in AGENT_RUN_RETIREMENT_REASONS
                    ):
                        raise RunIdentityConflict("only a retired AgentRun can be superseded")
                    linked = str(previous["superseded_by_agent_run_id"] or "")
                    if linked and linked != aid:
                        raise RunIdentityConflict("AgentRun successor CAS conflict")
                    if not linked:
                        cur = c.execute(
                            "UPDATE agent_runs SET superseded_by_agent_run_id=?,updated_at_ms=MAX(updated_at_ms,?) WHERE agent_run_id=? AND superseded_by_agent_run_id IS NULL",
                            (aid, now, predecessor),
                        )
                        if cur.rowcount != 1:
                            raise RunIdentityConflict("AgentRun successor CAS lost")
                sr=c.execute("SELECT * FROM run_steps WHERE run_step_key=?",(f["run_step_key"],)).fetchone()
                if sr is None:
                    deadline=min(requested_step_deadline,retention_deadline)
                    if deadline<=now:
                        raise AgentRunContinuationExpired("AgentRun retention boundary has expired")
                    ordinal=latest+1; sid="rs-"+uuid4().hex
                    c.execute(
                        "INSERT INTO run_steps("
                        "run_step_id,agent_run_id,step_ordinal,run_step_key,"
                        "canonical_input_snapshot_hash,verified_tool_frontier_digest,"
                        "evidence_generation,generation_parameters_digest,"
                        "model_adapter_compatibility_identity,"
                        "execution_state,execution_owner_epoch,primary_call_count,"
                        "act_start_count,recovery_count,candidate_hash,authorized_spool_ref,"
                        "active_attachment_epoch,detach_grace_deadline_ms,"
                        "absolute_deadline_ms,created_at_ms,updated_at_ms,terminal_reason"
                        ") VALUES(?,?,?,?,?,?,?,?,?,'CREATED',0,0,0,0,NULL,NULL,0,NULL,?,?,?,NULL)",
                        (
                            sid,aid,ordinal,f["run_step_key"],
                            f["canonical_input_snapshot_hash"],
                            f["verified_tool_frontier_digest"],
                            f["evidence_generation"],
                            f["generation_parameters_digest"],
                            f["model_adapter_compatibility_identity"],
                            deadline,now,now,
                        ),
                    )
                    if binding_authority_generation is not None:
                        c.execute(
                            "INSERT INTO runstep_binding_pins("
                            "run_step_id,upstream_binding_generation,"
                            "upstream_binding_sha256,created_at_ms"
                            ") VALUES(?,?,?,?)",
                            (sid,binding_authority_generation,binding_authority_binding_sha256,now),
                        )
                    c.execute(
                        "UPDATE agent_runs SET latest_step_ordinal=?,updated_at_ms=? "
                        "WHERE agent_run_id=?",
                        (ordinal,now,aid),
                    )
                    self._append(
                        c,sid,"STEP_CREATED",now,{
                            "phase":"BINDING_RESOLUTION",
                            "authority":"runstep-act-owner",
                            "protocol":PROTOCOL,
                            "upstream_binding_generation":binding_authority_generation,
                            "upstream_binding_sha256":binding_authority_binding_sha256,
                            "baseline_unpinned":binding_authority_generation is None,
                        },
                    )
                    pending=c.execute(
                        "SELECT * FROM run_step_rollovers WHERE agent_run_id=? AND rollover_state='LEASE_RELEASED_WAITING_ATTACH' ORDER BY created_at_ms DESC LIMIT 1",
                        (aid,),
                    ).fetchone()
                    if pending is not None:
                        if int(pending["async_attach_deadline_ms"])<=now or int(pending["parent_deadline_ms"])<=now:
                            raise AgentRunContinuationExpired("Tool re-attach deadline expired")
                        prior=c.execute(
                            "SELECT execution_owner_epoch,step_ordinal FROM run_steps WHERE run_step_id=?",
                            (str(pending["from_run_step_id"]),),
                        ).fetchone()
                        if prior is None or int(prior["step_ordinal"])+1!=ordinal:
                            raise RunOwnerConflict("rollover lineage is not contiguous")
                        cur=c.execute(
                            "UPDATE run_step_rollovers SET to_run_step_id=?,rollover_state='REATTACHED',child_deadline_ms=?,updated_at_ms=? "
                            "WHERE rollover_id=? AND rollover_state='LEASE_RELEASED_WAITING_ATTACH' AND to_run_step_id IS NULL AND expected_from_owner_epoch=?",
                            (sid,deadline,now,str(pending["rollover_id"]),int(prior["execution_owner_epoch"])),
                        )
                        if cur.rowcount!=1:
                            raise RunOwnerConflict("rollover compare-and-swap lost")
                        c.execute("UPDATE run_steps SET lease_state='REATTACHED' WHERE run_step_id=?",(str(pending["from_run_step_id"]),))
                        self._append(c,str(pending["from_run_step_id"]),"TOOL_REATTACHED",now,{"rollover_id":str(pending["rollover_id"]),"to_run_step_id":sid,"child_deadline_ms":deadline})
                        self._append(c,sid,"ROLLOVER_ATTACHED",now,{"rollover_id":str(pending["rollover_id"]),"from_run_step_id":str(pending["from_run_step_id"]),"agent_run_retention_deadline_ms":retention_deadline})
                    sc=True; state="CREATED"
                else:
                    self._validate_step_row(sr,f,aid)
                    sid=str(sr["run_step_id"]); ordinal=int(sr["step_ordinal"])
                    state=str(sr["execution_state"]); deadline=int(sr["absolute_deadline_ms"])
                c.execute("COMMIT")
            except Exception:
                try:c.execute("ROLLBACK")
                except Exception:pass
                raise
            finally:c.close()
        us=max(0,(time.perf_counter_ns()-start)//1000)
        with self._metrics_lock:
            self._metrics["ensure_total"]+=1; self._metrics["agent_run_created_total" if ac else "agent_run_reused_total"]+=1; self._metrics["run_step_created_total" if sc else "run_step_reused_total"]+=1
            if not sc:self._metrics["exact_retry_reused_step_total"]+=1
            self._metrics["ensure_latency_us_total"]+=int(us); self._metrics["ensure_latency_us_max"]=max(self._metrics["ensure_latency_us_max"],int(us)); self._process_seen_runs.add(f["agent_run_anchor"]); self._process_seen_steps.add(f["run_step_key"])
            pin=self.pinned_upstream_binding(sid)
            result={
                "ledger_component":BUILD_ID,"protocol":PROTOCOL,"authority_profile":PHASE,
                "agent_run_id":aid,"run_step_id":sid,"run_step_key":f["run_step_key"],
                "step_ordinal":ordinal,"agent_run_created":ac,"agent_run_reused":not ac,
                "run_step_created":sc,"run_step_reused":not sc,
                "process_run_seen_before":run_seen,"process_step_seen_before":step_seen,
                "execution_state":state,"absolute_deadline_ms":deadline,
                "ensure_latency_us":int(us),
                "upstream_binding_generation":pin["upstream_binding_generation"],
                "upstream_binding_sha256":pin["upstream_binding_sha256"],
                "baseline_unpinned":pin["baseline_unpinned"],
            }
            self._last=dict(result); self._last_error=None; return result
    def attach(self,run_step_id:str,*,edge_transaction_id:str,expected_run_step_key:str)->dict[str,Any]:
        now=_now_ms(); expected=_require_hex64("expected_run_step_key",expected_run_step_key); fenced=0
        edge_id=str(edge_transaction_id or "")
        if not edge_id or len(edge_id.encode("utf-8"))>256:
            raise RunAttachmentConflict("invalid_edge_transaction_id","invalid Edge transaction id")
        with self._write_lock:
            c=self._connect()
            try:
                c.execute("BEGIN IMMEDIATE")
                st=c.execute("SELECT * FROM run_steps WHERE run_step_id=?",(run_step_id,)).fetchone()
                if st is None: raise RunAttachmentConflict("run_step_not_found","RunStep not found")
                if str(st["run_step_key"])!=expected: raise RunAttachmentConflict("run_identity_conflict","RunStep key mismatch")
                state=str(st["execution_state"]); deadline=int(st["compute_deadline_ms"] or st["absolute_deadline_ms"] or 0)
                terminal_reason=str(st["terminal_reason"] or "")
                deadline_terminal = bool(
                    state == "CANCELLED" and (
                        terminal_reason == "run_step_compute_deadline_expired"
                        or (
                            terminal_reason == "request_deadline_exceeded"
                            and deadline > 0
                            and int(st["updated_at_ms"] or 0) >= deadline
                        )
                    )
                )
                delivery=c.execute("SELECT * FROM delivery_records WHERE run_step_id=?",(run_step_id,)).fetchone()
                control=c.execute("SELECT * FROM control_publications WHERE run_step_id=?",(run_step_id,)).fetchone()
                replayable=False; delivery_state="NOT_STARTED"; payload_event_offset=0; expired=False
                if delivery is not None:
                    delivery_state=str(delivery["delivery_state"])
                    expired=int(delivery["expires_at_ms"])<=now or str(delivery["authorized_spool_ref"]).startswith("scrubbed:")
                    if expired:
                        self._inc("authorized_spool_expired_attach_total")
                    replayable=(not expired and delivery_state in {"NOT_STARTED","STARTED","UNCERTAIN"})
                    ev=c.execute("SELECT event_offset FROM run_events WHERE run_step_id=? AND event_class='AUTHORIZED_DELIVERY' ORDER BY event_offset LIMIT 1",(run_step_id,)).fetchone()
                    payload_event_offset=int(ev[0]) if ev is not None else 0
                if state in {"CANCELLED","FAILED","INTERRUPTED_OWNER_LOST"}:
                    if control is not None:
                        raise RunAttachmentConflict("run_step_control_available","RunStep has a replayable durable control publication")
                    if deadline_terminal:
                        raise RunAttachmentConflict("run_step_expired","RunStep compute deadline expired")
                    code="run_step_interrupted_owner_lost" if state=="INTERRUPTED_OWNER_LOST" else "run_step_terminal_no_replay_runstep"
                    raise RunAttachmentConflict(code,f"RunStep state {state} is not RUNSTEP-reattachable")
                if state=="COMPLETED" and not replayable:
                    if delivery is not None and delivery_state=="CONFIRMED": code="run_step_delivery_confirmed"
                    elif delivery is not None and expired: code="authorized_spool_expired"
                    else: code="run_step_terminal_no_replay_runstep"
                    raise RunAttachmentConflict(code,"completed RunStep has no replayable authorized payload")
                if state in CONTROL_STATES or control is not None:
                    raise RunAttachmentConflict("run_step_control_available","RunStep has a replayable durable control publication")
                if state not in REATTACHABLE_STATES:
                    raise RunAttachmentConflict("run_step_not_reattachable",f"RunStep state {state} is not RUNSTEP-reattachable")
                # Compute-active grace is bounded by immutable RunStep compute deadline. A
                # durable COMPLETED payload is governed by spool TTL instead.
                if state!="COMPLETED" and deadline<=now:
                    raise RunAttachmentConflict("run_step_expired","RunStep compute deadline expired")
                prev_epoch=int(st["active_attachment_epoch"]); epoch=prev_epoch+1; aid="att-"+uuid4().hex
                olds=list(c.execute("SELECT attachment_id,attachment_epoch FROM attachments WHERE run_step_id=? AND state IN ('ATTACHED','DETACHED')",(run_step_id,)))
                for old in olds:
                    c.execute("UPDATE attachments SET state='FENCED',closed_at_ms=?,fenced_by_epoch=? WHERE attachment_id=?",(now,epoch,str(old["attachment_id"])))
                    self._append(c,run_step_id,"FENCED",now,{"attachment_id":str(old["attachment_id"]),"attachment_epoch":int(old["attachment_epoch"]),"fenced_by_epoch":epoch}); fenced+=1
                c.execute("INSERT INTO attachments(attachment_id,run_step_id,attachment_epoch,state,edge_transaction_id,attached_at_ms,detached_at_ms,closed_at_ms,last_delivered_event_offset,fenced_by_epoch) VALUES(?,?,?,'ATTACHED',?,?,NULL,NULL,0,NULL)",(aid,run_step_id,epoch,edge_id,now))
                c.execute("UPDATE run_steps SET active_attachment_epoch=?,detach_grace_deadline_ms=NULL,updated_at_ms=? WHERE run_step_id=?",(epoch,now,run_step_id))
                if delivery is not None:
                    c.execute("UPDATE delivery_records SET active_attachment_epoch=? WHERE run_step_id=?",(epoch,run_step_id))
                self._append(c,run_step_id,"ATTACHED",now,{"attachment_id":aid,"attachment_epoch":epoch,"edge_transaction_id":edge_id,"replayable":replayable})
                c.execute("COMMIT")
            except Exception:
                try:c.execute("ROLLBACK")
                except Exception:pass
                raise
            finally:c.close()
        self._inc("attachments_created_total"); self._inc("attachments_fenced_total",fenced)
        if prev_epoch>0:
            self._inc("attachments_reattached_total"); self._inc("eligible_reattach_total"); self._inc("eligible_reattach_success_total")
        return {"attachment_id":aid,"attachment_epoch":epoch,"edge_transaction_id":edge_id,"execution_state":state,"active_attachment_epoch":epoch,"reattached":prev_epoch>0,"absolute_deadline_ms":deadline,"fenced_attachments":fenced,"delivery_state":delivery_state,"authorized_payload_available":replayable,"authorized_payload_event_offset":payload_event_offset}
    def detach(
        self,run_step_id:str,*,attachment_id:str,attachment_epoch:int,reason:str,
        last_delivered_event_offset:int=0,expected_agent_run_id:str|None=None,
        expected_edge_transaction_id:str|None=None,
    )->dict[str,Any]:
        now=_now_ms(); epoch=int(attachment_epoch); offset=max(0,int(last_delivered_event_offset))
        with self._write_lock:
            c=self._connect()
            try:
                c.execute("BEGIN IMMEDIATE"); s=c.execute("SELECT * FROM run_steps WHERE run_step_id=?",(run_step_id,)).fetchone(); a=c.execute("SELECT * FROM attachments WHERE attachment_id=?",(attachment_id,)).fetchone()
                if s is None or a is None or str(a["run_step_id"])!=run_step_id:
                    raise RunAttachmentConflict("attachment_not_found","Attachment not found")
                if expected_agent_run_id is not None and str(s["agent_run_id"]) != str(expected_agent_run_id):
                    raise RunAttachmentConflict("attachment_agent_run_mismatch","Attachment does not belong to signed AgentRun")
                if expected_edge_transaction_id is not None and str(a["edge_transaction_id"]) != str(expected_edge_transaction_id):
                    raise RunAttachmentConflict("attachment_edge_mismatch","Attachment does not belong to signed Edge transaction")
                current=int(s["active_attachment_epoch"]); state=str(a["state"])
                if epoch!=int(a["attachment_epoch"]) or epoch!=current or state=="FENCED":
                    c.execute("COMMIT"); self._inc("detach_stale_total"); return {"action":"STALE_FENCED","execution_state":str(s["execution_state"]),"attachment_epoch":int(a["attachment_epoch"]),"active_attachment_epoch":current,"detach_grace_deadline_ms":s["detach_grace_deadline_ms"]}
                if state=="CLOSED":
                    delivery=c.execute("SELECT delivery_state FROM delivery_records WHERE run_step_id=?",(run_step_id,)).fetchone()
                    control=c.execute("SELECT delivery_state FROM control_publications WHERE run_step_id=?",(run_step_id,)).fetchone()
                    if delivery is not None and str(delivery["delivery_state"])=="STARTED":
                        c.execute("UPDATE attachments SET last_delivered_event_offset=MAX(last_delivered_event_offset,?) WHERE attachment_id=?",(offset,attachment_id))
                        c.execute("UPDATE delivery_records SET delivery_state='UNCERTAIN',uncertain_at_ms=?,active_attachment_epoch=? WHERE run_step_id=?",(now,epoch,run_step_id))
                        self._append(c,run_step_id,"DELIVERY_UNCERTAIN",now,{"attachment_id":attachment_id,"attachment_epoch":epoch,"last_delivered_event_offset":offset,"reason":str(reason),"after_primary_inbound_close":True})
                        c.execute("COMMIT"); self._inc("delivery_uncertain_total"); self._inc("attachments_detached_total")
                        return {"action":"DELIVERY_UNCERTAIN","execution_state":str(s["execution_state"]),"attachment_epoch":epoch,"active_attachment_epoch":current,"detach_grace_deadline_ms":None,"delivery_state":"UNCERTAIN"}
                    if control is not None and str(control["delivery_state"])=="STARTED":
                        c.execute("UPDATE control_publications SET delivery_state='UNCERTAIN',uncertain_at_ms=?,active_attachment_epoch=?,updated_at_ms=? WHERE run_step_id=?",(now,epoch,now,run_step_id))
                        self._append(c,run_step_id,"CONTROL_DELIVERY_UNCERTAIN",now,{"attachment_id":attachment_id,"attachment_epoch":epoch,"reason":str(reason),"after_primary_inbound_close":True})
                        c.execute("COMMIT"); self._inc("control_delivery_uncertain_total"); self._inc("attachments_detached_total")
                        return {"action":"CONTROL_DELIVERY_UNCERTAIN","execution_state":str(s["execution_state"]),"attachment_epoch":epoch,"active_attachment_epoch":current,"detach_grace_deadline_ms":None,"control_delivery_state":"UNCERTAIN"}
                    c.execute("COMMIT"); self._inc("detach_stale_total"); return {"action":"STALE_CLOSED","execution_state":str(s["execution_state"]),"attachment_epoch":epoch,"active_attachment_epoch":current,"detach_grace_deadline_ms":s["detach_grace_deadline_ms"]}
                if state=="DETACHED":
                    c.execute("COMMIT"); self._inc("detach_idempotent_total"); return {"action":"ALREADY_DETACHED","execution_state":str(s["execution_state"]),"attachment_epoch":epoch,"active_attachment_epoch":current,"detach_grace_deadline_ms":s["detach_grace_deadline_ms"]}
                # Edge detachment is not execution-cancellation authority.  A live
                # owner may continue until the immutable RunStep compute lease;
                # only that lease can make an unattached computation expire.
                deadline=int(s["compute_deadline_ms"] or s["absolute_deadline_ms"]) if str(s["execution_state"]) not in (TERMINAL_STATES|CONTROL_STATES) else None
                c.execute("UPDATE attachments SET state='DETACHED',detached_at_ms=?,last_delivered_event_offset=MAX(last_delivered_event_offset,?) WHERE attachment_id=?",(now,offset,attachment_id))
                delivery=c.execute("SELECT delivery_state FROM delivery_records WHERE run_step_id=?",(run_step_id,)).fetchone()
                delivery_state=str(delivery["delivery_state"]) if delivery is not None else None
                if delivery_state=="STARTED":
                    c.execute("UPDATE delivery_records SET delivery_state='UNCERTAIN',uncertain_at_ms=?,active_attachment_epoch=? WHERE run_step_id=?",(now,epoch,run_step_id))
                    self._append(c,run_step_id,"DELIVERY_UNCERTAIN",now,{"attachment_id":attachment_id,"attachment_epoch":epoch,"last_delivered_event_offset":offset,"reason":str(reason)})
                    delivery_state="UNCERTAIN"
                control=c.execute("SELECT delivery_state FROM control_publications WHERE run_step_id=?",(run_step_id,)).fetchone()
                control_delivery_state=str(control["delivery_state"]) if control is not None else None
                if control_delivery_state=="STARTED":
                    c.execute("UPDATE control_publications SET delivery_state='UNCERTAIN',uncertain_at_ms=?,active_attachment_epoch=?,updated_at_ms=? WHERE run_step_id=?",(now,epoch,now,run_step_id))
                    self._append(c,run_step_id,"CONTROL_DELIVERY_UNCERTAIN",now,{"attachment_id":attachment_id,"attachment_epoch":epoch,"reason":str(reason)})
                    control_delivery_state="UNCERTAIN"
                c.execute("UPDATE run_steps SET detach_grace_deadline_ms=?,updated_at_ms=? WHERE run_step_id=?",(deadline,now,run_step_id)); self._append(c,run_step_id,"DETACHED",now,{"attachment_id":attachment_id,"attachment_epoch":epoch,"reason":str(reason),"last_delivered_event_offset":offset}); c.execute("COMMIT")
                result={"action":"DETACHED","execution_state":str(s["execution_state"]),"attachment_epoch":epoch,"active_attachment_epoch":current,"detach_grace_deadline_ms":deadline,"delivery_state":delivery_state,"control_delivery_state":control_delivery_state}
            except Exception:
                try:c.execute("ROLLBACK")
                except Exception:pass
                raise
            finally:c.close()
        self._inc("attachments_detached_total")
        if result.get("delivery_state")=="UNCERTAIN": self._inc("delivery_uncertain_total")
        if result.get("control_delivery_state")=="UNCERTAIN": self._inc("control_delivery_uncertain_total")
        return result
    def attachment_for_edge(self,edge_transaction_id:str)->dict[str,Any]|None:
        edge_id=str(edge_transaction_id or "")
        if not edge_id:
            return None
        c=self._connect()
        try:
            a=c.execute(
                "SELECT attachment_id,run_step_id,attachment_epoch,edge_transaction_id,last_delivered_event_offset "
                "FROM attachments WHERE edge_transaction_id=? ORDER BY attached_at_ms DESC LIMIT 1",
                (edge_id,),
            ).fetchone()
        finally:
            c.close()
        return dict(a) if a is not None else None

    def detach_by_edge(self,edge_transaction_id:str,*,reason:str)->dict[str,Any]:
        c=self._connect()
        try:
            a=c.execute("SELECT * FROM attachments WHERE edge_transaction_id=? ORDER BY attached_at_ms DESC LIMIT 1",(str(edge_transaction_id),)).fetchone()
        finally:c.close()
        if a is None:return {"action":"NOT_BOUND"}
        self._inc("prebind_detach_resolved_total")
        return self.detach(str(a["run_step_id"]),attachment_id=str(a["attachment_id"]),attachment_epoch=int(a["attachment_epoch"]),reason=reason,last_delivered_event_offset=int(a["last_delivered_event_offset"] or 0),expected_edge_transaction_id=str(edge_transaction_id))
    def delivery_authority(self,run_step_id:str,attachment_id:str,attachment_epoch:int,*,record_fence:bool=True)->bool:
        c=self._connect()
        try:
            row=c.execute("SELECT s.active_attachment_epoch,a.state,a.attachment_epoch FROM run_steps s JOIN attachments a ON a.run_step_id=s.run_step_id WHERE s.run_step_id=? AND a.attachment_id=?",(run_step_id,attachment_id)).fetchone()
        finally:c.close()
        ok=bool(row is not None and int(row["active_attachment_epoch"])==int(attachment_epoch)==int(row["attachment_epoch"]) and str(row["state"])=="ATTACHED")
        if not ok and record_fence:self._inc("stale_attachment_delivery_fenced_total")
        return ok

    def acquire_act_owner(self, run_step_id: str) -> dict[str, Any]:
        try:
            return self._acquire_act_owner_inner(run_step_id)
        except sqlite3.IntegrityError as exc:
            if "run_step_expired" in str(exc):
                self._deadline_metric_inc("run_step_compute_expired_total")
                raise RunStepExpired("RunStep compute deadline expired") from exc
            raise

    def reject_unstarted_step(self, run_step_id: str, *, terminal_reason: str) -> bool:
        """Redirect pre-owner admission rejection to a durable control publication."""
        self._inc("baseline_reject_unstarted_step_redirected_total")
        return self.publish_unstarted_control(
            run_step_id,
            typed_error_code=str(terminal_reason or "unstarted_control_rejection")[:128],
            message="RunStep admission was rejected before compute; identical input cannot reacquire compute.",
            resume_phase="BASELINE_PRE_OWNER_REJECTION",
        )

    @staticmethod
    def _control_publication_id(
        run_step_id: str, suspension_generation: int, typed_error_code: str, resume_phase: str,
    ) -> str:
        digest=hashlib.sha256(
            f"{run_step_id}:{int(suspension_generation)}:{typed_error_code}:{resume_phase}".encode("utf-8")
        ).hexdigest()
        return "ctl-"+digest[:32]

    def _insert_control_publication(
        self, c: sqlite3.Connection, *, run_step_id: str, suspension_generation: int,
        typed_error_code: str, message: str, resume_phase: str,
        retry_after_hint_ms: int | None,
    ) -> dict[str, Any]:
        code=str(typed_error_code or "run_step_control")[:128]
        phase=str(resume_phase or "RUNSTEP_CONTROL")[:128]
        bounded_message=str(message or "RunStep reached a durable control outcome.")[:1024]
        generation=max(0,int(suspension_generation)); now=_now_ms()
        existing=c.execute(
            "SELECT * FROM control_publications WHERE run_step_id=?",(str(run_step_id),)
        ).fetchone()
        if existing is not None:
            if (
                str(existing["typed_error_code"])!=code
                or int(existing["suspension_generation"])!=generation
                or str(existing["resume_phase"])!=phase
            ):
                raise RunOwnerConflict("conflicting durable control publication")
            return dict(existing)
        step=c.execute(
            "SELECT active_attachment_epoch FROM run_steps WHERE run_step_id=?",(str(run_step_id),)
        ).fetchone()
        if step is None:
            raise RunLedgerError("run_step missing during control publication")
        control_id=self._control_publication_id(str(run_step_id),generation,code,phase)
        event_offset=self._append(c,str(run_step_id),"CONTROL_PUBLISHED",now,{
            "control_id":control_id,"typed_error_code":code,"http_status":409,
            "resume_phase":phase,"suspension_generation":generation,
            "retry_scope":"NEW_FRONTIER_ONLY",
        })
        c.execute(
            "INSERT INTO control_publications("
            "run_step_id,control_id,suspension_generation,typed_error_code,http_status,message,resume_phase,retry_scope,retry_after_hint_ms,delivery_state,active_attachment_epoch,event_offset,started_at_ms,delivered_at_ms,uncertain_at_ms,created_at_ms,updated_at_ms"
            ") VALUES(?,?,?,?,409,?,?,'NEW_FRONTIER_ONLY',?,'AVAILABLE',?,?,NULL,NULL,NULL,?,?)",
            (str(run_step_id),control_id,generation,code,bounded_message,phase,
             None if retry_after_hint_ms is None else max(0,int(retry_after_hint_ms)),
             int(step["active_attachment_epoch"]),event_offset,now,now),
        )
        c.execute(
            "UPDATE run_steps SET execution_state='CONTROL_AVAILABLE',detach_grace_deadline_ms=NULL,updated_at_ms=?,terminal_reason=NULL WHERE run_step_id=?",
            (now,str(run_step_id)),
        )
        return dict(c.execute(
            "SELECT * FROM control_publications WHERE run_step_id=?",(str(run_step_id),)
        ).fetchone())

    def publish_unstarted_control(
        self, run_step_id: str, *, typed_error_code: str,
        message: str, resume_phase: str = "BUDGET_ADMISSION",
        retry_after_hint_ms: int | None = None,
    ) -> bool:
        """Publish a pre-compute result that is replayable but never recomputed."""
        with self._write_lock:
            c=self._connect()
            try:
                c.execute("BEGIN IMMEDIATE")
                row=c.execute(
                    "SELECT execution_state,primary_call_count,act_start_count FROM run_steps WHERE run_step_id=?",
                    (str(run_step_id),),
                ).fetchone()
                if row is None:
                    raise RunLedgerError("run_step missing during unstarted retryable control")
                state=str(row["execution_state"])
                if state!="CREATED":
                    c.execute("COMMIT")
                    return False
                if int(row["primary_call_count"] or 0)!=0 or int(row["act_start_count"] or 0)!=0:
                    raise RunOwnerConflict("unstarted control cannot follow Primary ownership")
                self._insert_control_publication(
                    c,run_step_id=str(run_step_id),suspension_generation=0,
                    typed_error_code=typed_error_code,message=message,resume_phase=resume_phase,
                    retry_after_hint_ms=retry_after_hint_ms,
                )
                c.execute("COMMIT")
                return True
            except Exception:
                try:c.execute("ROLLBACK")
                except Exception:pass
                raise
            finally:c.close()

    def publish_attachment_control(
        self, run_step_id: str, execution_owner_epoch: int, *, typed_error_code: str,
        message: str, resume_phase: str = "ATTACHMENT_OUTCOME",
        retry_after_hint_ms: int | None = None,
    ) -> dict[str, Any]:
        """Publish an owner result independently from any HTTP attachment."""
        result: dict[str, Any]
        with self._write_lock:
            c=self._connect()
            try:
                c.execute("BEGIN IMMEDIATE")
                r=self._owner_row(c,run_step_id,execution_owner_epoch)
                now=_now_ms()
                deadline=int(r["compute_deadline_ms"] or r["absolute_deadline_ms"] or 0)
                if deadline<=now:
                    raise RunStepExpired("RunStep compute deadline expired")
                result=self._insert_control_publication(
                    c,run_step_id=run_step_id,suspension_generation=0,
                    typed_error_code=typed_error_code,message=message,resume_phase=resume_phase,
                    retry_after_hint_ms=retry_after_hint_ms,
                )
                c.execute("COMMIT")
            except Exception:
                try:c.execute("ROLLBACK")
                except Exception:pass
                raise
            finally:c.close()
        self._inc("control_publication_created_total")
        return result

    def _acquire_act_owner_inner(self,run_step_id:str)->dict[str,Any]:
        start=time.perf_counter_ns(); now=_now_ms()
        with self._write_lock:
            c=self._connect()
            try:
                c.execute("BEGIN IMMEDIATE"); r=c.execute("SELECT * FROM run_steps WHERE run_step_id=?",(run_step_id,)).fetchone()
                if r is None: raise RunLedgerError("run_step missing during owner acquisition")
                state=str(r["execution_state"]); epoch=int(r["execution_owner_epoch"])
                if state=="CREATED":
                    ne=epoch+1; cur=c.execute("UPDATE run_steps SET execution_state='ACTING',execution_owner_epoch=?,act_start_count=act_start_count+1,primary_call_count=primary_call_count+1,updated_at_ms=?,terminal_reason=NULL WHERE run_step_id=? AND execution_state='CREATED' AND execution_owner_epoch=?",(ne,now,run_step_id,epoch))
                    if cur.rowcount!=1: raise RunOwnerConflict("owner acquisition CAS lost")
                    self._append(c,run_step_id,"ACT_STARTED",now,{"execution_owner_epoch":ne,"phase":"RUNSTEP"}); acquired=True; state="ACTING"; epoch=ne
                else: acquired=False
                control_available=c.execute("SELECT 1 FROM control_publications WHERE run_step_id=?",(run_step_id,)).fetchone() is not None
                c.execute("COMMIT")
            except Exception:
                try:c.execute("ROLLBACK")
                except Exception:pass
                raise
            finally:c.close()
        us=max(0,(time.perf_counter_ns()-start)//1000)
        with self._metrics_lock:
            self._metrics["owner_acquire_total"]+=1
            if acquired:self._metrics["owner_acquire_won_total"]+=1; self._metrics["primary_act_start_total"]+=1
            elif state in REATTACHABLE_STATES and not control_available:self._metrics["owner_acquire_lost_active_total"]+=1
            else:self._metrics["owner_acquire_lost_terminal_total"]+=1
            self._metrics["owner_acquire_latency_us_total"]+=int(us); self._metrics["owner_acquire_latency_us_max"]=max(self._metrics["owner_acquire_latency_us_max"],int(us))
        return {"acquired":acquired,"run_step_id":run_step_id,"execution_state":state,"execution_owner_epoch":epoch,"owner_acquire_latency_us":int(us),"duplicate_class":None if acquired else ("CONTROL_REPLAY" if control_available else ("REATTACHABLE" if state in REATTACHABLE_STATES else "TERMINAL"))}
    def _owner_row(self,c:sqlite3.Connection,step:str,epoch:int)->sqlite3.Row:
        r=c.execute("SELECT * FROM run_steps WHERE run_step_id=?",(step,)).fetchone()
        if r is None: raise RunLedgerError("run_step missing")
        if int(r["execution_owner_epoch"])!=int(epoch): raise RunOwnerConflict("stale execution_owner_epoch")
        if str(r["execution_state"]) in (TERMINAL_STATES|CONTROL_STATES): raise RunOwnerConflict("closed RunStep owner mutation")
        return r
    def mark_reviewing(self,run_step_id:str,execution_owner_epoch:int,*,candidate_hash:str|None=None)->None:
        now=_now_ms(); cand=_require_hex64("candidate_hash",candidate_hash) if candidate_hash else None
        with self._write_lock:
            c=self._connect()
            try:c.execute("BEGIN IMMEDIATE"); self._owner_row(c,run_step_id,execution_owner_epoch); c.execute("UPDATE run_steps SET execution_state='REVIEWING',candidate_hash=COALESCE(?,candidate_hash),updated_at_ms=? WHERE run_step_id=?",(cand,now,run_step_id)); self._append(c,run_step_id,"REVIEW_STARTED",now,{"execution_owner_epoch":int(execution_owner_epoch)}); c.execute("COMMIT")
            except Exception:
                try:c.execute("ROLLBACK")
                except Exception:pass
                self._inc("owner_state_transition_error_total"); raise
            finally:c.close()
        self._inc("owner_state_transition_total")
    def record_additional_primary_call(self,run_step_id:str,execution_owner_epoch:int,*,mode:str,secondary_semantic_repair:bool=False)->dict[str,Any]:
        self.assert_dispatch_admitted(run_step_id)
        mt=str(mode).upper()
        if mt not in {"PROTOCOL_REPAIR","REPLAN","FINALIZE"}: raise RunLedgerError(f"unsupported additional primary mode {mt}")
        secondary=bool(secondary_semantic_repair)
        if secondary and mt=="FINALIZE": raise RunLedgerError("FINALIZE cannot be a secondary semantic repair")
        now=_now_ms(); target="FINALIZING" if mt=="FINALIZE" else "REPLANNING"; ev="FINALIZE_STARTED" if mt=="FINALIZE" else ("SECONDARY_SEMANTIC_REPAIR_STARTED" if secondary else "REPLAN_STARTED")
        with self._write_lock:
            c=self._connect()
            try:
                c.execute("BEGIN IMMEDIATE"); r=self._owner_row(c,run_step_id,execution_owner_epoch); calls=int(r["primary_call_count"]); rec=int(r["recovery_count"])
                if calls>=4: raise RunOwnerConflict("RunStep primary call budget exhausted")
                if mt!="FINALIZE":
                    if secondary:
                        if rec!=1: raise RunOwnerConflict("secondary semantic repair requires exactly one prior recovery")
                    elif rec>=1:
                        raise RunOwnerConflict("RunStep recovery budget exhausted")
                nc=calls+1; nr=rec+(0 if mt=="FINALIZE" else 1); c.execute("UPDATE run_steps SET execution_state=?,primary_call_count=?,recovery_count=?,updated_at_ms=? WHERE run_step_id=?",(target,nc,nr,now,run_step_id)); self._append(c,run_step_id,ev,now,{"execution_owner_epoch":int(execution_owner_epoch),"mode":mt,"primary_call_count":nc,"secondary_semantic_repair":secondary}); c.execute("COMMIT")
            except Exception:
                try:c.execute("ROLLBACK")
                except Exception:pass
                self._inc("owner_state_transition_error_total"); raise
            finally:c.close()
        self._inc("primary_additional_call_total"); self._inc("primary_finalize_start_total" if mt=="FINALIZE" else "primary_recovery_start_total"); self._inc("secondary_semantic_repair_started_total" if secondary else "secondary_semantic_repair_not_started_total", 1 if secondary else 0); self._inc("owner_state_transition_total"); return {"primary_call_count":nc,"recovery_count":nr,"execution_state":target,"secondary_semantic_repair":secondary}
    def authorized_payload_event_offset(self,run_step_id:str)->int:
        c=self._connect()
        try:r=c.execute("SELECT event_offset FROM run_events WHERE run_step_id=? AND event_class='AUTHORIZED_DELIVERY' ORDER BY event_offset LIMIT 1",(run_step_id,)).fetchone()
        finally:c.close()
        return int(r[0]) if r is not None else 0

    def delivery_snapshot(self,run_step_id:str)->dict[str,Any]|None:
        c=self._connect()
        try:
            d=c.execute("SELECT * FROM delivery_records WHERE run_step_id=?",(run_step_id,)).fetchone()
            if d is None:return None
            event=c.execute("SELECT event_offset,metadata_json FROM run_events WHERE run_step_id=? AND event_class='AUTHORIZED_DELIVERY' ORDER BY event_offset LIMIT 1",(run_step_id,)).fetchone()
            auth=c.execute("SELECT metadata_json FROM run_events WHERE run_step_id=? AND event_type='PUBLICATION_AUTHORIZED' ORDER BY event_offset LIMIT 1",(run_step_id,)).fetchone()
            out=dict(d); out["payload_event_offset"]=int(event["event_offset"]) if event is not None else 0
            try: out["publication_metadata"]=json.loads(str(auth["metadata_json"])) if auth is not None else {}
            except Exception: out["publication_metadata"]={}
            return out
        finally:c.close()

    def replay_snapshot(self,run_step_id:str,*,after_event_offset:int=0)->dict[str,Any]|None:
        after=max(0,int(after_event_offset)); snap=self.delivery_snapshot(run_step_id)
        if snap is None:return None
        if str(snap["authorized_spool_ref"]).startswith("scrubbed:") or int(snap["expires_at_ms"])<=_now_ms():
            return None
        if int(snap.get("payload_event_offset") or 0)<=after:
            return {**snap,"payload_available":False}
        self._inc("event_replay_total")
        return {**snap,"payload_available":True}

    def mark_delivery_started(self,run_step_id:str,*,attachment_id:str,attachment_epoch:int,candidate_hash:str)->dict[str,Any]:
        now=_now_ms(); cand=_require_hex64("candidate_hash",candidate_hash); transitioned=False
        with self._write_lock:
            c=self._connect()
            try:
                c.execute("BEGIN IMMEDIATE"); s=c.execute("SELECT * FROM run_steps WHERE run_step_id=?",(run_step_id,)).fetchone(); a=c.execute("SELECT * FROM attachments WHERE attachment_id=?",(attachment_id,)).fetchone(); d=c.execute("SELECT * FROM delivery_records WHERE run_step_id=?",(run_step_id,)).fetchone()
                if s is None or a is None or d is None: raise RunAttachmentConflict("delivery_not_ready","delivery record/attachment missing")
                if int(s["active_attachment_epoch"])!=int(attachment_epoch) or int(a["attachment_epoch"])!=int(attachment_epoch) or str(a["state"])!="ATTACHED": raise RunAttachmentConflict("stale_attachment_epoch","stale attachment cannot start delivery")
                if str(d["candidate_hash"])!=cand: raise RunAttachmentConflict("candidate_hash_mismatch","candidate hash mismatch")
                state=str(d["delivery_state"])
                if state=="CONFIRMED": raise RunAttachmentConflict("delivery_already_confirmed","confirmed delivery cannot restart")
                if state not in {"NOT_STARTED","STARTED","UNCERTAIN"}: raise RunAttachmentConflict("invalid_delivery_state",state)
                if state!="STARTED" or int(d["active_attachment_epoch"])!=int(attachment_epoch):
                    c.execute("UPDATE delivery_records SET delivery_state='STARTED',active_attachment_epoch=?,started_at_ms=COALESCE(started_at_ms,?),uncertain_at_ms=NULL WHERE run_step_id=?",(int(attachment_epoch),now,run_step_id))
                    self._append(c,run_step_id,"DELIVERY_STARTED",now,{"attachment_id":attachment_id,"attachment_epoch":int(attachment_epoch),"candidate_hash":cand})
                    transitioned=True
                c.execute("COMMIT")
            except Exception:
                try:c.execute("ROLLBACK")
                except Exception:pass
                raise
            finally:c.close()
        if transitioned:self._inc("delivery_started_total")
        return {"delivery_state":"STARTED","payload_event_offset":self.authorized_payload_event_offset(run_step_id),"idempotent":not transitioned}

    def complete_delivery_to_inbound(self,run_step_id:str,*,attachment_id:str,attachment_epoch:int,candidate_hash:str)->dict[str,Any]:
        """Record the Primary-to-Inbound hop without racing a stronger Inbound receipt.

        A signed attachment-aware DeliveryReceipt can arrive on another Primary
        handler immediately after Inbound receives the final bytes, before this
        response coroutine records its local hop completion. If that receipt
        already CONFIRMED the exact current attachment/candidate, CLOSED is a
        stronger terminal delivery fact, not a stale attachment. Treat only
        that exact tuple as idempotent success; newer/fenced epochs and hash
        conflicts remain hard failures.
        """
        now=_now_ms(); cand=_require_hex64("candidate_hash",candidate_hash); idempotent_after_receipt=False
        with self._write_lock:
            c=self._connect()
            try:
                c.execute("BEGIN IMMEDIATE"); s=c.execute("SELECT * FROM run_steps WHERE run_step_id=?",(run_step_id,)).fetchone(); a=c.execute("SELECT * FROM attachments WHERE attachment_id=?",(attachment_id,)).fetchone(); d=c.execute("SELECT * FROM delivery_records WHERE run_step_id=?",(run_step_id,)).fetchone()
                if s is None or a is None or d is None: raise RunAttachmentConflict("delivery_not_ready","delivery record/attachment missing")
                if int(s["active_attachment_epoch"])!=int(attachment_epoch) or int(a["attachment_epoch"])!=int(attachment_epoch): raise RunAttachmentConflict("stale_attachment_epoch","stale attachment cannot complete inbound delivery")
                if str(d["candidate_hash"])!=cand: raise RunAttachmentConflict("candidate_hash_mismatch","candidate hash mismatch")
                if str(a["state"])=="CLOSED" and str(d["delivery_state"])=="CONFIRMED" and int(d["active_attachment_epoch"])==int(attachment_epoch):
                    c.execute("COMMIT"); idempotent_after_receipt=True
                else:
                    if str(a["state"])!="ATTACHED": raise RunAttachmentConflict("stale_attachment_epoch","stale attachment cannot complete inbound delivery")
                    if str(d["delivery_state"])!="STARTED" or int(d["active_attachment_epoch"])!=int(attachment_epoch): raise RunAttachmentConflict("delivery_not_started","delivery must be STARTED on current attachment before inbound completion")
                    c.execute("UPDATE attachments SET state='CLOSED',closed_at_ms=? WHERE attachment_id=?",(now,attachment_id))
                    self._append(c,run_step_id,"AUDIT_NOTICE",now,{"kind":"PRIMARY_RESPONSE_DELIVERED_TO_INBOUND","attachment_id":attachment_id,"attachment_epoch":int(attachment_epoch),"candidate_hash":cand})
                    c.execute("COMMIT")
            except Exception:
                try:c.execute("ROLLBACK")
                except Exception:pass
                raise
            finally:c.close()
        if idempotent_after_receipt:
            self._inc("delivery_inbound_complete_after_receipt_idempotent_total")
            return {"action":"IDEMPOTENT_AFTER_RECEIPT","delivery_state":"CONFIRMED","idempotent":True}
        self._inc("attachments_closed_total")
        return {"action":"COMPLETED_TO_INBOUND","delivery_state":"STARTED","idempotent":False}

    def confirm_delivery(
        self,run_step_id:str,*,attachment_id:str,attachment_epoch:int,candidate_hash:str,
        receipt_hash:str,last_delivered_event_offset:int,expected_agent_run_id:str|None=None,
        expected_edge_transaction_id:str|None=None,
    )->dict[str,Any]:
        now=_now_ms(); cand=_require_hex64("candidate_hash",candidate_hash); receipt=_require_hex64("receipt_hash",receipt_hash); offset=max(0,int(last_delivered_event_offset))
        with self._write_lock:
            c=self._connect()
            try:
                c.execute("BEGIN IMMEDIATE"); s=c.execute("SELECT * FROM run_steps WHERE run_step_id=?",(run_step_id,)).fetchone(); a=c.execute("SELECT * FROM attachments WHERE attachment_id=?",(attachment_id,)).fetchone(); d=c.execute("SELECT * FROM delivery_records WHERE run_step_id=?",(run_step_id,)).fetchone()
                if s is None or a is None or d is None: raise RunAttachmentConflict("delivery_not_ready","delivery record/attachment missing")
                if expected_agent_run_id is not None and str(s["agent_run_id"])!=str(expected_agent_run_id): raise RunAttachmentConflict("delivery_receipt_agent_run_mismatch","receipt RunStep does not belong to signed AgentRun")
                if expected_edge_transaction_id is not None and str(a["edge_transaction_id"])!=str(expected_edge_transaction_id): raise RunAttachmentConflict("delivery_receipt_edge_mismatch","receipt Attachment does not belong to signed Edge transaction")
                if int(a["attachment_epoch"])!=int(attachment_epoch) or int(s["active_attachment_epoch"])!=int(attachment_epoch) or str(a["state"]) not in {"ATTACHED","CLOSED"}:
                    self._inc("delivery_receipt_stale_epoch_total"); raise RunAttachmentConflict("stale_attachment_epoch","stale attachment receipt fenced")
                if str(d["candidate_hash"])!=cand: raise RunAttachmentConflict("candidate_hash_mismatch","candidate hash mismatch")
                existing=str(d["receipt_hash"] or "")
                if str(d["delivery_state"])=="CONFIRMED":
                    if existing==receipt:
                        c.execute("COMMIT"); self._inc("delivery_receipt_idempotent_total"); return {"action":"IDEMPOTENT","delivery_state":"CONFIRMED"}
                    self._inc("delivery_receipt_conflict_total"); raise RunAttachmentConflict("delivery_receipt_conflict","conflicting receipt for confirmed delivery")
                if str(d["delivery_state"]) not in {"STARTED","UNCERTAIN"}: raise RunAttachmentConflict("delivery_receipt_before_start","receipt cannot confirm payload that was never started")
                if int(d["active_attachment_epoch"])!=int(attachment_epoch):
                    self._inc("delivery_receipt_stale_epoch_total"); raise RunAttachmentConflict("stale_attachment_epoch","delivery record is owned by a newer attachment epoch")
                payload_off=self.authorized_payload_event_offset(run_step_id)
                # RUNSTEP freezes exactly one AUTHORIZED_DELIVERY event per Step. A
                # receipt therefore confirms that exact event boundary; future
                # chunked-event protocol versions can widen this rule.
                if offset != payload_off:
                    raise RunAttachmentConflict("delivery_receipt_offset_invalid","receipt must match the authorized payload event boundary")
                c.execute("UPDATE delivery_records SET delivery_state='CONFIRMED',confirmed_at_ms=?,receipt_hash=?,active_attachment_epoch=? WHERE run_step_id=?",(now,receipt,int(attachment_epoch),run_step_id))
                c.execute("UPDATE attachments SET last_delivered_event_offset=MAX(last_delivered_event_offset,?),state='CLOSED',closed_at_ms=COALESCE(closed_at_ms,?) WHERE attachment_id=?",(offset,now,attachment_id))
                self._append(c,run_step_id,"DELIVERY_CONFIRMED",now,{"attachment_id":attachment_id,"attachment_epoch":int(attachment_epoch),"candidate_hash":cand,"receipt_hash":receipt,"last_delivered_event_offset":offset})
                c.execute("COMMIT")
            except Exception:
                try:c.execute("ROLLBACK")
                except Exception:pass
                raise
            finally:c.close()
        self._inc("delivery_confirmed_total")
        return {"action":"CONFIRMED","delivery_state":"CONFIRMED","scrub_after_ms":now+CONFIRMED_SPOOL_SCRUB_GRACE_SECONDS*1000}

    def referenced_spool_refs(self)->set[str]:
        c=self._connect()
        try:
            rows=c.execute("SELECT authorized_spool_ref FROM delivery_records WHERE authorized_spool_ref NOT LIKE 'scrubbed:%'").fetchall()
            return {str(r[0]) for r in rows if isinstance(r[0],str) and r[0]}
        finally:c.close()

    def spool_scrub_due(self,now_ms:int|None=None)->list[dict[str,Any]]:
        now=_now_ms() if now_ms is None else int(now_ms); c=self._connect()
        try:
            rows=c.execute("SELECT run_step_id,authorized_spool_ref,spool_sha256,delivery_state,confirmed_at_ms,expires_at_ms FROM delivery_records WHERE authorized_spool_ref NOT LIKE 'scrubbed:%' AND (expires_at_ms<=? OR (delivery_state='CONFIRMED' AND confirmed_at_ms IS NOT NULL AND confirmed_at_ms+?<=?)) ORDER BY expires_at_ms LIMIT 128",(now,CONFIRMED_SPOOL_SCRUB_GRACE_SECONDS*1000,now)).fetchall()
            out=[dict(r) for r in rows]
        finally:c.close()
        if out:self._inc("authorized_spool_scrub_due_total",len(out))
        return out

    def mark_spool_scrubbed(self,run_step_id:str,*,spool_sha256:str)->None:
        now=_now_ms(); sha=_require_hex64("spool_sha256",spool_sha256); marker="scrubbed:"+sha[:32]
        with self._write_lock:
            c=self._connect()
            try:
                c.execute("BEGIN IMMEDIATE"); d=c.execute("SELECT spool_sha256 FROM delivery_records WHERE run_step_id=?",(run_step_id,)).fetchone()
                if d is None or str(d["spool_sha256"])!=sha: raise RunLedgerError("spool scrub identity mismatch")
                c.execute("UPDATE delivery_records SET authorized_spool_ref=?,spool_bytes=0 WHERE run_step_id=?",(marker,run_step_id)); c.execute("UPDATE run_steps SET authorized_spool_ref=NULL,updated_at_ms=? WHERE run_step_id=?",(now,run_step_id)); self._append(c,run_step_id,"AUDIT_NOTICE",now,{"kind":"AUTHORIZED_SPOOL_SCRUBBED","spool_sha256":sha}); c.execute("COMMIT")
            except Exception:
                try:c.execute("ROLLBACK")
                except Exception:pass
                raise
            finally:c.close()
        self._inc("authorized_spool_scrubbed_total")
    def finalize_execution(
        self,run_step_id:str,execution_owner_epoch:int,*,final_state:str,
        terminal_reason:str|None,permanent_execution_proof:str|None=None,
    )->None:
        state=str(final_state).upper()
        if state not in {"COMPLETED","CANCELLED","FAILED"}:
            raise RunLedgerError(f"unsupported RUNSTEP terminal state {state}")
        proof=str(permanent_execution_proof or "").strip()
        if state=="FAILED" and proof not in PERMANENT_EXECUTION_PROOFS:
            self._inc("run_step_failed_without_permanent_proof_total")
            raise RunLedgerError(
                "RunStep FAILED requires explicit permanent execution-correctness proof"
            )
        now=_now_ms(); reason=str(terminal_reason or "")[:256] or None
        ev="STEP_COMPLETED" if state=="COMPLETED" else ("STEP_CANCELLED" if state=="CANCELLED" else "AUDIT_NOTICE")
        with self._write_lock:
            c=self._connect()
            try:
                c.execute("BEGIN IMMEDIATE"); r=c.execute("SELECT * FROM run_steps WHERE run_step_id=?",(run_step_id,)).fetchone()
                if r is None: raise RunLedgerError("run_step missing on terminal")
                existing=str(r["execution_state"])
                if existing in TERMINAL_STATES:
                    c.execute("COMMIT"); self._inc("stale_owner_terminal_ignored_total"); return
                if int(r["execution_owner_epoch"])!=int(execution_owner_epoch): raise RunOwnerConflict("stale execution owner terminal callback")
                c.execute("UPDATE run_steps SET execution_state=?,detach_grace_deadline_ms=NULL,updated_at_ms=?,terminal_reason=? WHERE run_step_id=?",(state,now,reason,run_step_id)); c.execute("UPDATE attachments SET state='CLOSED',closed_at_ms=? WHERE run_step_id=? AND state IN ('ATTACHED','DETACHED')",(now,run_step_id)); self._append(c,run_step_id,ev,now,{"execution_owner_epoch":int(execution_owner_epoch),"terminal_state":state,"terminal_reason":reason,"permanent_execution_proof":proof if state=="FAILED" else None}); c.execute("COMMIT")
            except Exception:
                try:c.execute("ROLLBACK")
                except Exception:pass
                self._inc("owner_terminal_error_total"); raise
            finally:c.close()
        self._inc("owner_terminal_total")
        if state=="FAILED":
            self._inc("run_step_permanent_failed_total")
    def flight_restart_closed(self, run_step_id: str, owner_epoch: int) -> bool:
        """Whether this Step and Owner may not start another in-process flight.

        A just-acquired REVIEWING row with no primary call is still the first
        flight. Terminal state, a committed spool, a control publication, a
        moved owner epoch, or a primary call already recorded are the existing
        authorities that forbid a second one.
        """
        c = self._connect()
        try:
            row = c.execute(
                "SELECT execution_state, execution_owner_epoch, primary_call_count, authorized_spool_ref "
                "FROM run_steps WHERE run_step_id=?",
                (run_step_id,),
            ).fetchone()
            control = c.execute(
                "SELECT 1 FROM control_publications WHERE run_step_id=?",
                (run_step_id,),
            ).fetchone()
        finally:
            c.close()
        if row is None:
            return False
        if int(row["execution_owner_epoch"]) != int(owner_epoch):
            return True
        state = str(row["execution_state"])
        if state in TERMINAL_STATES or state == "CONTROL_AVAILABLE":
            return True
        if row["authorized_spool_ref"]:
            return True
        if control is not None:
            return True
        if int(row["primary_call_count"] or 0) > 0:
            return True
        return False

    def owner_loss_fact(self, run_step_id: str) -> dict[str, Any] | None:
        """Return the durable owner-loss event for one step, or None."""
        c = self._connect()
        try:
            row = c.execute(
                "SELECT metadata_json FROM run_events WHERE run_step_id=? AND event_type='STEP_INTERRUPTED_OWNER_LOST' ORDER BY event_offset LIMIT 1",
                (str(run_step_id),),
            ).fetchone()
        finally:
            c.close()
        if row is None:
            return None
        try:
            meta = json.loads(row["metadata_json"])
        except Exception:
            return None
        if not isinstance(meta, dict) or str(meta.get("terminal_state") or "") != "INTERRUPTED_OWNER_LOST":
            return None
        fact = dict(meta)
        fact["run_step_id"] = str(run_step_id)
        return fact

    def execution_snapshot(self,run_step_id:str)->dict[str,Any]:
        c=self._connect()
        try:r=c.execute("SELECT execution_state,execution_owner_epoch,candidate_hash,absolute_deadline_ms,compute_deadline_ms,detach_grace_deadline_ms,active_attachment_epoch,terminal_reason FROM run_steps WHERE run_step_id=?",(run_step_id,)).fetchone()
        finally:c.close()
        if r is None: raise RunLedgerError("run_step missing")
        return {k:r[k] for k in r.keys()}
    def expired_detached_steps(self,now_ms:int|None=None)->list[str]:
        now=_now_ms() if now_ms is None else int(now_ms); c=self._connect()
        try: rows=c.execute("SELECT run_step_id FROM run_steps WHERE detach_grace_deadline_ms IS NOT NULL AND detach_grace_deadline_ms<=? AND execution_state NOT IN ('COMPLETED','CANCELLED','FAILED','INTERRUPTED_OWNER_LOST') ORDER BY detach_grace_deadline_ms LIMIT 128",(now,)).fetchall(); return [str(r[0]) for r in rows]
        finally:c.close()
    def expire_detached_step(self,run_step_id:str,*,now_ms:int|None=None)->dict[str,Any]|None:
        now=_now_ms() if now_ms is None else int(now_ms)
        with self._write_lock:
            c=self._connect()
            try:
                c.execute("BEGIN IMMEDIATE"); s=c.execute("SELECT * FROM run_steps WHERE run_step_id=?",(run_step_id,)).fetchone()
                if s is None or s["detach_grace_deadline_ms"] is None or int(s["detach_grace_deadline_ms"])>now or str(s["execution_state"]) in TERMINAL_STATES: c.execute("COMMIT"); return None
                active=c.execute("SELECT COUNT(*) FROM attachments WHERE run_step_id=? AND attachment_epoch=? AND state='ATTACHED'",(run_step_id,int(s["active_attachment_epoch"]))).fetchone()[0]
                if int(active)>0: c.execute("UPDATE run_steps SET detach_grace_deadline_ms=NULL WHERE run_step_id=?",(run_step_id,)); c.execute("COMMIT"); return None
                old_epoch=int(s["execution_owner_epoch"]); new_epoch=old_epoch+1; c.execute("UPDATE run_steps SET execution_state='CANCELLED',execution_owner_epoch=?,detach_grace_deadline_ms=NULL,updated_at_ms=?,terminal_reason='detach_grace_expired' WHERE run_step_id=?",(new_epoch,now,run_step_id)); c.execute("UPDATE attachments SET state='CLOSED',closed_at_ms=? WHERE run_step_id=? AND state IN ('ATTACHED','DETACHED')",(now,run_step_id)); self._append(c,run_step_id,"STEP_CANCELLED",now,{"authority":"detach_grace_expired","previous_execution_owner_epoch":old_epoch,"execution_owner_epoch":new_epoch}); c.execute("COMMIT")
                result={"run_step_id":run_step_id,"previous_execution_owner_epoch":old_epoch,"execution_owner_epoch":new_epoch}
            except Exception:
                try:c.execute("ROLLBACK")
                except Exception:pass
                raise
            finally:c.close()
        self._inc("run_cancel_after_detach_grace_total"); return result

    # The process janitor handles dead threads. On restart, reconcile outstanding
    # computation owned by the former process before admitting new work.
    def active_steps_with_dead_owner(self, *, now_ms: int | None = None,
                                     limit: int = 256) -> list[dict[str, Any]]:
        """List up to limit steps whose nonzero owner epoch belonged to a dead process.
        Include computation states only. Published control and authorized spools must
        remain available to reattaching clients. A detach grace period does not
        establish that the owner survived a process restart."""
        now = _now_ms() if now_ms is None else int(now_ms)
        c = self._connect()
        try:
            rows = c.execute(
                "SELECT rs.run_step_id, rs.execution_state, rs.execution_owner_epoch "
                "FROM run_steps rs "
                "WHERE rs.execution_state IN ('ACTING','REVIEWING','REPLANNING','FINALIZING') "
                "AND rs.execution_owner_epoch > 0 "
                "AND rs.authorized_spool_ref IS NULL "
                "AND NOT EXISTS (SELECT 1 FROM control_publications cp WHERE cp.run_step_id = rs.run_step_id) "
                "ORDER BY rs.updated_at_ms LIMIT ?", (int(limit),)
            ).fetchall()
            return [
                {
                    "run_step_id": str(r["run_step_id"]),
                    "execution_state": str(r["execution_state"]),
                    "execution_owner_epoch": int(r["execution_owner_epoch"]),
                }
                for r in rows
            ]
        finally:
            c.close()

    def mark_interrupted_owner_lost(
        self, run_step_id: str, *, terminal_reason: str = "execution_owner_lost"
    ) -> dict[str, Any]:
        """Close a lost computation owner and fence its epoch without claiming the
        backend stopped. Repeated reconciliation preserves terminal rows and cannot
        start new computation."""
        now = _now_ms()
        with self._write_lock:
            c = self._connect()
            try:
                c.execute("BEGIN IMMEDIATE")
                s = c.execute(
                    "SELECT execution_state, execution_owner_epoch FROM run_steps WHERE run_step_id=?",
                    (run_step_id,),
                ).fetchone()
                if s is None:
                    c.execute("COMMIT")
                    self._inc("owner_lost_step_missing_total")
                    return {"run_step_id": run_step_id, "applied": False, "reason": "missing"}
                if str(s["execution_state"]) in TERMINAL_STATES:
                    c.execute("COMMIT")
                    self._inc("owner_lost_already_terminal_total")
                    return {"run_step_id": run_step_id, "applied": False, "reason": "already_terminal"}
                old_epoch = int(s["execution_owner_epoch"])
                new_epoch = old_epoch + 1
                reason = str(terminal_reason or "execution_owner_lost")[:256]
                c.execute(
                    "UPDATE run_steps SET execution_state='INTERRUPTED_OWNER_LOST',"
                    "execution_owner_epoch=?,detach_grace_deadline_ms=NULL,"
                    "updated_at_ms=?,terminal_reason=? WHERE run_step_id=?",
                    (new_epoch, now, reason, run_step_id),
                )
                c.execute(
                    "UPDATE attachments SET state='CLOSED',closed_at_ms=? "
                    "WHERE run_step_id=? AND state IN ('ATTACHED','DETACHED')",
                    (now, run_step_id),
                )
                self._append(
                    c, run_step_id, "STEP_INTERRUPTED_OWNER_LOST", now,
                    {"previous_execution_owner_epoch": old_epoch,
                     "execution_owner_epoch": new_epoch,
                     "terminal_state": "INTERRUPTED_OWNER_LOST",
                     "terminal_reason": reason,
                     "authority": "boot_owner_loss_reconcile"},
                )
                c.execute("COMMIT")
                return {
                    "run_step_id": run_step_id, "applied": True,
                    "previous_execution_owner_epoch": old_epoch,
                    "execution_owner_epoch": new_epoch,
                    "terminal_state": "INTERRUPTED_OWNER_LOST",
                }
            except Exception:
                try: c.execute("ROLLBACK")
                except Exception: pass
                self._inc("owner_lost_error_total")
                raise
            finally:
                c.close()
        self._inc("owner_lost_applied_total")

    def reconcile_boot_owner_loss(self, *, now_ms: int | None = None,
                                  limit: int = 256) -> dict[str, Any]:
        """Boot-time cross-process owner-loss reconcile.  Called once from
        State.__init__ of the durable-writer process.  For every active RunStep
        whose owner was necessarily a different (dead) process, terminalize it as
        INTERRUPTED_OWNER_LOST.  Bounded: per-row errors are recorded, not fatal;
        the aggregate always returns a dict with applied/total/errors.
        """
        applied: list[dict[str, Any]] = []
        errors: list[dict[str, Any]] = []
        active = self.active_steps_with_dead_owner(now_ms=now_ms, limit=limit)
        for row in active:
            try:
                res = self.mark_interrupted_owner_lost(
                    row["run_step_id"],
                    terminal_reason="execution_owner_lost_process_restart",
                )
                if res.get("applied"):
                    applied.append(res)
            except Exception as exc:  # noqa: BLE001 - bounded, per-row
                errors.append({"run_step_id": row["run_step_id"], "error": type(exc).__name__})
        return {
            "active_scanned": len(active),
            "applied": len(applied),
            "errors": len(errors),
            "applied_rows": applied,
            "error_rows": errors,
        }

    # Acquire durable RunStep execution ownership without
    # consuming any Primary-call authority.  The initial counter moves only when
    # record_initial_primary_call() is invoked after all pre-generation semantic
    # gates have completed, and it records that call's actual mode.
    def acquire_execution_owner(self, run_step_id: str) -> dict[str, Any]:
        start=time.perf_counter_ns(); now=_now_ms()
        with self._write_lock:
            c=self._connect()
            try:
                c.execute("BEGIN IMMEDIATE")
                r=c.execute("SELECT * FROM run_steps WHERE run_step_id=?",(run_step_id,)).fetchone()
                if r is None: raise RunLedgerError("run_step missing during execution owner acquisition")
                state=str(r["execution_state"]); epoch=int(r["execution_owner_epoch"])
                if state=="CREATED":
                    deadline=int(r["compute_deadline_ms"] or r["absolute_deadline_ms"] or 0)
                    if deadline<=now:
                        raise RunStepExpired("RunStep compute deadline expired")
                    ne=epoch+1
                    cur=c.execute(
                        "UPDATE run_steps SET execution_state='REVIEWING',execution_owner_epoch=?,updated_at_ms=?,terminal_reason=NULL "
                        "WHERE run_step_id=? AND execution_state='CREATED' AND execution_owner_epoch=?",
                        (ne,now,run_step_id,epoch),
                    )
                    if cur.rowcount!=1: raise RunOwnerConflict("execution owner acquisition CAS lost")
                    self._append(c,run_step_id,"EXECUTION_OWNER_ACQUIRED",now,{"execution_owner_epoch":ne,"primary_call_consumed":False})
                    acquired=True; state="REVIEWING"; epoch=ne
                else:
                    acquired=False
                control_available=c.execute("SELECT 1 FROM control_publications WHERE run_step_id=?",(run_step_id,)).fetchone() is not None
                c.execute("COMMIT")
            except Exception:
                try:c.execute("ROLLBACK")
                except Exception:pass
                raise
            finally:c.close()
        us=max(0,(time.perf_counter_ns()-start)//1000)
        with self._metrics_lock:
            self._metrics["owner_acquire_total"]+=1
            if acquired:
                self._metrics["owner_acquire_won_total"]+=1
                self._metrics["execution_owner_acquire_without_primary_total"]+=1
            elif state in REATTACHABLE_STATES and not control_available:
                self._metrics["owner_acquire_lost_active_total"]+=1
            else:
                self._metrics["owner_acquire_lost_terminal_total"]+=1
            self._metrics["owner_acquire_latency_us_total"]+=int(us)
            self._metrics["owner_acquire_latency_us_max"]=max(self._metrics["owner_acquire_latency_us_max"],int(us))
        return {
            "acquired":acquired,"run_step_id":run_step_id,"execution_state":state,
            "execution_owner_epoch":epoch,"owner_acquire_latency_us":int(us),
            "duplicate_class":None if acquired else ("CONTROL_REPLAY" if control_available else ("REATTACHABLE" if state in REATTACHABLE_STATES else "TERMINAL")),
        }

    def assert_dispatch_admitted(self, run_step_id: str) -> None:
        """Refuse a new model call when boot owner-loss reconcile is not closed.

        A fenced step is one whose reconcile write failed or remained past the
        drained batches. A failed scan fences every new call, because this
        process could not prove which old identities are safe.
        """
        denied = False
        with self._metrics_lock:
            if self._owner_loss_scan_failed or str(run_step_id) in self._owner_loss_fenced_steps:
                denied = True
        if denied:
            self._inc("owner_loss_dispatch_denied_total")
            raise RunOwnerConflict("owner_loss_reconcile_unclosed")

    def note_owner_loss_fence(self, step_ids: list[str], *, scan_failed: bool) -> None:
        with self._metrics_lock:
            self._owner_loss_fenced_steps.update(str(item) for item in step_ids)
            if scan_failed:
                self._owner_loss_scan_failed = True

    def owner_loss_fence_status(self) -> dict[str, Any]:
        with self._metrics_lock:
            return {
                "scan_failed": self._owner_loss_scan_failed,
                "fenced_steps": sorted(self._owner_loss_fenced_steps),
            }

    def drain_boot_owner_loss(self, *, limit: int = 256, max_passes: int = 64) -> dict[str, Any]:
        """Reconcile every dead-owner batch, then fence anything still unconfirmed.

        Each pass keeps the existing limit. A full drain marks those rows
        INTERRUPTED_OWNER_LOST. A row whose write fails, or a scan that throws,
        stays undispatchable: later primary-call admission raises.
        """
        applied = 0
        errors = 0
        passes = 0
        fenced: list[str] = []
        scan_failed = False
        incomplete = False
        for _ in range(max(1, int(max_passes))):
            passes += 1
            try:
                rec = self.reconcile_boot_owner_loss(limit=limit)
            except Exception:
                scan_failed = True
                break
            applied += int(rec.get("applied") or 0)
            errors += int(rec.get("errors") or 0)
            fenced = [
                str(row.get("run_step_id"))
                for row in (rec.get("error_rows") or [])
                if row.get("run_step_id")
            ]
            scanned = int(rec.get("active_scanned") or 0)
            if scanned == 0:
                fenced = []
                break
            if int(rec.get("applied") or 0) == 0:
                break
        else:
            incomplete = True
        if scan_failed or incomplete:
            self.note_owner_loss_fence(fenced, scan_failed=True)
        else:
            self.note_owner_loss_fence(fenced, scan_failed=False)
        status = self.owner_loss_fence_status()
        return {
            "passes": passes,
            "applied": applied,
            "errors": errors,
            "scan_failed": scan_failed or incomplete,
            "fenced_steps": status["fenced_steps"],
            "dispatch_closed": (not status["scan_failed"]) and not status["fenced_steps"],
        }

    def record_initial_primary_call(self, run_step_id: str, execution_owner_epoch: int, mode: str = "ACT") -> dict[str, Any]:
        """Consume the first call in its actual mode.

        ACT is the historical default. A resumed REPLAN, PROTOCOL_REPAIR, or
        FINALIZE is not an ACT: it consumes the one existing recovery slot,
        matching TransactionCore.start_primary. Omitting the mode remains ACT
        so an existing ACT caller does not change meaning.
        """
        self.assert_dispatch_admitted(run_step_id)
        mt=str(mode or "ACT").upper()
        if mt not in {"ACT","REPLAN","PROTOCOL_REPAIR","FINALIZE"}:
            raise RunLedgerError(f"unsupported initial primary mode {mt}")
        if mt=="ACT":
            state,event,act,rec="ACTING","ACT_STARTED",1,0
        elif mt=="FINALIZE":
            state,event,act,rec="FINALIZING","FINALIZE_STARTED",0,1
        else:
            state,event,act,rec="REPLANNING","REPLAN_STARTED",0,1
        now=_now_ms()
        with self._write_lock:
            c=self._connect()
            try:
                c.execute("BEGIN IMMEDIATE")
                r=self._owner_row(c,run_step_id,execution_owner_epoch)
                calls=int(r["primary_call_count"]); acts=int(r["act_start_count"]); prior=int(r["recovery_count"])
                if calls!=0 or acts!=0 or prior!=0:
                    raise RunOwnerConflict("initial Primary call already consumed")
                deadline=int(r["compute_deadline_ms"] or r["absolute_deadline_ms"] or 0)
                if deadline<=now:
                    raise RunStepExpired("RunStep compute deadline expired")
                c.execute(
                    "UPDATE run_steps SET execution_state=?,primary_call_count=1,act_start_count=?,recovery_count=?,updated_at_ms=? WHERE run_step_id=?",
                    (state,act,rec,now,run_step_id),
                )
                self._append(c,run_step_id,event,now,{
                    "execution_owner_epoch":int(execution_owner_epoch),
                    "phase":"DURABLE_RUN",
                    "deferred_until_primary":True,
                    "mode":mt,
                    "primary_call_count":1,
                    "act_start_count":act,
                    "recovery_count":rec,
                    "dispatch":"admitted_not_sent",
                })
                c.execute("COMMIT")
            except Exception:
                try:c.execute("ROLLBACK")
                except Exception:pass
                raise
            finally:c.close()
        self._inc("initial_primary_call_start_total")
        self._inc("primary_act_start_total" if mt=="ACT" else ("primary_finalize_start_total" if mt=="FINALIZE" else "primary_recovery_start_total"))
        self._inc("owner_state_transition_total")
        return {"execution_state":state,"primary_call_count":1,"act_start_count":act,"recovery_count":rec,"mode":mt}

    @staticmethod
    def _durable_run_validate_kind(value: str) -> str:
        kind=str(value)
        if kind not in {"SUSPENDED_PRE_GENERATION","SUSPENDED_POST_GENERATION"}:
            raise RunLedgerError("invalid validation suspension kind")
        return kind


    def next_validation_suspension_generation(self, run_step_id: str) -> int:
        c=self._connect()
        try:
            row=c.execute("SELECT suspension_generation FROM validation_suspensions WHERE run_step_id=?",(run_step_id,)).fetchone()
            return (int(row[0])+1) if row is not None else 1
        finally:c.close()

    def suspend_validation(
        self, run_step_id: str, execution_owner_epoch: int, *,
        semantic_incident_lineage_id: str, suspension_kind: str, resume_phase: str,
        typed_error_code: str, failure_class: str,
        candidate_hash: str | None = None, projection_hash: str | None = None,
        validation_spool_id: str | None = None, validation_spool_sha256: str | None = None,
        validation_spool_committed: bool = False,
    ) -> dict[str, Any]:
        kind=self._durable_run_validate_kind(suspension_kind); now=_now_ms()
        cand=_require_hex64("candidate_hash",candidate_hash) if candidate_hash else None
        proj=_require_hex64("projection_hash",projection_hash) if projection_hash else None
        spool_sha=_require_hex64("validation_spool_sha256",validation_spool_sha256) if validation_spool_sha256 else None
        lineage=str(semantic_incident_lineage_id or "")[:768]
        if not lineage: raise RunLedgerError("semantic incident lineage id required")
        phase=str(resume_phase or "")[:128]
        if not phase: raise RunLedgerError("resume phase required")
        with self._write_lock:
            c=self._connect()
            try:
                c.execute("BEGIN IMMEDIATE")
                r=self._owner_row(c,run_step_id,execution_owner_epoch)
                deadline=int(r["compute_deadline_ms"] or r["absolute_deadline_ms"] or 0)
                if deadline<=now: raise RunStepExpired("RunStep compute deadline expired")
                old=c.execute("SELECT * FROM validation_suspensions WHERE run_step_id=?",(run_step_id,)).fetchone()
                generation=(int(old["suspension_generation"])+1) if old is not None else 1
                suspension_id=f"vs-{uuid4().hex}"
                if old is None:
                    c.execute(
                        "INSERT INTO validation_suspensions(run_step_id,suspension_id,semantic_incident_lineage_id,suspension_kind,suspension_generation,resume_owner_epoch,resume_owner_active,resume_owner_claimed_at_ms,resume_attempt_count,resume_phase,candidate_hash,validation_spool_id,validation_spool_sha256,validation_spool_committed,projection_hash,control_disposition,typed_error_code,failure_class,created_at_ms,updated_at_ms,expires_at_ms) VALUES(?,?,?,?,?,0,0,NULL,0,?,?,?,?,?,?, 'VALIDATION_SUSPENDED',?,?,?,?,?)",
                        (run_step_id,suspension_id,lineage,kind,generation,phase,cand,validation_spool_id,spool_sha,1 if validation_spool_committed else 0,proj,str(typed_error_code)[:128],str(failure_class)[:128],now,now,deadline),
                    )
                else:
                    c.execute(
                        "UPDATE validation_suspensions SET suspension_id=?,semantic_incident_lineage_id=?,suspension_kind=?,suspension_generation=?,resume_owner_epoch=0,resume_owner_active=0,resume_owner_claimed_at_ms=NULL,resume_attempt_count=0,resume_phase=?,candidate_hash=?,validation_spool_id=?,validation_spool_sha256=?,validation_spool_committed=?,projection_hash=?,control_disposition='VALIDATION_SUSPENDED',typed_error_code=?,failure_class=?,updated_at_ms=?,expires_at_ms=? WHERE run_step_id=?",
                        (suspension_id,lineage,kind,generation,phase,cand,validation_spool_id,spool_sha,1 if validation_spool_committed else 0,proj,str(typed_error_code)[:128],str(failure_class)[:128],now,deadline,run_step_id),
                    )
                c.execute("UPDATE run_steps SET execution_state='REVIEWING',updated_at_ms=?,terminal_reason=NULL WHERE run_step_id=?",(now,run_step_id))
                self._append(c,run_step_id,"VALIDATION_SUSPENDED",now,{"suspension_id":suspension_id,"suspension_kind":kind,"suspension_generation":generation,"resume_phase":phase,"semantic_incident_lineage_id":lineage,"candidate_hash":cand,"projection_hash":proj,"validation_spool_id":validation_spool_id,"typed_error_code":str(typed_error_code)[:128],"failure_class":str(failure_class)[:128]})
                c.execute("DELETE FROM control_publications WHERE run_step_id=?",(run_step_id,))
                c.execute("COMMIT")
            except Exception:
                try:c.execute("ROLLBACK")
                except Exception:pass
                raise
            finally:c.close()
        self._inc("validation_suspension_created_total")
        return self.validation_snapshot(run_step_id) or {}

    def bind_validation_spool(
        self, run_step_id: str, execution_owner_epoch: int, *,
        suspension_generation: int, spool_id: str, spool_sha256: str,
    ) -> None:
        sha=_require_hex64("validation_spool_sha256",spool_sha256); now=_now_ms()
        with self._write_lock:
            c=self._connect()
            try:
                c.execute("BEGIN IMMEDIATE")
                self._owner_row(c,run_step_id,execution_owner_epoch)
                row=c.execute("SELECT * FROM validation_suspensions WHERE run_step_id=?",(run_step_id,)).fetchone()
                if row is None or str(row["control_disposition"])!="VALIDATION_SUSPENDED" or int(row["suspension_generation"])!=int(suspension_generation):
                    raise RunOwnerConflict("validation suspension generation mismatch")
                c.execute("UPDATE validation_suspensions SET validation_spool_id=?,validation_spool_sha256=?,validation_spool_committed=0,updated_at_ms=? WHERE run_step_id=?",(str(spool_id)[:256],sha,now,run_step_id))
                self._append(c,run_step_id,"VALIDATION_RESUME_SPOOL_BOUND",now,{"suspension_generation":int(suspension_generation),"validation_spool_id":str(spool_id)[:256],"validation_spool_sha256":sha})
                c.execute("COMMIT")
            except Exception:
                try:c.execute("ROLLBACK")
                except Exception:pass
                raise
            finally:c.close()

    def mark_validation_spool_committed(self, run_step_id: str, *, suspension_generation: int, spool_id: str, spool_sha256: str) -> None:
        sha=_require_hex64("validation_spool_sha256",spool_sha256); now=_now_ms()
        with self._write_lock:
            c=self._connect()
            try:
                c.execute("BEGIN IMMEDIATE")
                row=c.execute("SELECT * FROM validation_suspensions WHERE run_step_id=?",(run_step_id,)).fetchone()
                if row is None or int(row["suspension_generation"])!=int(suspension_generation) or str(row["validation_spool_id"] or "")!=str(spool_id) or str(row["validation_spool_sha256"] or "")!=sha:
                    raise RunOwnerConflict("validation spool commit binding mismatch")
                c.execute("UPDATE validation_suspensions SET validation_spool_committed=1,updated_at_ms=? WHERE run_step_id=?",(now,run_step_id))
                self._append(c,run_step_id,"VALIDATION_RESUME_SPOOL_COMMITTED",now,{"suspension_generation":int(suspension_generation),"validation_spool_id":str(spool_id)[:256]})
                c.execute("COMMIT")
            except Exception:
                try:c.execute("ROLLBACK")
                except Exception:pass
                raise
            finally:c.close()

    def validation_snapshot(self, run_step_id: str) -> dict[str, Any] | None:
        c=self._connect()
        try:
            row=c.execute("SELECT * FROM validation_suspensions WHERE run_step_id=?",(run_step_id,)).fetchone()
            return dict(row) if row is not None else None
        finally:c.close()

    def referenced_validation_spool_ids(self) -> set[str]:
        c=self._connect()
        try:
            rows=c.execute("SELECT validation_spool_id FROM validation_suspensions WHERE validation_spool_id IS NOT NULL AND control_disposition='VALIDATION_SUSPENDED'").fetchall()
            return {str(r[0]) for r in rows if r[0]}
        finally:c.close()

    def active_post_generation_suspensions(self) -> list[dict[str, Any]]:
        c=self._connect()
        try:
            rows=c.execute(
                "SELECT vs.*,rs.execution_owner_epoch,rs.execution_state,rs.compute_deadline_ms "
                "FROM validation_suspensions vs JOIN run_steps rs ON rs.run_step_id=vs.run_step_id "
                "WHERE vs.suspension_kind='SUSPENDED_POST_GENERATION' "
                "AND vs.control_disposition='VALIDATION_SUSPENDED' "
                "ORDER BY vs.updated_at_ms LIMIT 128"
            ).fetchall()
            return [dict(r) for r in rows]
        finally:c.close()

    def validation_spool_reconcile_due(self) -> list[dict[str, Any]]:
        c=self._connect()
        try:
            return [dict(r) for r in c.execute("SELECT run_step_id,suspension_generation,validation_spool_id,validation_spool_sha256,validation_spool_committed FROM validation_suspensions WHERE control_disposition='VALIDATION_SUSPENDED' AND validation_spool_id IS NOT NULL ORDER BY updated_at_ms LIMIT 128").fetchall()]
        finally:c.close()

    def claim_validation_resume_owner(
        self, run_step_id: str, *, suspension_generation: int, minimum_remaining_ms: int = 0,
        owner_stale_after_ms: int = 60000,
    ) -> dict[str, Any] | None:
        now=_now_ms(); minimum=max(0,int(minimum_remaining_ms)); stale_after=max(1000,int(owner_stale_after_ms))
        with self._write_lock:
            c=self._connect()
            try:
                c.execute("BEGIN IMMEDIATE")
                row=c.execute("SELECT vs.*,rs.compute_deadline_ms,rs.absolute_deadline_ms FROM validation_suspensions vs JOIN run_steps rs ON rs.run_step_id=vs.run_step_id WHERE vs.run_step_id=?",(run_step_id,)).fetchone()
                if row is None or str(row["control_disposition"])!="VALIDATION_SUSPENDED" or int(row["suspension_generation"])!=int(suspension_generation):
                    c.execute("COMMIT"); self._inc("validation_resume_owner_denied_total"); return None
                deadline=int(row["compute_deadline_ms"] or row["absolute_deadline_ms"] or 0)
                if deadline-now < minimum or deadline<=now:
                    c.execute("COMMIT"); self._inc("validation_resume_owner_denied_total"); return None
                active=bool(int(row["resume_owner_active"] or 0))
                claimed_at=int(row["resume_owner_claimed_at_ms"] or 0)
                if active and claimed_at and now-claimed_at < stale_after:
                    c.execute("COMMIT"); self._inc("validation_resume_owner_denied_active_total"); return None
                attempts=int(row["resume_attempt_count"])
                if attempts>=2:
                    c.execute("COMMIT"); self._inc("validation_resume_owner_denied_total"); return None
                old_epoch=int(row["resume_owner_epoch"]); new_epoch=old_epoch+1
                c.execute(
                    "UPDATE validation_suspensions SET resume_owner_epoch=?,resume_owner_active=1,resume_owner_claimed_at_ms=?,resume_attempt_count=resume_attempt_count+1,updated_at_ms=? WHERE run_step_id=?",
                    (new_epoch,now,now,run_step_id),
                )
                self._append(c,run_step_id,"VALIDATION_RESUME_OWNER_ACQUIRED",now,{"suspension_generation":int(suspension_generation),"resume_owner_epoch":new_epoch,"resume_attempt_ordinal":attempts+1,"stale_owner_reclaimed":bool(active)})
                c.execute("COMMIT")
                out=dict(row); out["resume_owner_epoch"]=new_epoch; out["resume_owner_active"]=1; out["resume_owner_claimed_at_ms"]=now; out["resume_attempt_count"]=attempts+1; out["compute_deadline_ms"]=deadline
            except Exception:
                try:c.execute("ROLLBACK")
                except Exception:pass
                raise
            finally:c.close()
        self._inc("validation_resume_owner_acquired_total")
        return out

    def release_validation_resume_owner(
        self, run_step_id: str, *, suspension_generation: int, resume_owner_epoch: int, outcome: str,
    ) -> bool:
        now=_now_ms()
        with self._write_lock:
            c=self._connect()
            try:
                c.execute("BEGIN IMMEDIATE")
                row=c.execute("SELECT suspension_generation,resume_owner_epoch,resume_owner_active FROM validation_suspensions WHERE run_step_id=?",(run_step_id,)).fetchone()
                if row is None or int(row["suspension_generation"])!=int(suspension_generation) or int(row["resume_owner_epoch"])!=int(resume_owner_epoch) or not bool(int(row["resume_owner_active"] or 0)):
                    c.execute("COMMIT"); return False
                c.execute("UPDATE validation_suspensions SET resume_owner_active=0,resume_owner_claimed_at_ms=NULL,updated_at_ms=? WHERE run_step_id=?",(now,run_step_id))
                self._append(c,run_step_id,"VALIDATION_RESUME_OWNER_RELEASED",now,{"suspension_generation":int(suspension_generation),"resume_owner_epoch":int(resume_owner_epoch),"outcome":str(outcome)[:128]})
                c.execute("COMMIT")
            except Exception:
                try:c.execute("ROLLBACK")
                except Exception:pass
                raise
            finally:c.close()
        self._inc("validation_resume_owner_released_total")
        return True

    def validation_resume_fence(
        self, run_step_id: str, *, suspension_generation: int, resume_owner_epoch: int,
        candidate_hash: str | None = None, projection_hash: str | None = None, now_ms: int | None = None,
    ) -> tuple[bool, str]:
        now=_now_ms() if now_ms is None else int(now_ms)
        c=self._connect()
        try:
            row=c.execute("SELECT vs.*,rs.compute_deadline_ms,rs.absolute_deadline_ms FROM validation_suspensions vs JOIN run_steps rs ON rs.run_step_id=vs.run_step_id WHERE vs.run_step_id=?",(run_step_id,)).fetchone()
            if row is None: return False,"SUSPENSION_MISSING"
            if str(row["control_disposition"])!="VALIDATION_SUSPENDED": return False,"DISPOSITION_CHANGED"
            if int(row["suspension_generation"])!=int(suspension_generation): return False,"GENERATION_STALE"
            if int(row["resume_owner_epoch"])!=int(resume_owner_epoch): return False,"OWNER_STALE"
            deadline=int(row["compute_deadline_ms"] or row["absolute_deadline_ms"] or 0)
            if now>=deadline: return False,"DEADLINE_EXPIRED"
            if candidate_hash is not None and str(row["candidate_hash"] or "")!=str(candidate_hash): return False,"CANDIDATE_HASH_CHANGED"
            if projection_hash is not None and str(row["projection_hash"] or "")!=str(projection_hash): return False,"PROJECTION_HASH_CHANGED"
            return True,"OK"
        finally:c.close()

    def publish_review_control(
        self, run_step_id: str, execution_owner_epoch: int, *,
        suspension_generation: int, typed_error_code: str, resume_phase: str,
        message: str,
        retry_after_hint_ms: int | None = None,
    ) -> dict[str, Any]:
        now=_now_ms(); code=str(typed_error_code)[:128]
        result: dict[str, Any]
        with self._write_lock:
            c=self._connect()
            try:
                c.execute("BEGIN IMMEDIATE")
                self._owner_row(c,run_step_id,execution_owner_epoch)
                row=c.execute("SELECT * FROM validation_suspensions WHERE run_step_id=?",(run_step_id,)).fetchone()
                if row is None or int(row["suspension_generation"])!=int(suspension_generation): raise RunOwnerConflict("validation suspension generation mismatch")
                c.execute("UPDATE validation_suspensions SET control_disposition='CONTROL_AVAILABLE',typed_error_code=?,resume_owner_active=0,resume_owner_claimed_at_ms=NULL,updated_at_ms=? WHERE run_step_id=?",(code,now,run_step_id))
                result=self._insert_control_publication(
                    c,run_step_id=run_step_id,suspension_generation=int(suspension_generation),
                    typed_error_code=code,message=message,resume_phase=resume_phase,
                    retry_after_hint_ms=retry_after_hint_ms,
                )
                c.execute("COMMIT")
            except Exception:
                try:c.execute("ROLLBACK")
                except Exception:pass
                raise
            finally:c.close()
        self._inc("control_publication_created_total")
        return result

    def control_publication_snapshot(self, run_step_id: str) -> dict[str, Any] | None:
        c=self._connect()
        try:
            row=c.execute("SELECT * FROM control_publications WHERE run_step_id=?",(run_step_id,)).fetchone()
            return dict(row) if row is not None else None
        finally:c.close()

    def expire_control_run_step(self, run_step_id: str, execution_owner_epoch: int) -> bool:
        """End compute lease while retaining the immutable control replay artifact."""
        now=_now_ms()
        with self._write_lock:
            c=self._connect()
            try:
                c.execute("BEGIN IMMEDIATE")
                step=c.execute("SELECT * FROM run_steps WHERE run_step_id=?",(run_step_id,)).fetchone()
                control=c.execute("SELECT 1 FROM control_publications WHERE run_step_id=?",(run_step_id,)).fetchone()
                if step is None or control is None:
                    c.execute("COMMIT"); return False
                if int(step["execution_owner_epoch"])!=int(execution_owner_epoch):
                    raise RunOwnerConflict("stale execution_owner_epoch")
                if str(step["execution_state"]) in TERMINAL_STATES:
                    c.execute("COMMIT"); return False
                if str(step["execution_state"])!="CONTROL_AVAILABLE":
                    raise RunOwnerConflict("control expiry requires CONTROL_AVAILABLE")
                c.execute(
                    "UPDATE run_steps SET execution_state='CANCELLED',detach_grace_deadline_ms=NULL,updated_at_ms=?,terminal_reason='run_step_compute_deadline_expired' WHERE run_step_id=?",
                    (now,run_step_id),
                )
                self._append(c,run_step_id,"CONTROL_STEP_EXPIRED",now,{"control_replay_retained":True})
                c.execute("COMMIT")
            except Exception:
                try:c.execute("ROLLBACK")
                except Exception:pass
                raise
            finally:c.close()
        self._inc("control_run_step_expired_total")
        return True

    def mark_control_delivery_started(
        self, run_step_id: str, *, attachment_id: str, attachment_epoch: int,
        control_id: str,
    ) -> dict[str, Any]:
        now=_now_ms(); epoch=int(attachment_epoch)
        with self._write_lock:
            c=self._connect()
            try:
                c.execute("BEGIN IMMEDIATE")
                step=c.execute("SELECT active_attachment_epoch FROM run_steps WHERE run_step_id=?",(run_step_id,)).fetchone()
                attachment=c.execute("SELECT * FROM attachments WHERE attachment_id=?",(attachment_id,)).fetchone()
                control=c.execute("SELECT * FROM control_publications WHERE run_step_id=?",(run_step_id,)).fetchone()
                if step is None or attachment is None or control is None:
                    raise RunAttachmentConflict("control_delivery_identity_missing","control delivery identity missing")
                if str(control["control_id"])!=str(control_id):
                    raise RunAttachmentConflict("control_publication_conflict","control publication identity changed")
                if not (
                    int(step["active_attachment_epoch"])==epoch==int(attachment["attachment_epoch"])
                    and str(attachment["state"])=="ATTACHED"
                ):
                    raise RunAttachmentConflict("stale_attachment","attachment lost control delivery authority")
                state=str(control["delivery_state"])
                if state not in {"AVAILABLE","STARTED","UNCERTAIN"}:
                    raise RunAttachmentConflict("control_already_delivered",state)
                c.execute(
                    "UPDATE control_publications SET delivery_state='STARTED',active_attachment_epoch=?,started_at_ms=COALESCE(started_at_ms,?),uncertain_at_ms=NULL,updated_at_ms=? WHERE run_step_id=?",
                    (epoch,now,now,run_step_id),
                )
                self._append(c,run_step_id,"CONTROL_DELIVERY_STARTED",now,{
                    "control_id":str(control_id),"attachment_id":str(attachment_id),
                    "attachment_epoch":epoch,
                })
                c.execute("COMMIT")
            except Exception:
                try:c.execute("ROLLBACK")
                except Exception:pass
                raise
            finally:c.close()
        self._inc("control_delivery_started_total")
        return self.control_publication_snapshot(run_step_id) or {}

    def complete_control_delivery(
        self, run_step_id: str, *, attachment_id: str, attachment_epoch: int,
        control_id: str,
    ) -> dict[str, Any]:
        now=_now_ms(); epoch=int(attachment_epoch)
        with self._write_lock:
            c=self._connect()
            try:
                c.execute("BEGIN IMMEDIATE")
                step=c.execute("SELECT active_attachment_epoch FROM run_steps WHERE run_step_id=?",(run_step_id,)).fetchone()
                attachment=c.execute("SELECT * FROM attachments WHERE attachment_id=?",(attachment_id,)).fetchone()
                control=c.execute("SELECT * FROM control_publications WHERE run_step_id=?",(run_step_id,)).fetchone()
                if step is None or attachment is None or control is None:
                    raise RunAttachmentConflict("control_delivery_identity_missing","control delivery identity missing")
                if str(control["control_id"])!=str(control_id):
                    raise RunAttachmentConflict("control_publication_conflict","control publication identity changed")
                if not (
                    int(step["active_attachment_epoch"])==epoch==int(attachment["attachment_epoch"])
                    and str(attachment["state"])=="ATTACHED"
                ):
                    raise RunAttachmentConflict("stale_attachment","attachment lost control delivery authority")
                if str(control["delivery_state"])!="STARTED" or int(control["active_attachment_epoch"])!=epoch:
                    raise RunAttachmentConflict("control_delivery_not_started","control delivery was not started by current attachment")
                c.execute("UPDATE attachments SET state='CLOSED',closed_at_ms=? WHERE attachment_id=?",(now,attachment_id))
                c.execute(
                    "UPDATE control_publications SET delivery_state='DELIVERED',delivered_at_ms=?,updated_at_ms=? WHERE run_step_id=?",
                    (now,now,run_step_id),
                )
                self._append(c,run_step_id,"CONTROL_DELIVERED",now,{
                    "control_id":str(control_id),"attachment_id":str(attachment_id),
                    "attachment_epoch":epoch,
                })
                c.execute("COMMIT")
            except Exception:
                try:c.execute("ROLLBACK")
                except Exception:pass
                raise
            finally:c.close()
        self._inc("control_delivery_completed_total")
        self._inc("attachments_closed_total")
        return self.control_publication_snapshot(run_step_id) or {}

    def clear_validation_suspension(self, run_step_id: str, *, suspension_generation: int, reason: str) -> dict[str, Any] | None:
        now=_now_ms()
        with self._write_lock:
            c=self._connect()
            try:
                c.execute("BEGIN IMMEDIATE")
                row=c.execute("SELECT * FROM validation_suspensions WHERE run_step_id=?",(run_step_id,)).fetchone()
                if row is None or int(row["suspension_generation"])!=int(suspension_generation):
                    c.execute("COMMIT"); return None
                c.execute("UPDATE validation_suspensions SET control_disposition='RESOLVED',resume_owner_active=0,resume_owner_claimed_at_ms=NULL,updated_at_ms=? WHERE run_step_id=?",(now,run_step_id))
                self._append(c,run_step_id,"VALIDATION_SUSPENSION_RESOLVED",now,{"suspension_generation":int(suspension_generation),"reason":str(reason)[:128]})
                c.execute("COMMIT")
                out=dict(row)
            except Exception:
                try:c.execute("ROLLBACK")
                except Exception:pass
                raise
            finally:c.close()
        self._inc("validation_suspension_resolved_total")
        return out

    def expire_validation_suspension(self, run_step_id: str, *, reason: str = "run_step_compute_deadline_expired") -> dict[str, Any] | None:
        now=_now_ms()
        with self._write_lock:
            c=self._connect()
            try:
                c.execute("BEGIN IMMEDIATE")
                row=c.execute("SELECT * FROM validation_suspensions WHERE run_step_id=?",(run_step_id,)).fetchone()
                if row is None or str(row["control_disposition"]) in {"RESOLVED","EXPIRED"}:
                    c.execute("COMMIT"); return None
                c.execute("UPDATE validation_suspensions SET control_disposition='EXPIRED',resume_owner_active=0,resume_owner_claimed_at_ms=NULL,updated_at_ms=? WHERE run_step_id=?",(now,run_step_id))
                self._append(c,run_step_id,"INCIDENT_EXPIRED_ON_RUNSTEP_DEADLINE",now,{"suspension_generation":int(row["suspension_generation"]),"semantic_incident_lineage_id":str(row["semantic_incident_lineage_id"]),"reason":str(reason)[:128],"semantic_credit_rearmed":False})
                c.execute("COMMIT")
                out=dict(row)
            except Exception:
                try:c.execute("ROLLBACK")
                except Exception:pass
                raise
            finally:c.close()
        self._inc("validation_suspension_expired_total")
        return out


    def expired_validation_suspensions(self, now_ms: int | None = None) -> list[dict[str, Any]]:
        now=_now_ms() if now_ms is None else int(now_ms)
        c=self._connect()
        try:
            rows=c.execute(
                "SELECT vs.*,rs.execution_owner_epoch,rs.execution_state,rs.compute_deadline_ms FROM validation_suspensions vs JOIN run_steps rs ON rs.run_step_id=vs.run_step_id WHERE vs.control_disposition IN ('VALIDATION_SUSPENDED','CONTROL_AVAILABLE') AND vs.expires_at_ms<=? ORDER BY vs.expires_at_ms LIMIT 128",
                (now,),
            ).fetchall()
            return [dict(r) for r in rows]
        finally:c.close()

    def validation_spool_scrub_due(self) -> list[dict[str, Any]]:
        c=self._connect()
        try:
            rows=c.execute(
                "SELECT run_step_id,validation_spool_id,validation_spool_sha256,control_disposition FROM validation_suspensions WHERE validation_spool_id IS NOT NULL AND control_disposition IN ('RESOLVED','EXPIRED','CONTROL_AVAILABLE') ORDER BY updated_at_ms LIMIT 128"
            ).fetchall()
            return [dict(r) for r in rows]
        finally:c.close()

    def mark_validation_spool_scrubbed(self, run_step_id: str, *, spool_id: str) -> None:
        now=_now_ms()
        with self._write_lock:
            c=self._connect()
            try:
                c.execute("BEGIN IMMEDIATE")
                row=c.execute("SELECT validation_spool_id FROM validation_suspensions WHERE run_step_id=?",(run_step_id,)).fetchone()
                if row is None or str(row["validation_spool_id"] or "")!=str(spool_id):
                    c.execute("COMMIT"); return
                c.execute("UPDATE validation_suspensions SET validation_spool_id=NULL,validation_spool_sha256=NULL,validation_spool_committed=0,updated_at_ms=? WHERE run_step_id=?",(now,run_step_id))
                self._append(c,run_step_id,"VALIDATION_RESUME_SPOOL_SCRUBBED",now,{"spool_id":str(spool_id)[:256]})
                c.execute("COMMIT")
            except Exception:
                try:c.execute("ROLLBACK")
                except Exception:pass
                raise
            finally:c.close()

    def note_stale_validation_resume_fenced(self, run_step_id: str, *, reason: str) -> None:
        now=_now_ms()
        with self._write_lock:
            c=self._connect()
            try:
                c.execute("BEGIN IMMEDIATE")
                self._append(c,run_step_id,"VALIDATION_RESUME_STALE_RESULT_FENCED",now,{"reason":str(reason)[:128]})
                c.execute("COMMIT")
            except Exception:
                try:c.execute("ROLLBACK")
                except Exception:pass
                raise
            finally:c.close()
        self._inc("validation_resume_stale_result_fenced_total")

    def observe_error(self,error_type:str)->None:
        with self._metrics_lock:self._metrics["ensure_error_total"]+=1; self._last_error=str(error_type)[:128]
    def observe_owner_error(self,error_type:str)->None:
        with self._metrics_lock:self._metrics["owner_acquire_error_total"]+=1; self._last_error=str(error_type)[:128]
    def compare_shadow(self,shadow_event:Mapping[str,Any],result:Mapping[str,Any])->bool:
        return bool(shadow_event.get("agent_run_would_create"))==(not bool(result.get("process_run_seen_before"))) and bool(shadow_event.get("would_create"))==(not bool(result.get("process_step_seen_before")))
    def _persistent_counts(self)->dict[str,Any]:
        c=self._connect()
        try:
            self._verify_schema(c); integrity=str(c.execute("PRAGMA quick_check").fetchone()[0]); tables={t:int(c.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]) for t in ("agent_runs","run_steps","attachments","run_events","delivery_records")}; counters=c.execute("SELECT COALESCE(SUM(act_start_count),0),COALESCE(SUM(primary_call_count),0),COALESCE(SUM(recovery_count),0),COALESCE(SUM(execution_owner_epoch),0),COALESCE(SUM(active_attachment_epoch),0) FROM run_steps").fetchone(); states={str(r[0]):int(r[1]) for r in c.execute("SELECT execution_state,COUNT(*) FROM run_steps GROUP BY execution_state")}; astates={str(r[0]):int(r[1]) for r in c.execute("SELECT state,COUNT(*) FROM attachments GROUP BY state")}; dup_a=int(c.execute("SELECT COUNT(*) FROM (SELECT agent_run_anchor,COUNT(*) n FROM agent_runs GROUP BY agent_run_anchor HAVING n>1)").fetchone()[0]); dup_s=int(c.execute("SELECT COUNT(*) FROM (SELECT run_step_key,COUNT(*) n FROM run_steps GROUP BY run_step_key HAVING n>1)").fetchone()[0]); grace_due=int(c.execute("SELECT COUNT(*) FROM run_steps WHERE detach_grace_deadline_ms IS NOT NULL AND detach_grace_deadline_ms<=? AND execution_state NOT IN ('COMPLETED','CANCELLED','FAILED','INTERRUPTED_OWNER_LOST')",(_now_ms(),)).fetchone()[0]); st=self.db_path.stat()
            dstates={str(r[0]):int(r[1]) for r in c.execute("SELECT delivery_state,COUNT(*) FROM delivery_records GROUP BY delivery_state")}; auth_events=int(c.execute("SELECT COUNT(*) FROM run_events WHERE event_class='AUTHORIZED_DELIVERY'").fetchone()[0]); replayable=int(c.execute("SELECT COUNT(*) FROM delivery_records WHERE authorized_spool_ref NOT LIKE 'scrubbed:%' AND expires_at_ms>? AND delivery_state IN ('NOT_STARTED','STARTED','UNCERTAIN')",(_now_ms(),)).fetchone()[0])
            return {"integrity_check":integrity,"tables":tables,"states":states,"attachment_states":astates,"delivery_states":dstates,"authorized_delivery_events":auth_events,"replayable_delivery_records":replayable,"act_start_count_sum":int(counters[0]),"primary_call_count_sum":int(counters[1]),"recovery_count_sum":int(counters[2]),"execution_owner_epoch_sum":int(counters[3]),"active_attachment_epoch_sum":int(counters[4]),"duplicate_agent_anchor_rows":dup_a,"duplicate_run_step_key_rows":dup_s,"detach_grace_due_rows":grace_due,"deadline_schema_columns_present":self._deadline_schema_ready(c),"deadline_agent_null_rows":int(c.execute("SELECT COUNT(*) FROM agent_runs WHERE last_semantic_progress_at_ms IS NULL OR continuation_idle_deadline_ms IS NULL").fetchone()[0]) if self._deadline_schema_ready(c) else None,"deadline_step_null_rows":int(c.execute("SELECT COUNT(*) FROM run_steps WHERE compute_deadline_ms IS NULL").fetchone()[0]) if self._deadline_schema_ready(c) else None,"journal_mode":str(c.execute("PRAGMA journal_mode").fetchone()[0]).lower(),"synchronous":int(c.execute("PRAGMA synchronous").fetchone()[0]),"foreign_keys":int(c.execute("PRAGMA foreign_keys").fetchone()[0]),"user_version":int(c.execute("PRAGMA user_version").fetchone()[0]),"application_id":int(c.execute("PRAGMA application_id").fetchone()[0]),"database_mode_octal":oct(st.st_mode&0o777),"database_uid":int(st.st_uid),"database_gid":int(st.st_gid)}
        finally:c.close()

    def safe_status(self) -> dict[str, Any]:
        out=self._safe_status_inner()
        conn=None
        try:
            conn=self._connect()
            triggers={str(r[0]) for r in conn.execute("SELECT name FROM sqlite_master WHERE type='trigger'")}
            agent_null=int(conn.execute("SELECT COUNT(*) FROM agent_runs WHERE last_semantic_progress_at_ms IS NULL OR continuation_idle_deadline_ms IS NULL").fetchone()[0])
            step_null=int(conn.execute("SELECT COUNT(*) FROM run_steps WHERE compute_deadline_ms IS NULL").fetchone()[0])
            expected={"trg_deadline_agent_run_init","trg_deadline_step_guard_agent_idle","trg_deadline_step_init_deadline","trg_deadline_step_owner_deadline"}
            trigger_ready=expected.issubset(triggers)
        except Exception:
            agent_null=step_null=-1; trigger_ready=False
        finally:
            if conn is not None: conn.close()
        out["protocol"]=PROTOCOL
        out["schema_version"]=SCHEMA_USER_VERSION
        out["authority_profile"]=PHASE
        out["deadline_authority"]="per-runstep-immutable-compute-lease"
        out["agent_run_retention_seconds"]=self.agent_run_retention_seconds
        out["agent_run_continuation_idle_ttl_seconds"]=self.continuation_idle_ttl_seconds
        out["phase_max_lease_seconds"]=self.phase_max_lease_seconds
        out["mandatory_tail_reserve_seconds"]=self.mandatory_tail_reserve_seconds
        out["transport_guard_seconds"]=self.transport_guard_seconds
        out["rollover_wait_state"]="LEASE_RELEASED_WAITING_ATTACH"
        out["atomic_rollover"]=True
        out["deadline_triggers_ready"]=trigger_ready
        out["deadline_agent_null_rows"]=agent_null
        out["deadline_step_null_rows"]=step_null
        out["retry_run_step_deadline_extension_total"]=int(self._metrics.get("retry_run_step_deadline_extension_total",0))
        out["attachment_run_step_deadline_extension_total"]=int(self._metrics.get("attachment_run_step_deadline_extension_total",0))
        out["agent_run_continuation_renewed_by_transport_total"]=int(self._metrics.get("agent_run_continuation_renewed_by_transport_total",0))
        if isinstance(out.get("persistent"),dict):
            out["persistent"]["deadline_schema_columns_present"]=(agent_null>=0 and step_null>=0)
            out["persistent"]["deadline_agent_null_rows"]=agent_null
            out["persistent"]["deadline_step_null_rows"]=step_null
        return out

    def _safe_status_inner(self)->dict[str,Any]:
        with self._metrics_lock: metrics=dict(self._metrics); last=dict(self._last) if self._last else None; err=self._last_error; pr=len(self._process_seen_runs); ps=len(self._process_seen_steps)
        try:p=self._persistent_counts(); avail=p.get("integrity_check")=="ok"; se=None
        except Exception as exc:p={}; avail=False; se=type(exc).__name__
        return {"protocol":PROTOCOL,"schema_version":SCHEMA_USER_VERSION,"authority_profile":PHASE,"mode":"sqlite-wal-single-writer","database_path":str(self.db_path),"available":avail,"persistence":True,"execution_ownership":True,"atomic_rollover":True,"attachment_fencing":True,"authorized_spool_max_bytes_per_step":AUTHORIZED_SPOOL_MAX_BYTES,"authorized_spool_ttl_seconds":AUTHORIZED_SPOOL_TTL_SECONDS,"delivery_replay":True,"process_unique_agent_runs_seen":pr,"process_unique_run_steps_seen":ps,"metrics":metrics,"persistent":p,"last":last,"last_error":err,"status_error":se}
