#!/usr/bin/env python3
from __future__ import annotations

from raw_archive_client import snapshot as archive_snapshot
from backend_observation import BackendObservation

import base64
import hashlib
import hmac
import http.client
import json
import math
import os
import re
import signal
import select
import socket
import ssl
import sys
import threading
import time
import urllib.parse
from dataclasses import dataclass
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Mapping
from uuid import uuid4

from shared.deadline_contract import child_budget
from adaptive_generation_policy import (
    OutputBudgetInsufficient,
    POLICY as ADAPTIVE_GENERATION_POLICY,
    settings as adaptive_generation_settings,
    shape_request as shape_adaptive_generation_request,
)
from phase_aware_candidate_reader import (
    POLICY as PHASE_AWARE_READER_POLICY,
    PhaseObserver,
    PhaseAwareWatchdog,
)

from transaction_core import CoreConfig, InvariantError, PublicationMode, TransactionCore, Verdict, RunMode
from execution_graph import ExecutionGraphStore, GraphError
import running_observation as running
from request_supervisor import RequestCancelled, RequestSupervisor, SupervisorRegistry
from model_registry import ModelRegistry
from runtime_model_identity import reconcile_discovered_runtime_identity
from contract_bridge import ContractBridge, ContractBridgeError
from outbound_gate import Candidate, GateConfig, GateError, OutboundPublicationGate, candidate_snapshot, normalize_candidate_model, prepare_candidate, deterministic_l0, compact_candidate, quarantine_public_content, stream_transport_complete, stream_transport_diagnostics, stream_candidate_complete, EffectProgressEvaluation, CRITIC_GOAL_MAX_CHARS, conclusive_outcome_carries_missing_evidence, stored_review_conclusive_conflict
from model_adapter import (
    AdapterError,
    GenerationBoundaryProfile,
    LlamaCppOpenAIAdapter,
    BUILD_ID as MODEL_ADAPTER_BUILD_ID,
    BindingWireError,
    backend_binding_upstream_path,
    generation_boundary_profile_from_env,
    observe_loaded_template,
)
from shared.tool_contract import (
    identity_adapter_build,
    backend_wire_request,
    classify_backend_http_error,
    compile_tool_plan,
    compile_matching_tool_plan,
    BACKEND_CAPABILITY,
    ToolContractError,
    TOOL_PLAN_FIELD,
    TOOL_CONTRACT_BINDING_FIELD,
    TOOL_PLAN_BINDING_FIELD,
)
from admission_telemetry import derive_backend_admission_sample
from depth_admission import DepthAwareAdmissionPolicy, DepthAdmissionError, POLICY as DEPTH_ADMISSION_POLICY
from p2_shadow_client import (
    P2ShadowClient, P2CanaryError, canary_repair_packet,
    BUILD_ID as P2_SHADOW_CLIENT_BUILD_ID,
)
from shared.cursor_authority_profile import (
    CursorAuthoritySnapshot, AuthorityProfileError,
    static_status as cursor_authority_status,
)
from durable_run_shadow_core import (
    derive_agent_run_anchor,
    derive_run_step_identity,
    deterministic_request_execution_id,
)
from durable_run_shadow_observer import DurableRunShadowObserver
from confirmed_response_replay import POLICY as CONFIRMED_REPLAY_POLICY, serve as serve_confirmed_response
from durable_run_ledger import DurableRunLedger, RunIdentityConflict, RunLedgerError, RunAttachmentConflict, RunOwnerConflict, TERMINAL_STATES
from durable_run_ledger import AgentRunContinuationExpired, RunStepExpired, ProgressBindingMissingPostCutover
from durable_run_runtime import AuthorizedPublication, RunStepRuntimeRegistry
from execution_session_worker import (
    DeliverySink,
    ExecutionAlreadyFinished,
    ExecutionHost,
    ExecutionSession,
    ExecutionSessionRegistry,
    SinkCommand,
    WorkerOutcome,
    SendBoundary,
)
from authorized_spool import AuthorizedSpoolStore, AuthorizedSpoolError, AuthorizedSpoolTooLarge
from validation_resume_spool import ValidationResumeSpoolStore, ValidationResumeSpoolError, ValidationResumeSpoolIntegrityError
from durable_run_control import DurableRunControlError, DurableRunControlVerifier
from progress_ledger import ProgressLedger
from progress_evidence import PROTOCOL as PROGRESS_EVIDENCE_PROTOCOL, CRITIC_INFRA_RESULT_CLASSES, normalize as normalize_progress_evidence
from finalize_projection import build_projection as build_finalize_projection, bounded_request_template as build_finalize_request_template, estimate_tokens as estimate_finalize_projection_tokens, ProjectionTooLarge
from run_control import (
    build_request as build_run_control_request,
    defect_codes as run_defect_codes,
    is_progress_evaluation,
    GENERATION_CONTRACT_POLICY,
)
from grounded_repair import build_projection as build_grounded_repair_projection, repair_signature as grounded_repair_signature
from effect_progress import (
    build_verified_effect_projection,
    projection_digest as effect_projection_digest,
    EffectProjectionError,
    project_goal,
    review_input_fingerprint,
    transcript_excerpt_for_call,
    effect_sample_id,
    store_critic_missing_notes,
    store_critic_protocol_failure,
)
from effect_evidence_store import EffectEvidenceStore, EffectEvidenceError
from terminal_eligibility import (
    evaluate as evaluate_terminal_eligibility, NOT_TERMINAL, COMPLETION_PROVED,
    BLOCKER_PROVED, USER_INPUT_REQUIRED_PROVED, POLICY as TERMINAL_ELIGIBILITY_POLICY,
    require_outcome as require_terminal_outcome,
)
from task_terminal import (
    accept_task_terminal, admit_completion_template, condition_inventory, decide_task_terminal,
    freeze_completion_binding, goal_revision_of, kernel_report_authority, note_ledger_handoff, project_record,
    public_terminal_event, restore_task_terminal, user_input_proved,
)
from call_closure import publication_disposition, short_task_end_due
from terminal_report import (
    build_request as build_terminal_report_request,
    normalize_candidate as normalize_terminal_report_candidate,
    project_for_client_stream as project_terminal_report_for_client_stream,
    assert_frozen_public_candidate as assert_frozen_terminal_public_candidate,
    BUILD_ID as TERMINAL_REPORT_BUILD_ID,
    TerminalReportError,
)
from tool_effect import profiles_for_request
from qa_fastpath import classify_client_candidate, ReviewPath, BUILD_ID as QA_FASTPATH_BUILD_ID
from budget_policy import (
    BudgetTelemetry,
    TelemetryScope,
    CONTROLLER_POLICY_GENERATION,
    protocol_repair_admission_ms,
    repair_handoff_plan,
)
from compute_pool import ComputeLeasePool, ComputeLeaseTimeout
from transport_control import NonceStore, TransportControlError, TransportControlVerifier, load_hmac_key
from internal_schema_lowering import POLICY as INTERNAL_SCHEMA_LOWERING_POLICY
from egress_transport import DispatchOutcome, EgressTransportError, not_dispatched, response_incomplete, unknown_dispatch
from model_contract import (
    ModelContractDiscovery,
    BUILD_ID as MODEL_CONTRACT_BUILD_ID,
)
from upstream_binding import (
    LogicalEgressView,
    PRIMARY_GENERATION_ROLE,
    SEMANTIC_CRITIC_ROLE,
    BUILD_ID as UPSTREAM_BINDING_BUILD_ID,
)
from binding_runtime import (
    BindingRuntimeAuthority,
    BindingRuntimeReloadRejected,
    BUILD_ID as BINDING_RUNTIME_BUILD_ID,
)
from binding_admin import BindingAdminProofVerifier
from gateway_config import CanonicalGatewayConfig, DEFAULT_PATH as GATEWAY_CONFIG_DEFAULT
from binding_generation import (
    BindingGenerationError,
    UpstreamGenerationDecommissioned,
)

BUILD_ID = "unified-gateway-primary-controller"
IDENTIFIER_RE = re.compile(r"^[A-Za-z0-9._:-]{1,256}$")

# Primary calls preserve a bounded tail for terminal reporting and publication.
PRIMARY_FINALIZE_RESERVE_SECONDS = 120.0
PRIMARY_SOFT_TIMEOUT_MIN_SECONDS = 1.0
PRIMARY_GENERATION_BUDGET_REASON = "PRIMARY_GENERATION_BUDGET_EXHAUSTED"


def phase_budget_limit(
    step_deadline_ms: int,
    request_remaining_seconds: float,
    *,
    wall_now_ms: int | None = None,
) -> tuple[int, str]:
    """Return the strict shorter remaining duration and which clock produced it.

    Step remaining uses the wall clock. Request remaining uses the Supervisor
    monotonic clock. The two timestamps are never compared with each other.
    A zero or negative request remainder stays in the minimum; it is not
    raised to the Step remainder.
    """
    now_ms = int(time.time() * 1000) if wall_now_ms is None else int(wall_now_ms)
    step_remaining_ms = int(step_deadline_ms) - now_ms
    scaled = float(request_remaining_seconds) * 1000.0
    if scaled >= 0:
        request_remaining_ms = math.floor(scaled + 1e-6)
    else:
        request_remaining_ms = math.floor(scaled)
    if request_remaining_ms < step_remaining_ms:
        return request_remaining_ms, "request"
    return step_remaining_ms, "step"

# The output policy derives each dispatch budget from context, measured rate, client cap and
# the existing deadline. There is no independent generation token ceiling.
PRIMARY_NONFINALIZE_MAX_TOKENS = None


def _gate_observation_enabled() -> bool:
    # Startup-only diagnostic switch. It is not part of Gate policy.
    try:
        return os.environ.get("P3_GATE_OBSERVATION_ENABLED") == "1"
    except Exception:
        return False


def _gate_observation_context(ledger_result, attachment, edge_id, trace):
    # Same-call references only; no ledger lookup, current attachment or _last.
    # The Gate freezes and validates these fixed scalars before critic work.
    try:
        ledger = ledger_result if type(ledger_result) is dict else {}
        bound = attachment if type(attachment) is dict else {}
        local_trace = trace if type(trace) is dict else {}
        return {
            "agent_run_id": ledger.get("agent_run_id"),
            "run_step_id": ledger.get("run_step_id"),
            "edge_transaction_id": edge_id,
            "attachment_id": bound.get("attachment_id"),
            "attachment_epoch": bound.get("attachment_epoch"),
            "primary_transaction_id": local_trace.get("transaction_id"),
            "execution_id": local_trace.get("execution_id"),
            "node_id": local_trace.get("node_id"),
            "branch_id": local_trace.get("branch_id"),
        }
    except Exception:
        return None


def _critic_resilience_critic_infra_error_code(critic_result_class: str) -> str:
    return {
        "CRITIC_CAPACITY_UNAVAILABLE": "critic_capacity_unavailable",
        "CRITIC_TIMEOUT": "critic_timeout",
        "CRITIC_PROTOCOL_FAILURE": "critic_protocol_failure",
    }.get(str(critic_result_class), "critic_infrastructure_failure")


def _critic_resilience_critic_infra_disposition(
    *,
    run_mode: RunMode,
    verdict_name: str,
    l0_defects: tuple[Any, ...] | list[Any],
    critic_result_class: str,
    candidate_view: dict[str, Any],
) -> str:
    """Governance CRITIC_RESILIENCE critic-infrastructure liveness decision.

    Semantic sidecar failure cannot fabricate user-task terminal state.  A locally
    admissible ACT/REPLAN candidate may continue only when it carries one or more
    tool calls; otherwise the request fails transiently.  Structural/L0 defects
    retain their pre-CRITIC_RESILIENCE hard-fail authority and are never degraded-published.
    """
    critic_result_class = str(critic_result_class or "")
    if critic_result_class not in CRITIC_INFRA_RESULT_CLASSES:
        return "NOT_APPLICABLE"
    if bool(l0_defects) or str(verdict_name) != "ACCEPT":
        return "LOCAL_HARD_DEFECT"
    tool_calls = candidate_view.get("tool_calls", []) if isinstance(candidate_view, dict) else []
    if run_mode in {RunMode.ACT, RunMode.REPLAN} and isinstance(tool_calls, list) and len(tool_calls) > 0:
        return "DEGRADED_ACTION_CONTINUATION"
    return "TRANSIENT_INFRA_FAILURE"


def _critic_recovery_critic_exhaustion_metric(*, critic_result_class: str, semantic_error: str | None) -> str | None:
    """Map a final exhausted Outbound failure to the CRITIC_RECOVERY bounded telemetry taxonomy."""
    cls = str(critic_result_class or "")
    err = str(semantic_error or "")
    if cls == "CRITIC_CAPACITY_UNAVAILABLE":
        return "critic_capacity_exhausted_total"
    if cls == "CRITIC_TIMEOUT":
        return "critic_timeout_exhausted_total"
    if cls != "CRITIC_PROTOCOL_FAILURE":
        return None
    if err in {"critic_transport_error", "critic_http_error", "critic_connection_reset"}:
        return "critic_transport_exhausted_total"
    if err == "critic_evidence_refs_invalid":
        return "critic_protocol_refs_exhausted_total"
    if err == "critic_evidence_grounding_invalid":
        return "critic_protocol_grounding_exhausted_total"
    return "critic_protocol_schema_exhausted_total"


def _critic_recovery_validation_pending_disposition(*, critic_resilience_disposition: str, credit_granted: bool) -> str:
    """CRITIC_RECOVERY overlays a durable one-credit fence on the CRITIC_RESILIENCE liveness disposition."""
    if critic_resilience_disposition != "DEGRADED_ACTION_CONTINUATION":
        return critic_resilience_disposition
    return "DEGRADED_ACTION_CONTINUATION" if credit_granted else "VALIDATION_PENDING_TRANSIENT"


SEMANTIC_QUARANTINE_CONTRADICTION_CONTRACT = "contract:evidence.must_not_contradict_verified_results"


def _semantic_quarantine_semantic_content_quarantine_disposition(
    *,
    run_mode: RunMode,
    verdict_name: str,
    defect_codes: list[str],
    l0_defects: tuple[Any, ...] | list[Any],
    evaluation: Any,
    candidate_view: dict[str, Any],
) -> str:
    """Governance SEMANTIC_QUARANTINE range-scoped semantic authority decision."""
    if run_mode not in {RunMode.ACT, RunMode.REPLAN}:
        return "NOT_APPLICABLE"
    if bool(l0_defects):
        return "LOCAL_HARD_DEFECT"
    calls = candidate_view.get("tool_calls", []) if isinstance(candidate_view, dict) else []
    if not isinstance(calls, list) or not calls:
        return "TEXT_ONLY"
    codes = {str(x) for x in defect_codes if str(x)}
    if codes != {"EVIDENCE_CONTRADICTION"}:
        return "OTHER_SEMANTIC_DEFECT"
    if str(verdict_name) not in {"REPAIR", "BLOCK", "REPLAN_REQUIRED"}:
        return "NOT_APPLICABLE"
    refs = {str(x) for x in getattr(evaluation, "semantic_contract_refs", ()) if str(x)}
    if refs != {SEMANTIC_QUARANTINE_CONTRADICTION_CONTRACT}:
        return "OTHER_SEMANTIC_AUTHORITY"
    ranges = [str(x) for x in getattr(evaluation, "semantic_candidate_evidence_ranges", ()) if str(x)]
    if not ranges or not all(item.startswith("candidate.content:") for item in ranges):
        return "ACTION_OR_UNKNOWN_RANGE"
    verified_refs = [str(x) for x in getattr(evaluation, "semantic_verified_evidence_refs", ()) if str(x)]
    if not verified_refs:
        return "UNGROUNDED"
    return "CONTENT_QUARANTINE_ACTION_CONTINUATION"



def conflict_connection_status(code: str) -> int | None:
    """Status for a conflict that can no longer write this RunStep.

    A stale owner must not publish a control or refresh the epoch. An exhausted
    Step deadline must not become a new recovery permission. None means the
    current owner may still store the ordinary durable control.
    """
    if code == "run_step_expired":
        return int(HTTPStatus.GONE)
    if code == "stale_execution_owner":
        return int(HTTPStatus.CONFLICT)
    return None


def nonterminal_internal_conflict(exc: BaseException) -> tuple[str, str, str] | None:
    """Classify a ledger or core invariant failure. None leaves the network path alone.

    The code names the original failure. It does not admit another model call.
    Connection failures are not classified here. Expiry and a stale owner are
    delivered on the current connection; they are not durable-control writes.
    """
    text = str(exc)
    if isinstance(exc, RunStepExpired) or "compute deadline expired" in text:
        return (
            "run_step_expired",
            "RunStep compute deadline expired",
            "run_step_expired_nonterminal_total",
        )
    if "stale execution_owner" in text or "stale execution owner" in text:
        return (
            "stale_execution_owner",
            "execution owner epoch does not match this RunStep",
            "stale_execution_owner_nonterminal_total",
        )
    if "primary call budget exhausted" in text:
        return (
            "primary_call_budget_exhausted",
            "RunStep primary call budget exhausted",
            "primary_call_budget_exhausted_nonterminal_total",
        )
    if "recovery budget exhausted" in text:
        return (
            "recovery_budget_exhausted",
            "RunStep recovery budget exhausted",
            "recovery_budget_exhausted_nonterminal_total",
        )
    if isinstance(exc, (RunOwnerConflict, InvariantError, RunLedgerError)):
        return (
            "internal_state_inconsistent",
            "internal RunStep state is inconsistent",
            "internal_state_inconsistent_nonterminal_total",
        )
    return None


def _semantic_recovery_secondary_semantic_repair_disposition(
    *,
    run_mode: RunMode,
    secondary_used: bool,
    critic_result_class: str,
    semantic_recommended_action: str | None,
    l0_defects: tuple[Any, ...] | list[Any],
    defect_codes: list[str],
    prior_signature: str | None,
    current_signature: str | None,
    hard_remaining_ms: int,
    minimum_required_ms: int,
    critic_infra_degraded_action: bool = False,
    semantic_content_quarantine_action: bool = False,
) -> str:
    """Governance SEMANTIC_RECOVERY conditional secondary semantic recovery gate."""
    if run_mode is not RunMode.REPLAN or secondary_used:
        return "NOT_APPLICABLE"
    if str(critic_result_class or "PASS") != "PASS":
        return "CRITIC_INFRA_OR_NONPASS"
    if str(semantic_recommended_action or "") != "REPAIR":
        return "SEMANTIC_REPAIR_NOT_RECOMMENDED"
    if bool(l0_defects) or critic_infra_degraded_action or semantic_content_quarantine_action:
        return "HARD_OR_SPECIAL_DISPOSITION"
    if not defect_codes:
        return "NO_DEFECT"
    if not prior_signature or not current_signature or prior_signature == current_signature:
        return "SAME_REPAIR_SIGNATURE"
    if int(hard_remaining_ms) < int(minimum_required_ms):
        return "INSUFFICIENT_BUDGET"
    return "SECONDARY_REPAIR"


def _active_incident_validation_disposition(
    *,
    run_mode: RunMode,
    active_incident_id: str | None,
    progress_incident_validation_required: bool,
    new_verified_tool_results: int,
    recommended_mode: str | None,
    progress_evaluation: bool,
) -> str:
    """Keep the recovery bound RunStep-local, not Incident-lifetime scoped.

    A ProgressIncident remains AgentRun-scoped, but a verified frontier advance creates
    a genuinely new RunStep state. If that new ACT is semantically recoverable, it gets
    the normal one recovery call of *this* RunStep. The REPLAN candidate in the same
    RunStep still has no second recovery and therefore converges to FINALIZE on failure.
    """
    if (
        run_mode is not RunMode.ACT
        or not active_incident_id
        or not progress_incident_validation_required
    ):
        return "NOT_APPLICABLE"
    mode = str(recommended_mode or "")
    if mode == "FINALIZE":
        return "FINALIZE"
    if mode == "REPLAN" or bool(progress_evaluation):
        if int(new_verified_tool_results or 0) > 0:
            return "REPLAN_NEW_VERIFIED_FRONTIER"
        return "FINALIZE_SAME_FRONTIER"
    return "NOT_APPLICABLE"

def _should_resolve_progress_incident_after_authorization(
    *,
    active_incident_id: str | None,
    progress_incident_validation_required: bool,
    run_mode: RunMode,
    published_calls: list[Any],
    critic_infra_degraded_action: bool,
    semantic_content_quarantine_action: bool = False,
) -> bool:
    if not active_incident_id or critic_infra_degraded_action or semantic_content_quarantine_action:
        return False
    return bool(
        progress_incident_validation_required
        or (run_mode is RunMode.REPLAN and not published_calls)
    )


def _budget_observation_int(observation: Any, key: str) -> int | str:
    value = observation.get(key) if isinstance(observation, dict) else None
    if type(value) is int and value >= 0:
        return value
    return "unknown"


def _budget_observation_bool(observation: Any, key: str) -> bool | str:
    value = observation.get(key) if isinstance(observation, dict) else None
    if type(value) is bool:
        return value
    return "unknown"


def budget_exhaustion_progress(observation: Any) -> str:
    """Classify one exhausted read from fields the observer recorded.

    Total body bytes are not an input. A missing source stays unknown.
    """
    if not isinstance(observation, dict) or not isinstance(observation.get("phase"), str):
        return "unknown"
    argument_seen = observation.get("tool_argument_delta_seen")
    argument_closed = observation.get("tool_argument_closed")
    if argument_seen is True and argument_closed is False:
        return "tool_arguments_incomplete"
    reasoning = observation.get("first_reasoning_seconds")
    if (
        observation.get("phase") == "PRIVATE_REASONING_ONLY"
        and observation.get("first_generated_token_kind") == "first_reasoning"
        and isinstance(reasoning, (int, float))
        and not isinstance(reasoning, bool)
    ):
        return "private_reasoning"
    generated = observation.get("first_generated_token_seconds")
    if (
        observation.get("phase") in {"NO_UPSTREAM_PROGRESS", "UPSTREAM_EVENT_NO_CANDIDATE"}
        and generated is None
        and reasoning is None
        and argument_seen is False
        and observation.get("unreadable_data_seen") is False
    ):
        return "awaiting_first_fragment"
    return "unknown"


def budget_exhaustion_diagnosis(observation: Any) -> dict[str, Any]:
    if not isinstance(observation, dict):
        return unknown_budget_exhaustion_diagnosis()
    phase = observation.get("phase") if isinstance(observation, dict) else None
    return {
        "progress": budget_exhaustion_progress(observation),
        "phase": phase if isinstance(phase, str) else "unknown",
        "parsed_json_events": _budget_observation_int(observation, "parsed_json_events"),
        "framed_data_events": _budget_observation_int(observation, "parsed_events"),
        "unframed_tail_bytes": _budget_observation_int(observation, "unframed_tail_bytes"),
        "tool_argument_delta_seen": _budget_observation_bool(observation, "tool_argument_delta_seen"),
        "tool_argument_closed": _budget_observation_bool(observation, "tool_argument_closed"),
        "first_generated_token_seconds": observation.get("first_generated_token_seconds"),
        "last_reasoning_seconds": observation.get("last_reasoning_seconds"),
        "reasoning_delta_count": _budget_observation_int(observation, "reasoning_delta_count"),
        "diagnosis_collected": True,
    }


def unknown_budget_exhaustion_diagnosis() -> dict[str, Any]:
    return {
        "progress": "unknown",
        "phase": "unknown",
        "parsed_json_events": "unknown",
        "framed_data_events": "unknown",
        "unframed_tail_bytes": "unknown",
        "tool_argument_delta_seen": "unknown",
        "tool_argument_closed": "unknown",
        "first_generated_token_seconds": "unknown",
        "last_reasoning_seconds": "unknown",
        "reasoning_delta_count": "unknown",
        "diagnosis_collected": False,
    }


class PrimaryCallBudgetExhausted(RuntimeError):
    def __init__(self, mode: str, budget_seconds: float, observation: dict[str, Any] | None = None) -> None:
        super().__init__(f"Primary {mode} call exceeded bounded liveness budget")
        self.mode = str(mode)
        self.budget_seconds = float(budget_seconds)
        self.observation = observation if isinstance(observation, dict) else None


class IncompletePrimaryCandidate(RuntimeError):
    """Exact upstream response ended without one acceptable complete SSE shape."""


class PrimaryActionRecoveryRequired(RuntimeError):
    """ACT emitted private reasoning but no Cursor-consumable candidate progress."""

    def __init__(self, observation: dict[str, Any], budget_seconds: float) -> None:
        super().__init__("Primary ACT requires one thinking-disabled action recovery")
        self.observation = dict(observation)
        self.budget_seconds = float(budget_seconds)


def shape_nonfinalize_backend_output(
    backend_obj: dict[str, Any], run_mode: RunMode,
    *, soft_budget_seconds: float | None,
    decision: dict[str, Any] | None = None,
    repair_evaluation: dict[str, Any] | None = None,
    transport_guard_ms: int = 0,
    reserves_already_deducted: tuple[str, ...] = ("finalize_reserve", "transport_guard"),
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Apply the phase-aware output contract for one Primary phase.

    This adapter preserves the full ACT output ceiling and call horizon.  A
    recovery reserve becomes actionable only after private-reasoning-only
    progress is observed.  It never changes tool_choice, creates or executes a
    tool, extends the immutable RunStep clock, or grants task-terminal authority.
    """
    try:
        return shape_adaptive_generation_request(
            backend_obj,
            run_mode=run_mode.value,
            soft_budget_seconds=soft_budget_seconds,
            decision=decision,
            repair_evaluation=repair_evaluation,
            transport_guard_ms=transport_guard_ms,
            reserves_already_deducted=reserves_already_deducted,
        )
    except OutputBudgetInsufficient as exc:
        raise PrimaryCallBudgetExhausted(exc.mode, exc.budget_seconds) from exc


HOP_BY_HOP = {
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
    "te", "trailers", "transfer-encoding", "upgrade", "host", "content-length",
    "x-context-compaction-canary", "x-gateway-exact-prompt-tokens",
    "x-reasoning-ledger-canary", "x-semantic-loop-canary",
    "x-cursor-inbound-contract-version", "x-cursor-inbound-contract-signature",
    "x-cursor-inbound-contract-issued-at", "x-cursor-inbound-contract-nonce",
}


def compact_json(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def env_bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class Config:
    listen_host: str
    listen_port: int
    formal_base_url: str
    formal_timeout_seconds: float
    public_model_id: str
    max_request_bytes: int
    transaction_core_enabled: bool
    transaction_live_attached: bool
    runtime_dir: Path
    state_dir: Path
    abnormal_ttl_seconds: int
    receipt_ttl_seconds: int
    transaction_timeout_seconds: int
    janitor_interval_seconds: int
    max_active_transactions: int
    max_in_bytes: int
    max_out_bytes: int
    max_abnormal_archive_bytes: int
    max_receipts: int
    allow_speculative_text: bool
    branch_kv_idle_ttl_seconds: int
    model_registry_dir: Path
    model_adapter_live_attached: bool
    inbound_contract_enabled: bool
    inbound_contract_hmac_file: Path
    inbound_contract_required: bool
    inbound_contract_replay_db: Path
    inbound_contract_ttl_seconds: int
    inbound_contract_max_bytes: int
    outbound_gate_enabled: bool
    outbound_endpoint: str
    outbound_model_id: str
    outbound_profile_id: str
    outbound_model_generation_id: int
    outbound_structured_output_mode: str
    outbound_timeout_seconds: float
    outbound_max_request_bytes: int
    outbound_max_candidate_bytes: int
    outbound_review_policy: str
    private_reasoning_mode: str
    critic_physical_slots: int
    critic_max_prepare: int
    critic_slot_context_tokens: int
    effect_progress_max_output_tokens: int
    execution_graph_state_dir: Path
    execution_graph_ttl_seconds: int
    execution_graph_max_branches: int
    execution_graph_max_tool_calls_per_branch: int
    execution_graph_publish_wait_seconds: float
    request_deadline_seconds: float
    request_cleanup_grace_seconds: float
    disconnect_poll_seconds: float
    semantic_l1_enabled: bool
    progress_state_dir: Path
    progress_ttl_seconds: int
    transport_control_replay_db: Path
    durable_run_db: Path
    durable_run_spool_dir: Path
    durable_run_spool_key_file: Path
    primary_phase_max_lease_seconds: float
    mandatory_tail_reserve_seconds: float
    transport_guard_seconds: float
    agent_run_idle_seconds: float
    agent_run_retention_seconds: float
    tool_contract_compat_enabled: bool
    tool_template_version: str
    # tool_template_version remains the tool-plan binding and is not a
    # generation-template hash.
    generation_boundary_requested: bool
    generation_boundary_expected_sha256: str | None
    generation_boundary_loaded_sha256: str | None

    @classmethod
    def from_env(cls) -> "Config":
        generation_boundary = generation_boundary_profile_from_env()
        cfg = cls(
            listen_host=os.environ.get("CONTROLLER_LISTEN_HOST", "127.0.0.1").strip(),
            listen_port=int(os.environ.get("CONTROLLER_LISTEN_PORT", "8081")),
            formal_base_url=os.environ.get("FORMAL_UPSTREAM_BASE", "http://127.0.0.1:8080").rstrip("/"),
            formal_timeout_seconds=float(os.environ.get("FORMAL_TIMEOUT_SECONDS", "900")),
            public_model_id=os.environ.get("GATEWAY_PUBLIC_MODEL_ID", "unified-gateway").strip(),
            max_request_bytes=int(os.environ.get("MAX_REQUEST_BYTES", "67108864")),
            transaction_core_enabled=env_bool("GATEWAY_TRANSACTION_CORE_ENABLED", True),
            transaction_live_attached=env_bool("GATEWAY_TRANSACTION_LIVE_ATTACHED", False),
            runtime_dir=Path(os.environ.get("GATEWAY_RUNTIME_DIR", "/run/unified-gateway/primary")),
            state_dir=Path(os.environ.get("GATEWAY_STATE_DIR", "/var/lib/unified-gateway/primary")),
            abnormal_ttl_seconds=int(os.environ.get("GATEWAY_ABNORMAL_TTL_SECONDS", "86400")),
            receipt_ttl_seconds=int(os.environ.get("GATEWAY_RECEIPT_TTL_SECONDS", "604800")),
            transaction_timeout_seconds=int(os.environ.get("GATEWAY_TRANSACTION_TIMEOUT_SECONDS", "1800")),
            janitor_interval_seconds=int(os.environ.get("GATEWAY_JANITOR_INTERVAL_SECONDS", "60")),
            max_active_transactions=int(os.environ.get("GATEWAY_MAX_ACTIVE_TRANSACTIONS", "64")),
            max_in_bytes=int(os.environ.get("GATEWAY_MAX_IN_BYTES", "67108864")),
            max_out_bytes=int(os.environ.get("GATEWAY_MAX_OUT_BYTES", "33554432")),
            max_abnormal_archive_bytes=int(os.environ.get("GATEWAY_MAX_ABNORMAL_ARCHIVE_BYTES", "2147483648")),
            max_receipts=int(os.environ.get("GATEWAY_MAX_RECEIPTS", "10000")),
            allow_speculative_text=env_bool("GATEWAY_ALLOW_SPECULATIVE_TEXT", False),
            branch_kv_idle_ttl_seconds=int(os.environ.get("GATEWAY_BRANCH_KV_IDLE_TTL_SECONDS", "1800")),
            model_registry_dir=Path(os.environ.get("GATEWAY_MODEL_REGISTRY_DIR", "/var/lib/unified-gateway/primary/model-registry")),
            model_adapter_live_attached=env_bool("GATEWAY_MODEL_ADAPTER_LIVE_ATTACHED", False),
            inbound_contract_enabled=env_bool("GATEWAY_INBOUND_CONTRACT_ENABLED", False),
            inbound_contract_hmac_file=Path(os.environ.get("GATEWAY_INBOUND_CONTRACT_HMAC_FILE", "/etc/unified-gateway/context-contract.key")),
            inbound_contract_required=env_bool("GATEWAY_CONTEXT_CONTRACT_REQUIRED", True),
            inbound_contract_replay_db=Path(os.environ.get("GATEWAY_CONTEXT_CONTRACT_REPLAY_DB", "/var/lib/unified-gateway/primary/context-contract-nonces.sqlite3")),
            inbound_contract_ttl_seconds=int(os.environ.get("GATEWAY_INBOUND_CONTRACT_TTL_SECONDS", "120")),
            inbound_contract_max_bytes=int(os.environ.get("GATEWAY_INBOUND_CONTRACT_MAX_BYTES", "65536")),
            outbound_gate_enabled=env_bool("GATEWAY_OUTBOUND_GATE_ENABLED", False),
            outbound_endpoint=os.environ.get("GATEWAY_OUTBOUND_ENDPOINT", "http://127.0.0.1:8080").rstrip("/"),
            outbound_model_id=os.environ.get("GATEWAY_OUTBOUND_MODEL_ID", "outbound").strip(),
            outbound_profile_id=os.environ.get("GATEWAY_OUTBOUND_PROFILE_ID", "outbound-runtime-discovery").strip(),
            outbound_model_generation_id=int(os.environ.get("GATEWAY_OUTBOUND_MODEL_GENERATION_ID", "1")),
            outbound_structured_output_mode=os.environ.get("GATEWAY_OUTBOUND_STRUCTURED_OUTPUT_MODE", "json_schema").strip(),
            outbound_timeout_seconds=float(os.environ.get("GATEWAY_OUTBOUND_TIMEOUT_SECONDS", "300")),
            outbound_max_request_bytes=int(os.environ.get("GATEWAY_OUTBOUND_MAX_REQUEST_BYTES", "16777216")),
            outbound_max_candidate_bytes=int(os.environ.get("GATEWAY_OUTBOUND_MAX_CANDIDATE_BYTES", "33554432")),
            outbound_review_policy=os.environ.get(
                "GATEWAY_OUTBOUND_REVIEW_POLICY",
                os.environ.get("GATEWAY_OUTBOUND_REVIEW_POLICY", "always"),
            ).strip().lower(),
            private_reasoning_mode=os.environ.get(
                "GATEWAY_PRIVATE_REASONING_MODE",
                os.environ.get("GATEWAY_PRIVATE_REASONING_MODE", "strip"),
            ).strip().lower(),
            critic_physical_slots=int(os.environ.get("GATEWAY_CRITIC_PHYSICAL_SLOTS", "4")),
            critic_max_prepare=int(os.environ.get("GATEWAY_CRITIC_MAX_PREPARE", "3")),
            critic_slot_context_tokens=int(os.environ.get("GATEWAY_CRITIC_SLOT_CONTEXT_TOKENS", "65536")),
            effect_progress_max_output_tokens=int(os.environ.get("GATEWAY_EFFECT_PROGRESS_MAX_OUTPUT_TOKENS", "4096")),
            execution_graph_state_dir=Path(os.environ.get("GATEWAY_EXECUTION_GRAPH_STATE_DIR", "/var/lib/unified-gateway/primary/execution-graph")),
            execution_graph_ttl_seconds=int(os.environ.get("GATEWAY_EXECUTION_GRAPH_TTL_SECONDS", "604800")),
            execution_graph_max_branches=int(os.environ.get("GATEWAY_EXECUTION_GRAPH_MAX_BRANCHES", "2048")),
            execution_graph_max_tool_calls_per_branch=int(os.environ.get("GATEWAY_EXECUTION_GRAPH_MAX_TOOL_CALLS_PER_BRANCH", "256")),
            execution_graph_publish_wait_seconds=float(os.environ.get("GATEWAY_EXECUTION_GRAPH_PUBLISH_WAIT_SECONDS", "2.0")),
            request_deadline_seconds=float(os.environ.get("GATEWAY_REQUEST_BUDGET_SECONDS", "1800")),
            request_cleanup_grace_seconds=float(os.environ.get("GATEWAY_REQUEST_CLEANUP_GRACE_SECONDS", "2.0")),
            disconnect_poll_seconds=float(os.environ.get("GATEWAY_DISCONNECT_POLL_SECONDS", "0.05")),
            semantic_l1_enabled=env_bool("GATEWAY_SEMANTIC_L1_ENABLED", False),
            progress_state_dir=Path(os.environ.get("GATEWAY_PROGRESS_STATE_DIR", "/var/lib/unified-gateway/primary/progress-ledger")),
            progress_ttl_seconds=int(os.environ.get("GATEWAY_PROGRESS_TTL_SECONDS", "604800")),
            transport_control_replay_db=Path(os.environ.get("GATEWAY_TRANSPORT_CONTROL_REPLAY_DB", "/var/lib/unified-gateway/primary/transport-control-nonces.sqlite3")),
            durable_run_db=Path(os.environ.get("GATEWAY_DURABLE_RUN_DB", "/var/lib/unified-gateway/primary/run-ledger.db")),
            durable_run_spool_dir=Path(os.environ.get("GATEWAY_DURABLE_RUN_SPOOL_DIR", "/var/lib/unified-gateway/primary/authorized-spool")),
            durable_run_spool_key_file=Path(os.environ.get("GATEWAY_DURABLE_RUN_SPOOL_KEY_FILE", os.environ.get("GATEWAY_INBOUND_CONTRACT_HMAC_FILE", "/etc/unified-gateway/context-contract.key"))),
            primary_phase_max_lease_seconds=float(os.environ.get("PRIMARY_PHASE_MAX_LEASE_SECONDS", "1200")),
            mandatory_tail_reserve_seconds=float(os.environ.get("GATEWAY_MANDATORY_TAIL_RESERVE_SECONDS", "120")),
            transport_guard_seconds=float(os.environ.get("GATEWAY_TRANSPORT_GUARD_SECONDS", "15")),
            agent_run_idle_seconds=float(os.environ.get("GATEWAY_AGENT_RUN_IDLE_SECONDS", "86400")),
            agent_run_retention_seconds=float(os.environ.get("GATEWAY_AGENT_RUN_RETENTION_SECONDS", "604800")),
            tool_contract_compat_enabled=env_bool("GATEWAY_TOOL_CONTRACT_COMPAT", False),
            tool_template_version=os.environ.get("GATEWAY_TOOL_TEMPLATE_VERSION", "llamacpp-apply-template/e9fa0781").strip() or "llamacpp-apply-template/e9fa0781",
            generation_boundary_requested=generation_boundary.requested,
            generation_boundary_expected_sha256=generation_boundary.expected_template_sha256,
            generation_boundary_loaded_sha256=generation_boundary.loaded_template_sha256,
        )
        if not cfg.listen_host or not (1 <= cfg.listen_port <= 65535):
            raise ValueError("invalid controller listen address")
        parsed = urllib.parse.urlsplit(cfg.formal_base_url)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise ValueError("FORMAL_UPSTREAM_BASE must be an http(s) URL")
        if cfg.formal_timeout_seconds <= 0:
            raise ValueError("FORMAL_TIMEOUT_SECONDS must be positive")
        if not cfg.public_model_id or len(cfg.public_model_id.encode("utf-8")) > 256:
            raise ValueError("GATEWAY_PUBLIC_MODEL_ID must be a non-empty value up to 256 UTF-8 bytes")
        if not (1024 <= cfg.max_request_bytes <= 268435456):
            raise ValueError("MAX_REQUEST_BYTES out of range")
        if not cfg.transaction_core_enabled or not cfg.transaction_live_attached:
            raise ValueError("live Transaction Core attachment is required")
        if cfg.allow_speculative_text:
            raise ValueError("SPECULATIVE_TEXT must remain disabled")
        if not (60 <= cfg.branch_kv_idle_ttl_seconds <= 86400):
            raise ValueError("GATEWAY_BRANCH_KV_IDLE_TTL_SECONDS out of range")
        if cfg.model_adapter_live_attached:
            raise ValueError("model adapter registry must remain metadata-only")
        if not cfg.inbound_contract_enabled:
            raise ValueError("Context Contract Bridge must be enabled")
        if not cfg.inbound_contract_hmac_file.is_absolute():
            raise ValueError("GATEWAY_INBOUND_CONTRACT_HMAC_FILE must be absolute")
        if not cfg.inbound_contract_replay_db.is_absolute():
            raise ValueError("GATEWAY_CONTEXT_CONTRACT_REPLAY_DB must be absolute")
        GateConfig(
            enabled=cfg.outbound_gate_enabled,
            endpoint=cfg.outbound_endpoint,
            model_id=cfg.outbound_model_id,
            profile_id=cfg.outbound_profile_id,
            model_generation_id=cfg.outbound_model_generation_id,
            structured_output_mode=cfg.outbound_structured_output_mode,
            timeout_seconds=cfg.outbound_timeout_seconds,
            max_request_bytes=cfg.outbound_max_request_bytes,
            max_candidate_bytes=cfg.outbound_max_candidate_bytes,
            review_policy=cfg.outbound_review_policy,
            private_reasoning_mode=cfg.private_reasoning_mode,
            semantic_l1_enabled=cfg.semantic_l1_enabled,
            critic_physical_slots=cfg.critic_physical_slots,
            critic_max_prepare=cfg.critic_max_prepare,
            critic_slot_context_tokens=cfg.critic_slot_context_tokens,
            effect_progress_max_output_tokens=cfg.effect_progress_max_output_tokens,
            tool_contract_compat_enabled=cfg.tool_contract_compat_enabled,
        ).validate()
        if not cfg.outbound_gate_enabled:
            raise ValueError("Outbound publication gate is required")
        if not cfg.execution_graph_state_dir.is_absolute():
            raise ValueError("GATEWAY_EXECUTION_GRAPH_STATE_DIR must be absolute")
        if not 3600 <= cfg.execution_graph_ttl_seconds <= 2592000:
            raise ValueError("GATEWAY_EXECUTION_GRAPH_TTL_SECONDS out of range")
        if not 16 <= cfg.execution_graph_max_branches <= 100000:
            raise ValueError("GATEWAY_EXECUTION_GRAPH_MAX_BRANCHES out of range")
        if not 16 <= cfg.execution_graph_max_tool_calls_per_branch <= 4096:
            raise ValueError("GATEWAY_EXECUTION_GRAPH_MAX_TOOL_CALLS_PER_BRANCH out of range")
        if not 0.0 <= cfg.execution_graph_publish_wait_seconds <= 10.0:
            raise ValueError("GATEWAY_EXECUTION_GRAPH_PUBLISH_WAIT_SECONDS out of range")
        if not 1.0 <= cfg.request_deadline_seconds <= 3600.0:
            raise ValueError("GATEWAY_REQUEST_BUDGET_SECONDS out of range")
        if not 0.1 <= cfg.request_cleanup_grace_seconds <= 30.0:
            raise ValueError("GATEWAY_REQUEST_CLEANUP_GRACE_SECONDS out of range")
        if not 0.01 <= cfg.disconnect_poll_seconds <= 1.0:
            raise ValueError("GATEWAY_DISCONNECT_POLL_SECONDS out of range")
        if cfg.request_deadline_seconds > cfg.transaction_timeout_seconds:
            raise ValueError("GATEWAY_REQUEST_BUDGET_SECONDS must not exceed transaction timeout")
        if not 1.0 <= cfg.primary_phase_max_lease_seconds <= cfg.request_deadline_seconds:
            raise ValueError("PRIMARY_PHASE_MAX_LEASE_SECONDS out of range")
        if not 0.0 <= cfg.transport_guard_seconds <= 120.0:
            raise ValueError("GATEWAY_TRANSPORT_GUARD_SECONDS out of range")
        if not 0.0 <= cfg.mandatory_tail_reserve_seconds < cfg.request_deadline_seconds:
            raise ValueError("GATEWAY_MANDATORY_TAIL_RESERVE_SECONDS out of range")
        if not cfg.request_deadline_seconds <= cfg.agent_run_idle_seconds <= 2592000.0:
            raise ValueError("GATEWAY_AGENT_RUN_IDLE_SECONDS out of range")
        if not cfg.agent_run_idle_seconds <= cfg.agent_run_retention_seconds <= 2592000.0:
            raise ValueError("GATEWAY_AGENT_RUN_RETENTION_SECONDS out of range")
        if not cfg.progress_state_dir.is_absolute() or not cfg.transport_control_replay_db.is_absolute():
            raise ValueError("progress and transport state paths must be absolute")
        if not cfg.durable_run_db.is_absolute():
            raise ValueError("GATEWAY_DURABLE_RUN_DB must be absolute")
        if not cfg.durable_run_spool_dir.is_absolute():
            raise ValueError("GATEWAY_DURABLE_RUN_SPOOL_DIR must be absolute")
        if not cfg.durable_run_spool_key_file.is_absolute():
            raise ValueError("GATEWAY_DURABLE_RUN_SPOOL_KEY_FILE must be absolute")
        if not 3600 <= cfg.progress_ttl_seconds <= 2592000:
            raise ValueError("GATEWAY_PROGRESS_TTL_SECONDS out of range")
        return cfg

    def core_config(self) -> CoreConfig:
        return CoreConfig(
            runtime_dir=self.runtime_dir,
            state_dir=self.state_dir,
            abnormal_ttl_seconds=self.abnormal_ttl_seconds,
            receipt_ttl_seconds=self.receipt_ttl_seconds,
            transaction_timeout_seconds=self.transaction_timeout_seconds,
            janitor_interval_seconds=self.janitor_interval_seconds,
            max_active_transactions=self.max_active_transactions,
            max_in_bytes=self.max_in_bytes,
            max_out_bytes=self.max_out_bytes,
            max_abnormal_archive_bytes=self.max_abnormal_archive_bytes,
            max_receipts=self.max_receipts,
            allow_speculative_text=False,
            live_traffic_attached=True,
            openssl_path="/usr/bin/openssl",
        )


class Metrics:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._values: dict[str, int] = {}

    def inc(self, key: str, amount: int = 1) -> None:
        with self._lock:
            self._values[key] = self._values.get(key, 0) + amount

    def snapshot(self) -> dict[str, int]:
        with self._lock:
            return dict(sorted(self._values.items()))


class ComputeReuseObserver:
    """Observation-only diagnostics for Primary prompt reuse.

    This component never mutates a backend request, selects a slot, or grants
    identity/ownership authority.  It stores hashes, sizes, and bounded counters
    only; no message plaintext is retained.

    The message-level LCP is intentionally a *diagnostic proxy*.  Backend
    ``timings.cache_n`` / ``timings.prompt_n`` remain the source of truth for
    actual llama.cpp prompt-cache reuse.
    """

    MAX_RECENT = 64

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._recent: list[dict[str, Any]] = []
        self._counters: dict[str, int] = {}
        self._last_preflight: dict[str, Any] | None = None
        self._last_backend: dict[str, Any] | None = None

    @staticmethod
    def _hash_bytes(value: bytes) -> str:
        return hashlib.sha256(value).hexdigest()

    @staticmethod
    def _canonical_bytes(value: Any) -> bytes:
        return json.dumps(
            value, ensure_ascii=False, sort_keys=True, separators=(",", ":")
        ).encode("utf-8")

    @classmethod
    def _message_fingerprints(cls, value: Any) -> tuple[list[str], list[int]]:
        if not isinstance(value, list):
            return [], []
        hashes: list[str] = []
        sizes: list[int] = []
        for item in value:
            raw = cls._canonical_bytes(item)
            hashes.append(cls._hash_bytes(raw))
            sizes.append(len(raw))
        return hashes, sizes

    @staticmethod
    def _lcp_count(left: list[str], right: list[str]) -> int:
        limit = min(len(left), len(right))
        idx = 0
        while idx < limit and left[idx] == right[idx]:
            idx += 1
        return idx

    @classmethod
    def _leading_system_hash(cls, messages: Any) -> str | None:
        if not isinstance(messages, list):
            return None
        prefix: list[Any] = []
        for message in messages:
            if not isinstance(message, dict) or message.get("role") != "system":
                break
            prefix.append(message)
        if not prefix:
            return None
        return cls._hash_bytes(cls._canonical_bytes(prefix))

    @staticmethod
    def _inc(counter: dict[str, int], key: str, amount: int = 1) -> None:
        counter[key] = counter.get(key, 0) + int(amount)

    def observe_preflight(
        self,
        *,
        request_id: str,
        transaction_id: str,
        execution_id: str,
        node_id: str,
        branch_id: str,
        attempt: int,
        original_body: bytes,
        formal_obj: dict[str, Any],
        backend_obj: dict[str, Any],
        contract_hash: str | None,
        source_pack_sha256: str | None,
    ) -> dict[str, Any]:
        try:
            original_obj = json.loads(original_body)
        except Exception:
            original_obj = {}
        if not isinstance(original_obj, dict):
            original_obj = {}

        original_messages = original_obj.get("messages")
        formal_messages = formal_obj.get("messages")
        backend_messages = backend_obj.get("messages")
        original_hashes, original_sizes = self._message_fingerprints(original_messages)
        backend_hashes, backend_sizes = self._message_fingerprints(backend_messages)

        original_tools_hash = self._hash_bytes(
            self._canonical_bytes(original_obj.get("tools"))
        )
        backend_tools_hash = self._hash_bytes(
            self._canonical_bytes(backend_obj.get("tools"))
        )
        original_system_hash = self._leading_system_hash(original_messages)
        formal_system_hash = self._leading_system_hash(formal_messages)
        backend_system_hash = self._leading_system_hash(backend_messages)

        diagnostic_scope = self._hash_bytes(self._canonical_bytes({
            "model": backend_obj.get("model"),
            "original_system": original_system_hash,
            "original_tools": original_tools_hash,
        }))

        record = {
            "scope": diagnostic_scope,
            "original_hashes": original_hashes,
            "original_sizes": original_sizes,
            "backend_hashes": backend_hashes,
            "backend_sizes": backend_sizes,
            "formal_system_hash": formal_system_hash,
            "backend_system_hash": backend_system_hash,
            "contract_hash": contract_hash,
            "source_pack_sha256": source_pack_sha256,
            "request_sha256": self._hash_bytes(request_id.encode("utf-8", "replace")),
            "transaction_sha256": self._hash_bytes(transaction_id.encode("utf-8", "replace")),
        }

        with self._lock:
            best: dict[str, Any] | None = None
            best_original_lcp = -1
            # Prefer the same diagnostic scope, but fall back to any recent
            # request if no same-scope candidate exists.  This has no authority
            # semantics; it is only for explaining cache misses.
            candidates = [item for item in self._recent if item.get("scope") == diagnostic_scope]
            if not candidates:
                candidates = list(self._recent)
            for item in candidates:
                score = self._lcp_count(original_hashes, item.get("original_hashes") or [])
                if score > best_original_lcp:
                    best = item
                    best_original_lcp = score

            backend_lcp = 0
            previous_backend_count = 0
            previous_original_count = 0
            previous_formal_system_hash = None
            previous_contract_hash = None
            previous_source_pack_sha256 = None
            if best is not None:
                backend_lcp = self._lcp_count(backend_hashes, best.get("backend_hashes") or [])
                previous_backend_count = len(best.get("backend_hashes") or [])
                previous_original_count = len(best.get("original_hashes") or [])
                previous_formal_system_hash = best.get("formal_system_hash")
                previous_contract_hash = best.get("contract_hash")
                previous_source_pack_sha256 = best.get("source_pack_sha256")

            original_prefix_bytes = sum(original_sizes[:max(0, best_original_lcp)])
            backend_prefix_bytes = sum(backend_sizes[:backend_lcp])
            formal_system_changed = (
                previous_formal_system_hash is not None
                and formal_system_hash is not None
                and previous_formal_system_hash != formal_system_hash
            )
            contract_changed = (
                previous_contract_hash is not None
                and contract_hash is not None
                and previous_contract_hash != contract_hash
            )
            source_pack_changed = (
                previous_source_pack_sha256 is not None
                and source_pack_sha256 is not None
                and previous_source_pack_sha256 != source_pack_sha256
            )
            gateway_prefix_churn_suspected = bool(
                best is not None
                and best_original_lcp > 0
                and backend_lcp == 0
                and formal_system_changed
            )

            self._inc(self._counters, "preflight_observations_total")
            if best is not None:
                self._inc(self._counters, "preflight_with_previous_total")
            if formal_system_changed:
                self._inc(self._counters, "formal_leading_system_changed_total")
            if contract_changed:
                self._inc(self._counters, "contract_changed_total")
            if source_pack_changed:
                self._inc(self._counters, "source_pack_changed_total")
            if gateway_prefix_churn_suspected:
                self._inc(self._counters, "gateway_prefix_churn_suspected_total")

            event = {
                "attempt": int(attempt),
                "diagnostic_scope_sha256": diagnostic_scope,
                "previous_seen": best is not None,
                "original_message_count": len(original_hashes),
                "backend_message_count": len(backend_hashes),
                "previous_original_message_count": previous_original_count,
                "previous_backend_message_count": previous_backend_count,
                "original_message_lcp_count": max(0, best_original_lcp),
                "backend_message_lcp_count": backend_lcp,
                "original_message_lcp_bytes": original_prefix_bytes,
                "backend_message_lcp_bytes": backend_prefix_bytes,
                "original_leading_system_sha256": original_system_hash,
                "formal_leading_system_sha256": formal_system_hash,
                "backend_leading_system_sha256": backend_system_hash,
                "formal_leading_system_changed": formal_system_changed,
                "contract_changed": contract_changed,
                "source_pack_changed": source_pack_changed,
                "gateway_prefix_churn_suspected": gateway_prefix_churn_suspected,
                "contract_hash": contract_hash,
                "source_pack_sha256": source_pack_sha256,
            }
            self._last_preflight = dict(event)

            # Attempt 2 is a repair continuation, not a new Cursor turn.  Keep it
            # observable but do not let it replace the cross-turn baseline.
            if int(attempt) == 1:
                self._recent.append(record)
                if len(self._recent) > self.MAX_RECENT:
                    del self._recent[:len(self._recent) - self.MAX_RECENT]

        log_event(
            "primary_reuse_preflight",
            request_id=request_id,
            transaction_id=transaction_id,
            execution_id=execution_id,
            node_id=node_id,
            branch_id=branch_id,
            **event,
        )
        return event

    @staticmethod
    def _payload_timings(payload: Any) -> dict[str, Any] | None:
        if not isinstance(payload, dict):
            return None
        timings = payload.get("timings")
        usage = payload.get("usage")
        out: dict[str, Any] = {}
        if isinstance(timings, dict):
            for key in (
                "cache_n", "prompt_n", "prompt_ms", "prompt_per_second",
                "predicted_n", "predicted_ms", "predicted_per_second",
            ):
                value = timings.get(key)
                if isinstance(value, (int, float)) and not isinstance(value, bool):
                    out[key] = value
        if isinstance(usage, dict):
            value = usage.get("prompt_tokens")
            if isinstance(value, int) and not isinstance(value, bool):
                out["usage_prompt_tokens"] = value
            details = usage.get("prompt_tokens_details")
            if isinstance(details, dict):
                cached = details.get("cached_tokens")
                if isinstance(cached, int) and not isinstance(cached, bool):
                    out["usage_cached_tokens"] = cached
        if isinstance(usage, dict):
            n = usage.get('completion_tokens')
            if isinstance(n, int) and not isinstance(n, bool):
                out['usage_completion_tokens'] = n
        for choice in payload.get('choices', []) if isinstance(payload.get('choices'), list) else []:
            finish = choice.get('finish_reason') if isinstance(choice, dict) else None
            if finish in ('length', 'stop', 'tool_calls', 'content_filter'):
                out['finish_reason'] = finish
        return out or None

    @classmethod
    def _extract_timings(cls, candidate: Candidate) -> dict[str, Any] | None:
        if not candidate.is_stream:
            try:
                return cls._payload_timings(json.loads(candidate.body))
            except Exception:
                return None
        last: dict[str, Any] | None = None
        for raw_line in candidate.body.splitlines():
            line = raw_line.strip()
            if not line.startswith(b"data:"):
                continue
            data = line[5:].strip()
            if not data or data == b"[DONE]":
                continue
            try:
                parsed = json.loads(data)
            except Exception:
                continue
            current = cls._payload_timings(parsed)
            if current:
                last = {**(last or {}), **current}
        return last

    def observe_backend(
        self,
        *,
        request_id: str,
        transaction_id: str,
        execution_id: str,
        node_id: str,
        branch_id: str,
        attempt: int,
        candidate: Candidate,
        backend_wall_ms: float | None = None,
    ) -> dict[str, Any]:
        timing = self._extract_timings(candidate) or {}
        cache_n = timing.get("cache_n")
        prompt_n = timing.get("prompt_n")
        total_prompt_context = None
        cache_hit_ratio = None
        if isinstance(cache_n, (int, float)) and isinstance(prompt_n, (int, float)):
            total_prompt_context = cache_n + prompt_n
            if total_prompt_context > 0:
                cache_hit_ratio = float(cache_n) / float(total_prompt_context)

        event: dict[str, Any] = {
            "attempt": int(attempt),
            "timings_present": bool(timing),
            **timing,
        }
        if backend_wall_ms is not None:
            admission = derive_backend_admission_sample(
                backend_wall_ms=float(backend_wall_ms),
                prompt_ms=timing.get("prompt_ms"),
                predicted_ms=timing.get("predicted_ms"),
            )
            event["backend_wall_ms"] = round(admission.backend_wall_ms, 3)
            event["backend_admission_timing_complete"] = bool(admission.timing_complete)
            if admission.model_accounted_ms is not None:
                event["model_accounted_ms"] = round(admission.model_accounted_ms, 3)
            if admission.queue_admission_upper_bound_ms is not None:
                event["queue_admission_upper_bound_ms"] = round(
                    admission.queue_admission_upper_bound_ms, 3
                )
        if total_prompt_context is not None:
            event["prompt_context_n"] = total_prompt_context
        if cache_hit_ratio is not None:
            event["cache_hit_ratio"] = round(cache_hit_ratio, 6)

        with self._lock:
            self._inc(self._counters, "backend_observations_total")
            if timing:
                self._inc(self._counters, "backend_timings_present_total")
            else:
                self._inc(self._counters, "backend_timings_missing_total")
            if isinstance(cache_n, (int, float)):
                self._inc(self._counters, "backend_cache_tokens_total", int(cache_n))
            if isinstance(prompt_n, (int, float)):
                self._inc(self._counters, "backend_prefill_tokens_total", int(prompt_n))
            if isinstance(event.get("backend_wall_ms"), (int, float)):
                wall_us = int(round(float(event["backend_wall_ms"]) * 1000.0))
                self._inc(self._counters, "backend_wall_us_total", wall_us)
                self._counters["backend_wall_us_max"] = max(
                    self._counters.get("backend_wall_us_max", 0), wall_us
                )
            if isinstance(event.get("queue_admission_upper_bound_ms"), (int, float)):
                upper_us = int(round(float(event["queue_admission_upper_bound_ms"]) * 1000.0))
                self._inc(self._counters, "queue_admission_upper_bound_us_total", upper_us)
                self._counters["queue_admission_upper_bound_us_max"] = max(
                    self._counters.get("queue_admission_upper_bound_us_max", 0), upper_us
                )
                self._inc(self._counters, "queue_admission_observations_total")
            if (
                isinstance(cache_n, (int, float))
                and isinstance(prompt_n, (int, float))
                and prompt_n >= 8192
                and cache_n == 0
            ):
                self._inc(self._counters, "large_cold_prefill_observed_total")
                event["large_cold_prefill"] = True
            else:
                event["large_cold_prefill"] = False
            self._last_backend = dict(event)

        log_event(
            "primary_reuse_backend_timing",
            request_id=request_id,
            transaction_id=transaction_id,
            execution_id=execution_id,
            node_id=node_id,
            branch_id=branch_id,
            **event,
        )
        return event

    def safe_status(self) -> dict[str, Any]:
        with self._lock:
            return {
                "mode": "observe-only",
                "request_mutation": False,
                "slot_affinity_enabled": False,
                "context_epoch_enforcement_enabled": False,
                "source_of_truth": "llama.cpp response timings.cache_n/prompt_n",
                "admission_observation": "caller wall clock minus llama.cpp prompt_ms+predicted_ms; conservative queue/admission upper bound, includes transport/serialization overhead",
                "admission_observation_authority": "telemetry-only; never changes RunStep deadline",
                "recent_hash_records": len(self._recent),
                "max_recent_hash_records": self.MAX_RECENT,
                "counters": dict(sorted(self._counters.items())),
                "last_preflight": dict(self._last_preflight) if self._last_preflight else None,
                "last_backend": dict(self._last_backend) if self._last_backend else None,
                "plaintext_retained": False,
            }


class PrimaryModelIdentityMismatch(RuntimeError):
    """The configured model has disappeared from the live catalog."""


class PrimaryModelAliasResolver:
    """Resolve the backend model for the verified request while preserving the signed input.

    Refresh discovery periodically and require the site's selected model to
    remain in the advertised catalog.
    """

    def __init__(self, endpoint: str, timeout_seconds: float, refresh_seconds: float = 5.0, *, expected_model_id: str | None = None) -> None:
        self.expected_model_id = expected_model_id
        self.endpoint = endpoint.rstrip("/")
        self.timeout_seconds = float(timeout_seconds)
        self.refresh_seconds = refresh_seconds
        self._lock = threading.Lock()
        self._model_id: str | None = None
        self._expires = 0.0
        self._last_refresh_error: str | None = None
        self._stale_uses = 0

    def _fetch(self) -> str:
        scheme, host, port, prefix = parse_base(self.endpoint)
        target = f"{prefix}/v1/models" if prefix else "/v1/models"
        kwargs: dict[str, Any] = {"timeout": min(self.timeout_seconds, 10.0)}
        if scheme == "https":
            conn: http.client.HTTPConnection = http.client.HTTPSConnection(host, port, context=ssl.create_default_context(), **kwargs)
        else:
            conn = http.client.HTTPConnection(host, port, **kwargs)
        try:
            conn.request("GET", target, headers={"Accept": "application/json", "Connection": "close"})
            response = conn.getresponse()
            raw = response.read()
            if response.status >= 400:
                raise RuntimeError(f"models endpoint HTTP {response.status}")
            payload = json.loads(raw)
        finally:
            conn.close()
        ids: list[str] = []
        if isinstance(payload, dict):
            data = payload.get("data")
            if isinstance(data, list):
                ids.extend(item["id"] for item in data if isinstance(item, dict) and isinstance(item.get("id"), str) and item["id"])
            models = payload.get("models")
            if isinstance(models, list):
                for item in models:
                    if isinstance(item, dict):
                        value = item.get("model") or item.get("name")
                        if isinstance(value, str) and value:
                            ids.append(value)
        unique = sorted(set(ids))
        if self.expected_model_id:
            if self.expected_model_id not in unique:
                raise PrimaryModelIdentityMismatch("configured Primary model is absent from /v1/models")
            return self.expected_model_id
        if len(unique) != 1:
            raise RuntimeError(f"expected exactly one active Primary model, found {len(unique)}")
        return unique[0]

    def resolve(self) -> tuple[str, str]:
        """Resolve the active model with bounded stale-on-refresh-error behavior.

        A transient ``/v1/models`` failure must not become a new availability
        dependency after a model has already been confirmed.  The last confirmed
        ID may be used briefly while refresh is retried.  Cold-start ambiguity or
        failure still fails closed.
        """
        now = time.monotonic()
        with self._lock:
            if self._model_id is not None and now < self._expires:
                return self._model_id, "cached"
            try:
                discovered = self._fetch()
            except PrimaryModelIdentityMismatch as exc:
                self._model_id = None
                self._last_refresh_error = type(exc).__name__
                raise
            except Exception as exc:
                self._last_refresh_error = type(exc).__name__
                if self._model_id is None:
                    raise
                self._stale_uses += 1
                self._expires = now + min(1.0, self.refresh_seconds)
                return self._model_id, "stale-confirmed"
            self._model_id = discovered
            self._expires = now + self.refresh_seconds
            self._last_refresh_error = None
            return discovered, "fresh"

    def canonical_model(self) -> str:
        return self.resolve()[0]

    def normalize(self, formal_body: bytes) -> tuple[bytes, dict[str, Any]]:
        value = json.loads(formal_body)
        if not isinstance(value, dict):
            raise ValueError("formal request must be an object")
        requested = value.get("model")
        if not isinstance(requested, str) or not requested.strip():
            raise ValueError("client model must be a non-empty string")
        requested_text = requested.strip()
        canonical, resolution = self.resolve()
        value["model"] = canonical
        return compact_json(value), {
            "changed": requested_text != canonical,
            "requested_model": requested_text,
            "requested_model_sha256": hashlib.sha256(requested_text.encode("utf-8")).hexdigest(),
            "canonical_model_sha256": hashlib.sha256(canonical.encode("utf-8")).hexdigest(),
            "resolution": resolution,
        }

    def safe_status(self) -> dict[str, Any]:
        with self._lock:
            return {
                "policy": "single-active-primary-model-alias-normalization",
                "refresh_seconds": self.refresh_seconds,
                "cached": self._model_id is not None,
                "canonical_model_sha256": hashlib.sha256(self._model_id.encode("utf-8")).hexdigest() if self._model_id else None,
                "last_refresh_error": self._last_refresh_error,
                "stale_uses": self._stale_uses,
            }


def drop_finished_execution_session(
    final_state: str,
    error_code: str | None,
    *,
    prior: Any,
    registry: ExecutionSessionRegistry,
    step: str,
    epoch: int,
    scope: str,
    metric_inc: Any,
) -> None:
    """Remove one finished execution registration.

    The callable does not close over a Handler. A failure in the previous
    terminal notice still removes the registration. A drop failure is recorded
    and raised; it is not treated as a completed cleanup.
    """
    prior_error: BaseException | None = None
    try:
        if prior is not None:
            prior(final_state, error_code)
    except Exception as exc:
        prior_error = exc
    try:
        registry.drop(step, epoch, scope)
    except Exception as drop_error:
        try:
            metric_inc("execution_session_drop_error_total", 1)
        except Exception:
            pass
        if prior_error is not None:
            raise drop_error from prior_error
        raise
    if prior_error is not None:
        raise prior_error


class State:
    def __init__(self, cfg: Config) -> None:
        self.cfg = cfg
        try:
            from shared.lifecycle_observation import Observations
            self.lifecycle_observations = Observations("primary")
        except Exception:
            self.lifecycle_observations = None
        self.metrics = Metrics()
        self.primary_compute_pool = ComputeLeasePool(
            int(os.environ.get("GATEWAY_PRIMARY_WORKER_LIMIT", "1"))
        )
        self.metrics.inc("terminal_report_authorized_typed_total", 0)
        self.metrics.inc("terminal_report_invalid_publication_total", 0)
        self.metrics.inc("finalize_private_projection_echo_total", 0)
        self.metrics.inc("finalize_public_template_violation_total", 0)
        # Bounded recovery credits and fault counters.
        self.metrics.inc("critic_infrastructure_overcredit_publication_total", 0)
        self.metrics.inc("critic_infrastructure_degraded_credit_granted_total", 0)
        self.metrics.inc("critic_infrastructure_degraded_credit_denied_total", 0)
        self.metrics.inc("critic_infrastructure_validation_pending_transient_total", 0)
        self.metrics.inc("critic_capacity_exhausted_total", 0)
        self.metrics.inc("critic_timeout_exhausted_total", 0)
        self.metrics.inc("critic_transport_exhausted_total", 0)
        self.metrics.inc("critic_protocol_schema_exhausted_total", 0)
        self.metrics.inc("critic_protocol_refs_exhausted_total", 0)
        self.metrics.inc("critic_protocol_grounding_exhausted_total", 0)
        # Effect-progress authority counters.
        self.metrics.inc("effect_progress_checkpoint_bypass_total", 0)
        self.metrics.inc("execution_novelty_promoted_as_material_progress_total", 0)
        self.metrics.inc("effect_projection_grounding_mismatch_total", 0)
        self.metrics.inc("effect_progress_checkpoint_review_total", 0)
        self.metrics.inc("effect_progress_checkpoint_infra_failure_total", 0)
        self.metrics.inc("effect_progress_semantic_advance_total", 0)
        self.metrics.inc("effect_progress_semantic_stall_total", 0)
        self.metrics.inc("effect_progress_semantic_contradiction_total", 0)
        self.metrics.inc("effect_progress_insufficient_evidence_total", 0)
        # Transport, step and task lifetimes are tracked independently.
        for _metric in (
            "transient_run_step_terminalized_total",
            "validation_suspension_failed_state_total",
            "run_step_failed_without_permanent_proof_total",
            "exact_retry_induced_primary_call_total",
            "exact_retry_induced_critic_call_total",
            "validation_resume_duplicate_owner_total",
            "stale_validation_resume_result_applied_total",
            "validation_resume_stale_result_fenced_total",
            "validation_resume_authorized_after_deadline_total",
            "validation_resume_candidate_regeneration_total",
            "validation_resume_spool_missing_regeneration_total",
            "authorized_spool_shadowed_by_suspension_total",
            "runstep_expiry_rearmed_semantic_credit_total",
            "cross_step_suspension_leak_total",
            "validation_resume_started_total",
            "validation_resume_success_total",
            "validation_resume_exhausted_total",
            "validation_resume_budget_exhausted_total",
            "validation_resume_protocol_failure_total",
            "validation_resume_transient_failure_total",
            "validation_resume_local_failure_total",
            "primary_transport_not_dispatched_total",
            "primary_transport_unknown_dispatch_total",
            "primary_transport_response_incomplete_total",
            "primary_transport_response_complete_total",
            "unknown_dispatch_transparent_retry_denied_total",
            "incomplete_response_transparent_retry_denied_total",
        ):
            self.metrics.inc(_metric, 0)
        for _metric in (
            "primary_depth_admission_rejected_total",
            "primary_depth_admission_estimator_error_total",
            "primary_depth_dynamic_output_shaped_total",
            "primary_depth_history_commit_error_total",
        ):
            self.metrics.inc(_metric, 0)
        self.compute_reuse_observer = ComputeReuseObserver()
        self.depth_admission = DepthAwareAdmissionPolicy(
            raw_base_url=cfg.formal_base_url,
            envelope_path=Path(os.environ.get(
                "GATEWAY_PERFORMANCE_ENVELOPE",
                "/etc/unified-gateway/performance-envelope.json",
            )),
            accepted_receipt_path=Path(os.environ.get(
                "GATEWAY_PERFORMANCE_RECEIPT",
                "/var/lib/unified-gateway/primary/performance-receipt.json",
            )),
            endpoint_contracts_path=Path(os.environ.get(
                "GATEWAY_ENDPOINT_CONTRACTS_PATH",
                "/etc/unified-gateway/endpoint-contracts.json",
            )),
            timeout_seconds=min(10.0, cfg.formal_timeout_seconds),
        )
        self.durable_run_shadow = DurableRunShadowObserver()
        self.durable_run_ledger = DurableRunLedger(
            cfg.durable_run_db,
            agent_run_retention_seconds=cfg.agent_run_retention_seconds,
            continuation_idle_ttl_seconds=cfg.agent_run_idle_seconds,
            phase_max_lease_seconds=cfg.primary_phase_max_lease_seconds,
            mandatory_tail_reserve_seconds=cfg.mandatory_tail_reserve_seconds,
            transport_guard_seconds=cfg.transport_guard_seconds,
        )
        # Reconcile computation owners left by the previous process while holding the
        # durable writer lock.
        self.model_dispatch_block_reason: str | None = None
        self.boot_owner_loss_reconcile = self._reconcile_boot_owner_loss()
        self.stopping = threading.Event()
        self.core = TransactionCore(cfg.core_config())
        self.execution_graph = ExecutionGraphStore(
            cfg.execution_graph_state_dir,
            ttl_seconds=cfg.execution_graph_ttl_seconds,
            max_branches=cfg.execution_graph_max_branches,
            max_tool_calls_per_branch=cfg.execution_graph_max_tool_calls_per_branch,
            publishing_result_wait_seconds=cfg.execution_graph_publish_wait_seconds,
        )
        self.model_registry = ModelRegistry(cfg.model_registry_dir)
        # Live model-service configuration is the model identity authority.
        # Registry state is derived for compatibility and audit.
        _endpoint_contracts_path = Path(os.environ.get(
            "GATEWAY_ENDPOINT_CONTRACTS_PATH",
            "/etc/unified-gateway/endpoint-contracts.json",
        ))
        self.runtime_primary_identity = reconcile_discovered_runtime_identity(
            role="primary",
            endpoint_contracts_path=_endpoint_contracts_path,
            state_path=cfg.state_dir / "runtime-primary-identity.json",
            worker_limit=int(os.environ.get("GATEWAY_PRIMARY_WORKER_LIMIT", "4")),
            context_ceiling_tokens=int(os.environ.get("PRIMARY_CONTEXT_WINDOW_TOKENS", "262144")),
        )
        self.runtime_outbound_identity = reconcile_discovered_runtime_identity(
            role="outbound",
            endpoint_contracts_path=_endpoint_contracts_path,
            state_path=cfg.state_dir / "runtime-outbound-identity.json",
            worker_limit=int(os.environ.get("GATEWAY_CRITIC_PHYSICAL_SLOTS", "2")),
            context_ceiling_tokens=int(os.environ.get("GATEWAY_CRITIC_SLOT_CONTEXT_TOKENS", "65536")),
        )
        self.model_contract_discovery = ModelContractDiscovery(
            timeout_seconds=min(5.0, cfg.formal_timeout_seconds),
            allow_baseline=True,
        )
        self.primary_contract_endpoint = cfg.formal_base_url
        self.critic_contract_endpoint = cfg.outbound_endpoint
        self.primary_model_contract = self.model_contract_discovery.discover(
            content_endpoint=cfg.formal_base_url,
            contract_endpoint=self.primary_contract_endpoint,
            role=PRIMARY_GENERATION_ROLE,
            baseline_identity=self.runtime_primary_identity,
        )
        self.critic_model_contract = self.model_contract_discovery.discover(
            content_endpoint=cfg.outbound_endpoint,
            contract_endpoint=self.critic_contract_endpoint,
            role=SEMANTIC_CRITIC_ROLE,
            baseline_identity=self.runtime_outbound_identity,
        )
        self.logical_egress = LogicalEgressView.from_contracts(
            primary_endpoint=cfg.formal_base_url,
            primary_contract_endpoint=self.primary_contract_endpoint,
            primary_contract=self.primary_model_contract,
            critic_endpoint=cfg.outbound_endpoint,
            critic_contract_endpoint=self.critic_contract_endpoint,
            critic_contract=self.critic_model_contract,
        )
        _gateway_config_path = str(
            os.environ.get(
                "GATEWAY_CONFIG_PATH",
                GATEWAY_CONFIG_DEFAULT,
            )
        ).strip()
        _gateway_config_file = Path(_gateway_config_path)
        if _gateway_config_file.is_file():
            self.gateway_config = CanonicalGatewayConfig.load(
                _gateway_config_file
            )
            if self.gateway_config.binding_authority_enabled:
                _binding_admin_verifier = (
                    BindingAdminProofVerifier.from_file(
                        self.gateway_config.binding_admin_hmac_key_file
                    )
                    if self.gateway_config.binding_admin_hmac_key_file
                    else None
                )
                self.binding_runtime = BindingRuntimeAuthority.load(
                    _gateway_config_file,
                    require_production_receipts=True,
                    decommission_verifier=_binding_admin_verifier,
                )
            else:
                self.binding_runtime = None
        else:
            self.gateway_config = None
            self.binding_runtime = None
        self.primary_model_alias = PrimaryModelAliasResolver(
            self.logical_egress.target(PRIMARY_GENERATION_ROLE).endpoint,
            cfg.formal_timeout_seconds,
            expected_model_id=self.runtime_primary_identity["model_id"],
        )
        self.budget_telemetry = BudgetTelemetry()
        self.contract_bridge = ContractBridge(
            enabled=cfg.inbound_contract_enabled,
            required=cfg.inbound_contract_required,
            key_file=cfg.inbound_contract_hmac_file,
            replay_db_path=cfg.inbound_contract_replay_db,
            ttl_seconds=cfg.inbound_contract_ttl_seconds,
            max_contract_bytes=cfg.inbound_contract_max_bytes,
        )
        self.outbound_gate = OutboundPublicationGate(GateConfig(
            enabled=cfg.outbound_gate_enabled,
            endpoint=self.logical_egress.target(SEMANTIC_CRITIC_ROLE).endpoint,
            model_id=str(self.runtime_outbound_identity["model_id"]),
            profile_id=str(self.runtime_outbound_identity["profile_id"]),
            model_generation_id=int(self.runtime_outbound_identity["model_generation_id"]),
            structured_output_mode=cfg.outbound_structured_output_mode,
            timeout_seconds=cfg.outbound_timeout_seconds,
            max_request_bytes=cfg.outbound_max_request_bytes,
            max_candidate_bytes=cfg.outbound_max_candidate_bytes,
            review_policy=cfg.outbound_review_policy,
            private_reasoning_mode=cfg.private_reasoning_mode,
            semantic_l1_enabled=cfg.semantic_l1_enabled,
            critic_physical_slots=cfg.critic_physical_slots,
            critic_max_prepare=cfg.critic_max_prepare,
            critic_slot_context_tokens=cfg.critic_slot_context_tokens,
            effect_progress_max_output_tokens=cfg.effect_progress_max_output_tokens,
            tool_contract_compat_enabled=cfg.tool_contract_compat_enabled,
        ), observation_enabled=_gate_observation_enabled())
        self.p2_shadow = P2ShadowClient.from_environment(metrics=self.metrics)
        declared_boundary = GenerationBoundaryProfile(
            requested=cfg.generation_boundary_requested,
            expected_template_sha256=cfg.generation_boundary_expected_sha256,
            loaded_template_sha256=cfg.generation_boundary_loaded_sha256,
        )
        if declared_boundary.requested:
            observed_template = observe_loaded_template(cfg.formal_base_url)
            declared_boundary = declared_boundary.with_observation(
                observed_template,
                endpoint=cfg.formal_base_url,
                model_id=str(self.runtime_primary_identity.get("model_id") or ""),
            )
        self.primary_model_adapter = LlamaCppOpenAIAdapter(
            tool_contract_compat_enabled=cfg.tool_contract_compat_enabled,
            template_version=cfg.tool_template_version,
            generation_boundary=declared_boundary,
        )
        # One startup observation. It is not refreshed per request and is not
        # stored as a reusable credential. log_event is defined later in this
        # module; the call runs after import.
        _boundary = self.primary_model_adapter.generation_boundary
        log_event(
            "generation_boundary_profile",
            requested=_boundary.requested,
            active=_boundary.active,
            gap=_boundary.gap or "",
            observed_template_sha256=_boundary.observation.template_sha256 or "",
            observed_endpoint=_boundary.observation.endpoint or "",
            observed_model_alias=_boundary.observation.model_alias or "",
            observation_lifetime="not-a-dispatch-binding",
            request_preparation="eligible" if _boundary.active else "inactive",
            remote_binding_accepted=False,
            declared_backend_sha_ignored=bool(os.environ.get("GATEWAY_GENERATION_BOUNDARY_BACKEND_SHA256")),
        )
        if not getattr(self.primary_model_adapter, "supports_private_tail_control", False):
            raise ValueError("Primary Adapter must support private tail control")
        self.supervisors = SupervisorRegistry()
        self.progress_ledger = ProgressLedger(cfg.progress_state_dir, ttl_seconds=cfg.progress_ttl_seconds)
        transport_key = load_hmac_key(cfg.inbound_contract_hmac_file)
        transport_nonce_store = NonceStore(cfg.transport_control_replay_db)
        self.transport_control = TransportControlVerifier(key=transport_key, nonce_store=transport_nonce_store)
        self.durable_run_control = DurableRunControlVerifier(key=transport_key, nonce_store=transport_nonce_store)
        spool_key = load_hmac_key(cfg.durable_run_spool_key_file)
        self.authorized_spool = AuthorizedSpoolStore(cfg.durable_run_spool_dir, root_key=spool_key, openssl_path="/usr/bin/openssl")
        _evidence_quota = os.environ.get("GATEWAY_EFFECT_EVIDENCE_QUOTA_BYTES")
        if _evidence_quota:
            self.effect_evidence_store = EffectEvidenceStore(
                cfg.progress_state_dir / "effect-evidence",
                root_key=spool_key,
                max_total_bytes=int(_evidence_quota),
            )
        else:
            self.effect_evidence_store = EffectEvidenceStore(cfg.progress_state_dir / "effect-evidence", root_key=spool_key)
        self.execution_graph.bind_effect_evidence_store(self.effect_evidence_store)
        self.progress_ledger.backfill_from_graph(self.execution_graph.committed_effect_records())
        _validation_key = hmac.new(spool_key, b"unified-gateway/durable_run-validation-resume-key\x00", hashlib.sha256).digest()
        _validation_dir = cfg.durable_run_spool_dir.parent / "validation-resume-spool"
        self.validation_resume_spool = ValidationResumeSpoolStore(_validation_dir, root_key=_validation_key, openssl_path="/usr/bin/openssl")
        self.durable_run_runtime = RunStepRuntimeRegistry()
        # A single worker owns generation for a step and epoch. The request handler can
        # detach independently.
        self.execution_sessions = ExecutionSessionRegistry(flight_closed=self._execution_flight_closed)
        self._expiry_janitor_last_run_ms = int(time.time() * 1000)
        self._janitor_thread = threading.Thread(target=self._janitor_loop, daemon=True, name="unified-gateway-primary-janitor")
        self._janitor_thread.start()

    def _execution_flight_closed(self, run_step_id: str, owner_epoch: int) -> bool:
        return self.durable_run_ledger.flight_restart_closed(run_step_id, owner_epoch)

    def _reconcile_boot_owner_loss(self) -> dict[str, Any]:
        """Bounded cross-process execution-owner-loss reconciliation at boot.

        Report failures in the boot status and fence uncertain executions.
        """
        result: dict[str, Any] = {
            "attempted": True,
            "applied": 0,
            "errors": 0,
            "active_scanned": 0,
            "exception": None,
        }
        try:
            rec = self.durable_run_ledger.drain_boot_owner_loss()
            result.update(
                {
                    "applied": int(rec.get("applied") or 0),
                    "errors": int(rec.get("errors") or 0),
                    "passes": int(rec.get("passes") or 0),
                    "scan_failed": bool(rec.get("scan_failed")),
                    "dispatch_closed": bool(rec.get("dispatch_closed")),
                    "fenced_steps": list(rec.get("fenced_steps") or []),
                    "fence_established": True,
                }
            )
        except Exception as exc:  # noqa: BLE001 - boot must not be blocked by reconcile
            result["exception"] = f"{type(exc).__name__}: {exc}"
            self.metrics.inc("boot_owner_loss_reconcile_error_total", 1)
            try:
                self.durable_run_ledger.note_owner_loss_fence([], scan_failed=True)
                result["scan_failed"] = True
                result["dispatch_closed"] = False
                result["fence_established"] = True
                result["fenced_steps"] = list(self.durable_run_ledger.owner_loss_fence_status().get("fenced_steps") or [])
            except Exception as fence_exc:  # noqa: BLE001 - a failed fence must still block dispatch
                result["fence_exception"] = f"{type(fence_exc).__name__}: {fence_exc}"
                result["fence_established"] = False
                result["scan_failed"] = True
                result["dispatch_closed"] = False
                self.model_dispatch_block_reason = f"boot_owner_loss_fence_failed:{type(fence_exc).__name__}"
                self.metrics.inc("boot_owner_loss_fence_failed_total", 1)
        return result

    def budget_scope(self) -> TelemetryScope:
        active = dict(self.runtime_primary_identity.get("active") or self.model_registry.active("primary") or {})
        return TelemetryScope(
            model_profile=str(active.get("profile_id") or "unknown-primary-profile"),
            model_generation=int(active.get("model_generation_id") or 0),
            controller_policy_generation=CONTROLLER_POLICY_GENERATION,
        )

    def _reconcile_expired_agent_runs(self, agent_run_id: str | None = None) -> None:
        now_ms = int(time.time() * 1000)
        due = (
            []
            if agent_run_id is not None
            else self.durable_run_ledger.expired_agent_runs(now_ms=now_ms, limit=128)
        )
        for item in due:
            committed = self.durable_run_ledger.commit_agent_run_expiry(
                str(item["agent_run_id"]),
                expected_generation=int(item["semantic_progress_generation"]),
                now_ms=now_ms,
            )
            if committed is None:
                continue
            for step_id in committed.get("cancelled_step_ids", []):
                try:
                    self.durable_run_runtime.cancel_owner(str(step_id), "agent_run_continuation_expired")
                    self.durable_run_runtime.scrub(str(step_id))
                except Exception:
                    self.metrics.inc("expiry_runtime_cancel_error_total")

        for intent in self.durable_run_ledger.unfinished_expiry_intents(
            limit=128,
            agent_run_id=agent_run_id,
        ):
            intent_id = str(intent["reconciliation_intent_id"])
            try:
                self.durable_run_ledger.mark_expiry_intent_applying(intent_id, now_ms=now_ms)
                self.execution_graph.apply_expiry_reconciliation(
                    reconciliation_intent_id=intent_id,
                    agent_run_id=str(intent["agent_run_id"]),
                    expiry_generation=int(intent["expiry_generation"]),
                    publication_ids=[str(x) for x in intent.get("publication_ids", [])],
                )
                progress_run_id = intent.get("progress_run_id")
                if not isinstance(progress_run_id, str) or not progress_run_id:
                    created_ms=int(intent.get("agent_run_created_at_ms") or 0)
                    _baseline_disposition=self.durable_run_ledger.classify_missing_progress_binding(created_ms)
                    if _baseline_disposition != "BASELINE_UNBOUND_PROGRESS_BINDING":
                        raise RuntimeError("unexpected baseline-unbound classification")
                    # Authority already
                    # died at RunLedger commit and Graph apply above is exact/idempotent.
                    # Persist only a bounded audit marker; never guess a ProgressRun.
                    self.progress_ledger.apply_baseline_unbound_expiry_reconciliation(
                        agent_run_id=str(intent["agent_run_id"]),
                        reconciliation_intent_id=intent_id,
                        expiry_generation=int(intent["expiry_generation"]),
                    )
                    self.durable_run_ledger.mark_expiry_intent_completed(
                        intent_id,
                        disposition="BASELINE_UNBOUND_PROGRESS_BINDING",
                        now_ms=now_ms,
                    )
                    self.metrics.inc("expiry_reconciliation_completed_total")
                    self.metrics.inc("expiry_reconciliation_baseline_unbound_completed_total")
                    continue
                self.progress_ledger.apply_expiry_reconciliation(
                    progress_run_id=progress_run_id,
                    reconciliation_intent_id=intent_id,
                    expiry_generation=int(intent["expiry_generation"]),
                )
                self.durable_run_ledger.mark_expiry_intent_completed(
                    intent_id, disposition="FULL_APPLIED", now_ms=now_ms
                )
                self.metrics.inc("expiry_reconciliation_completed_total")
                self.metrics.inc("expiry_reconciliation_full_completed_total")
            except Exception as exc:
                self.metrics.inc("expiry_reconciliation_retryable_error_total")
                try:
                    self.durable_run_ledger.mark_expiry_intent_retryable(
                        intent_id, str(getattr(exc, "code", type(exc).__name__)), now_ms=now_ms,
                    )
                except Exception:
                    self.metrics.inc("expiry_reconciliation_intent_state_error_total")
                log_event(
                    "expiry_reconciliation_retryable_error",
                    reconciliation_intent_id=intent_id,
                    error=type(exc).__name__,
                )
        self._expiry_janitor_last_run_ms = now_ms

    def _janitor_loop(self) -> None:
        while not self.stopping.wait(self.cfg.janitor_interval_seconds):
            try:
                self._reconcile_expired_agent_runs()
                self.supervisors.janitor()
                self.core.janitor()
                self.execution_graph.janitor()
                self.progress_ledger.janitor()
                self.effect_evidence_store.reclaim_unreferenced(self.execution_graph, self.progress_ledger)
                for _step_id in self.durable_run_ledger.expired_detached_steps():
                    _expired = self.durable_run_ledger.expire_detached_step(_step_id)
                    if _expired is not None:
                        self.durable_run_runtime.cancel_owner(_step_id, "detach_grace_expired")
                        self.durable_run_runtime.scrub(_step_id)
                        self.metrics.inc("run_cancel_after_detach_grace_total")
                for _item in self.durable_run_ledger.spool_scrub_due():
                    _ref = str(_item.get("authorized_spool_ref") or "")
                    _sha = str(_item.get("spool_sha256") or "")
                    if _ref:
                        # Delete bytes first. If a prior janitor run crashed after
                        # unlink but before the SQLite scrub marker commit, the
                        # missing due/expired file is still safe to reconcile as
                        # scrubbed rather than leaving a permanent dangling ref.
                        _deleted = self.authorized_spool.delete(_ref)
                        if _deleted or not self.authorized_spool.exists(_ref):
                            self.durable_run_ledger.mark_spool_scrubbed(
                                str(_item["run_step_id"]), spool_sha256=_sha
                            )
                # If the process crashed
                # after AuthorizedSpool COMMIT but before RunLedger PUBLICATION_READY,
                # recover the exact authorized candidate from the committed spool
                # under the persisted POST_GENERATION candidate hash.  This is a
                # monotonic ledger bind, never Candidate regeneration.
                for _vs in self.durable_run_ledger.active_post_generation_suspensions():
                    _rsid = str(_vs.get("run_step_id") or "")
                    _cand_hash = str(_vs.get("candidate_hash") or "")
                    if not _rsid or not _cand_hash:
                        continue
                    _orphans = self.authorized_spool.find_committed_for_run_step(
                        _rsid, candidate_hash=_cand_hash
                    )
                    if not _orphans:
                        continue
                    # More than one exact candidate spool should be impossible;
                    # choose the oldest durable commit deterministically and leave
                    # later duplicates for normal orphan scrub.
                    _orphan = _orphans[0]
                    _meta = _orphan.get("metadata") if isinstance(_orphan.get("metadata"), dict) else {}
                    try:
                        self.durable_run_ledger.commit_authorized_spool(
                            _rsid, int(_vs.get("execution_owner_epoch") or 0),
                            candidate_hash=_cand_hash,
                            authorized_spool_ref=str(_orphan["authorized_spool_ref"]),
                            spool_sha256=str(_orphan["spool_sha256"]),
                            spool_bytes=int(_orphan["spool_bytes"]),
                            expires_at_ms=int(_orphan["expires_at_ms"]),
                            publication_metadata={
                                "publication_id": _meta.get("publication_id"),
                                "execution_id": _meta.get("execution_id"),
                                "node_id": _meta.get("node_id"),
                                "branch_id": _meta.get("branch_id"),
                                "parent_node_id": _meta.get("parent_node_id"),
                                "identity_authority": _meta.get("identity_authority"),
                                "candidate_tool_call_count": int(_meta.get("candidate_tool_call_count") or 0),
                                "candidate_is_stream": bool(_meta.get("candidate_is_stream")),
                            },
                        )
                        self.metrics.inc("authorized_spool_publication_dominance_reconciled_total")
                        _cleared = self.durable_run_ledger.clear_validation_suspension(
                            _rsid,
                            suspension_generation=int(_vs["suspension_generation"]),
                            reason="authorized_spool_publication_dominance_reconciled",
                        )
                        if _cleared is not None:
                            _vres = str(_cleared.get("validation_spool_id") or "")
                            if _vres and self.validation_resume_spool.delete(_vres):
                                self.durable_run_ledger.mark_validation_spool_scrubbed(_rsid, spool_id=_vres)
                    except AgentRunContinuationExpired:
                        # AgentRun expiry remains authoritative; no late publication
                        # may be resurrected by publication-dominance recovery.
                        continue
                    except Exception as _pub_reconcile_exc:
                        log_event(
                            "authorized_spool_publication_dominance_reconcile_error",
                            run_step_id=_rsid, error=type(_pub_reconcile_exc).__name__,
                        )

                # Crash between encrypted-file fsync and SQLite commit may leave
                # an unreferenced encrypted file. Bound those orphans by mtime;
                # the grace is operational only and never enters Run identity.
                self.authorized_spool.scrub_orphans(
                    referenced_refs=self.durable_run_ledger.referenced_spool_refs(),
                )
                # Reconcile the monotonic
                # ValidationResumeSpool PREPARED -> RunLedger bind -> COMMITTED
                # sequence without cross-store 2PC. Missing bound bytes fail closed
                # and never trigger Candidate regeneration.
                for _item in self.durable_run_ledger.validation_spool_reconcile_due():
                    _sid = str(_item.get("validation_spool_id") or "")
                    _sha = str(_item.get("validation_spool_sha256") or "")
                    if not _sid or not _sha or int(_item.get("validation_spool_committed") or 0):
                        continue
                    _action = self.validation_resume_spool.reconcile_bound(
                        spool_id=_sid, expected_spool_sha256=_sha,
                    )
                    if _action in {"COMMITTED_FROM_PREPARED", "ALREADY_COMMITTED"}:
                        self.durable_run_ledger.mark_validation_spool_committed(
                            str(_item["run_step_id"]),
                            suspension_generation=int(_item["suspension_generation"]),
                            spool_id=_sid, spool_sha256=_sha,
                        )
                    elif _action == "MISSING":
                        self.metrics.inc("validation_resume_spool_missing_regeneration_total", 0)
                        log_event(
                            "validation_resume_spool_missing",
                            run_step_id=str(_item["run_step_id"]),
                            suspension_generation=int(_item["suspension_generation"]),
                            candidate_regenerated=False,
                        )
                self.validation_resume_spool.scrub_orphan_prepared(
                    referenced_spool_ids=self.durable_run_ledger.referenced_validation_spool_ids(),
                )
                for _item in self.durable_run_ledger.validation_spool_scrub_due():
                    _sid = str(_item.get("validation_spool_id") or "")
                    if _sid and self.validation_resume_spool.delete(_sid):
                        self.durable_run_ledger.mark_validation_spool_scrubbed(
                            str(_item["run_step_id"]), spool_id=_sid,
                        )
                for _item in self.durable_run_ledger.expired_validation_suspensions(now_ms=int(time.time()*1000)):
                    _run_step_id = str(_item["run_step_id"])
                    _expired = self.durable_run_ledger.expire_validation_suspension(_run_step_id)
                    if _expired is None:
                        continue
                    _lineage = str(_expired.get("semantic_incident_lineage_id") or "")
                    if _lineage:
                        try:
                            self.progress_ledger.mark_critic_lineage_step_expired(
                                _lineage, run_step_id=_run_step_id,
                            )
                        except Exception:
                            self.metrics.inc("cross_step_suspension_leak_total", 0)
                    try:
                        if str(_expired.get("control_disposition") or "")=="CONTROL_AVAILABLE":
                            self.durable_run_ledger.expire_control_run_step(
                                _run_step_id,int(_item["execution_owner_epoch"])
                            )
                        else:
                            self.durable_run_ledger.finalize_execution(
                                _run_step_id, int(_item["execution_owner_epoch"]),
                                final_state="CANCELLED", terminal_reason="run_step_compute_deadline_expired",
                            )
                    except Exception:
                        pass
                    self.durable_run_runtime.scrub(_run_step_id)
            except Exception as exc:
                self.metrics.inc("transaction_core_janitor_error_total")
                print(compact_json({"event": "runtime_janitor_error", "error": type(exc).__name__}).decode(), flush=True)

    def runtime_status(self) -> dict[str, Any]:
        _budget_scope = self.budget_scope()
        _ledger_pressure = self.durable_run_ledger.expiry_pressure_status()
        _graph_pressure = self.execution_graph.expiry_pressure_status()
        _progress_status = self.progress_ledger.status()
        _expiry_pressure = {
            **_ledger_pressure,
            **_graph_pressure,
            "progress_ledger_store_bytes": int(
                ((_progress_status.get("expiry_reconciliation") or {}).get("store_bytes") or 0)
            ),
            "expiry_reconcile_lag_ms": max(0, int(time.time() * 1000) - int(self._expiry_janitor_last_run_ms)),
        }
        return {
            "api_version": "v1",
            "live_traffic_attached": True,
            "publication_mode": "STRICT_GATED",
            "speculative_text_enabled": False,
            "agent_run_kernel": "ACT->one-recovery-slot->conditional-secondary-semantic-recovery->predicate-gated-FINALIZE",
            "progress_evidence_protocol": PROGRESS_EVIDENCE_PROTOCOL,
            "outbound_wire_compatibility": "typed-semantic-review/2-kernel-grounded-evidence; AOT PREPARE off",
            "internal_schema_lowering": INTERNAL_SCHEMA_LOWERING_POLICY,
            "max_primary_model_calls_per_run_step": 4,
            "durable_run_protocol": "durable-run/2",
            "durable_run_mode": "ACTIVE",
            "durable_run_protocol_target": "durable-run/2",
            "deadline_authority_active": 'deadline-authority/2',
            "deadline_authority_target": "deadline-authority/2",
            "deadline_behavior_enabled": True,
            "target_run_step_compute_deadline_seconds": int(self.cfg.primary_phase_max_lease_seconds),
            "primary_call_liveness_policy": "primary-call-liveness/1",
            "primary_finalize_reserve_seconds": int(PRIMARY_FINALIZE_RESERVE_SECONDS),
            "primary_dynamic_budget_policy": "per-runstep-compute-lease",
            "primary_generation_budget_exhaustion": "terminal-predicate-gated; otherwise bounded-runstep-cancel-no-task-finalize",
            "primary_nonfinalize_max_tokens": None,
            "primary_output_budget": self.depth_admission.output_budget.status(),
            "primary_running_observation_policy": running.POLICY,
            "primary_confirmed_exact_retry_policy": CONFIRMED_REPLAY_POLICY,
            "primary_repair_budget_policy": ADAPTIVE_GENERATION_POLICY,
            "primary_repair_budget_settings": adaptive_generation_settings(),
            "primary_adaptive_generation_policy": ADAPTIVE_GENERATION_POLICY,
            "primary_adaptive_generation_settings": adaptive_generation_settings(),
            "primary_phase_aware_reader_policy": PHASE_AWARE_READER_POLICY,
            "primary_depth_admission_policy": DEPTH_ADMISSION_POLICY,
            "depth_aware_primary_admission": self.depth_admission.safe_status(),
            "primary_compute_pool": self.primary_compute_pool.status(),
            "effect_progress_critic_max_tokens": 512,
            "effect_progress_critic_timeout_retry_policy": "timeout-is-infrastructure; no-immediate-protocol-retry; durable-resume-owned-by-primary",
            "terminal_deadline_retry_taxonomy": "typed-410-run_step_expired",
            "target_agent_run_continuation_idle_ttl_seconds": int(self.cfg.agent_run_idle_seconds),
            "agent_run_retention_seconds": int(self.cfg.agent_run_retention_seconds),
            "detach_cancellation_authority": "runstep-compute-deadline-only",
            "duplicate_step_policy": "active->reattach; completed+valid-spool->replay; expired/confirmed->fail-closed",
            "durable_detach_policy": "http.disconnect=>EDGE_DETACH; compute continues; completed spool governed by spool TTL",
            "semantic_progress_502": False,
            "progress_review": "post-result-effect-debt-checkpoint+terminal-candidate+active-incident-validation; evidence-gain-diagnostic",
            "effect_progress_policy": "execution-frontier!=task-progress; debt-threshold=3; verified-effect-window=6; post-result-review-before-next-primary",
            "evidence_gain_window": "bounded-hash-only; three-low-gain-samples-schedule-review; semantic-authority=false",
            "critic_infrastructure_failure_policy": "one-durable-degraded-credit-per-unresolved-semantic-incident; validation-pending=>two-bounded-resumes; exhausted=>review-aborted-retryable-event+bounded-runstep-cancel; zero-replan; zero-task-finalize",
            "critic_degraded_credit_policy": "persist-before-publication; no-reset-on-restart/retry/reattach/replay/tool-result/frontier/user-continue; reset-only-after-valid-semantic-closure",
            "semantic_range_authority_policy": "content-range-quarantine; sibling-tool-action-authority-not-implied",
            "candidate_disposition_task_terminality_policy": TERMINAL_ELIGIBILITY_POLICY,
            "secondary_semantic_repair_policy": "one-conditional-secondary-repair; changed-grounded-signature; runstep-local-quota",
            "grounded_repair_projection_policy": "kernel-exact-cited-candidate-and-verified-evidence-excerpts; bounded-private-only",
            "qa_fastpath": {
                "build_id": QA_FASTPATH_BUILD_ID,
                "hard_bypass": "CLIENT_CANONICAL + zero-declared-tools + normalized-text + real-user-turn + isolated-lineage",
                "cheap_review": "CLIENT_CANONICAL tool_choice=none + declared-tools + same isolation",
                "kernel_or_backend_tool_choice_bypass": False,
            },
            "aot_prepare": False,
            "stream_prepublication_handshake": "headers-only; candidate-bytes-remain-strict-gated",
            "stream_candidate_metadata": "private-sse-comment",
            "abnormal_ttl_seconds": self.cfg.abnormal_ttl_seconds,
            "branch_kv_idle_ttl_seconds": self.cfg.branch_kv_idle_ttl_seconds,
            "janitor_interval_seconds": int(self.cfg.janitor_interval_seconds),
            "transaction_core": self.core.status(),
            "request_supervisors": self.supervisors.status(),
            "execution_sessions": self.execution_sessions.status(),
            "boot_owner_loss_reconcile": self.boot_owner_loss_reconcile,
            "model_dispatch_block_reason": self.model_dispatch_block_reason,
            "lifecycle_metrics": self.metrics.snapshot(),
            "compute_reuse_observer": self.compute_reuse_observer.safe_status(),
            "durable_run_shadow": self.durable_run_shadow.safe_status(),
            "durable_run_ledger": self.durable_run_ledger.safe_status(),
            "durable_run_runtime": self.durable_run_runtime.status(),
            "authorized_spool": self.authorized_spool.status(),
            "validation_resume_spool": self.validation_resume_spool.status(),
            "execution_graph": self.execution_graph.safe_status(),
            "progress_ledger": _progress_status,
            "expiry_reconciliation": {
                "authority": "runledger-durable-intent/1",
                "cross_store_2pc": False,
                "late_tool_result_fence": "runledger-preflight-410-before-graph-consume",
                "pressure": _expiry_pressure,
            },
            "budget_policy": self.budget_telemetry.status(_budget_scope),
            "inbound_contract_bridge": self.contract_bridge.safe_status(),
            "outbound_publication_gate": self.outbound_gate.safe_status(),
            "p2_semantic_shadow": self.p2_shadow.safe_status(),
            "p2_shadow_client_build_id": P2_SHADOW_CLIENT_BUILD_ID,
            "p3_cursor_authority_profile": cursor_authority_status(),
            "logical_egress": self.logical_egress.safe_status(),
            "canonical_gateway_config": (
                self.gateway_config.safe_status()
                if self.gateway_config is not None
                else {
                    "source_path": GATEWAY_CONFIG_DEFAULT,
                    "present": False,
                }
            ),
            "binding_runtime": (
                self.binding_runtime.safe_status()
                if self.binding_runtime is not None
                else {
                    "build_id": BINDING_RUNTIME_BUILD_ID,
                    "enabled": False,
                    "reason": "canonical gateway.json binding authority not active",
                }
            ),
            "model_contract": {
                "build_id": MODEL_CONTRACT_BUILD_ID,
                "baseline_endpoint_fallback_allowed": True,
                "primary": self.primary_model_contract.safe_status(),
                "critic": self.critic_model_contract.safe_status(),
            },
            "model_runtime": {
                "adapter_contract": "llama.cpp-openai",
                "live_enforcement_attached": True,
                "adapter": self.primary_model_adapter.adapter_id,
                "adapter_build_id": identity_adapter_build(
                    MODEL_ADAPTER_BUILD_ID,
                    enabled=self.cfg.tool_contract_compat_enabled,
                ),
                "supports_private_tail_control": bool(getattr(self.primary_model_adapter, "supports_private_tail_control", False)),
                "terminal_report_protocol": TERMINAL_REPORT_BUILD_ID,
                "terminal_report_context_policy": "bounded-finalize-projection-only; no-raw-history-rescan",
                "private_reasoning_publication_policy": "backend-thinking-enabled-private; side-channel-strip-or-reject; embedded-think-tag-fail-closed",
                "primary_reasoning_request_policy": "ACT=>thinking-enabled; FINALIZE=>typed-output thinking-disabled; PROTOCOL_REPAIR/REPLAN=>Kernel corrective-output contract disables private thinking",
                "protocol_repair_generation_contract": GENERATION_CONTRACT_POLICY,
                "corrective_output_generation_contract": GENERATION_CONTRACT_POLICY,
                "corrective_output_modes": ["PROTOCOL_REPAIR", "REPLAN"],
                "finalize_public_render_policy": "fixed-outcome-template-only; projection-refs-private",
                "progress_finalize_authority": "publication-authorization-not-delivery",
                "terminal_report_schema_lowering": INTERNAL_SCHEMA_LOWERING_POLICY,
                "public_model_id_sha256": hashlib.sha256(self.cfg.public_model_id.encode("utf-8")).hexdigest(),
                "client_model_alias": self.primary_model_alias.safe_status(),
                "registry": self.model_registry.safe_status(),
                "derived_primary_identity": self.runtime_primary_identity.get("safe_status"),
                "derived_outbound_identity": self.runtime_outbound_identity.get("safe_status"),
            },
        }


def parse_base(url: str) -> tuple[str, str, int, str]:
    parsed = urllib.parse.urlsplit(url)
    scheme = parsed.scheme
    host = parsed.hostname or ""
    port = parsed.port or (443 if scheme == "https" else 80)
    prefix = parsed.path.rstrip("/")
    return scheme, host, port, prefix


def sanitized_headers(headers: Any) -> dict[str, str]:
    return {key: value for key, value in headers.items() if key.lower() not in HOP_BY_HOP}


def request_id_from(headers: Any) -> str:
    supplied = (headers.get("X-Request-ID") or "").strip()
    return supplied[:256] if supplied else f"primary-{uuid4().hex}"


def log_event(event: str, **fields: Any) -> None:
    safe = {"event": event}
    for key, value in fields.items():
        if value is None:
            continue
        if isinstance(value, (str, int, float, bool)):
            safe[key] = value if not isinstance(value, str) else value[:512]
        elif isinstance(value, (list, tuple)):
            safe[key] = [str(item)[:256] for item in value[:16]]
        elif isinstance(value, dict):
            safe[key] = {str(k)[:128]: str(v)[:256] for k, v in list(value.items())[:16]}
        else:
            safe[key] = type(value).__name__
    print(compact_json(safe).decode("utf-8"), flush=True)


def log_task_terminal_decision(**fields: Any) -> None:

    log_event("task_terminal_decision", **public_terminal_event(fields))

    return None


_RETURNED_RESULT_CONSTRAINT = (
    "Use those results to advance the task. Repeat an action only when its result failed, changed, or still needs verification."
)


def _conversation_has_tool_results(formal_body) -> bool:
    try:
        request = json.loads(formal_body) if isinstance(formal_body, (bytes, bytearray)) else formal_body
    except (TypeError, ValueError, json.JSONDecodeError):
        return False
    messages = request.get("messages") if isinstance(request, dict) else None
    if not isinstance(messages, list):
        return False
    goal = any(
        isinstance(message, dict) and message.get("role") == "user"
        and isinstance(message.get("content"), str) and message.get("content").strip()
        for message in messages
    )
    results = any(
        isinstance(message, dict) and message.get("role") == "tool" and message.get("content") not in (None, "")
        for message in messages
    )
    return bool(goal and results)


def _with_returned_result_instruction(formal_body, repair_packet):
    """Point the repair at results already in the conversation. Do not copy them again."""
    if not _conversation_has_tool_results(formal_body):
        return repair_packet
    packet = dict(repair_packet) if isinstance(repair_packet, dict) else {}
    existing = [
        item for item in packet.get("required_constraints") or []
        if isinstance(item, str) and item != _RETURNED_RESULT_CONSTRAINT
    ]
    packet["required_constraints"] = [_RETURNED_RESULT_CONSTRAINT, *existing][:8]
    return packet


def _stall_effect_projection(formal_body, graph_signals):
    """Bounded excerpts only when this conversation does not already show the results.

    The recovery suggestion otherwise points at the goal and tool results that
    are already in the messages. It does not copy those bodies a second time.
    """
    if _conversation_has_tool_results(formal_body):
        return None
    verified = graph_signals.get("verified_tool_results") if isinstance(graph_signals, dict) else None
    if not isinstance(verified, list):
        return None
    projection = []
    for item in verified:
        if len(projection) >= 6 or not isinstance(item, dict):
            continue
        call_hash = item.get("tool_call_id_sha256")
        if not isinstance(call_hash, str):
            continue
        bundle = transcript_excerpt_for_call(formal_body, tool_call_id_sha256=call_hash)
        if not isinstance(bundle, dict):
            continue
        excerpt = bundle.get("excerpt") if isinstance(bundle.get("excerpt"), dict) else {}
        projection.append({
            "effect_ref": "effect:" + call_hash[:16],
            "tool_name": str(excerpt.get("tool_name") or "")[:256],
            "arguments_excerpt": str(excerpt.get("arguments_excerpt") or ""),
            "result_excerpt": str(excerpt.get("result_excerpt") or ""),
            "evidence_truncated": bool(bundle.get("truncated")),
        })
    return projection or None


def _project_running_control_view(request, bindings):
    try:
        return running.project(request, bindings)
    except ValueError as exc:
        raise GraphError("execution_graph_running_observation_binding_failed",
                         "running observation cannot be bound to the original control snapshot") from exc


def identity_from(headers: Any, names: tuple[str, ...], fallback: str, prefix: str) -> str:
    for name in names:
        value = (headers.get(name) or "").strip()
        if not value:
            continue
        if IDENTIFIER_RE.fullmatch(value):
            return value
        return f"{prefix}-{hashlib.sha256(value.encode()).hexdigest()[:24]}"
    return fallback


def explicit_identity_value(headers: Any, names: tuple[str, ...], prefix: str) -> str | None:
    for name in names:
        value = (headers.get(name) or "").strip()
        if not value:
            continue
        if IDENTIFIER_RE.fullmatch(value):
            return value
        return f"{prefix}-{hashlib.sha256(value.encode()).hexdigest()[:24]}"
    return None


def read_request_body(handler: BaseHTTPRequestHandler, max_bytes: int) -> bytes:
    length_raw = handler.headers.get("Content-Length")
    if length_raw is None:
        return b""
    try:
        length = int(length_raw)
    except ValueError as exc:
        raise ValueError("invalid Content-Length") from exc
    if length < 0 or length > max_bytes:
        raise OverflowError("request body exceeds configured limit")
    return handler.rfile.read(length)


def open_upstream(
    endpoint: str, formal_timeout_seconds: float,
    method: str, path: str, headers: Any, body: bytes,
    *, abort_handle: Any | None = None, timeout_seconds: float | None = None,
    send_observer: Callable[[], None] | None = None,
) -> tuple[http.client.HTTPConnection, http.client.HTTPResponse]:
    scheme, host, port, prefix = parse_base(endpoint)
    target = f"{prefix}{path}" if prefix else path
    effective_timeout = formal_timeout_seconds if timeout_seconds is None else min(formal_timeout_seconds, max(0.001, timeout_seconds))
    kwargs: dict[str, Any] = {"timeout": effective_timeout}
    if scheme == "https":
        conn: http.client.HTTPConnection = http.client.HTTPSConnection(host, port, context=ssl.create_default_context(), **kwargs)
    else:
        conn = http.client.HTTPConnection(host, port, **kwargs)
    forwarded = sanitized_headers(headers)
    forwarded["Host"] = f"{host}:{port}"
    forwarded["Connection"] = "close"
    if body:
        forwarded["Content-Length"] = str(len(body))
    if abort_handle is not None:
        abort_handle.bind_connection(conn)
    try:
        # Establish the transport before handing it any HTTP request bytes.  A
        # failure here is the only positive NOT_DISPATCHED proof.
        try:
            conn.connect()
        except Exception as exc:
            raise not_dispatched(phase="CONNECT", cause=exc) from exc
        if abort_handle is not None:
            abort_handle.bind_socket(getattr(conn, "sock", None))
        # From the first request() call onward, any transport failure is
        # conservative UNKNOWN_DISPATCH: bytes may have reached raw Primary.
        try:
            conn.request(method, target, body=body if body else None, headers=forwarded)
        except Exception as exc:
            # A request-write failure is conservative UNKNOWN_DISPATCH: the
            # request bytes MAY have reached the backend. A send_observer, if
            # any, must NOT fire (no confirmed dispatch), so we do not touch it.
            raise unknown_dispatch(phase="REQUEST_WRITE", cause=exc) from exc
        # Account for a request when bytes reach the transport, even if the backend
        # never returns headers.
        if send_observer is not None:
            try:
                send_observer()
            except Exception:
                pass
        try:
            response = conn.getresponse()
        except Exception as exc:
            # getresponse failure: the request was already written (counted
            # above); the dispatch outcome is UNKNOWN_DISPATCH. We do NOT
            # re-fire the observer (a send is one, not two).
            raise unknown_dispatch(phase="RESPONSE_HEADERS", cause=exc) from exc
        if abort_handle is not None:
            abort_handle.bind_response(response)
        return conn, response
    except Exception:
        try:
            conn.close()
        finally:
            if abort_handle is not None:
                abort_handle.clear()
        raise


class PrimaryBackendStatusError(RuntimeError):
    def __init__(self, status: int, *, cause: str = "unknown", binding_code: str | None = None) -> None:
        super().__init__(f"Primary backend returned HTTP {status}")
        self.status = int(status)
        self.cause = "backend_schema" if cause == "backend_schema" else "unknown"
        self.binding_code = binding_code if isinstance(binding_code, str) and binding_code.startswith("template_binding_") else None


def require_success_backend_candidate(candidate: Candidate, *, tools_present: bool = False) -> Candidate:
    """Reject backend transport/protocol failures before candidate review.

    A non-2xx llama-server response is not a model candidate and therefore must
    not consume the Primary Repair Budget or enter semantic/deterministic review.
    """
    if not 200 <= int(candidate.status) < 300:
        cause = classify_backend_http_error(
            int(candidate.status),
            getattr(candidate, "body", b"") or b"",
            tools_present=bool(tools_present),
        )
        binding_code = None
        raw_body = getattr(candidate, "body", b"") or b""
        try:
            payload = json.loads(raw_body.decode("utf-8") if isinstance(raw_body, (bytes, bytearray)) else raw_body)
        except Exception:
            payload = None
        if isinstance(payload, dict) and isinstance(payload.get("error"), dict):
            code = payload["error"].get("binding_code")
            if isinstance(code, str) and code.startswith("template_binding_"):
                binding_code = code
        raise PrimaryBackendStatusError(int(candidate.status), cause=cause, binding_code=binding_code)
    return candidate


def write_chunk(handler: BaseHTTPRequestHandler, data: bytes) -> None:
    if not data:
        return
    handler.wfile.write(f"{len(data):X}\r\n".encode("ascii"))
    handler.wfile.write(data)
    handler.wfile.write(b"\r\n")
    handler.wfile.flush()


def read_candidate(
    conn: http.client.HTTPConnection, response: http.client.HTTPResponse, max_bytes: int,
    *, supervisor: RequestSupervisor | None = None,
    phase_observer: PhaseObserver | None = None,
    backend_observation: BackendObservation | None = None,
) -> Candidate:
    content_type = response.getheader("Content-Type", "")
    is_stream = "text/event-stream" in content_type.lower()
    buffer = bytearray()
    # Raw candidate hashing is deliberately lock-out: this function owns no
    # RunLedger/RunStep coordination lock and hashes exact transport bytes before
    # any SSE parsing, strip, UTF-8 re-encoding or JSON normalization.
    raw_hasher = hashlib.sha256()
    capture_outcome = "read_interrupted"
    stream_diagnostics = None
    try:
        while True:
            if supervisor is not None:
                supervisor.check_cancelled()
            try:
                # For SSE, read1() exposes available wire progress without
                # waiting for a full 64 KiB aggregate.  This is essential for
                # phase-aware reasoning/tool detection while preserving exact
                # candidate bytes for the publication fence.
                if is_stream and hasattr(response, "read1"):
                    chunk = response.read1(65536)
                else:
                    chunk = response.read(65536)
            except (OSError, http.client.HTTPException) as exc:
                raise response_incomplete(phase="RESPONSE_BODY", cause=exc) from exc
            # socket.shutdown() used by the request-scoped AbortHandle may wake
            # http.client.HTTPResponse.read() as EOF rather than an exception.
            # Re-check cancellation *after* every blocking read before treating
            # empty bytes as a legitimate upstream terminal.
            if supervisor is not None:
                supervisor.check_cancelled()
            if not chunk:
                capture_outcome = "response_eof"
                break
            if len(buffer) + len(chunk) > max_bytes:
                capture_outcome = "buffer_limit"
                raise OverflowError("candidate exceeds publication buffer")
            raw_hasher.update(chunk)
            buffer.extend(chunk)
            if phase_observer is not None:
                phase_observer.feed(chunk)
        body = bytes(buffer)
        raw_sha256 = raw_hasher.hexdigest()
        # Deterministic guard proving incremental hashing equals exact final bytes.
        if raw_sha256 != hashlib.sha256(body).hexdigest():
            raise RuntimeError("candidate incremental raw hash mismatch")
        upstream_complete = True
        if is_stream:
            stream_diagnostics = stream_transport_diagnostics(body)
            upstream_complete = bool(stream_diagnostics["transport_complete"])
            if not upstream_complete:
                raise IncompletePrimaryCandidate(
                    "Primary SSE ended without one [DONE] and an admissible terminal shape"
                )
        return Candidate(
            body=body,
            status=response.status,
            reason=response.reason or "",
            headers=tuple(response.getheaders()),
            content_type=content_type,
            is_stream=is_stream,
            upstream_raw_sha256=raw_sha256,
            upstream_stream_complete=upstream_complete,
        )
    finally:
        # This records only bytes retained within the existing candidate buffer.
        # A complete archive of this observed prefix is not proof of upstream EOF.
        try:
            if backend_observation is not None:
                backend_observation.response(
                    bytes(buffer), status=response.status, content_type=content_type,
                    outcome=capture_outcome, framing=stream_diagnostics,
                )
        except Exception:
            pass
        response.close()
        conn.close()
        if supervisor is not None:
            supervisor.primary_abort_handle.clear()


def candidate_review_budget_seconds(
    remaining_seconds: float,
    *,
    held_finalize_seconds: float,
    transport_guard_seconds: float,
    outbound_cap_seconds: float,
) -> float | None:
    """Time a mandatory review may use from the original remainder.

    held_finalize_seconds is the reserve this generation already left for a
    later FINALIZE call. Zero means that call is not part of this stage.
    The transport guard is the existing minimum for one more wire call.
    A shorter remainder is not sent. The outbound cap only tightens it.
    """
    available = float(remaining_seconds) - max(0.0, float(held_finalize_seconds))
    if available < max(0.0, float(transport_guard_seconds)):
        return None
    return min(max(0.0, float(outbound_cap_seconds)), available)


def primary_call_soft_budget_seconds(
    run_mode: RunMode, remaining_seconds: float,
    *, finalize_reserve_seconds: float = PRIMARY_FINALIZE_RESERVE_SECONDS,
    phase_max_lease_seconds: float = 1200.0,
    transport_guard_seconds: float = 15.0,
) -> float | None:
    """Return wall-clock budget for this Primary call inside the immutable Step lease.

    FINALIZE is governed by the remaining hard Supervisor/RunStep deadline. Every
    earlier call leaves the current generation-scoped predicted FINALIZE reserve,
    whose floor is 120s. Retry/Attachment activity cannot change the hard
    Step-Creation horizon.
    """
    remaining = max(0.0, float(remaining_seconds))
    if run_mode is RunMode.FINALIZE:
        return None
    now = time.monotonic()
    return child_budget(
        parent_deadline=now + remaining,
        phase_max_lease_seconds=phase_max_lease_seconds,
        mandatory_tail_reserve_seconds=max(0.0, float(finalize_reserve_seconds)),
        transport_guard_seconds=max(0.0, float(transport_guard_seconds)),
        monotonic_now=now,
    ).budget_seconds


def apply_reader_repair_plan(
    shape: dict[str, Any],
    *,
    horizon_seconds: float,
    evaluation: dict[str, Any] | None,
    transport_guard_ms: int,
    reserves_already_deducted: tuple[str, ...],
) -> dict[str, Any]:
    """Bind the reader window to the horizon the watchdog will actually use.

    The soft child budget already removed the named reserves. This does not
    remove them again, and it does not widen the horizon back to the parent
    deadline. The returned plan is not a later dispatch permit.
    """
    updated = dict(shape)
    if not bool(updated.get("action_surface")) or not isinstance(evaluation, dict):
        updated["repair_feasible"] = False
        updated["reasoning_decision_after_seconds"] = None
        updated["repair_window_end_seconds"] = None
        updated["repair_plan_is_dispatch_permit"] = False
        return updated
    observe = float(adaptive_generation_settings()["min_reasoning_observe_seconds"])
    plan = repair_handoff_plan(
        horizon_seconds=horizon_seconds,
        evaluation=evaluation,
        transport_guard_ms=transport_guard_ms,
        reserves_already_deducted=reserves_already_deducted,
        poll_seconds=0.25,
        min_observe_seconds=observe,
    )
    updated["reasoning_decision_after_seconds"] = plan["window_start_seconds"]
    updated["repair_feasible"] = bool(plan["feasible"])
    updated["repair_window_end_seconds"] = plan["window_end_seconds"]
    updated["repair_required_horizon_seconds"] = plan["required_horizon_seconds"]
    updated["repair_admission_ms"] = plan["admission_ms"]
    updated["repair_reserves_already_deducted"] = list(plan["reserves_already_deducted"])
    updated["repair_handoff_width_seconds"] = plan["handoff_width_seconds"]
    updated["repair_inequality"] = plan["inequality"]
    updated["repair_plan_is_dispatch_permit"] = False
    updated["repair_horizon_seconds"] = plan["horizon_seconds"]
    return updated


class RepairHandoffUnbound(RuntimeError):
    """This private-thinking handoff cannot use an estimate for the current identity."""


def repair_handoff_snapshot_mode() -> str:
    """Verification seam. Production leaves the variable unset and binds the snapshot.

    live repeats the old re-evaluation. drop treats the captured snapshot as absent.
    relabel is the isolation seam that re-reads identity at issue and ignores the
    estimate's own scope. It is not a production setting.
    """
    raw = os.environ.get("GATEWAY_REPAIR_HANDOFF_SNAPSHOT_BIND", "").strip().lower()
    if raw in {"0", "off", "live"}:
        return "live"
    if raw in {"drop", "missing"}:
        return "drop"
    if raw == "relabel":
        return "relabel"
    return "bind"


def freeze_repair_handoff_evaluation(evaluation: dict[str, Any]) -> dict[str, Any]:
    """Copy the statistical estimate. Deadlines and sample windows stay outside it."""
    return {
        "minimum_usable_act_ms": int(evaluation["minimum_usable_act_ms"]),
        "predicted_finalize_reserve_ms": int(evaluation["predicted_finalize_reserve_ms"]),
        "scope": str(evaluation.get("scope") or ""),
    }


def repair_handoff_snapshot_matches(
    snapshot: dict[str, Any] | None,
    *,
    run_step_id: str,
    execution_owner_epoch: int,
    scope_key: str,
    endpoint: str,
) -> bool:
    if not isinstance(snapshot, dict):
        return False
    evaluation = snapshot.get("evaluation")
    if not isinstance(evaluation, dict):
        return False
    try:
        int(evaluation["minimum_usable_act_ms"])
        int(evaluation["predicted_finalize_reserve_ms"])
        epoch = int(snapshot.get("execution_owner_epoch"))
    except (KeyError, TypeError, ValueError):
        return False
    source_scope = str(evaluation.get("scope") or "")
    label = snapshot.get("scope_key")
    if repair_handoff_snapshot_mode() != "relabel" and source_scope != label:
        return False
    return (
        snapshot.get("run_step_id") == run_step_id
        and epoch == int(execution_owner_epoch)
        and label == scope_key
        and snapshot.get("endpoint") == endpoint
    )


def read_primary_candidate_with_soft_budget(
    endpoint: str, formal_timeout_seconds: float,
    path: str, headers: Any, body: bytes, max_bytes: int,
    *, supervisor: RequestSupervisor, run_mode: RunMode, budget_seconds: float | None,
    hard_budget_seconds: float | None = None,
    phase_contract: dict[str, Any] | None = None,
    archive_context: dict[str, Any] | None = None,
    send_observer: Callable[[], None] | None = None,
) -> tuple[Candidate, dict[str, Any]]:
    observer = PhaseObserver()
    contract = dict(phase_contract or {})

    def read_observed_candidate() -> Candidate:
        supervisor.check_cancelled()
        observation = None
        try:
            observation = BackendObservation(archive_context or {}, log_event)
            observation.request(body)
        except Exception:
            pass
        try:
            conn, response = open_upstream(
                endpoint, formal_timeout_seconds, "POST", path, headers, body,
                abort_handle=supervisor.primary_abort_handle,
                timeout_seconds=supervisor.remaining_seconds(),
                send_observer=send_observer,
            )
        except Exception:
            # The transport has already accounted for this write or connection failure.
            try:
                if observation is not None:
                    observation.headers_unavailable()
            except Exception:
                pass
            raise
        # Response headers are in hand.  The send itself was already counted at
        # the request-write boundary inside open_upstream.  Record the transport
        # milestone: NOT a generated token and NOT proof of prefill completion.
        try:
            observer.note_headers_received()
        except Exception:
            pass
        return read_candidate(
            conn, response, max_bytes, supervisor=supervisor,
            phase_observer=observer, backend_observation=observation,
        )
    if budget_seconds is None:
        candidate = read_observed_candidate()
        return candidate, observer.snapshot().safe_dict()

    budget = float(budget_seconds)
    if budget < PRIMARY_SOFT_TIMEOUT_MIN_SECONDS:
        raise PrimaryCallBudgetExhausted(run_mode.value, budget)

    effective_horizon = budget
    if run_mode is RunMode.ACT and isinstance(hard_budget_seconds, (int, float)):
        # No-upstream progress must not trigger a blind prefill replay merely
        # because the normal FINALIZE reserve boundary was reached.  ACT may
        # borrow up to the request hard horizon. The repair window itself is
        # the planned interval on that horizon, not the decode estimate.
        effective_horizon = max(budget, float(hard_budget_seconds))
    planned_horizon = contract.get("repair_horizon_seconds")
    if isinstance(planned_horizon, (int, float)) and not isinstance(planned_horizon, bool):
        effective_horizon = min(effective_horizon, float(planned_horizon))
    watchdog = PhaseAwareWatchdog(
        observer=observer,
        abort=supervisor.primary_abort_handle.abort,
        hard_budget_seconds=effective_horizon,
        reasoning_decision_after_seconds=(
            float(contract["reasoning_decision_after_seconds"])
            if isinstance(contract.get("reasoning_decision_after_seconds"), (int, float))
            and not isinstance(contract.get("reasoning_decision_after_seconds"), bool)
            else None
        ),
        recovery_reserve_seconds=(
            float(contract["recovery_reserve_seconds"])
            if isinstance(contract.get("recovery_reserve_seconds"), (int, float))
            and not isinstance(contract.get("recovery_reserve_seconds"), bool)
            else 0.0
        ),
        repair_window_end_seconds=(
            float(contract["repair_window_end_seconds"])
            if isinstance(contract.get("repair_window_end_seconds"), (int, float))
            and not isinstance(contract.get("repair_window_end_seconds"), bool)
            else None
        ),
        repair_required_horizon_seconds=(
            float(contract["repair_required_horizon_seconds"])
            if isinstance(contract.get("repair_required_horizon_seconds"), (int, float))
            and not isinstance(contract.get("repair_required_horizon_seconds"), bool)
            else None
        ),
        action_surface=bool(contract.get("action_surface")) and run_mode is RunMode.ACT,
        enforcement=str(contract.get("phase_enforcement") or "off"),
    )
    watchdog.start()
    def exhausted() -> PrimaryCallBudgetExhausted:
        try:
            observation = observer.snapshot().safe_dict()
        except Exception:
            observation = None
        return PrimaryCallBudgetExhausted(run_mode.value, effective_horizon, observation)

    try:
        try:
            candidate = read_observed_candidate()
        except RequestCancelled:
            raise
        except Exception as exc:
            if supervisor.cancelled:
                supervisor.check_cancelled()
            reason = watchdog.reason
            if reason == "HARD_SOFT_BUDGET":
                raise exhausted() from exc
            observation = observer.snapshot().safe_dict()
            observation.update(watchdog.safe_status())
            if reason == "PRIVATE_REASONING_ONLY_ACTION_RECOVERY":
                raise PrimaryActionRecoveryRequired(observation, effective_horizon) from exc
            raise
        reason = watchdog.reason
        if reason == "HARD_SOFT_BUDGET":
            raise exhausted()
        observation = observer.snapshot().safe_dict()
        observation.update(watchdog.safe_status())
        if reason == "PRIVATE_REASONING_ONLY_ACTION_RECOVERY":
            raise PrimaryActionRecoveryRequired(observation, effective_horizon)
        return candidate, observation
    finally:
        watchdog.finish()



def deterministic_liveness_progress_evidence(
    *, evidence_generation: int, verified_tool_results: list[dict[str, Any]], reason_code: str,
) -> dict[str, Any]:
    refs: list[str] = []
    for idx, item in enumerate(verified_tool_results[:24]):
        if isinstance(item, dict) and item.get("tool_call_id_sha256") and item.get("result_sha256"):
            refs.append(f"verified_tool_result:{idx}")
    value = {
        "schema_version": "typed-progress-evidence/1-kernel-normalized",
        "assessment": "INCOMPLETE",
        "recommended_mode": "FINALIZE",
        "reason_codes": [str(reason_code)],
        "verified_evidence_refs": refs,
        "candidate_action_refs": [],
        "evidence_generation": int(evidence_generation),
        "authority": "primary-call-liveness/1",
    }
    value["evidence_sha256"] = hashlib.sha256(
        json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    return value


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "primary-controller"

    @property
    def state(self) -> State:
        return self.server.state  # type: ignore[attr-defined]

    def log_message(self, fmt: str, *args: Any) -> None:
        sys.stderr.write(f"{self.log_date_time_string()} {self.client_address[0]} {fmt % args}\n")

    def _send_json(self, status: int, body: Any, request_id: str) -> None:
        # Once a streaming pre-publication handshake has committed HTTP 200,
        # later genuine backend/internal failures must use an in-band SSE error;
        # HTTP status cannot legally be changed after response.start. Candidate
        # bytes remain private until publication authorization.
        if bool(getattr(self, "_stream_handshake_started", False)) and int(status) >= 400:
            payload = compact_json(body)
            delivery_context=getattr(self,"_durable_delivery_context",None)
            try:
                if isinstance(delivery_context,dict):
                    run_step_id=str(delivery_context["run_step_id"])
                    attachment_id=str(delivery_context["attachment_id"])
                    attachment_epoch=int(delivery_context["attachment_epoch"])
                    with self.state.durable_run_runtime.delivery_guard(run_step_id):
                        if not self.state.durable_run_ledger.delivery_authority(
                            run_step_id,attachment_id,attachment_epoch
                        ):
                            self.state.metrics.inc("stream_inband_error_stale_attachment_fenced_total")
                            log_event(
                                "stream_inband_error_stale_attachment_fenced",
                                request_id=request_id,run_step_id=run_step_id,
                                attachment_epoch=attachment_epoch,status=int(status),
                            )
                            self._stream_handshake_started=False
                            return
                        write_chunk(self,b"data: "+payload+b"\n\n")
                        write_chunk(self,b"data: [DONE]\n\n")
                        self.wfile.write(b"0\r\n\r\n")
                        self.wfile.flush()
                else:
                    write_chunk(self,b"data: "+payload+b"\n\n")
                    write_chunk(self,b"data: [DONE]\n\n")
                    self.wfile.write(b"0\r\n\r\n")
                    self.wfile.flush()
                self.close_connection=True
                self._stream_handshake_started=False
                self.state.metrics.inc("stream_inband_error_total")
                log_event("stream_inband_error", request_id=request_id, status=int(status))
            except (BrokenPipeError,ConnectionResetError,TimeoutError,OSError) as exc:
                self.state.metrics.inc("stream_inband_error_write_failed_total")
                self._stream_handshake_started=False
                if isinstance(delivery_context,dict):
                    try:
                        self.state.durable_run_ledger.detach(
                            str(delivery_context["run_step_id"]),
                            attachment_id=str(delivery_context["attachment_id"]),
                            attachment_epoch=int(delivery_context["attachment_epoch"]),
                            reason="write_failure",
                            expected_agent_run_id=str(delivery_context["agent_run_id"]),
                            expected_edge_transaction_id=str(delivery_context.get("edge_transaction_id") or "") or None,
                        )
                    except Exception:
                        pass
                log_event("stream_inband_error_write_failed",request_id=request_id,status=int(status),error=type(exc).__name__)
            return
        data = compact_json(body)
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Request-ID", request_id)
        self.send_header("X-Primary-Controller", "unified-gateway-primary")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)
            self.wfile.flush()

    def _start_stream_handshake(
        self, request_id: str, bridge_result: Any, transaction_id: str,
        *, run_headers: dict[str, str] | None = None,
    ) -> None:
        """Commit only transport headers; do not publish candidate bytes.

        This removes Cursor's pre-header starvation under STRICT_GATED while
        preserving the publication barrier. Accepted candidate metadata arrives
        later as a private hop-local SSE comment immediately before model bytes.
        """
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Transfer-Encoding", "chunked")
        self.send_header("Connection", "close")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("X-Primary-Controller", "unified-gateway-primary")
        self.send_header("X-Request-ID", request_id)
        self.send_header("X-Primary-Transaction-ID", transaction_id)
        self.send_header("X-Primary-Stream-Handshake", "prepublication-ready")
        for _key, _value in (run_headers or {}).items():
            self.send_header(_key, _value)
        if bridge_result is not None:
            for key, value in bridge_result.response_headers().items():
                self.send_header(key, value)
        self.end_headers()
        self.wfile.flush()
        self._stream_handshake_started = True
        self.state.metrics.inc("stream_prepublication_handshake_total")
        log_event("stream_prepublication_handshake", request_id=request_id, transaction_id=transaction_id)

    def _local_endpoint(self) -> bool:
        request_id = request_id_from(self.headers)
        if self.command in {"GET", "HEAD"} and self.path in {"/health", "/healthz", "/admin/status"}:
            formal_ok = False
            formal_status: int | None = None
            try:
                conn, response = open_upstream(
                    self.state.logical_egress.target(PRIMARY_GENERATION_ROLE).endpoint,
                    self.state.cfg.formal_timeout_seconds,
                    "GET", "/health", {}, b"",
                )
                formal_status = response.status
                response.read(); response.close(); conn.close()
                formal_ok = formal_status == 200
            except Exception:
                formal_ok = False
            if self.path in {"/health", "/healthz"}:
                self._send_json(HTTPStatus.OK if formal_ok else HTTPStatus.BAD_GATEWAY, {
                    "status": "ok" if formal_ok else "unavailable",
                    "role": "primary",
                    "api_version": "v1",
                    "ready": formal_ok,
                }, request_id)
                return True
            self._send_json(HTTPStatus.OK if formal_ok else HTTPStatus.BAD_GATEWAY, {
                "ok": formal_ok,
                "mode": "unified-gateway-primary",
                "formal_generation_authority": "configured-primary-endpoint-only",
                "formal_upstream": {"base_url": self.state.logical_egress.target(PRIMARY_GENERATION_ROLE).endpoint, "reachable": formal_ok, "status": formal_status},
                "transaction_runtime": self.state.runtime_status(),
                "metrics": self.state.metrics.snapshot(),
            }, request_id)
            return True
        if self.command in {"GET", "HEAD"} and self.path == "/runtime/status":
            self._send_json(HTTPStatus.OK, {"ok": True, **self.state.runtime_status()}, request_id)
            return True
        if self.command in {"GET", "HEAD"} and self.path == "/v1/models":
            self._send_json(HTTPStatus.OK, {
                "object": "list",
                "data": [{
                    "id": self.state.cfg.public_model_id,
                    "object": "model",
                    "created": 0,
                    "owned_by": "unified-gateway",
                }],
            }, request_id)
            return True
        if self.command in {"GET", "HEAD"} and self.path == "/runtime/models":
            self._send_json(HTTPStatus.OK, self.state.model_registry.safe_status(), request_id)
            return True
        return False

    def _lifecycle_fact(self, kind, identities, details):
        try:
            observer = getattr(self.state, "lifecycle_observations", None)
            if observer is not None:
                observer.publish(kind, identities, details)
        except Exception:
            pass  # Observation cannot change the existing control result.

    def _lifecycle_graph_results(self, graph_request, identities):
        try:
            for result in graph_request.get("verified_tool_results", []):
                if isinstance(result, dict):
                    self._lifecycle_fact("TOOL_OBSERVATION", identities,
                        {"observation_class":result.get("observation_kind"),
                         "tool_call_id_sha256":result.get("tool_call_id_sha256"),
                         "authorized_fingerprint_sha256":result.get("fingerprint_sha256"),
                         "result_sha256":result.get("result_sha256"),"rule_version":"verified-graph-result/1"})
        except Exception:
            pass

    def _component_lifecycle_endpoint(self):
        if urllib.parse.urlsplit(self.path).path != "/admin/component-lifecycle":
            return False
        self.close_connection = True
        self.connection.settimeout(2.0)
        try:
            from shared.lifecycle_observation_http import response
            status, body = response(self.command, self.path, self.client_address[0], self.headers,
                                    getattr(self.state, "lifecycle_observations", None))
        except Exception:
            status, body = 503, b'{"error":"source_unavailable"}'
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        if self.command != "HEAD": self.wfile.write(body)
        return True

    def _gate_export_endpoint(self) -> bool:
        if self.path.partition("?")[0].partition("#")[0] != "/admin/gate-observations":
            return False
        # Optional admin-only observer. It has no authority in any request path.
        self.close_connection = True
        self.connection.settimeout(2.0)
        try:
            from gate_observation_export import response_bytes
            status, body = response_bytes(self.command, self.path,
                self.client_address[0], self.headers, self.state.outbound_gate)
            if type(body) is not bytes or len(body) > 512 * 1024:
                raise ValueError("observation_response_size")
        except Exception:
            status, body = 503, b'{"error":"source_unavailable"}'
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)
        return True

    def _ledger_export_endpoint(self) -> bool:
        if urllib.parse.urlsplit(self.path).path not in {"/admin/run-events", "/admin/run-snapshot"}:
            return False
        # Admin-only optional dependency. Failure cannot prevent startup or
        # enter chat, admission, delivery, detach, or any writer connection.
        self.close_connection = True
        self.connection.settimeout(2.0)
        try:
            from run_event_export import response
            status, value = response(self.command, self.path,
                self.client_address[0], self.headers, self.state.cfg.durable_run_db)
        except Exception:
            status, value = 503, {"error": "source_unavailable"}
        body = json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)
        return True

    def do_GET(self) -> None:
        if self._component_lifecycle_endpoint():
            return
        if self._gate_export_endpoint():
            return
        if self._ledger_export_endpoint():
            return
        _path = urllib.parse.urlsplit(self.path).path
        if _path == "/internal/v1/runs" or _path.startswith("/internal/v1/runs/"):
            self._durable_v1_protocol_unsupported()
        elif _path == "/internal/v2/runs" or _path.startswith("/internal/v2/runs/"):
            self._durable_v2_endpoint_unsupported()
        elif not self._local_endpoint():
            self._proxy_passthrough()

    def do_HEAD(self) -> None:
        if self._component_lifecycle_endpoint():
            return
        if self._gate_export_endpoint():
            return
        if self._ledger_export_endpoint():
            return
        _path = urllib.parse.urlsplit(self.path).path
        if _path == "/internal/v1/runs" or _path.startswith("/internal/v1/runs/"):
            self._durable_v1_protocol_unsupported()
        elif _path == "/internal/v2/runs" or _path.startswith("/internal/v2/runs/"):
            self._durable_v2_endpoint_unsupported()
        elif not self._local_endpoint():
            self._proxy_passthrough()

    def do_POST(self) -> None:
        if self._component_lifecycle_endpoint():
            return
        if self._gate_export_endpoint():
            return
        if self._ledger_export_endpoint():
            return
        if self.path == "/v1/chat/completions":
            self._chat_strict_gated()
        elif self.path == "/internal/v1/transport/cancel":
            self._transport_cancel()
        elif self.path == "/internal/v1/transport/delivery-receipt":
            self._transport_delivery_receipt()
        elif self.path == "/internal/v2/runs/detach-by-edge":
            self._durable_detach_by_edge()
        elif re.fullmatch(r"/internal/v2/runs/[^/]+/steps/[^/]+/detach", urllib.parse.urlsplit(self.path).path):
            self._durable_detach()
        elif re.fullmatch(r"/internal/v2/runs/[^/]+/steps/[^/]+/delivery-receipt", urllib.parse.urlsplit(self.path).path):
            self._durable_delivery_receipt()
        elif urllib.parse.urlsplit(self.path).path == "/internal/v1/runs" or urllib.parse.urlsplit(self.path).path.startswith("/internal/v1/runs/"):
            self._durable_v1_protocol_unsupported()
        elif urllib.parse.urlsplit(self.path).path == "/internal/v2/runs" or urllib.parse.urlsplit(self.path).path.startswith("/internal/v2/runs/"):
            self._durable_v2_endpoint_unsupported()
        elif urllib.parse.urlsplit(self.path).path == "/apply-template":
            self._apply_template_with_tool_plan()
        else:
            self._proxy_passthrough()

    def _durable_v1_protocol_unsupported(self) -> None:
        request_id = request_id_from(self.headers)
        self.state.metrics.inc("durable_run_v1_control_rejected_total")
        self._send_json(HTTPStatus.CONFLICT, {"error": {"code": "run_protocol_version_unsupported", "message": "durable-run/1 control writes are unsupported"}}, request_id)

    def _durable_v2_endpoint_unsupported(self) -> None:
        request_id = request_id_from(self.headers)
        self.state.metrics.inc("durable_run_v2_endpoint_rejected_total")
        self._send_json(HTTPStatus.NOT_FOUND, {"error": {"code": "run_protocol_endpoint_unsupported", "message": "unsupported durable-run/2 internal endpoint"}}, request_id)

    def _read_control_json(self, request_id: str) -> dict[str, Any] | None:
        try:
            raw = read_request_body(self, 65536)
            value = json.loads(raw)
            if not isinstance(value, dict):
                raise ValueError("body must be an object")
            return value
        except Exception as exc:
            self.state.metrics.inc("transport_control_invalid_body_total")
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": {"code": "invalid_transport_control", "message": str(exc)}}, request_id)
            return None

    def _transport_cancel(self) -> None:
        request_id = request_id_from(self.headers)
        value = self._read_control_json(request_id)
        if value is None:
            return
        try:
            control = self.state.transport_control.verify(value, expected_kind="cancel")
            action = self.state.supervisors.request_cancel(
                edge_transaction_id=str(control["edge_transaction_id"]),
                request_hash=str(control["request_hash"]),
                reason=str(control["reason"]),
                primary_transaction_id=str(control["primary_transaction_id"]) if control.get("primary_transaction_id") else None,
            )
            if action in {"REQUEST_HASH_MISMATCH", "PRIMARY_TRANSACTION_MISMATCH"}:
                self.state.metrics.inc("signed_cancel_request_hash_mismatch_total")
                self._send_json(HTTPStatus.CONFLICT, {"error": {"code": "transport_cancel_identity_mismatch", "message": "signed cancel does not match active request"}}, request_id)
                return
            self.state.metrics.inc("signed_cancel_received_total")
            self.state.metrics.inc("signed_cancel_" + action.lower() + "_total")
            self._send_json(HTTPStatus.OK, {"ok": True, "action": action}, request_id)
        except TransportControlError as exc:
            if exc.code == "transport_control_replay":
                # Anti-replay means "do not apply twice", not "turn an
                # idempotent control retry into a transport failure".
                self.state.metrics.inc("transport_control_duplicate_replay_total")
                self._send_json(HTTPStatus.OK, {"ok": True, "action": "DUPLICATE_REPLAY"}, request_id)
                return
            self.state.metrics.inc("transport_control_rejected_total")
            self._send_json(exc.status, {"error": {"code": exc.code, "message": exc.message}}, request_id)

    def _durable_detach_by_edge(self) -> None:
        request_id = request_id_from(self.headers)
        value = self._read_control_json(request_id)
        if value is None:
            return
        try:
            control = self.state.durable_run_control.verify(value, expected_kind="DETACH_BY_EDGE")
            edge_id = str(control["edge_transaction_id"])
            reason = str(control["reason"])
            _edge_attachment = self.state.durable_run_ledger.attachment_for_edge(edge_id)
            if _edge_attachment is None:
                self.state.durable_run_runtime.remember_prebind_detach(edge_id, reason)
                result = {"action": "PENDING_PREBIND"}
            else:
                _step_id = str(_edge_attachment["run_step_id"])
                with self.state.durable_run_runtime.delivery_guard(_step_id):
                    result = self.state.durable_run_ledger.detach_by_edge(edge_id, reason=reason)
            self.state.metrics.inc("durable_detach_by_edge_total")
            self._send_json(HTTPStatus.OK, {"ok": True, **result}, request_id)
        except DurableRunControlError as exc:
            if exc.code.endswith("replay") or exc.code == "transport_control_replay":
                self._send_json(HTTPStatus.OK, {"ok": True, "action": "DUPLICATE_REPLAY"}, request_id)
                return
            self.state.metrics.inc("durable_detach_rejected_total")
            self._send_json(exc.status, {"error": {"code": exc.code, "message": exc.message}}, request_id)
        except Exception as exc:
            self.state.metrics.inc("durable_detach_error_total")
            self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": {"code": "durable_detach_internal_error", "message": type(exc).__name__}}, request_id)

    def _durable_detach(self) -> None:
        request_id = request_id_from(self.headers)
        value = self._read_control_json(request_id)
        if value is None:
            return
        try:
            control = self.state.durable_run_control.verify(value, expected_kind="DETACH")
            path = urllib.parse.urlsplit(self.path).path.strip("/").split("/")
            path_run = path[3]; path_step = path[5]
            if path_run != str(control["agent_run_id"]) or path_step != str(control["run_step_id"]):
                raise DurableRunControlError(409, "durable_detach_identity_mismatch", "detach path/body identity mismatch")
            _step_id = str(control["run_step_id"])
            with self.state.durable_run_runtime.delivery_guard(_step_id):
                result = self.state.durable_run_ledger.detach(
                    _step_id,
                    attachment_id=str(control["attachment_id"]),
                    attachment_epoch=int(control["attachment_epoch"]),
                    reason=str(control["reason"]),
                    last_delivered_event_offset=int(control.get("last_delivered_event_offset") or 0),
                    expected_agent_run_id=str(control["agent_run_id"]),
                    expected_edge_transaction_id=str(control["edge_transaction_id"]),
                )
            self.state.metrics.inc("durable_detach_received_total")
            self._send_json(HTTPStatus.OK, {"ok": True, **result}, request_id)
        except DurableRunControlError as exc:
            if exc.code == "durable_run_control_replay":
                self.state.metrics.inc("durable_detach_duplicate_replay_total")
                self._send_json(HTTPStatus.OK, {"ok": True, "action": "DUPLICATE_REPLAY"}, request_id)
                return
            self.state.metrics.inc("durable_detach_rejected_total")
            self._send_json(exc.status, {"error": {"code": exc.code, "message": exc.message}}, request_id)
        except RunAttachmentConflict as exc:
            self._send_json(HTTPStatus.CONFLICT, {"error": {"code": exc.code, "message": exc.message}}, request_id)
        except Exception as exc:
            self.state.metrics.inc("durable_detach_error_total")
            self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": {"code": "durable_detach_internal_error", "message": type(exc).__name__}}, request_id)

    def _durable_delivery_receipt(self) -> None:
        request_id = request_id_from(self.headers)
        value = self._read_control_json(request_id)
        if value is None:
            return
        try:
            control = self.state.durable_run_control.verify(value, expected_kind="DELIVERY_RECEIPT")
            path = urllib.parse.urlsplit(self.path).path.strip("/").split("/")
            path_run = path[3]; path_step = path[5]
            if path_run != str(control["agent_run_id"]) or path_step != str(control["run_step_id"]):
                raise DurableRunControlError(409, "durable_receipt_identity_mismatch", "delivery receipt path/body identity mismatch")
            result = self.state.durable_run_ledger.confirm_delivery(
                str(control["run_step_id"]),
                attachment_id=str(control["attachment_id"]),
                attachment_epoch=int(control["attachment_epoch"]),
                candidate_hash=str(control["candidate_sha256"]),
                receipt_hash=str(control["receipt_hash"]),
                last_delivered_event_offset=int(control["last_delivered_event_offset"]),
                expected_agent_run_id=str(control["agent_run_id"]),
                expected_edge_transaction_id=str(control["edge_transaction_id"]),
            )
            snap = self.state.durable_run_ledger.delivery_snapshot(str(control["run_step_id"])) or {}
            meta = snap.get("publication_metadata") if isinstance(snap.get("publication_metadata"), dict) else {}
            publication_id = str(meta.get("publication_id") or "")
            graph_result = {}
            if publication_id:
                graph_result = self.state.execution_graph.confirm_client_delivery_from_durable_run(
                    publication_id=publication_id,
                    candidate_sha256=str(control["candidate_sha256"]),
                    run_step_id=str(control["run_step_id"]),
                    attachment_epoch=int(control["attachment_epoch"]),
                )
            self.state.metrics.inc("durable_delivery_receipt_received_total")
            self.state.metrics.inc("delivery_receipt_tool_calls_promoted_total", int(graph_result.get("client_delivery_confirmed_tool_calls", 0)))
            self._send_json(HTTPStatus.OK, {"ok": True, **result, **graph_result}, request_id)
        except DurableRunControlError as exc:
            if exc.code == "durable_run_control_replay":
                self.state.metrics.inc("durable_delivery_receipt_duplicate_control_total")
                self._send_json(HTTPStatus.OK, {"ok": True, "action": "DUPLICATE_REPLAY"}, request_id)
                return
            self.state.metrics.inc("durable_delivery_receipt_rejected_total")
            self._send_json(exc.status, {"error": {"code": exc.code, "message": exc.message}}, request_id)
        except RunAttachmentConflict as exc:
            self.state.metrics.inc("durable_delivery_receipt_rejected_total")
            self._send_json(HTTPStatus.CONFLICT, {"error": {"code": exc.code, "message": exc.message}}, request_id)
        except AgentRunContinuationExpired:
            try:
                self.state.durable_run_ledger.observe_error("AgentRunContinuationExpiredPreflight")
            except Exception:
                pass
            self._send_json(
                HTTPStatus.GONE,
                {"error": {"code": "agent_run_continuation_expired", "message": "AgentRun semantic continuation idle lease expired"}},
                request_id,
            )
            return
        except GraphError as exc:
            self.state.metrics.inc("delivery_receipt_graph_rejected_total")
            self._send_json(HTTPStatus.CONFLICT, {"error": {"code": exc.code, "message": exc.message}}, request_id)

    def _transport_delivery_receipt(self) -> None:
        request_id = request_id_from(self.headers)
        value = self._read_control_json(request_id)
        if value is None:
            return
        try:
            control = self.state.transport_control.verify(value, expected_kind="delivery_receipt")
            result = self.state.execution_graph.confirm_client_delivery(
                publication_id=str(control["primary_transaction_id"]),
                candidate_sha256=str(control["candidate_sha256"]),
                edge_transaction_id=str(control["edge_transaction_id"]),
                request_hash=str(control["request_hash"]),
            )
            self.state.metrics.inc("delivery_receipt_received_total")
            self.state.metrics.inc("delivery_receipt_tool_calls_promoted_total", int(result.get("client_delivery_confirmed_tool_calls", 0)))
            self._send_json(HTTPStatus.OK, {"ok": True, **result}, request_id)
        except TransportControlError as exc:
            if exc.code == "transport_control_replay":
                self.state.metrics.inc("transport_control_duplicate_replay_total")
                self._send_json(HTTPStatus.OK, {"ok": True, "action": "DUPLICATE_REPLAY"}, request_id)
                return
            self.state.metrics.inc("transport_control_rejected_total")
            self._send_json(exc.status, {"error": {"code": exc.code, "message": exc.message}}, request_id)
        except GraphError as exc:
            self.state.metrics.inc("delivery_receipt_graph_rejected_total")
            self._send_json(HTTPStatus.CONFLICT, {"error": {"code": exc.code, "message": exc.message}}, request_id)

    def do_PUT(self) -> None:
        if self._component_lifecycle_endpoint():
            return
        if self._gate_export_endpoint():
            return
        if not self._ledger_export_endpoint():
            self._proxy_passthrough()
    def do_PATCH(self) -> None:
        if self._component_lifecycle_endpoint():
            return
        if self._gate_export_endpoint():
            return
        if not self._ledger_export_endpoint():
            self._proxy_passthrough()
    def do_DELETE(self) -> None:
        if self._component_lifecycle_endpoint():
            return
        if self._gate_export_endpoint():
            return
        if not self._ledger_export_endpoint():
            self._proxy_passthrough()
    def do_OPTIONS(self) -> None:
        if self._component_lifecycle_endpoint():
            return
        if self._gate_export_endpoint():
            return
        if not self._ledger_export_endpoint():
            self._proxy_passthrough()

    def _apply_template_with_tool_plan(self) -> None:
        request_id = request_id_from(self.headers)
        if not self.state.cfg.tool_contract_compat_enabled:
            self._proxy_passthrough()
            return
        try:
            raw = read_request_body(self, self.state.cfg.max_request_bytes)
            body = json.loads(raw)
            if not isinstance(body, dict):
                raise ValueError("apply-template body must be an object")
            body.pop(TOOL_PLAN_FIELD, None)
            body.pop(TOOL_CONTRACT_BINDING_FIELD, None)
            binding_envelope = body.pop(TOOL_PLAN_BINDING_FIELD, None)
            if body.get("tools") is not None:
                from context_contract import load_hmac_key as load_context_hmac_key, open_tool_plan_binding_envelope
                if binding_envelope is None:
                    raise ToolContractError(
                        "trusted tool plan binding is required",
                        code="tool_plan_binding_missing",
                        category="tool_plan_binding",
                        phase="primary_tool_plan_binding",
                    )
                try:
                    binding = open_tool_plan_binding_envelope(
                        binding_envelope,
                        load_context_hmac_key(self.state.cfg.inbound_contract_hmac_file),
                    )
                except ValueError as exc:
                    raise ToolContractError(
                        "trusted tool plan binding HMAC is invalid",
                        code="tool_plan_binding_mismatch",
                        category="tool_plan_binding",
                        phase="primary_tool_plan_binding",
                    ) from exc
                plan = compile_matching_tool_plan(
                    body.get("tools"),
                    body.get("tool_choice"),
                    binding,
                    capability=BACKEND_CAPABILITY,
                    template_version=str(self.state.cfg.tool_template_version),
                )
                body["tools"] = plan["backend"]
            raw = json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            conn, response = open_upstream(
                self.state.logical_egress.target(PRIMARY_GENERATION_ROLE).endpoint,
                self.state.cfg.formal_timeout_seconds,
                self.command, self.path, self.headers, raw,
            )
        except ToolContractError as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": exc.public_error()}, request_id)
            return
        except OverflowError:
            self._send_json(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"error": {"code": "request_too_large", "message": "request exceeds configured limit"}}, request_id)
            return
        except Exception as exc:
            self._send_json(HTTPStatus.BAD_GATEWAY, {"error": {"code": "formal_upstream_unreachable", "message": f"formal upstream failed: {type(exc).__name__}"}}, request_id)
            return
        try:
            raw_out = response.read()
            self.send_response(response.status, response.reason)
            for key, value in response.getheaders():
                if key.lower() not in HOP_BY_HOP:
                    self.send_header(key, value)
            self.send_header("Content-Length", str(len(raw_out)))
            self.send_header("X-Primary-Controller", "unified-gateway-primary")
            self.send_header("X-Request-ID", request_id)
            self.end_headers()
            if self.command != "HEAD" and raw_out:
                self.wfile.write(raw_out)
            self.wfile.flush()
        finally:
            response.close(); conn.close()

    def _proxy_passthrough(self) -> None:
        request_id = request_id_from(self.headers)
        try:
            body = read_request_body(self, self.state.cfg.max_request_bytes)
            conn, response = open_upstream(
                self.state.logical_egress.target(PRIMARY_GENERATION_ROLE).endpoint,
                self.state.cfg.formal_timeout_seconds,
                self.command, self.path, self.headers, body,
            )
        except OverflowError:
            self._send_json(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"error": {"code": "request_too_large", "message": "request exceeds configured limit"}}, request_id)
            return
        except Exception as exc:
            self._send_json(HTTPStatus.BAD_GATEWAY, {"error": {"code": "formal_upstream_unreachable", "message": f"formal upstream failed: {type(exc).__name__}"}}, request_id)
            return
        try:
            raw = response.read()
            self.send_response(response.status, response.reason)
            for key, value in response.getheaders():
                if key.lower() not in HOP_BY_HOP:
                    self.send_header(key, value)
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("X-Primary-Controller", "unified-gateway-primary")
            self.send_header("X-Request-ID", request_id)
            self.end_headers()
            if self.command != "HEAD" and raw:
                self.wfile.write(raw)
            self.wfile.flush()
        finally:
            response.close(); conn.close()

    @staticmethod
    def _durable_run_headers(ledger_result: dict[str, Any], attachment: dict[str, Any]) -> dict[str, str]:
        return {
            "X-Durable-Run-Protocol": "durable-run/2",
            "X-Durable-Agent-Run-ID": str(ledger_result["agent_run_id"]),
            "X-Durable-Run-Step-ID": str(ledger_result["run_step_id"]),
            "X-Durable-Run-Step-Key": str(ledger_result["run_step_key"]),
            "X-Durable-Attachment-ID": str(attachment["attachment_id"]),
            "X-Durable-Attachment-Epoch": str(int(attachment["attachment_epoch"])),
            "X-Durable-Attachment-Reattached": "true" if bool(attachment.get("reattached")) else "false",
            "X-Durable-Delivery-State": str(attachment.get("delivery_state") or "NOT_STARTED"),
            "X-Durable-Authorized-Payload-Available": "true" if bool(attachment.get("authorized_payload_available")) else "false",
            "X-Durable-Event-Offset": str(int(attachment.get("authorized_payload_event_offset") or 0)),
        }

    def _apply_run_step_outcome(
        self, run_step_id: str, owner_epoch: int, supervisor: RequestSupervisor,
        final_state: str, error_code: str | None,
    ) -> None:
        """Apply an explicit Kernel/RunLedger execution outcome.

        This method is never registered as RequestSupervisor.terminal_callback.
        Transport finalization has no implicit RunStep authority.

        Governance DURABLE_RUN makes this explicit execution mapping conservative: ABORTED
        request transport is *not* RunStep FAILED when durable validation
        suspension/retryable control state exists.  FAILED remains reserved for
        independent permanent execution-correctness faults.
        """
        try:
            snap = self.state.durable_run_ledger.execution_snapshot(run_step_id)
            state = str(snap["execution_state"])
            if state in TERMINAL_STATES:
                return

            validation = self.state.durable_run_ledger.validation_snapshot(run_step_id)
            validation_disposition = str(validation.get("control_disposition") or "") if validation else ""
            control_publication = self.state.durable_run_ledger.control_publication_snapshot(run_step_id) or {}

            _cancel_reason = error_code or supervisor.cancel_reason
            _cancel_source = str(supervisor.cancel_source or "")

            # The immutable RunStep deadline and AgentRun semantic-continuation
            # expiry are execution-control authorities, not generic request
            # transport failures.  They terminate/cancel the current Step without
            # fabricating FAILED.
            if _cancel_reason in {"run_step_compute_deadline_expired", "run_step_expired"}:
                expired = self.state.durable_run_ledger.expire_validation_suspension(
                    run_step_id, reason="run_step_compute_deadline_expired"
                )
                if expired is not None:
                    lineage = str(expired.get("semantic_incident_lineage_id") or "")
                    if lineage:
                        try:
                            self.state.progress_ledger.mark_critic_lineage_step_expired(
                                lineage, run_step_id=run_step_id
                            )
                        except Exception:
                            pass
                self.state.durable_run_ledger.finalize_execution(
                    run_step_id, owner_epoch, final_state="CANCELLED",
                    terminal_reason="run_step_compute_deadline_expired",
                )
                self.state.durable_run_runtime.scrub(run_step_id)
                return

            if _cancel_reason == "agent_run_continuation_expired":
                self.state.durable_run_ledger.finalize_execution(
                    run_step_id, owner_epoch, final_state="CANCELLED",
                    terminal_reason="agent_run_continuation_expired",
                )
                self.state.durable_run_runtime.scrub(run_step_id)
                return

            if supervisor.cancelled:
                # Signed semantic cancellation, detach-grace expiry and orphan
                # ownership are independent cancellation authorities.  By contrast,
                # a request/Attachment deadline may fire before the immutable
                # RunStep deadline and MUST NOT terminalize the Step.
                if control_publication:
                    self.state.metrics.inc("transient_run_step_terminalized_total",0)
                    self.state.durable_run_runtime.scrub(run_step_id)
                    log_event(
                        "run_step_control_outcome_decoupled",
                        run_step_id=run_step_id,request_final_state=final_state,
                        error_code=_cancel_reason,cancel_source=_cancel_source,
                        execution_state=str(self.state.durable_run_ledger.execution_snapshot(run_step_id).get("execution_state")),
                        control_id=str(control_publication.get("control_id") or ""),
                    )
                    return

                if _cancel_source in {"signed_edge_cancel", "durable_run_detach_grace", "janitor_orphan"}:
                    self.state.durable_run_ledger.finalize_execution(
                        run_step_id, owner_epoch, final_state="CANCELLED",
                        terminal_reason=_cancel_reason,
                    )
                    self.state.durable_run_runtime.mark_owner_failed(run_step_id, owner_epoch, _cancel_reason or "cancelled")
                    self.state.durable_run_runtime.scrub(run_step_id)
                    return

                if validation_disposition in {"VALIDATION_SUSPENDED", "CONTROL_AVAILABLE"}:
                    self.state.metrics.inc("transient_run_step_terminalized_total", 0)
                    self.state.metrics.inc("validation_suspension_failed_state_total", 0)
                    self.state.durable_run_runtime.scrub(run_step_id)
                    log_event(
                        "run_step_request_outcome_decoupled",
                        run_step_id=run_step_id, request_final_state=final_state,
                        error_code=_cancel_reason, cancel_source=_cancel_source,
                        execution_state=str(self.state.durable_run_ledger.execution_snapshot(run_step_id).get("execution_state")),
                        control_disposition=validation_disposition,
                    )
                    return

                if _cancel_source in {"deadline", "janitor_deadline"}:
                    expired = self.state.durable_run_ledger.expire_validation_suspension(
                        run_step_id, reason="request_deadline_exceeded"
                    )
                    # A semantic suspension should have been handled above.  If a
                    # pure request deadline wins elsewhere, persist a transport-only
                    # retryable control outcome.  No semantic lineage or credit is
                    # created/rearmed by this path.
                    if expired is None:
                        self.state.durable_run_ledger.publish_attachment_control(
                            run_step_id, owner_epoch,
                            typed_error_code="request_deadline_exceeded",
                            message="The request deadline ended this RunStep attachment; identical input cannot reacquire compute.",
                            resume_phase="ATTACHMENT_DEADLINE",
                        )
                    self.state.metrics.inc("transient_run_step_terminalized_total", 0)
                    self.state.durable_run_runtime.scrub(run_step_id)
                    return

                # Unknown cancellation sources remain conservative explicit
                # cancellation authorities rather than silently reclassifying them.
                self.state.durable_run_ledger.finalize_execution(
                    run_step_id, owner_epoch, final_state="CANCELLED",
                    terminal_reason=_cancel_reason,
                )
                self.state.durable_run_runtime.mark_owner_failed(run_step_id, owner_epoch, _cancel_reason or "cancelled")
                self.state.durable_run_runtime.scrub(run_step_id)
                return

            if final_state == "SETTLED_TRANSPORT":
                snap = self.state.durable_run_ledger.execution_snapshot(run_step_id)
                if str(snap["execution_state"]) != "COMPLETED":
                    self.state.durable_run_ledger.finalize_execution(
                        run_step_id, owner_epoch, final_state="COMPLETED", terminal_reason=None
                    )
                return

            if validation_disposition in {"VALIDATION_SUSPENDED", "CONTROL_AVAILABLE"}:
                # Attachment/request transaction ended, but the RunStep remains a
                # nonterminal REVIEWING control owner.  Exact retry may only
                # reattach/replay the durable control outcome; it never gains new
                # Primary or critic authority.
                self.state.metrics.inc("transient_run_step_terminalized_total", 0)
                self.state.metrics.inc("validation_suspension_failed_state_total", 0)
                self.state.durable_run_runtime.scrub(run_step_id)
                log_event(
                    "run_step_request_outcome_decoupled",
                    run_step_id=run_step_id,
                    request_final_state=final_state,
                    error_code=error_code,
                    execution_state=str(self.state.durable_run_ledger.execution_snapshot(run_step_id).get("execution_state")),
                    control_disposition=validation_disposition,
                )
                return

            if control_publication:
                # A classified internal/request control outcome is durable and
                # retryable; request termination has no RunStep FAILED authority.
                self.state.metrics.inc("transient_run_step_terminalized_total", 0)
                self.state.durable_run_runtime.scrub(run_step_id)
                return

            # Terminal authority requires a positive, explicit proof. An
            # unclassified ABORTED request is conservatively persisted as a typed
            # retryable control outcome.  Only an explicit positive permanent
            # execution-correctness proof may enter FAILED.
            _unclassified_code = str(error_code or _cancel_reason or "request_aborted_unclassified")[:128]
            self.state.durable_run_ledger.publish_attachment_control(
                run_step_id, owner_epoch,
                typed_error_code=_unclassified_code,
                message="The request ended with a durable control outcome; identical input cannot reacquire compute.",
                resume_phase="REQUEST_SUPERVISOR_ABORTED_UNCLASSIFIED",
            )
            self.state.durable_run_runtime.scrub(run_step_id)
            log_event(
                "run_step_unclassified_abort_preserved_nonterminal",
                run_step_id=run_step_id, error_code=_unclassified_code,
                permanent_failure_authority=False,
            )
        except Exception as exc:
            self.state.metrics.inc("run_step_terminal_callback_error_total")
            log_event("run_step_terminal_callback_error", run_step_id=run_step_id, error=type(exc).__name__)
        finally:
            try:
                self.state.execution_sessions.reclaim(run_step_id, owner_epoch, "full-loop")
            except Exception:
                pass

    def _transport_terminal_observer(
        self, run_step_id: str, final_state: str, error_code: str | None,
    ) -> None:
        """RequestSupervisor callback: observability only; never mutates RunStep."""
        self.state.metrics.inc("request_supervisor_transport_observed_total")
        log_event(
            "request_supervisor_transport_observed",
            run_step_id=run_step_id,
            request_final_state=final_state,
            error_code=error_code,
            runstep_mutation=False,
        )

    def _commit_authorized_publication(
        self, run_step_id: str, owner_epoch: int, publication: AuthorizedPublication,
        *, retain_spool_on_ledger_error: bool = False,
    ) -> dict[str, Any]:
        candidate = publication.candidate
        metadata = {
            "candidate_status": int(candidate.status),
            "candidate_reason": str(candidate.reason),
            "candidate_headers": [[str(k), str(v)] for k,v in candidate.headers],
            "candidate_content_type": str(candidate.content_type),
            "candidate_is_stream": bool(candidate.is_stream),
            "sse_terminal_normalized": bool(candidate.sse_terminal_normalized),
            "publication_id": publication.publication_id,
            "execution_id": publication.execution_id,
            "node_id": publication.node_id,
            "branch_id": publication.branch_id,
            "parent_node_id": publication.parent_node_id,
            "identity_authority": publication.identity_authority,
            "candidate_tool_calls": list(publication.candidate_tool_calls),
            "candidate_tool_call_count": len(publication.candidate_tool_calls),
        }
        entry = self.state.authorized_spool.commit(
            run_step_id=run_step_id, candidate_body=candidate.body, metadata=metadata
        )
        try:
            bound = getattr(self, "bind", None)
            supervisor = bound.get("supervisor") if isinstance(bound, dict) else None
            if supervisor is None:
                raise RequestCancelled("request_cancelled", "missing_supervisor")

            def _commit_row():
                return self.state.durable_run_ledger.commit_authorized_spool(
                    run_step_id, owner_epoch, candidate_hash=publication.candidate_sha256,
                    authorized_spool_ref=str(entry["authorized_spool_ref"]),
                    spool_sha256=str(entry["spool_sha256"]),
                    spool_bytes=int(entry["spool_bytes"]),
                    expires_at_ms=int(entry["expires_at_ms"]),
                    publication_metadata={
                        "publication_id": publication.publication_id,
                        "execution_id": publication.execution_id,
                        "node_id": publication.node_id,
                        "branch_id": publication.branch_id,
                        "parent_node_id": publication.parent_node_id,
                        "identity_authority": publication.identity_authority,
                        "candidate_tool_call_count": len(publication.candidate_tool_calls),
                        "candidate_is_stream": bool(candidate.is_stream),
                    },
                )

            committed = supervisor.authorize_commit(_commit_row)
        except RequestCancelled:
            self.state.authorized_spool.delete(str(entry["authorized_spool_ref"]))
            raise
        except RunStepExpired:
            # Deadline wins over a resumed ACCEPT.  The file commit is not allowed
            # to survive as a future publication-dominance candidate after the
            # immutable Step deadline.
            self.state.authorized_spool.delete(str(entry["authorized_spool_ref"]))
            raise
        except AgentRunContinuationExpired:
            self.state.authorized_spool.delete(str(entry["authorized_spool_ref"]))
            raise
        except Exception:
            if not retain_spool_on_ledger_error:
                self.state.authorized_spool.delete(str(entry["authorized_spool_ref"]))
            else:
                self.state.metrics.inc("authorized_spool_publication_dominance_pending_reconcile_total")
                log_event(
                    "authorized_spool_publication_dominance_pending_reconcile",
                    run_step_id=run_step_id,
                    authorized_spool_ref=str(entry["authorized_spool_ref"]),
                    candidate_hash=publication.candidate_sha256,
                )
            raise
        archive_snapshot("authorized_output", candidate.body,
                         transaction_id=publication.publication_id, run_step_id=run_step_id,
                         content_type="text/event-stream" if candidate.is_stream else "application/json")
        return {**entry, **committed}

    def _load_spooled_publication(self, run_step_id: str, *, after_event_offset: int = 0) -> tuple[AuthorizedPublication, dict[str, Any]] | None:
        snap = self.state.durable_run_ledger.replay_snapshot(run_step_id, after_event_offset=after_event_offset)
        if snap is None or not bool(snap.get("payload_available")):
            return None
        loaded = self.state.authorized_spool.load(
            str(snap["authorized_spool_ref"]), expected_spool_sha256=str(snap["spool_sha256"])
        )
        if str(loaded.get("run_step_id")) != run_step_id:
            raise AuthorizedSpoolError("authorized spool RunStep mismatch")
        body = bytes(loaded["candidate_body"])
        if hashlib.sha256(body).hexdigest() != str(snap["candidate_hash"]):
            raise AuthorizedSpoolError("authorized spool candidate/ledger hash mismatch")
        meta = loaded.get("metadata") if isinstance(loaded.get("metadata"), dict) else {}
        headers_raw = meta.get("candidate_headers") if isinstance(meta.get("candidate_headers"), list) else []
        headers = tuple((str(x[0]), str(x[1])) for x in headers_raw if isinstance(x, list) and len(x)==2)
        candidate = Candidate(
            body=body, status=int(meta.get("candidate_status") or 200),
            reason=str(meta.get("candidate_reason") or "OK"), headers=headers,
            content_type=str(meta.get("candidate_content_type") or "application/json"),
            is_stream=bool(meta.get("candidate_is_stream")),
            sse_terminal_normalized=bool(meta.get("sse_terminal_normalized")),
            private_reasoning_stripped_fields=0,
        )
        publication = AuthorizedPublication(
            candidate=candidate, candidate_sha256=str(snap["candidate_hash"]),
            publication_id=str(meta.get("publication_id") or ""),
            execution_id=str(meta.get("execution_id") or ""),
            node_id=str(meta.get("node_id") or "root"), branch_id=str(meta.get("branch_id") or "main"),
            parent_node_id=str(meta.get("parent_node_id")) if meta.get("parent_node_id") is not None else None,
            identity_authority=str(meta.get("identity_authority") or "durable-run-spool"),
            candidate_tool_calls=tuple(meta.get("candidate_tool_calls") if isinstance(meta.get("candidate_tool_calls"), list) else []),
        )
        return publication, snap

    def _deliver_authorized_publication(
        self, publication: AuthorizedPublication, request_id: str, bridge_result: Any,
        ledger_result: dict[str, Any], attachment: dict[str, Any],
        *, stream_handshake_started: bool,
    ) -> str:
        """Deliver an already-durable publication through the current AttachmentLease.

        DeliveryState becomes STARTED before candidate bytes. Cursor-facing
        confirmation remains owned by Inbound and arrives later as an attachment-aware
        signed DeliveryReceipt.
        """
        candidate = publication.candidate
        run_step_id = str(ledger_result["run_step_id"])
        attachment_id = str(attachment["attachment_id"])
        attachment_epoch = int(attachment["attachment_epoch"])
        edge_transaction_id = str(attachment.get("edge_transaction_id") or "")
        run_headers = self._durable_run_headers(ledger_result, attachment)
        bytes_started = False

        def _current() -> bool:
            return self.state.durable_run_ledger.delivery_authority(
                run_step_id, attachment_id, attachment_epoch
            )

        with self.state.durable_run_runtime.delivery_guard(run_step_id):
            if not _current():
                return "DETACHED_OR_FENCED"
            delivery_start = self.state.durable_run_ledger.mark_delivery_started(
                run_step_id, attachment_id=attachment_id, attachment_epoch=attachment_epoch,
                candidate_hash=publication.candidate_sha256,
            )
        payload_event_offset = int(delivery_start.get("payload_event_offset") or 0)
        attachment["authorized_payload_event_offset"] = payload_event_offset
        attachment["delivery_state"] = "STARTED"
        run_headers = self._durable_run_headers(ledger_result, attachment)
        try:
            if stream_handshake_started and not candidate.is_stream:
                raise RuntimeError("stream handshake requires stream candidate")

            if not stream_handshake_started:
                with self.state.durable_run_runtime.delivery_guard(run_step_id):
                    if not _current():
                        return "DETACHED_OR_FENCED"
                    self.send_response(candidate.status, candidate.reason)
                    for key, value in candidate.headers:
                        if key.lower() not in HOP_BY_HOP:
                            self.send_header(key, value)
                    self.send_header("X-Primary-Controller", "unified-gateway-primary")
                    self.send_header("X-Request-ID", request_id)
                    self.send_header("X-Primary-Transaction-ID", publication.publication_id)
                    self.send_header("X-Primary-Candidate-SHA256", publication.candidate_sha256)
                    for key, value in run_headers.items():
                        self.send_header(key, value)
                    if bridge_result is not None:
                        for key, value in bridge_result.response_headers().items():
                            self.send_header(key, value)
                    if candidate.is_stream:
                        self.send_header("Transfer-Encoding", "chunked")
                        self.send_header("Connection", "close")
                    else:
                        self.send_header("Content-Length", str(len(candidate.body)))
                    self.end_headers()

            if self.command != "HEAD" and candidate.body:
                if candidate.is_stream:
                    if stream_handshake_started:
                        control = compact_json({
                            "kind": "candidate-metadata",
                            "candidate_sha256": publication.candidate_sha256,
                            "event_offset": payload_event_offset,
                        })
                        with self.state.durable_run_runtime.delivery_guard(run_step_id):
                            if not _current():
                                return "DETACHED_OR_FENCED"
                            write_chunk(self, b": gateway-control " + control + b"\n\n")
                            self.state.metrics.inc("stream_candidate_metadata_total")
                    for offset in range(0, len(candidate.body), 65536):
                        chunk = candidate.body[offset:offset + 65536]
                        with self.state.durable_run_runtime.delivery_guard(run_step_id):
                            if not _current():
                                return "DETACHED_OR_FENCED"
                            bytes_started = True
                            write_chunk(self, chunk)
                            if self.state.core.has_transaction(publication.publication_id):
                                self.state.core.publish_bytes(publication.publication_id, len(chunk))
                    with self.state.durable_run_runtime.delivery_guard(run_step_id):
                        if not _current():
                            return "DETACHED_OR_FENCED"
                        self.wfile.write(b"0\r\n\r\n")
                        self.wfile.flush()
                        self.close_connection = True
                else:
                    for offset in range(0, len(candidate.body), 65536):
                        chunk = candidate.body[offset:offset + 65536]
                        with self.state.durable_run_runtime.delivery_guard(run_step_id):
                            if not _current():
                                return "DETACHED_OR_FENCED"
                            bytes_started = True
                            self.wfile.write(chunk)
                            self.wfile.flush()
                            if self.state.core.has_transaction(publication.publication_id):
                                self.state.core.publish_bytes(publication.publication_id, len(chunk))

            with self.state.durable_run_runtime.delivery_guard(run_step_id):
                if not _current():
                    return "DETACHED_OR_FENCED"
                self.state.execution_graph.mark_delivered_to_inbound(
                    publication_id=publication.publication_id,
                    expected_count=len(publication.candidate_tool_calls),
                    candidate_sha256=publication.candidate_sha256,
                )
                self.state.durable_run_ledger.complete_delivery_to_inbound(
                    run_step_id,
                    attachment_id=attachment_id,
                    attachment_epoch=attachment_epoch,
                    candidate_hash=publication.candidate_sha256,
                )
            self.state.durable_run_runtime.mark_delivered(
                run_step_id, publication.candidate_sha256
            )
            log_event(
                "durable_run_attachment_delivered",
                request_id=request_id,
                transaction_id=publication.publication_id,
                run_step_id=run_step_id,
                attachment_epoch=attachment_epoch,
                candidate_sha256=publication.candidate_sha256,
            )
            return "DELIVERED"
        except (BrokenPipeError, ConnectionResetError, TimeoutError, OSError) as exc:
            try:
                with self.state.durable_run_runtime.delivery_guard(run_step_id):
                    self.state.durable_run_ledger.detach(
                        run_step_id,
                        attachment_id=attachment_id,
                        attachment_epoch=attachment_epoch,
                        reason="write_failure",
                        last_delivered_event_offset=0,
                        expected_agent_run_id=str(ledger_result["agent_run_id"]),
                        expected_edge_transaction_id=edge_transaction_id or None,
                    )
            except Exception:
                pass
            if bytes_started:
                try:
                    self.state.execution_graph.mark_publication_unsettled(
                        publication_id=publication.publication_id
                    )
                except Exception:
                    pass
            self.state.metrics.inc("durable_attachment_write_failed_total")
            log_event(
                "durable_attachment_write_failed",
                request_id=request_id,
                run_step_id=run_step_id,
                attachment_epoch=attachment_epoch,
                error=type(exc).__name__,
            )
            return "WRITE_FAILED"

    @staticmethod
    def _control_response_body(control: dict[str, Any]) -> dict[str, Any]:
        code=str(control.get("typed_error_code") or "run_step_control")
        return {
            "error": {
                "code": code,
                "type": code,
                "message": str(control.get("message") or "RunStep reached a durable control outcome."),
                "param": None,
            },
            "control_id": str(control.get("control_id") or ""),
            "retry_scope": str(control.get("retry_scope") or "NEW_FRONTIER_ONLY"),
        }

    def _send_control_replay_without_attachment(
        self, control: dict[str, Any], request_id: str,
    ) -> None:
        self.state.metrics.inc("control_replay_without_attachment_total")
        self._send_json(
            int(control.get("http_status") or HTTPStatus.CONFLICT),
            self._control_response_body(control),
            request_id,
        )

    def _deliver_control_publication(
        self, control: dict[str, Any], request_id: str,
        ledger_result: dict[str, Any], attachment: dict[str, Any],
        *, stream_handshake_started: bool,
    ) -> str:
        """Deliver one durable control publication through the current attachment.

        Compute owners never own HTTP delivery authority.  SQLite's active
        attachment epoch fences every write, and the same durable control can be
        replayed without reacquiring Primary or critic compute.
        """
        run_step_id=str(ledger_result["run_step_id"])
        attachment_id=str(attachment["attachment_id"])
        attachment_epoch=int(attachment["attachment_epoch"])
        edge_transaction_id=str(attachment.get("edge_transaction_id") or "")
        control_id=str(control.get("control_id") or "")
        body=self._control_response_body(control)
        payload=compact_json(body)

        def _current() -> bool:
            return self.state.durable_run_ledger.delivery_authority(
                run_step_id,attachment_id,attachment_epoch
            )

        try:
            with self.state.durable_run_runtime.delivery_guard(run_step_id):
                if not _current():
                    return "DETACHED_OR_FENCED"
                self.state.durable_run_ledger.mark_control_delivery_started(
                    run_step_id,attachment_id=attachment_id,
                    attachment_epoch=attachment_epoch,control_id=control_id,
                )
                if stream_handshake_started:
                    write_chunk(self,b"data: "+payload+b"\n\n")
                    write_chunk(self,b"data: [DONE]\n\n")
                    self.wfile.write(b"0\r\n\r\n")
                    self.wfile.flush()
                else:
                    self.send_response(int(control.get("http_status") or HTTPStatus.CONFLICT))
                    self.send_header("Content-Type","application/json")
                    self.send_header("Content-Length",str(len(payload)))
                    self.send_header("Cache-Control","no-store")
                    self.send_header("X-Request-ID",request_id)
                    self.send_header("X-Primary-Controller","unified-gateway-primary")
                    self.send_header("X-Durable-Control-ID",control_id)
                    self.send_header("X-Durable-Retry-Scope",str(control.get("retry_scope") or "NEW_FRONTIER_ONLY"))
                    for key,value in self._durable_run_headers(ledger_result,attachment).items():
                        self.send_header(key,value)
                    self.end_headers()
                    if self.command!="HEAD":
                        self.wfile.write(payload)
                        self.wfile.flush()
                if not _current():
                    return "DETACHED_OR_FENCED"
                self.state.durable_run_ledger.complete_control_delivery(
                    run_step_id,attachment_id=attachment_id,
                    attachment_epoch=attachment_epoch,control_id=control_id,
                )
            self.close_connection=True
            self._stream_handshake_started=False
            self.state.metrics.inc("durable_control_delivery_success_total")
            log_event(
                "durable_control_delivered",request_id=request_id,
                run_step_id=run_step_id,control_id=control_id,
                attachment_epoch=attachment_epoch,
            )
            return "DELIVERED"
        except RunAttachmentConflict:
            return "DETACHED_OR_FENCED"
        except (BrokenPipeError,ConnectionResetError,TimeoutError,OSError) as exc:
            try:
                with self.state.durable_run_runtime.delivery_guard(run_step_id):
                    self.state.durable_run_ledger.detach(
                        run_step_id,attachment_id=attachment_id,
                        attachment_epoch=attachment_epoch,reason="write_failure",
                        expected_agent_run_id=str(ledger_result["agent_run_id"]),
                        expected_edge_transaction_id=edge_transaction_id or None,
                    )
            except Exception:
                pass
            self._stream_handshake_started=False
            self.state.metrics.inc("durable_control_delivery_write_failed_total")
            log_event(
                "durable_control_delivery_write_failed",request_id=request_id,
                run_step_id=run_step_id,control_id=control_id,
                attachment_epoch=attachment_epoch,error=type(exc).__name__,
            )
            return "WRITE_FAILED"

    def _serve_reattach(
        self, *, request_id: str, bridge_result: Any, ledger_result: dict[str, Any],
        attachment: dict[str, Any], client_requested_stream: bool,
    ) -> None:
        run_step_id = str(ledger_result["run_step_id"])
        run_headers = self._durable_run_headers(ledger_result, attachment)
        handshake = False
        owner_tx = self.state.durable_run_runtime.owner_transaction_id(run_step_id)

        def _control_or_expiry() -> dict[str, Any] | tuple[int, str, str] | None:
            # Publication dominance is checked by the caller immediately before
            # and after this lightweight control lookup.  This function never
            # calls Primary/Outbound and never consumes compute authority.
            control_publication=self.state.durable_run_ledger.control_publication_snapshot(run_step_id)
            if control_publication is not None:
                return control_publication
            snap = self.state.durable_run_ledger.execution_snapshot(run_step_id)
            now_ms = int(time.time() * 1000)
            deadline_ms = int(snap.get("compute_deadline_ms") or snap.get("absolute_deadline_ms") or 0)
            if deadline_ms and now_ms >= deadline_ms:
                try:
                    expired = self.state.durable_run_ledger.expire_validation_suspension(run_step_id)
                    if expired is not None:
                        lineage = str(expired.get("semantic_incident_lineage_id") or "")
                        if lineage:
                            try:
                                self.state.progress_ledger.mark_critic_lineage_step_expired(
                                    lineage, run_step_id=run_step_id
                                )
                            except Exception:
                                self.state.metrics.inc("cross_step_suspension_leak_total", 0)
                        sid = str(expired.get("validation_spool_id") or "")
                        if sid:
                            self.state.validation_resume_spool.delete(sid)
                            self.state.durable_run_ledger.mark_validation_spool_scrubbed(run_step_id, spool_id=sid)
                except Exception:
                    pass
                try:
                    current = self.state.durable_run_ledger.execution_snapshot(run_step_id)
                    if str(current.get("execution_state")) not in {"COMPLETED","CANCELLED","FAILED","INTERRUPTED_OWNER_LOST"}:
                        self.state.durable_run_ledger.finalize_execution(
                            run_step_id, int(current.get("execution_owner_epoch") or 0),
                            final_state="CANCELLED", terminal_reason="run_step_compute_deadline_expired",
                        )
                except Exception:
                    pass
                return (int(HTTPStatus.GONE), "run_step_expired", "RunStep compute deadline expired")

            state = str(snap.get("execution_state") or "UNKNOWN")
            if state in {"FAILED", "INTERRUPTED_OWNER_LOST"}:
                code = "run_step_interrupted_owner_lost" if state == "INTERRUPTED_OWNER_LOST" else "run_step_terminal_no_replay_runstep"
                return (int(HTTPStatus.CONFLICT), code, f"RUNSTEP terminal RunStep has no replayable authorized spool; state={state}")

            validation = self.state.durable_run_ledger.validation_snapshot(run_step_id)
            if validation is not None:
                disposition = str(validation.get("control_disposition") or "")
                if disposition == "VALIDATION_SUSPENDED":
                    # Suspension is not Attachment-terminal. Reattach
                    # observes this same RunStep until authorized spool,
                    # CONTROL_AVAILABLE, hard expiry, cancellation, or a
                    # positive-proof permanent failure becomes authoritative.
                    return None
            return None

        def _publication_dominance_reconcile_once() -> tuple[AuthorizedPublication, dict[str, Any]] | None:
            """Close the AuthorizedSpool-commit/RunLedger-bind crash/race window.

            File discovery/decrypt happens outside the ledger write lock.  The
            subsequent RunLedger transaction re-validates owner epoch, execution
            state, AgentRun continuation and the immutable RunStep deadline before
            establishing PUBLICATION_AUTHORIZED.  No network I/O occurs under that
            coordination transaction.
            """
            validation = self.state.durable_run_ledger.validation_snapshot(run_step_id)
            if validation is None:
                return None
            if str(validation.get("control_disposition") or "") != "VALIDATION_SUSPENDED":
                return None
            if str(validation.get("suspension_kind") or "") != "SUSPENDED_POST_GENERATION":
                return None
            candidate_hash = str(validation.get("candidate_hash") or "")
            if not candidate_hash:
                return None
            matches = self.state.authorized_spool.find_committed_for_run_step(
                run_step_id, candidate_hash=candidate_hash
            )
            if not matches:
                return None
            orphan = matches[0]
            meta = orphan.get("metadata") if isinstance(orphan.get("metadata"), dict) else {}
            snap = self.state.durable_run_ledger.execution_snapshot(run_step_id)
            try:
                self.state.durable_run_ledger.commit_authorized_spool(
                    run_step_id, int(snap.get("execution_owner_epoch") or 0),
                    candidate_hash=candidate_hash,
                    authorized_spool_ref=str(orphan["authorized_spool_ref"]),
                    spool_sha256=str(orphan["spool_sha256"]),
                    spool_bytes=int(orphan["spool_bytes"]),
                    expires_at_ms=int(orphan["expires_at_ms"]),
                    publication_metadata={
                        "publication_id": meta.get("publication_id"),
                        "execution_id": meta.get("execution_id"),
                        "node_id": meta.get("node_id"),
                        "branch_id": meta.get("branch_id"),
                        "parent_node_id": meta.get("parent_node_id"),
                        "identity_authority": meta.get("identity_authority"),
                        "candidate_tool_call_count": int(meta.get("candidate_tool_call_count") or 0),
                        "candidate_is_stream": bool(meta.get("candidate_is_stream")),
                    },
                )
            except RunStepExpired:
                # Deadline dominance: an unbound authorized file may never become
                # replayable after the immutable Step deadline.
                self.state.authorized_spool.delete(str(orphan["authorized_spool_ref"]))
                return None
            except AgentRunContinuationExpired:
                self.state.authorized_spool.delete(str(orphan["authorized_spool_ref"]))
                return None
            except Exception as exc:
                log_event(
                    "authorized_spool_publication_dominance_reattach_reconcile_error",
                    run_step_id=run_step_id, error=type(exc).__name__,
                )
                return None
            self.state.metrics.inc("authorized_spool_publication_dominance_reconciled_total")
            cleared = self.state.durable_run_ledger.clear_validation_suspension(
                run_step_id,
                suspension_generation=int(validation["suspension_generation"]),
                reason="authorized_spool_publication_dominance_reattach",
            )
            if cleared is not None:
                sid = str(cleared.get("validation_spool_id") or "")
                if sid and self.state.validation_resume_spool.delete(sid):
                    self.state.durable_run_ledger.mark_validation_spool_scrubbed(run_step_id, spool_id=sid)
            return self._load_spooled_publication(run_step_id, after_event_offset=0)

        # Publication dominance: inspect replay first.  A committed authorized
        # payload always wins over stale VALIDATION_SUSPENDED control metadata.
        replay_now = self._load_spooled_publication(run_step_id, after_event_offset=0)
        if replay_now is None:
            replay_now = _publication_dominance_reconcile_once()
        if replay_now is None:
            control = _control_or_expiry()
            if control is not None:
                # Recheck the authorized durable point immediately before emitting
                # a transient.  This closes the common resume/reattach race without
                # holding a coordination lock across file decrypt or HTTP I/O.
                replay_race = self._load_spooled_publication(run_step_id, after_event_offset=0)
                if replay_race is None:
                    replay_race = _publication_dominance_reconcile_once()
                if replay_race is not None:
                    replay_now = replay_race
                else:
                    self.state.metrics.inc("exact_retry_induced_primary_call_total", 0)
                    self.state.metrics.inc("exact_retry_induced_critic_call_total", 0)
                    if isinstance(control,dict):
                        self._deliver_control_publication(
                            control,request_id,ledger_result,attachment,
                            stream_handshake_started=False,
                        )
                    else:
                        status,code,message=control
                        self._send_json(status,{"error":{"code":code,"message":message}},request_id)
                    return

        if client_requested_stream:
            tx_for_headers = replay_now[0].publication_id if replay_now is not None else (owner_tx or "durable-run-pending")
            try:
                self._start_stream_handshake(request_id, bridge_result, tx_for_headers, run_headers=run_headers)
                handshake = True
            except (BrokenPipeError, ConnectionResetError, OSError):
                try:
                    with self.state.durable_run_runtime.delivery_guard(run_step_id):
                        self.state.durable_run_ledger.detach(
                            run_step_id, attachment_id=str(attachment["attachment_id"]),
                            attachment_epoch=int(attachment["attachment_epoch"]), reason="write_failure",
                            expected_agent_run_id=str(ledger_result["agent_run_id"]),
                            expected_edge_transaction_id=str(attachment.get("edge_transaction_id") or "") or None,
                        )
                except Exception:
                    pass
                return

        timeout = max(0.0, (int(attachment["absolute_deadline_ms"])-int(time.time()*1000))/1000.0)
        deadline = time.monotonic() + timeout
        replay = replay_now
        while replay is None and time.monotonic() < deadline:
            if not self.state.durable_run_ledger.delivery_authority(
                run_step_id, str(attachment["attachment_id"]), int(attachment["attachment_epoch"]), record_fence=False
            ):
                return
            replay = self._load_spooled_publication(run_step_id, after_event_offset=0)
            if replay is not None:
                break
            control = _control_or_expiry()
            if control is not None:
                replay = self._load_spooled_publication(run_step_id, after_event_offset=0)
                if replay is not None:
                    break
                self.state.metrics.inc("exact_retry_induced_primary_call_total", 0)
                self.state.metrics.inc("exact_retry_induced_critic_call_total", 0)
                if isinstance(control,dict):
                    self._deliver_control_publication(
                        control,request_id,ledger_result,attachment,
                        stream_handshake_started=handshake,
                    )
                elif not handshake:
                    status,code,message=control
                    self._send_json(status,{"error":{"code":code,"message":message}},request_id)
                else:
                    status,code,message=control
                    self._send_json(status,{"error":{"code":code,"message":message}},request_id)
                return
            time.sleep(0.05)

        if replay is not None:
            publication, delivery_snap = replay
            attachment["authorized_payload_event_offset"] = int(delivery_snap.get("payload_event_offset") or 0)
            attachment["delivery_state"] = str(delivery_snap.get("delivery_state") or "NOT_STARTED")
            result = self._deliver_authorized_publication(
                publication, request_id, bridge_result, ledger_result, attachment,
                stream_handshake_started=handshake,
            )
            if result == "DELIVERED":
                self.state.metrics.inc("eligible_exact_reattach_delivery_success_total")
            return

        snap = self.state.durable_run_ledger.execution_snapshot(run_step_id)
        state = str(snap.get("execution_state") or "UNKNOWN")
        code = "run_step_interrupted_owner_lost" if state=="INTERRUPTED_OWNER_LOST" else ("authorized_spool_expired" if state=="COMPLETED" else "run_step_wait_timeout_runstep")
        if not handshake:
            self._send_json(
                HTTPStatus.GONE if code=="authorized_spool_expired" else HTTPStatus.CONFLICT,
                {"error":{"code":code,"message":f"RUNSTEP reattach ended without replayable spool; state={state}"}},
                request_id,
            )

    def _settle_attachment_transport(
        self, supervisor: RequestSupervisor, publication: AuthorizedPublication,
        delivery: str, run_step_id: str, owner_epoch: int,
    ) -> None:
        """Close the transport transaction from the attachment that wrote it.

        A successful write records terminal, DONE, and one SETTLED_TRANSPORT.
        A failed or fenced write records UNSETTLED. An already closed supervisor
        is left unchanged, so a late or repeated result cannot settle twice.
        """
        if supervisor.finalized:
            log_event(
                "attachment_transport_settle_skipped",
                transaction_id=publication.publication_id,
                delivery=delivery, reason="already_finalized",
                thread_ident=threading.get_ident(),
            )
            return
        publication_id = publication.publication_id
        if delivery == "DELIVERED":
            if self.state.core.has_transaction(publication_id):
                self.state.core.mark_terminal(publication_id)
                self.state.core.mark_done(publication_id)
            result = supervisor.finalize_once("SETTLED_TRANSPORT")
            if result.first:
                self._apply_run_step_outcome(
                    run_step_id, owner_epoch, supervisor, result.final_state, None,
                )
            log_event(
                "attachment_transport_settled",
                transaction_id=publication_id, delivery=delivery,
                final_state=result.final_state, first=result.first,
                thread_ident=threading.get_ident(),
            )
            return
        if delivery not in {"WRITE_FAILED", "DETACHED_OR_FENCED"}:
            return
        code = "durable_attachment_write_failed" if delivery == "WRITE_FAILED" else "authorized_attachment_detached"
        result = supervisor.finalize_once("UNSETTLED", code)
        if result.first:
            self._apply_run_step_outcome(
                run_step_id, owner_epoch, supervisor, "UNSETTLED", code,
            )
        log_event(
            "attachment_transport_settled",
            transaction_id=publication_id, delivery=delivery,
            final_state=result.final_state, first=result.first,
            thread_ident=threading.get_ident(),
        )

    def _peer_closed(self) -> bool:
        """True when the inbound peer has closed this request socket."""
        sock = getattr(self, "connection", None)
        if sock is None:
            return True
        try:
            readable, _, _ = select.select([sock], [], [], 0)
        except (OSError, ValueError):
            return True
        if not readable:
            return False
        try:
            peeked = sock.recv(1, socket.MSG_PEEK)
        except BlockingIOError:
            return False
        except OSError:
            return True
        return peeked == b""

    def _attachment_epoch_cleared(self, run_step_id: str) -> bool:
        try:
            snap = self.state.durable_run_ledger.execution_snapshot(run_step_id)
        except Exception:
            return False
        return int(snap.get("active_attachment_epoch") or 0) == 0

    def _admit_preceding_closed_receipt(
        self,
        request_body: bytes,
        *,
        request_id: str,
        transaction_id: str,
        identity_constraint: Mapping[str, str] | None = None,
    ) -> None:
        """Admit a verified tool group that the current user message has closed.

        The new request's execution id, goal, user anchor, and ACT stay on the
        normal path. Receipt rejection, including unknown or expired history,
        does not fail that request. Progress projection runs outside the
        RunLedger barrier and uses the old AgentRun's existing progress binding.
        """
        plan = self.state.execution_graph.peek_closed_tool_receipt(
            request_body, identity_constraint=identity_constraint,
        )
        if not isinstance(plan, dict) or plan.get("admissible") is not True:
            if isinstance(plan, dict) and plan.get("reason"):
                self.state.metrics.inc("closed_tool_receipt_not_admitted_total")
                log_event(
                    "closed_tool_receipt_not_admitted",
                    request_id=request_id, transaction_id=transaction_id,
                    reason=str(plan.get("reason"))[:128],
                )
            return
        try:
            admitted = self.state.durable_run_ledger.admit_closed_tool_receipt(
                self.state.execution_graph,
                publication_ids=list(plan.get("publication_ids") or []),
                request_body=request_body,
                plan=plan,
                identity_constraint=identity_constraint,
            )
        except (GraphError, EffectEvidenceError) as exc:
            code = str(getattr(exc, "code", "") or "")
            self.state.metrics.inc("closed_tool_receipt_graph_error_total")
            log_event(
                "closed_tool_receipt_graph_error",
                request_id=request_id, transaction_id=transaction_id,
                error_code=code[:128],
            )
            try:
                self.state.progress_ledger.backfill_from_graph(
                    self.state.execution_graph.committed_effect_records()
                )
            except Exception:
                self.state.metrics.inc("closed_tool_receipt_backfill_error_total")
            return
        except OSError:
            self.state.metrics.inc("closed_tool_receipt_prepare_failed_total")
            log_event(
                "closed_tool_receipt_prepare_failed",
                request_id=request_id, transaction_id=transaction_id,
            )
            return
        if not isinstance(admitted, dict) or admitted.get("admitted") is not True:
            self.state.metrics.inc("closed_tool_receipt_not_admitted_total")
            log_event(
                "closed_tool_receipt_not_admitted",
                request_id=request_id, transaction_id=transaction_id,
                reason=str((admitted or {}).get("reason") or "")[:128],
            )
            return
        progress_run_id = self.state.durable_run_ledger.bound_progress_run_id(
            str(admitted.get("agent_run_id") or "")
        ) or "graph-backfill"
        try:
            projected = self.state.progress_ledger.observe_verified_effects(
                branch_key=str(admitted["branch_key"]),
                progress_run_id=progress_run_id,
                evidence_generation=int(admitted.get("evidence_generation") or 0),
                verified_tool_results=[
                    dict(item) for item in admitted.get("verified_tool_results") or [] if isinstance(item, dict)
                ],
            )
        except OSError:
            self.state.metrics.inc("closed_tool_receipt_progress_failed_total")
            log_event(
                "closed_tool_receipt_progress_failed",
                request_id=request_id, transaction_id=transaction_id,
                branch_key=str(admitted.get("branch_key") or "")[:64],
            )
            return
        self.state.metrics.inc("closed_tool_receipt_projected_total")
        log_event(
            "closed_tool_receipt_projected",
            request_id=request_id, transaction_id=transaction_id,
            execution_id=str(admitted.get("execution_id") or "")[:256],
            branch_id=str(admitted.get("branch_id") or "")[:128],
            samples_added=int(projected.get("samples_added") or 0),
            duplicates=int(projected.get("duplicates") or 0),
            unvalidated_debt=int(projected.get("unvalidated_debt") or 0),
            evidence_generation=int(admitted.get("evidence_generation") or 0),
            graph_persisted=bool(admitted.get("graph_persisted")),
        )

    def _chat_strict_gated(self) -> None:
        request_id = request_id_from(self.headers)
        self._stream_handshake_started = False
        self._durable_delivery_context = None
        try:
            raw_client_body = read_request_body(self, self.state.cfg.max_request_bytes)
        except OverflowError:
            self._send_json(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"error": {"code": "request_too_large", "message": "request exceeds configured limit"}}, request_id)
            return
        except ValueError as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": {"code": "invalid_request", "message": str(exc)}}, request_id)
            return
        try:
            bridge_result = self.state.contract_bridge.process(raw_client_body, self.headers)
            formal_body, model_alias = self.state.primary_model_alias.normalize(bridge_result.body)
            if model_alias.get("changed") or model_alias.get("normalized"):
                self.state.metrics.inc("primary_model_alias_rewrite_total")
        except ContractBridgeError as exc:
            self.state.metrics.inc("inbound_contract_rejected_total")
            self._send_json(exc.status, {"error": {"code": exc.code, "message": exc.message, "type": "invalid_request_error"}}, request_id)
            return
        except Exception as exc:
            self.state.metrics.inc("primary_model_alias_error_total")
            self._send_json(HTTPStatus.BAD_GATEWAY, {"error": {"code": "primary_model_resolution_failed", "message": f"active Primary model resolution failed: {type(exc).__name__}"}}, request_id)
            return

        if self.state.cfg.tool_contract_compat_enabled:
            try:
                _plan_body = json.loads(bridge_result.original_body)
                if isinstance(_plan_body, dict) and _plan_body.get("tools") is not None:
                    compile_matching_tool_plan(
                        _plan_body.get("tools"),
                        _plan_body.get("tool_choice"),
                        bridge_result.envelope_metadata.get("tool_plan_binding"),
                        capability=BACKEND_CAPABILITY,
                        template_version=str(self.state.cfg.tool_template_version),
                    )
            except ToolContractError as exc:
                self.state.metrics.inc("tool_plan_binding_rejected_total")
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": exc.public_error()}, request_id)
                return

        try:
            authority_snapshot = CursorAuthoritySnapshot.capture(formal_body)
        except AuthorityProfileError as exc:
            self.state.metrics.inc("p3_authority_profile_rejected_total")
            log_event(
                "p3_authority_profile_rejected", request_id=request_id,
                error_code=exc.code, cursor_task_authority=False,
                tool_execution_authority=False,
            )
            self._send_json(
                HTTPStatus.UNPROCESSABLE_ENTITY,
                {"error": {"code": exc.code, "message": str(exc)}},
                request_id,
            )
            return

        transaction_id = f"tx-{uuid4().hex}"
        transport_trace = bridge_result.envelope_metadata.get("transport_trace")
        edge_transaction_id = (
            transport_trace.get("edge_transaction_id")
            if isinstance(transport_trace, dict) else None
        )
        if not isinstance(edge_transaction_id, str) or not edge_transaction_id:
            self._send_json(
                HTTPStatus.UNPROCESSABLE_ENTITY,
                {"error": {
                    "code": "durable_attachment_identity_missing",
                    "message": "signed Edge attachment identity is required for durable reattach",
                }},
                request_id,
            )
            return

        archive_snapshot("primary_received", raw_client_body,
                         edge_transaction_id=edge_transaction_id, request_id=request_id,
                         transaction_id=transaction_id, content_type="application/json")
        archive_snapshot("primary_request", formal_body,
                         edge_transaction_id=edge_transaction_id, request_id=request_id,
                         transaction_id=transaction_id, content_type="application/json")

        # Authority boundary: raw external Cursor identity headers are never
        # explicit authority at Primary.  Inbound collision-checks/canonicalizes them and
        # binds the normalized identity into the HMAC-signed Context Contract.
        signed_identity = bridge_result.envelope_metadata.get("execution_identity")
        explicit_fields = dict(signed_identity) if isinstance(signed_identity, dict) else {}
        explicit_execution = explicit_fields.get("execution_id")
        explicit_node = explicit_fields.get("node_id")
        explicit_branch = explicit_fields.get("branch_id")
        explicit_parent = explicit_fields.get("parent_node_id")
        # Transport attempts are deliberately random; AgentRun identity is not.
        # For a headerless request, the HMAC-authenticated canonical request hash
        # is the exact-retry idempotency key. A trailing tool result may replace
        # it below with its durable graph-owner identity.
        execution_id = explicit_execution or deterministic_request_execution_id(
            bridge_result.request_hash
        )
        node_id = explicit_node or "root"
        branch_id = explicit_branch or "main"
        parent_node_id = explicit_parent
        identity_authority = "explicit" if explicit_fields else "deterministic-request"
        _control_request_body = bridge_result.original_body
        try:
            _running_bindings = self.state.execution_graph.running_observation_bindings(
                _control_request_body, explicit_fields)
            if _running_bindings:
                _control_obj = json.loads(_control_request_body)
                _restored_obj = _project_running_control_view(_control_obj, _running_bindings)
                if _restored_obj != _control_obj:
                    self.state.metrics.inc("running_observation_tick_total")
                    log_event("running_observation_tick", request_id=request_id,
                        transaction_id=transaction_id, changed_tool_count=len(_running_bindings),
                        raw_request_sha256=hashlib.sha256(_control_request_body).hexdigest(),
                        control_request_sha256=hashlib.sha256(compact_json(_restored_obj)).hexdigest(),
                        new_execution_authority=False)
                _control_request_body = compact_json(_restored_obj)
                formal_body = compact_json(_project_running_control_view(json.loads(formal_body), _running_bindings))
            self._admit_preceding_closed_receipt(
                _control_request_body,
                request_id=request_id,
                transaction_id=transaction_id,
                identity_constraint=explicit_fields,
            )
            # RUNTIME_METADATA: headerless tool continuations normally recover their graph
            # identity from the opaque tool owner. Resolve that identity without
            # consuming the result, then let RunLedger fence an expired AgentRun
            # before Execution Graph can accept/mutate tool authority.
            _preflight_identity = self.state.execution_graph.resolve_tool_result_identity(
                request_body=_control_request_body,
                explicit_identity_fields=explicit_fields,
            )
            if isinstance(_preflight_identity, dict):
                execution_id = str(_preflight_identity["execution_id"])
                node_id = str(_preflight_identity["node_id"])
                branch_id = str(_preflight_identity["branch_id"])
                parent_node_id = _preflight_identity.get("parent_node_id")
            _agent_anchor_preflight = derive_agent_run_anchor(
                _control_request_body,
                execution_id=execution_id,
                node_id=node_id,
                branch_id=branch_id,
                parent_node_id=parent_node_id,
            )
            _agent_anchor_resolution = self.state.durable_run_ledger.resolve_agent_run_anchor(
                str(_agent_anchor_preflight["agent_run_anchor"]),
                permit_successor=True,
            )
            _expired_tool_context_only = False
            _tool_publication_owner = None
            if _agent_anchor_resolution.get("superseded") and isinstance(_preflight_identity, dict):
                _tool_publication_owner = self.state.durable_run_ledger.resolve_authorized_publication_owner(
                    _preflight_identity.get("publication_ids") or []
                )
                if _tool_publication_owner is None:
                    raise GraphError(
                        "execution_graph_tool_publication_provenance_missing",
                        "tool result owner has no durable publication lifecycle binding",
                    )
                _publication_agent_run_id = str(_tool_publication_owner["agent_run_id"])
                _current_agent_run_id = str(_agent_anchor_resolution.get("current_agent_run_id") or "")
                _superseded_agent_run_ids = {
                    str(value) for value in (_agent_anchor_resolution.get("superseded_agent_run_ids") or [])
                }
                if _current_agent_run_id and _publication_agent_run_id == _current_agent_run_id:
                    # The conversation anchor has historical expiry, but this
                    # tool call was authorized by the live successor itself.
                    # Preserve normal evidence authority for its continuation.
                    _expired_tool_context_only = False
                elif _publication_agent_run_id in _superseded_agent_run_ids:
                    _expired_tool_context_only = True
                else:
                    raise GraphError(
                        "execution_graph_tool_publication_lifecycle_conflict",
                        "tool result publication is outside the resolved AgentRun lineage",
                    )
            if _expired_tool_context_only:
                # RunLedger expiry is authoritative. Converge its cross-store
                # intent before accepting the old tool frontier as context-only.
                self.state._reconcile_expired_agent_runs(
                    str(_tool_publication_owner["agent_run_id"])
                )
                graph_request = self.state.execution_graph.observe_expired_tool_context(
                    request_body=_control_request_body,
                    explicit_identity_fields=explicit_fields,
                )
                self.state.metrics.inc("expired_tool_context_successor_total")
            else:
                graph_request = self.state.execution_graph.observe_request(
                    execution_id=execution_id, node_id=node_id, branch_id=branch_id,
                    parent_node_id=parent_node_id, identity_authority=identity_authority,
                    request_body=_control_request_body,
                    explicit_identity_fields=explicit_fields,
                )
            self._lifecycle_fact("ADMISSION_OBSERVED",
                {"edge_transaction_id":edge_transaction_id,"request_id":request_id,"transaction_id":transaction_id},
                {"decision":"allow","rule_version":"execution-graph-existing"})
            self._lifecycle_graph_results(graph_request,
                {"edge_transaction_id":edge_transaction_id,"request_id":request_id,"transaction_id":transaction_id})
            # Reconcile a concurrent first result committed after the read-only preflight.
            _running_bindings = graph_request.get("running_observation_bindings") or {}
            if _running_bindings:
                _control_request_body = compact_json(_project_running_control_view(json.loads(_control_request_body), _running_bindings))
                formal_body = compact_json(_project_running_control_view(json.loads(formal_body), _running_bindings))
            execution_id = str(graph_request["execution_id"])
            node_id = str(graph_request["node_id"])
            branch_id = str(graph_request["branch_id"])
            parent_node_id = graph_request.get("parent_node_id")
            identity_authority = str(graph_request["identity_authority"])
            if graph_request.get("identity_recovered"):
                self.state.metrics.inc("execution_graph_identity_recovered_total")
            progress_turn = self.state.progress_ledger.observe_turn(
                execution_id=execution_id, node_id=node_id, branch_id=branch_id,
                request_body=_control_request_body,
            )
            # Verified tool-result frontier advancement is deterministic evidence
            # progress, but it is not automatically task/material progress. PROGRESS_REVIEW
            # keeps an active ProgressIncident across tool continuations until a
            # bounded semantic validation ACCEPTs material progress, a new user
            # turn supersedes it, or FINALIZE closes it.
            _new_verified_tool_results = int(graph_request.get("new_tool_results") or 0)
            resume_incident = self.state.progress_ledger.active_for_run(progress_turn["progress_run_id"])
            if resume_incident is None:
                # CRITIC_RECOVERY: a CRITIC_VALIDATION_PENDING credit lock is branch-scoped for
                # semantic closure. A new user Continue/new RunStep/tool frontier does
                # not recharge it. Healthy Outbound validation must resolve it first.
                resume_incident = self.state.progress_ledger.active_critic_validation_pending_for_branch(
                    progress_turn["branch_key"]
                )
            _initial_run_mode = RunMode.ACT
            if resume_incident is not None:
                if resume_incident.state == "FINALIZE_ISSUED":
                    _initial_run_mode = RunMode.FINALIZE
                elif resume_incident.state == "REPLAN_ISSUED" and _new_verified_tool_results <= 0:
                    _initial_run_mode = RunMode.REPLAN
            _evidence_gain = self.state.progress_ledger.observe_verified_evidence_gain(
                progress_run_id=progress_turn["progress_run_id"],
                verified_tool_results=[
                    dict(item) for item in graph_request.get("new_verified_tool_results", []) if isinstance(item, dict)
                ],
            )
            if _evidence_gain.get("early_review_due"):
                self.state.metrics.inc("evidence_gain_early_review_due_total")
                log_event(
                    "evidence_gain_early_review_due", request_id=request_id, transaction_id=transaction_id,
                    execution_id=execution_id, node_id=node_id, branch_id=branch_id,
                    low_gain_streak=int(_evidence_gain.get("low_gain_streak") or 0),
                    window_size=int(_evidence_gain.get("window_size") or 0),
                )

            # Every verified result is execution novelty first.
            # It creates durable effect debt but never task-progress authority.
            # Use all verified results in the current request, including an idempotent
            # replay, so a Graph-commit/ProgressLedger-crash window can converge
            # without double-counting the hash-stable sample identity.
            _effect_observation = self.state.progress_ledger.observe_verified_effects(
                branch_key=progress_turn["branch_key"],
                progress_run_id=progress_turn["progress_run_id"],
                evidence_generation=int(graph_request.get("evidence_generation") or 0),
                verified_tool_results=[
                    dict(item) for item in running.driving_results(graph_request.get("verified_tool_results", [])) if isinstance(item, dict)
                ],
            )
            if int(_effect_observation.get("samples_added") or 0) > 0:
                log_event(
                    "verified_effect_samples_observed", request_id=request_id, transaction_id=transaction_id,
                    execution_id=execution_id, node_id=node_id, branch_id=branch_id,
                    samples_added=int(_effect_observation.get("samples_added") or 0),
                    duplicates=int(_effect_observation.get("duplicates") or 0),
                    unvalidated_debt=int(_effect_observation.get("unvalidated_debt") or 0),
                    review_due=bool(_effect_observation.get("review_due")),
                )

            # BUDGET identity/ensure is now authoritative for ACT ownership.
            # The SHADOW in-memory observer remains telemetry-only and can never override
            # the SQLite decision.
            try:
                _identity_formal_obj = json.loads(formal_body)
                if not isinstance(_identity_formal_obj, dict):
                    raise ValueError("formal request must be object for RunStep identity")
                _client_canonical_request = dict(_identity_formal_obj)
                _adapter_build = identity_adapter_build(
                    MODEL_ADAPTER_BUILD_ID,
                    enabled=self.state.cfg.tool_contract_compat_enabled,
                )
                try:
                    _identity_backend_obj = self.state.primary_model_adapter.render_request(_identity_formal_obj)
                except AdapterError as _identity_adapter_exc:
                    if not self.state.cfg.tool_contract_compat_enabled:
                        raise
                    _identity_code = getattr(_identity_adapter_exc, "code", None) or "unsupported_backend_request"
                    _identity_error = {
                        "code": _identity_code,
                        "message": (
                            "declared tool schema cannot be expressed by the configured backend adapter"
                            if _identity_code == "backend_tool_schema_unsupported"
                            else "request cannot be rendered for the configured backend adapter"
                        ),
                    }
                    if getattr(_identity_adapter_exc, "param", None):
                        _identity_error["param"] = _identity_adapter_exc.param
                    if _identity_code == "backend_tool_schema_unsupported":
                        _identity_error["category"] = "backend_capability_unsupported"
                        _identity_error["phase"] = "primary_schema_compile"
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": _identity_error}, request_id)
                    return
                _run_identity = derive_run_step_identity(
                    original_request=_control_request_body,
                    backend_obj=_identity_backend_obj,
                    execution_id=execution_id,
                    node_id=node_id,
                    branch_id=branch_id,
                    parent_node_id=parent_node_id,
                    evidence_generation=int(graph_request.get("evidence_generation") or 0),
                    verified_tool_results=[dict(item) for item in graph_request.get("verified_tool_results", []) if isinstance(item, dict)],
                    canonical_model_sha256=str(model_alias["canonical_model_sha256"]),
                    adapter_id=str(self.state.primary_model_adapter.adapter_id),
                    adapter_build=_adapter_build,
                    agent_run_anchor_override=str(_agent_anchor_resolution["agent_run_anchor"]),
                    historical_tool_frontier_context_only=_expired_tool_context_only,
                )
                try:
                    _shadow_event = self.state.durable_run_shadow.observe(_run_identity)
                    log_event(
                        "durable_run_shadow_identity",
                        request_id=request_id, transaction_id=transaction_id,
                        execution_id=execution_id, node_id=node_id, branch_id=branch_id,
                        **_shadow_event,
                    )
                except Exception as _shadow_exc:
                    self.state.durable_run_shadow.observe_error(type(_shadow_exc).__name__)
                    _shadow_event = {}
                    log_event(
                        "durable_run_shadow_identity_error",
                        request_id=request_id, transaction_id=transaction_id,
                        error=type(_shadow_exc).__name__,
                    )
                if self.state.binding_runtime is not None:
                    _existing_binding_pin = (
                        self.state.durable_run_ledger.peek_existing_binding_pin(_run_identity)
                    )
                    if _existing_binding_pin is None:
                        self.state.binding_runtime.reload_for_new_runstep()
                        _active_binding_generation, _active_binding_sha256 = (
                            self.state.binding_runtime.active_pin()
                        )
                        _require_binding_pin = True
                    elif bool(_existing_binding_pin.get("baseline_unpinned")):
                        _active_binding_generation, _active_binding_sha256 = (None, None)
                        _require_binding_pin = False
                    else:
                        _active_binding_generation = int(
                            _existing_binding_pin["upstream_binding_generation"]
                        )
                        _active_binding_sha256 = str(
                            _existing_binding_pin["upstream_binding_sha256"]
                        )
                        _require_binding_pin = True
                else:
                    _active_binding_generation, _active_binding_sha256 = (None, None)
                    _require_binding_pin = False
                _signed_step_budget_ms = bridge_result.envelope_metadata.get("remaining_budget_ms")
                _signed_step_budget_seconds = (
                    float(_signed_step_budget_ms) / 1000.0
                    if isinstance(_signed_step_budget_ms, int) and _signed_step_budget_ms > 0
                    else self.state.cfg.request_deadline_seconds
                )
                # Cap the durable step at the signed absolute deadline so queueing or
                # persistence cannot extend the lease.
                _signed_deadline_ms = bridge_result.envelope_metadata.get("deadline_ms")
                _deadline_cap_ms = (
                    _signed_deadline_ms
                    if isinstance(_signed_deadline_ms, int) and not isinstance(_signed_deadline_ms, bool) and _signed_deadline_ms > 0
                    else None
                )
                _ledger_result = self.state.durable_run_ledger.ensure(
                    _run_identity,
                    step_budget_seconds=_signed_step_budget_seconds,
                    deadline_cap_ms=_deadline_cap_ms,
                    active_upstream_binding_generation=_active_binding_generation,
                    active_upstream_binding_sha256=_active_binding_sha256,
                    require_upstream_binding_pin=_require_binding_pin,
                    predecessor_agent_run_id=_agent_anchor_resolution.get("predecessor_agent_run_id"),
                )
                _predecessor_agent_run_id = _agent_anchor_resolution.get("predecessor_agent_run_id")
                if _predecessor_agent_run_id:
                    self.state.metrics.inc("agent_run_successor_created_total")
                    log_event(
                        "agent_run_successor_linked",
                        request_id=request_id,
                        transaction_id=transaction_id,
                        predecessor_agent_run_id=str(_predecessor_agent_run_id),
                        successor_agent_run_id=str(_ledger_result["agent_run_id"]),
                    )
                self.state.durable_run_ledger.bind_progress_run(
                    str(_ledger_result["agent_run_id"]),
                    str(progress_turn["progress_run_id"]),
                )
                _ledger_shadow_parity = (
                    self.state.durable_run_ledger.compare_shadow(_shadow_event, _ledger_result)
                    if _shadow_event else True
                )
                log_event(
                    "durable_run_ledger_ensure",
                    request_id=request_id, transaction_id=transaction_id,
                    execution_id=execution_id, node_id=node_id, branch_id=branch_id,
                    shadow_parity=bool(_ledger_shadow_parity),
                    **_ledger_result,
                )
                _pre_attach_control=self.state.durable_run_ledger.control_publication_snapshot(
                    str(_ledger_result["run_step_id"])
                )
                if _pre_attach_control is not None:
                    self.state.metrics.inc("run_step_exact_retry_control_replay_total")
                    self._send_control_replay_without_attachment(_pre_attach_control,request_id)
                    return
                # BUDGET_ADMISSION: before any ACT/REPLAN/Primary FINALIZE owner can start,
                # enforce the remaining-budget boundary against the immutable
                # Step-Creation deadline. Exact retries never extend this deadline.
                _pre_owner_step_id = str(_ledger_result["run_step_id"])
                _pre_owner_deadline_ms = int(_ledger_result.get("compute_deadline_ms") or 0)
                _pre_owner_remaining_ms = _pre_owner_deadline_ms - int(time.time() * 1000)
                _pre_owner_state = str(_ledger_result.get("execution_state") or "")
                if _pre_owner_state in {"FAILED", "REVIEWING", "CONTROL_AVAILABLE"}:
                    _pre_owner_snap = self.state.durable_run_ledger.execution_snapshot(_pre_owner_step_id)
                    _pre_owner_reason = str(_pre_owner_snap.get("terminal_reason") or "")
                    _pre_owner_ctl = self.state.durable_run_ledger.control_publication_snapshot(_pre_owner_step_id) or {}
                    _pre_owner_ctl_code = str(_pre_owner_ctl.get("typed_error_code") or "")
                    _budget_reject_code = (
                        _pre_owner_ctl_code
                        if _pre_owner_ctl_code in {"insufficient_run_step_budget", "insufficient_finalize_budget"}
                        else _pre_owner_reason
                    )
                    if _budget_reject_code in {"insufficient_run_step_budget", "insufficient_finalize_budget"}:
                        if _pre_owner_remaining_ms <= 0:
                            self._send_json(HTTPStatus.GONE, {"error": {"code": "run_step_expired", "message": "RunStep compute deadline expired"}}, request_id)
                        else:
                            self._send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"error": {"code": _budget_reject_code, "message": "RunStep remaining budget is insufficient to start Primary compute"}}, request_id)
                        return
                if _pre_owner_state == "CREATED":
                    _pre_owner_budget_eval = self.state.budget_telemetry.evaluate(self.state.budget_scope())
                    _budget_status, _budget_code = self.state.budget_telemetry.decide_primary_start(
                        mode=_initial_run_mode.value,
                        remaining_ms=_pre_owner_remaining_ms,
                        evaluation=_pre_owner_budget_eval,
                        transport_guard_ms=int(self.state.cfg.transport_guard_seconds * 1000),
                    )
                    if _budget_status != 200:
                        if _budget_status == 503:
                            self.state.durable_run_ledger.publish_unstarted_control(
                                _pre_owner_step_id, typed_error_code=_budget_code,
                                message="RunStep remaining budget is insufficient to start Primary compute; identical input cannot reacquire compute.",
                                resume_phase="BUDGET_ADMISSION",
                            )
                            self.state.metrics.inc(f"budget_admission_{_budget_code}_total")
                            _budget_control=self.state.durable_run_ledger.control_publication_snapshot(_pre_owner_step_id)
                            if _budget_control is not None:
                                self._send_control_replay_without_attachment(_budget_control,request_id)
                            else:
                                self._send_json(HTTPStatus.CONFLICT, {"error": {"code": _budget_code, "message": "RunStep remaining budget is insufficient to start Primary compute"}}, request_id)
                        else:
                            self._send_json(HTTPStatus.GONE, {"error": {"code": "run_step_expired", "message": "RunStep compute deadline expired"}}, request_id)
                        return
            except BindingRuntimeReloadRejected as _reload_exc:
                self.state.metrics.inc("binding_authority_binding_reload_rejected_total")
                log_event(
                    "binding_authority_binding_reload_rejected",
                    request_id=request_id,
                    transaction_id=transaction_id,
                    error=type(_reload_exc).__name__,
                )
                self._send_json(
                    HTTPStatus.SERVICE_UNAVAILABLE,
                    {"error":{
                        "code":_reload_exc.code,
                        "message":"New RunStep cannot be pinned because binding registry reload was rejected",
                    }},
                    request_id,
                )
                return
            except AgentRunContinuationExpired:
                try:
                    self.state.durable_run_ledger.observe_error("AgentRunContinuationExpired")
                except Exception:
                    pass
                self._send_json(HTTPStatus.GONE, {"error": {"code": "agent_run_continuation_expired", "message": "AgentRun semantic continuation idle lease expired"}}, request_id)
                return
            except RunIdentityConflict as _identity_exc:
                self.state.durable_run_ledger.observe_error(type(_identity_exc).__name__)
                self.state.metrics.inc("run_identity_conflict_total")
                self._send_json(
                    HTTPStatus.CONFLICT,
                    {"error": {"code": "run_identity_conflict", "message": "Durable Run identity conflict"}},
                    request_id,
                )
                return
            except Exception as _ledger_exc:
                self.state.durable_run_ledger.observe_error(type(_ledger_exc).__name__)
                self.state.metrics.inc("run_ledger_unavailable_total")
                log_event(
                    "durable_run_ledger_ensure_error",
                    request_id=request_id, transaction_id=transaction_id,
                    error=type(_ledger_exc).__name__,
                )
                self._send_json(
                    HTTPStatus.SERVICE_UNAVAILABLE,
                    {"error": {"code": "run_ledger_unavailable", "message": "Durable Run identity could not be established"}},
                    request_id,
                )
                return
        except AgentRunContinuationExpired:
            try:
                self.state.durable_run_ledger.observe_error("AgentRunContinuationExpiredPreflight")
            except Exception:
                pass
            self._send_json(
                HTTPStatus.GONE,
                {"error": {
                    "code": "agent_run_continuation_expired",
                    "message": "AgentRun semantic continuation idle lease expired",
                }},
                request_id,
            )
            return
        except GraphError as exc:
            self.state.metrics.inc("execution_graph_request_rejected_total")
            # Admission-point rejections are forensically logged with
            # hash-only detail (authorized vs transcript fingerprint) so a future
            # fidelity incident localizes the rewrite window without an offline
            # decrypt pass. GraphError.details never carries plaintext.
            _graph_details = {
                str(k): v for k, v in (getattr(exc, "details", {}) or {}).items()
                if isinstance(v, (str, int, float, bool)) or v is None
            }
            log_event(
                "execution_graph_request_rejected",
                request_id=request_id, transaction_id=transaction_id,
                error_code=str(exc.code)[:128],
                **_graph_details,
            )
            self._lifecycle_fact("ADMISSION_OBSERVED",
                {"edge_transaction_id":edge_transaction_id,"request_id":request_id,"transaction_id":transaction_id},
                {"decision":"reject","reason_code":str(exc.code)[:128],
                 **{k:v for k,v in _graph_details.items() if k in ("authorized_fingerprint_sha256","transcript_fingerprint_sha256")}})
            _graph_status = HTTPStatus.SERVICE_UNAVAILABLE if exc.code in {
                "execution_graph_commit_uncertain",
                "execution_graph_persistence_failed",
            } or str(exc.code).startswith("effect_evidence_") else HTTPStatus.CONFLICT
            self._send_json(_graph_status, {"error": {"code": exc.code, "message": exc.message}}, request_id)
            return
        try:
            _step_for_attachment = str(_ledger_result["run_step_id"])
            with self.state.durable_run_runtime.delivery_guard(_step_for_attachment):
                _attachment = self.state.durable_run_ledger.attach(
                    _step_for_attachment,
                    edge_transaction_id=edge_transaction_id,
                    expected_run_step_key=str(_ledger_result["run_step_key"]),
                )
                _pending_detach_reason = self.state.durable_run_runtime.consume_prebind_detach(edge_transaction_id)
                if _pending_detach_reason:
                    self.state.durable_run_ledger.detach(
                        _step_for_attachment,
                        attachment_id=str(_attachment["attachment_id"]),
                        attachment_epoch=int(_attachment["attachment_epoch"]),
                        reason=_pending_detach_reason,
                        expected_agent_run_id=str(_ledger_result["agent_run_id"]),
                        expected_edge_transaction_id=edge_transaction_id,
                    )
            log_event("durable_run_attachment", request_id=request_id, transaction_id=transaction_id,
                      run_step_id=str(_ledger_result["run_step_id"]), edge_transaction_id=edge_transaction_id,
                      attachment_id=str(_attachment["attachment_id"]), attachment_epoch=int(_attachment["attachment_epoch"]),
                      reattached=bool(_attachment.get("reattached")), execution_state=str(_attachment.get("execution_state")))
            self._durable_delivery_context={
                "run_step_id":str(_ledger_result["run_step_id"]),
                "agent_run_id":str(_ledger_result["agent_run_id"]),
                "attachment_id":str(_attachment["attachment_id"]),
                "attachment_epoch":int(_attachment["attachment_epoch"]),
                "edge_transaction_id":edge_transaction_id,
            }
        except RunAttachmentConflict as exc:
            if exc.code == "run_step_delivery_confirmed":
                if serve_confirmed_response(self, request_id=request_id,
                    ledger_result=_ledger_result, bridge_result=bridge_result,
                    write_chunk=write_chunk, log_event=log_event,
                    client_requested_stream=bool(json.loads(formal_body).get("stream"))):
                    return
            log_event("durable_run_attachment_rejected", request_id=request_id,
                transaction_id=transaction_id, run_step_id=str(_ledger_result["run_step_id"]),
                error_code=exc.code)
            if exc.code == "run_step_control_available":
                _race_control=self.state.durable_run_ledger.control_publication_snapshot(
                    str(_ledger_result["run_step_id"])
                )
                if _race_control is not None:
                    self.state.metrics.inc("run_step_control_attach_race_replay_total")
                    self._send_control_replay_without_attachment(_race_control,request_id)
                    return
            status = HTTPStatus.GONE if exc.code == "run_step_expired" else HTTPStatus.CONFLICT
            self._send_json(status, {"error":{"code":exc.code,"message":exc.message}}, request_id)
            return
        except Exception as exc:
            self.state.metrics.inc("run_attachment_error_total")
            self._send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"error":{"code":"run_attachment_unavailable","message":type(exc).__name__}}, request_id)
            return

        try:
            _owner = self.state.durable_run_ledger.acquire_execution_owner(str(_ledger_result["run_step_id"]))
            log_event("durable_run_execution_owner", request_id=request_id, transaction_id=transaction_id,
                      execution_id=execution_id, node_id=node_id, branch_id=branch_id, **_owner)
        except RunStepExpired:
            try:
                self.state.durable_run_ledger.observe_owner_error("RunStepExpired")
            except Exception:
                pass
            self._send_json(HTTPStatus.GONE, {"error": {"code": "run_step_expired", "message": "RunStep compute deadline expired"}}, request_id)
            return
        except Exception as _owner_exc:
            self.state.durable_run_ledger.observe_owner_error(type(_owner_exc).__name__)
            self.state.metrics.inc("run_step_owner_acquire_error_total")
            self._send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"error":{"code":"run_step_owner_unavailable","message":"RunStep execution owner could not be established"}}, request_id)
            return

        try:
            _formal_for_stream = json.loads(formal_body)
            _client_requested_stream = bool(_formal_for_stream.get("stream")) if isinstance(_formal_for_stream, dict) else False
        except Exception:
            _formal_for_stream = {}
            _client_requested_stream = False

        if not bool(_owner.get("acquired")):
            if str(_owner.get("duplicate_class")) == "CONTROL_REPLAY":
                _control=self.state.durable_run_ledger.control_publication_snapshot(
                    str(_ledger_result["run_step_id"])
                )
                if _control is None:
                    self._send_json(HTTPStatus.CONFLICT,{"error":{"code":"run_step_control_missing","message":"RunStep control publication was not available for replay"}},request_id)
                else:
                    self._deliver_control_publication(
                        _control,request_id,_ledger_result,_attachment,
                        stream_handshake_started=False,
                    )
                return
            if str(_owner.get("duplicate_class")) == "REATTACHABLE":
                self.state.metrics.inc("run_step_exact_retry_reattach_total")
                try:
                    self._serve_reattach(
                        request_id=request_id,
                        bridge_result=bridge_result,
                        ledger_result=_ledger_result,
                        attachment=_attachment,
                        client_requested_stream=_client_requested_stream,
                    )
                except AuthorizedSpoolError as _spool_exc:
                    # Durable payload corruption is an integrity failure, never
                    # permission to regenerate and never permission to reset the
                    # socket without a typed response.
                    self.state.metrics.inc("authorized_spool_replay_integrity_error_total")
                    log_event(
                        "authorized_spool_replay_integrity_error",
                        request_id=request_id,
                        run_step_id=str(_ledger_result["run_step_id"]),
                        error=type(_spool_exc).__name__,
                    )
                    _payload = {
                        "error": {
                            "code": "authorized_spool_integrity_failed",
                            "type": "authorized_spool_integrity_failed",
                            "message": "Durable authorized payload failed integrity validation.",
                            "param": None,
                        }
                    }
                    if self._stream_handshake_started:
                        try:
                            write_chunk(self, b"data: " + compact_json(_payload) + b"\n\n")
                            write_chunk(self, b"data: [DONE]\n\n")
                            self.wfile.write(b"0\r\n\r\n")
                            self.wfile.flush()
                            self.close_connection = True
                        except (BrokenPipeError, ConnectionResetError, TimeoutError, OSError):
                            pass
                    else:
                        self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, _payload, request_id)
                    self._stream_handshake_started = False
                return
            duplicate_state = str(_owner.get("execution_state") or "UNKNOWN")
            _terminal_snapshot = self.state.durable_run_ledger.execution_snapshot(
                str(_ledger_result["run_step_id"])
            )
            _terminal_reason = str(_terminal_snapshot.get("terminal_reason") or "")
            if _terminal_reason == "formal_upstream_dispatch_unknown":
                code = "run_step_unknown_dispatch"
                message = "RunStep dispatch outcome is unknown; transparent retry is denied"
                self.state.metrics.inc("unknown_dispatch_transparent_retry_denied_total")
            elif _terminal_reason == "formal_upstream_response_incomplete":
                code = "run_step_incomplete_upstream_response"
                message = "RunStep received an incomplete upstream response; transparent retry is denied"
                self.state.metrics.inc("incomplete_response_transparent_retry_denied_total")
            elif duplicate_state == "INTERRUPTED_OWNER_LOST":
                code = "run_step_interrupted_owner_lost"
                message = "RUNSTEP terminal RunStep has no replayable authorized spool"
            else:
                code = "run_step_terminal_no_replay_runstep"
                message = "RUNSTEP terminal RunStep has no replayable authorized spool"
            self._send_json(HTTPStatus.CONFLICT, {"error":{"code":code,"message":message,"execution_state":duplicate_state}}, request_id)
            return

        _run_step_id = str(_owner["run_step_id"])
        _execution_owner_epoch = int(_owner["execution_owner_epoch"])

        def _publish_and_deliver_attachment_control(
            code: str, message: str, *, resume_phase: str,
        ) -> str:
            control=self.state.durable_run_ledger.publish_attachment_control(
                _run_step_id,_execution_owner_epoch,
                typed_error_code=code,message=message,resume_phase=resume_phase,
            )
            return self._deliver_control_publication(
                control,request_id,_ledger_result,_attachment,
                stream_handshake_started=bool(self._stream_handshake_started),
            )

        if (
            self.state.binding_runtime is not None
            and not bool(_ledger_result.get("baseline_unpinned"))
        ):
            try:
                _run_routing = self.state.binding_runtime.resolve_runstep(
                    int(_ledger_result["upstream_binding_generation"]),
                    str(_ledger_result["upstream_binding_sha256"]),
                )
            except UpstreamGenerationDecommissioned as _binding_exc:
                self.state.durable_run_ledger.finalize_execution(
                    _run_step_id,
                    _execution_owner_epoch,
                    final_state="FAILED",
                    terminal_reason=_binding_exc.code,
                    permanent_execution_proof="upstream_generation_decommissioned",
                )
                self._send_json(
                    HTTPStatus.GONE,
                    {"error":{
                        "code":_binding_exc.code,
                        "message":"Pinned upstream generation has been permanently decommissioned",
                        "task_terminal":False,
                    }},
                    request_id,
                )
                return
            except BindingGenerationError as _binding_exc:
                self.state.metrics.inc("binding_authority_binding_resolution_error_total")
                _binding_code = getattr(
                    _binding_exc,
                    "code",
                    "UPSTREAM_BINDING_GENERATION_ERROR",
                )
                _publish_and_deliver_attachment_control(
                    _binding_code,"Pinned upstream generation could not be resolved",
                    resume_phase="BINDING_RESOLUTION",
                )
                return
            _run_primary_endpoint = _run_routing.primary_endpoint
            _run_critic_endpoint = _run_routing.critic_endpoint
            log_event(
                "runstep_pinned_upstream_binding",
                request_id=request_id,
                transaction_id=transaction_id,
                run_step_id=_run_step_id,
                **_run_routing.safe_status(),
            )
        else:
            _run_primary_endpoint = self.state.logical_egress.target(
                PRIMARY_GENERATION_ROLE
            ).endpoint
            _run_critic_endpoint = self.state.logical_egress.target(
                SEMANTIC_CRITIC_ROLE
            ).endpoint

        # MATERIALIZATION: materialize bounded authoritative FINALIZE state once at RunStep
        # setup. No FINALIZE transition reparses or copies the raw transcript.
        _projection_started = time.perf_counter()
        try:
            if not isinstance(_formal_for_stream, dict):
                raise ValueError("formal request must be object")
            _finalize_goal = project_goal(_formal_for_stream, max_chars=CRITIC_GOAL_MAX_CHARS * 2)
            _finalize_projection = build_finalize_projection(
                _formal_for_stream,
                verified_tool_results=[
                    dict(item) for item in running.driving_results(graph_request.get("verified_tool_results", []))
                    if isinstance(item, dict)
                ][:24],
                goal_text=str(_finalize_goal["review_serialized"]),
            )
            _finalize_request_template = build_finalize_request_template(_formal_for_stream)
            _projection_ms = int((time.perf_counter() - _projection_started) * 1000)
            self.state.metrics.inc("finalize_projection_constructed_total")
            log_event(
                "finalize_projection_constructed", request_id=request_id, transaction_id=transaction_id,
                construction_ms=_projection_ms,
                estimated_tokens=estimate_finalize_projection_tokens(_finalize_projection.public_view()),
                raw_history_included=False,
            )
        except ProjectionTooLarge:
            self.state.metrics.inc("finalize_projection_bound_exceeded_total")
            _publish_and_deliver_attachment_control(
                "finalize_projection_bound_exceeded",
                "bounded FINALIZE projection exceeds the hard limit",
                resume_phase="FINALIZE_PROJECTION",
            )
            return
        except Exception as _projection_exc:
            self.state.metrics.inc("finalize_projection_build_error_total")
            _publish_and_deliver_attachment_control(
                "finalize_projection_build_failed",type(_projection_exc).__name__,
                resume_phase="FINALIZE_PROJECTION",
            )
            return

        self.state.durable_run_runtime.register_owner(_run_step_id, _execution_owner_epoch, transaction_id)

        try:
            self.state.core.open_transaction(
                transaction_id=transaction_id, execution_id=execution_id, node_id=node_id,
                branch_id=branch_id, raw_in=bridge_result.original_body,
                publication_mode=PublicationMode.STRICT_GATED,
            )
            self.state.core.inbound_ready(transaction_id)
        except Exception as exc:
            self.state.metrics.inc("transaction_open_error_total")
            self.state.durable_run_runtime.mark_owner_failed(_run_step_id, _execution_owner_epoch, type(exc).__name__)
            _publish_and_deliver_attachment_control(
                "gateway_transaction_unavailable",
                f"transaction core unavailable: {type(exc).__name__}",
                resume_phase="TRANSACTION_CORE_OPEN",
            )
            return

        signed_budget_seconds = _signed_step_budget_seconds
        _step_compute_deadline_ms = int(_ledger_result.get("compute_deadline_ms") or 0)
        _step_remaining_seconds = max(0.0, (_step_compute_deadline_ms - int(time.time() * 1000)) / 1000.0)
        if _step_compute_deadline_ms <= 0 or _step_remaining_seconds <= 0.0:
            self._send_json(HTTPStatus.GONE, {"error": {"code": "run_step_expired", "message": "RunStep compute deadline expired"}}, request_id)
            return
        _nonstep_deadline_seconds = min(self.state.cfg.request_deadline_seconds, signed_budget_seconds)
        _run_step_deadline_is_binding = _step_remaining_seconds <= _nonstep_deadline_seconds
        deadline_seconds = min(_nonstep_deadline_seconds, _step_remaining_seconds)
        _observed_state = self.state
        _observed_step = _run_step_id

        def _transport_obs(_final_state: str, _error_code: str | None,
                           _state: State = _observed_state, _step: str = _observed_step) -> None:
            _state.metrics.inc("request_supervisor_transport_observed_total")
            log_event(
                "request_supervisor_transport_observed",
                run_step_id=_step,
                request_final_state=_final_state,
                error_code=_error_code,
                runstep_mutation=False,
            )

        supervisor = RequestSupervisor(
            transaction_id=transaction_id,
            deadline_seconds=deadline_seconds,
            core=self.state.core,
            execution_graph=self.state.execution_graph,
            metric_inc=self.state.metrics.inc,
            unregister=self.state.supervisors.unregister,
            edge_transaction_id=edge_transaction_id if isinstance(edge_transaction_id, str) else None,
            request_hash=bridge_result.request_hash,
            cleanup_grace_seconds=self.state.cfg.request_cleanup_grace_seconds,
            terminal_callback=_transport_obs,
        )
        self.state.supervisors.register(supervisor)
        self.state.durable_run_runtime.bind_supervisor(_run_step_id, _execution_owner_epoch, supervisor)
        supervisor.start()

        sink = DeliverySink()
        host = ExecutionHost(state=self.state, path=self.path, headers=self.headers, sink=sink)
        host._commit_authorized_publication = Handler._commit_authorized_publication.__get__(host, Handler)
        host._apply_run_step_outcome = Handler._apply_run_step_outcome.__get__(host, Handler)
        host._lifecycle_fact = Handler._lifecycle_fact.__get__(host, Handler)
        _bind_names = ('_attachment', '_budget_code', '_budget_status', '_client_canonical_request', '_client_requested_stream', '_effect_observation', '_evidence_gain', '_execution_owner_epoch', '_finalize_projection', '_finalize_request_template', '_initial_run_mode', '_ledger_result', '_new_verified_tool_results', '_run_critic_endpoint', '_run_primary_endpoint', '_run_step_deadline_is_binding', '_run_step_id', '_step_compute_deadline_ms', 'authority_snapshot', 'branch_id', 'bridge_result', 'edge_transaction_id', 'execution_id', 'formal_body', 'graph_request', 'identity_authority', 'item', 'k', 'model_alias', 'node_id', 'parent_node_id', 'progress_turn', 'request_id', 'resume_incident', 'supervisor', 'transaction_id', 'v',)
        host.bind = {name: locals()[name] for name in _bind_names if name in locals()}

        def _apply_cmd(cmd, _host=host, _request_id=request_id, _bridge=bridge_result,
                       _ledger=_ledger_result, _attachment=_attachment, _txn=transaction_id):
            if cmd.kind == "json":
                self._send_json(int(cmd.status), cmd.body, cmd.request_id or _request_id)
                return
            if cmd.kind == "stream_handshake":
                self._start_stream_handshake(
                    _request_id, _bridge, _txn,
                    run_headers=self._durable_run_headers(_ledger, _attachment),
                )
                _host._stream_handshake_started = True
                _host.sink.stream_handshake_started = True
                return
            if cmd.kind == "authorized":
                _delivery_result = self._deliver_authorized_publication(
                    cmd.publication, _request_id, _bridge, _ledger, _attachment,
                    stream_handshake_started=bool(_host._stream_handshake_started),
                )
                self._settle_attachment_transport(
                    supervisor, cmd.publication, _delivery_result,
                    str(_ledger["run_step_id"]), int(_ledger.get("execution_owner_epoch") or _execution_owner_epoch),
                )
                return
            if cmd.kind == "control":
                meta = cmd.body if isinstance(cmd.body, dict) else {}
                self._deliver_control_publication(
                    cmd.control, cmd.request_id or _request_id,
                    meta.get("ledger_result") or _ledger,
                    meta.get("attachment") or _attachment,
                    stream_handshake_started=bool(meta.get("stream_handshake_started")),
                )

        def _execute(session, _host=host, _handler_ident=threading.get_ident()):
            _host.session = session
            session.handler_attached = True
            session.handler_thread_ident = _handler_ident
            session.phase = _host.phase
            return run_execution(_host)


        _prior_terminal = supervisor.terminal_callback
        _drop_registry = self.state.execution_sessions
        _drop_metric = self.state.metrics.inc
        _drop_step = _run_step_id
        _drop_epoch = _execution_owner_epoch
        def _drop_finished_session(_final_state: str, _error_code: str | None,
                                   _prior=_prior_terminal, _registry=_drop_registry,
                                   _step=_drop_step, _epoch=_drop_epoch, _metric=_drop_metric) -> None:
            drop_finished_execution_session(
                _final_state, _error_code,
                prior=_prior, registry=_registry, step=_step, epoch=_epoch,
                scope="full-loop", metric_inc=_metric,
            )
        supervisor.terminal_callback = _drop_finished_session
        try:
            session, _created = self.state.execution_sessions.get_or_create(
                run_step_id=_run_step_id,
                owner_epoch=_execution_owner_epoch,
                transaction_id=transaction_id,
                supervisor=supervisor,
                execute=_execute,
                scope="full-loop",
            )
        except ExecutionAlreadyFinished:
            self._send_json(HTTPStatus.CONFLICT, {"error": {
                "code": "execution_session_already_finished",
                "message": "this Step and Owner already finished; a second flight was not started",
            }}, request_id)
            return
        try:
            while True:
                for _cmd in list(sink.drain()):
                    _apply_cmd(_cmd)
                if session._done.is_set() and sink.empty:
                    break
                if self._peer_closed() or self._attachment_epoch_cleared(_run_step_id):
                    break
                session._done.wait(0.05)
        finally:
            session.handler_attached = False
            host.handler_attached = False
        if session._exc is not None and sink.empty:
            log_event(
                "execution_loop_failed", request_id=request_id,
                error=type(session._exc).__name__, message=str(session._exc)[:200],
            )
            self._send_json(
                HTTPStatus.INTERNAL_SERVER_ERROR,
                {"error": {"code": "execution_loop_failed", "message": type(session._exc).__name__}},
                request_id,
            )
            return
        if not supervisor.finalized:
            _left = supervisor.note_attachment_left()
            if _left == "settle_unsettled":
                _left_result = supervisor.finalize_once("UNSETTLED", "attachment_left_before_settlement")
                if _left_result.first:
                    self._apply_run_step_outcome(
                        _run_step_id, _execution_owner_epoch, supervisor,
                        "UNSETTLED", "attachment_left_before_settlement",
                    )




def restore_catalog_for_request(
    formal_body: Mapping[str, Any],
    row: Mapping[str, Any] | None,
    *,
    branch_key: str,
    run_step_id: str,
    evidence_generation: int,
    owner_epoch: int,
    review_identity: str,
    cancelled: bool,
    candidate_hash: str | None,
    owner_loss: Mapping[str, Any] | None,
) -> dict[str, Any] | None:
    """Restore a catalog record only when it names the current goal snapshot."""
    snapshot = project_goal(formal_body, max_chars=CRITIC_GOAL_MAX_CHARS * 2)
    return restore_task_terminal(
        row,
        goal_revision=goal_revision_of(list(snapshot["review_texts"])),
        branch_key=branch_key,
        run_step_id=run_step_id,
        evidence_generation=evidence_generation,
        owner_epoch=owner_epoch,
        review_identity=review_identity,
        cancelled=cancelled,
        candidate_hash=candidate_hash,
        owner_loss=owner_loss,
        goal_snapshot_id=str(snapshot["snapshot_id"]),
        goal_integrity=str(snapshot["integrity"]),
    )


def run_execution(host):
    b = host.bind
    sink = host.sink
    _budget_code = b.get('_budget_code')
    _budget_status = b.get('_budget_status')
    item = b.get('item')
    k = b.get('k')
    resume_incident = b.get('resume_incident')
    v = b.get('v')
    _attachment = b.get('_attachment')
    _client_canonical_request = b.get('_client_canonical_request')
    _client_requested_stream = b.get('_client_requested_stream')
    _effect_observation = b.get('_effect_observation')
    _evidence_gain = b.get('_evidence_gain')
    _execution_owner_epoch = b.get('_execution_owner_epoch')
    _finalize_projection = b.get('_finalize_projection')
    _finalize_request_template = b.get('_finalize_request_template')
    _initial_run_mode = b.get('_initial_run_mode')
    _ledger_result = b.get('_ledger_result')
    _new_verified_tool_results = b.get('_new_verified_tool_results')
    _run_critic_endpoint = b.get('_run_critic_endpoint')
    _run_primary_endpoint = b.get('_run_primary_endpoint')
    _run_step_deadline_is_binding = b.get('_run_step_deadline_is_binding')
    _run_step_id = b.get('_run_step_id')
    _step_compute_deadline_ms = b.get('_step_compute_deadline_ms')
    authority_snapshot = b.get('authority_snapshot')
    branch_id = b.get('branch_id')
    bridge_result = b.get('bridge_result')
    edge_transaction_id = b.get('edge_transaction_id')
    execution_id = b.get('execution_id')
    formal_body = b.get('formal_body')
    graph_request = b.get('graph_request')
    identity_authority = b.get('identity_authority')
    model_alias = b.get('model_alias')
    node_id = b.get('node_id')
    parent_node_id = b.get('parent_node_id')
    progress_turn = b.get('progress_turn')
    request_id = b.get('request_id')
    supervisor = b.get('supervisor')
    transaction_id = b.get('transaction_id')
    def _audit_effect_progress_cancel(stage: str, transport_audit=None) -> None:
        # transport_audit is this call's snapshot. Never the gate's latest overview.
        if not isinstance(transport_audit, dict):
            log_event(
                "effect_progress_transport_cancelled",
                request_id=request_id,
                transaction_id=transaction_id,
                stage=stage,
                audit_status="unavailable",
            )
            return
        dispositions = transport_audit.get("dispositions")
        if not isinstance(dispositions, list):
            dispositions = []
        log_event(
            "effect_progress_transport_cancelled",
            request_id=request_id,
            transaction_id=transaction_id,
            stage=stage,
            audit_status="recorded",
            logical_attempts=int(transport_audit.get("logical_attempts") or 0),
            admissions=int(transport_audit.get("admissions") or 0),
            http_send_attempts=int(transport_audit.get("http_send_attempts") or 0),
            dispositions=[str(item)[:64] for item in dispositions[:4]],
        )

    def _finalize_request(final_state: str, error_code: str | None = None):
        """Finalize Transport, then explicitly apply the Kernel RunStep outcome."""
        effective_error = (
            "run_step_compute_deadline_expired"
            if error_code == "request_deadline_exceeded" and _run_step_deadline_is_binding
            else error_code
        )
        result = supervisor.finalize_once(final_state, error_code)
        if result.first:
            host._apply_run_step_outcome(
                _run_step_id, _execution_owner_epoch, supervisor,
                result.final_state, effective_error,
            )
        return result

    def _refuse_current_request(stage: str, remaining_ms: int) -> None:
        """Close this request without recording a Step-deadline expiry.

        decide_primary_start maps a zero duration to run_step_expired. A
        live Step must not receive that code when the current request is
        the clock that ran out. The existing ABORTED attachment control
        keeps terminal_reason empty and does not delete a committed catalog,
        MATCH, or delivery row.
        """
        if remaining_ms <= 0:
            code = "gateway_deadline_exceeded"
            status = HTTPStatus.GATEWAY_TIMEOUT
            message = "current request deadline expired"
            stored = "request_deadline_exceeded"
        else:
            code = "insufficient_request_budget"
            status = HTTPStatus.SERVICE_UNAVAILABLE
            message = "current request budget cannot start this phase"
            stored = "insufficient_request_budget"
        step_remaining_ms = int(_step_compute_deadline_ms) - int(time.time() * 1000)
        log_event(
            "request_budget_phase_limited",
            request_id=request_id, transaction_id=transaction_id,
            run_step_id=_run_step_id, stage=stage, limiter="request",
            request_remaining_ms=int(remaining_ms), step_remaining_ms=step_remaining_ms,
            error_code=code,
        )
        _finalize_request("ABORTED", stored)
        sink.post_json(
            status=status,
            body={"error": {"code": code, "message": message, "limiter": "request"}},
            request_id=request_id,
        )

    def _close_execution_without_task_terminal(
        code: str, message: str, *, metric: str,
        terminal_reason: str | None = None,
        http_status: int = HTTPStatus.CONFLICT,
        sink=None,
    ) -> None:
        """Publish a bounded request result without claiming task terminality."""
        host.state.metrics.inc(metric)
        host.state.metrics.inc("task_terminal_without_verified_predicate_total", 0)
        reason = str(terminal_reason or code)[:256]
        try:
            control=host.state.durable_run_ledger.publish_attachment_control(
                _run_step_id,_execution_owner_epoch,
                typed_error_code=code,message=message,
                resume_phase="BOUNDED_NONTERMINAL_CONTROL",
            )
        except Exception as close_exc:
            host.state.metrics.inc("bounded_nonterminal_closure_error_total")
            log_event(
                "bounded_nonterminal_closure_error",
                run_step_id=_run_step_id, error=type(close_exc).__name__, code=code,
            )
            _finalize_request("ABORTED", f"bounded_nonterminal_closure_failed_{type(close_exc).__name__}")
            if sink is not None:
                sink.post_json(status=HTTPStatus.INTERNAL_SERVER_ERROR, body={"error": {"code": "bounded_nonterminal_closure_failed", "message": "RunStep could not be closed safely"}}, request_id=request_id)
            else:
                host._send_json(
                    HTTPStatus.INTERNAL_SERVER_ERROR,
                    {"error": {"code": "bounded_nonterminal_closure_failed", "message": "RunStep could not be closed safely"}},
                    request_id,
                )
            return
        host.state.metrics.inc("bounded_nonterminal_runstep_control_total")
        log_event(
            "bounded_nonterminal_control_published",
            run_step_id=_run_step_id, code=code, terminal_reason=reason,
            task_terminal_predicate=NOT_TERMINAL,
        )
        _finalize_request("ABORTED", code)
        if sink is not None:
            sink.post_control_publication(control=control, request_id=request_id,
                ledger_result=_ledger_result, attachment=_attachment,
                stream_handshake_started=bool(sink.stream_handshake_started))
        else:
            host._deliver_control_publication(
                control,request_id,_ledger_result,_attachment,
                stream_handshake_started=bool(host._stream_handshake_started),
            )

    current_body = formal_body
    run_mode = _initial_run_mode
    active_incident_id: str | None = None
    last_graph_signals: dict[str, Any] = {}
    terminal_report_meta: dict[str, Any] | None = None
    last_repair_signature: str | None = None
    secondary_semantic_repair_used = False
    p2_canary_repair_used = False
    p3_production_repair_used = False
    _next_additional_call_is_secondary = False
    # Set only after a first ACT was aborted for PRIVATE_REASONING_ONLY.
    # The next thinking-disabled action recovery may use the remaining hard
    # request horizon instead of preserving a second FINALIZE reserve.
    _generation_stall_action_recovery_pending = False
    _repair_handoff_snapshot: dict[str, Any] = {"value": None}
    critic_prepare_handle = None  # PROGRESS_GATE: AOT PREPARE remains disabled.
    progress_incident_validation_required = False
    _critic_degraded_credit_reserved = False
    client_requested_stream = bool(_client_requested_stream)

    def _grounded_repair_or_none(
        *, candidate: Candidate, evaluation: Any, defect_codes: list[str], graph_signals: dict[str, Any],
    ) -> dict[str, Any] | None:
        if not getattr(evaluation, "semantic_candidate_evidence_ranges", ()) and not getattr(evaluation, "semantic_verified_evidence_refs", ()):
            return None
        try:
            projection = build_grounded_repair_projection(
                original_request_body=formal_body,
                candidate=candidate,
                evaluation=evaluation,
                defect_codes=defect_codes,
                graph_signals=graph_signals,
            )
        except Exception as exc:
            host.state.metrics.inc("repair_projection_grounding_mismatch_total")
            _grounding_code = str(getattr(exc, "code", type(exc).__name__) or type(exc).__name__)[:128]
            host.state.metrics.inc(f"repair_projection_grounding_mismatch_{_grounding_code.lower()}_total")
            log_event(
                "repair_projection_grounding_mismatch", request_id=request_id, transaction_id=transaction_id,
                error=type(exc).__name__, mismatch_code=_grounding_code,
                candidate_range_count=len(getattr(evaluation, "semantic_candidate_evidence_ranges", ()) or ()),
                verified_ref_count=len(getattr(evaluation, "semantic_verified_evidence_refs", ()) or ()),
                catalog_snapshot_count=len(getattr(evaluation, "kernel_verified_evidence_catalog", ()) or ()),
            )
            raise
        host.state.metrics.inc("repair_projection_candidate_excerpt_total", len(projection.get("candidate_excerpts", [])))
        host.state.metrics.inc("repair_projection_verified_excerpt_total", len(projection.get("verified_excerpts", [])))
        return projection

    def _sealed_execution_obligation():
        if bridge_result is None:
            return None
        meta = getattr(bridge_result, "envelope_metadata", None)
        if not isinstance(meta, dict):
            return None
        sealed = meta.get("execution_obligation")
        return sealed if isinstance(sealed, dict) else None

    def _terminal_eligibility(reason_codes: list[str], *, requires_user_input: bool = False):
        decision = evaluate_terminal_eligibility(
            _finalize_projection,
            reason_codes=reason_codes,
            requires_user_input=requires_user_input,
        )
        log_event(
            "task_terminal_eligibility", request_id=request_id, transaction_id=transaction_id,
            predicate=decision.predicate, proof_refs=list(decision.proof_refs), reason=decision.reason,
        )
        return decision

    def _build_bounded_finalize(
        *,
        reason_codes: list[str],
        incident_id: str | None,
        rejected_candidate_hash: str | None,
        progress_evidence: dict[str, Any] | None,
        terminal_eligibility: Any,
        requires_user_input: bool = False,
    ) -> tuple[bytes, dict[str, Any]]:
        if terminal_eligibility.predicate == NOT_TERMINAL:
            raise RuntimeError("task terminal FINALIZE requires verified terminal predicate")
        _summary = ""
        if progress_evidence:
            _summary = str(progress_evidence.get("assessment") or "")[:256]
        _projection = _finalize_projection
        if terminal_eligibility.predicate == USER_INPUT_REQUIRED_PROVED:
            # Explicit user-input predicates may materialize their own bounded
            # blocker catalog entry. Repair-exhaustion codes are never promoted.
            _user_input_reasons = [
                code for code in reason_codes
                if str(code) in {"USER_INPUT_REQUIRED", "MISSING_REQUIRED_USER_INPUT", "BLOCKED_REQUIRES_USER_INPUT"}
            ]
            _projection = _projection.with_blockers(
                reason_codes=_user_input_reasons or ["USER_INPUT_REQUIRED"],
                incident_summary=_summary,
                requires_user_input=True,
            )
        elif terminal_eligibility.predicate == BLOCKER_PROVED:
            # Preserve only the preexisting verified blocker refs. The rejected
            # candidate's defect codes remain diagnostic and never gain blocker authority.
            _projection = _finalize_projection
        body, meta = build_terminal_report_request(
            _finalize_request_template,
            projection=_projection,
            incident_id=incident_id,
            reason_codes=reason_codes,
            rejected_candidate_hash=rejected_candidate_hash,
            progress_evidence=progress_evidence,
        )
        meta["terminal_predicate"] = terminal_eligibility.predicate
        meta["terminal_proof_refs"] = list(terminal_eligibility.proof_refs)
        return body, meta

    def _send_nonterminal_candidate_failure(code: str, message: str, *, metric: str, sink=None) -> None:
        host.state.metrics.inc(metric)
        host.state.metrics.inc("task_terminal_without_verified_predicate_total", 0)
        log_event(
            "nonterminal_candidate_failure", request_id=request_id, transaction_id=transaction_id,
            error_code=code, terminal_predicate=NOT_TERMINAL,
        )
        # The semantic owner publishes one durable control artifact.  HTTP
        # delivery is separately fenced by the latest Attachment epoch.
        try:
            _control_hash = hashlib.sha256(("DURABLE_RUN-NONTERMINAL:" + str(code)).encode("utf-8")).hexdigest()
            _control = _durable_run_suspend_pre_generation(
                projection_hash=_control_hash,
                typed_error_code=code,
                failure_class="NONTERMINAL_CONTROL_OUTCOME",
                resume_phase="NONTERMINAL_CONTROL",
                effect_projection=None,
            )
            _control_publication=host.state.durable_run_ledger.publish_review_control(
                _run_step_id, _execution_owner_epoch,
                suspension_generation=int(_control["suspension_generation"]),
                typed_error_code=code,
                resume_phase="NONTERMINAL_CONTROL",
                message=message,
            )
        except Exception as _control_exc:
            _finalize_request("ABORTED", f"nonterminal_control_persist_failed_{type(_control_exc).__name__}")
            if sink is not None:
                sink.post_json(status=HTTPStatus.INTERNAL_SERVER_ERROR, body={"error": {"code": "nonterminal_control_persist_failed", "message": "nonterminal RunStep control outcome could not be persisted safely"}}, request_id=request_id)
            else:
                host._send_json(
                    HTTPStatus.INTERNAL_SERVER_ERROR,
                    {"error": {"code": "nonterminal_control_persist_failed", "message": "nonterminal RunStep control outcome could not be persisted safely"}},
                    request_id,
                )
            return
        _finalize_request("ABORTED", code)
        if sink is not None:
            sink.post_control_publication(control=_control_publication, request_id=request_id,
                ledger_result=_ledger_result, attachment=_attachment,
                stream_handshake_started=bool(sink.stream_handshake_started))
        else:
            host._deliver_control_publication(
                _control_publication,request_id,_ledger_result,_attachment,
                stream_handshake_started=bool(host._stream_handshake_started),
            )


    # Persist only bounded
    # control metadata in RunLedger.  POST_GENERATION candidate/review input
    # is encrypted in ValidationResumeSpool and has zero publication authority.
    def _durable_run_lineage_id() -> str:
        return host.state.progress_ledger.semantic_incident_lineage_id(
            progress_turn, active_incident_id
        )

    def _durable_run_suspend_pre_generation(
        *, projection_hash: str, typed_error_code: str, failure_class: str,
        resume_phase: str = "EFFECT_CHECKPOINT",
        effect_projection: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        # PRE_GENERATION has no Candidate spool.  When an exact checkpoint
        # projection exists, persist that *review input* in the private
        # ValidationResumeSpool so a process restart can recover the same
        # semantic checkpoint without calling Primary.  Synthetic control
        # outcomes intentionally carry no private spool.
        if effect_projection is None:
            return host.state.durable_run_ledger.suspend_validation(
                _run_step_id, _execution_owner_epoch,
                semantic_incident_lineage_id=_durable_run_lineage_id(),
                suspension_kind="SUSPENDED_PRE_GENERATION",
                resume_phase=resume_phase,
                typed_error_code=typed_error_code,
                failure_class=failure_class,
                projection_hash=projection_hash,
            )
        generation = host.state.durable_run_ledger.next_validation_suspension_generation(_run_step_id)
        _payload_obj = {
            "schema": "validation-resume-effect-input/1",
            "request_body_b64": base64.b64encode(formal_body).decode("ascii"),
            "effect_projection": effect_projection,
            "projection_hash": projection_hash,
            "branch_key": progress_turn["branch_key"],
            "transaction_id": transaction_id,
            "execution_id": execution_id,
            "node_id": node_id,
            "branch_id": branch_id,
        }
        prepared = host.state.validation_resume_spool.prepare(
            run_step_id=_run_step_id,
            suspension_generation=generation,
            resume_phase=resume_phase,
            payload=compact_json(_payload_obj),
            metadata={
                "projection_hash": projection_hash,
                "candidate_spool_id": None,
                "transaction_id": transaction_id,
            },
        )
        snap = host.state.durable_run_ledger.suspend_validation(
            _run_step_id, _execution_owner_epoch,
            semantic_incident_lineage_id=_durable_run_lineage_id(),
            suspension_kind="SUSPENDED_PRE_GENERATION",
            resume_phase=resume_phase,
            typed_error_code=typed_error_code,
            failure_class=failure_class,
            projection_hash=projection_hash,
            validation_spool_id=str(prepared["spool_id"]),
            validation_spool_sha256=str(prepared["spool_sha256"]),
            validation_spool_committed=False,
        )
        host.state.validation_resume_spool.commit(
            str(prepared["spool_id"]),
            expected_spool_sha256=str(prepared["spool_sha256"]),
        )
        host.state.durable_run_ledger.mark_validation_spool_committed(
            _run_step_id,
            suspension_generation=int(snap["suspension_generation"]),
            spool_id=str(prepared["spool_id"]),
            spool_sha256=str(prepared["spool_sha256"]),
        )
        return host.state.durable_run_ledger.validation_snapshot(_run_step_id) or snap

    def _durable_run_suspend_post_generation(
        *, candidate: Candidate, candidate_hash: str, graph_signals: dict[str, Any],
        typed_error_code: str, failure_class: str, resume_phase: str,
    ) -> dict[str, Any]:
        generation = host.state.durable_run_ledger.next_validation_suspension_generation(_run_step_id)
        # Exact critic-visible inputs are encrypted.  No hidden reasoning is
        # added; this is only the request/candidate/gate context already owned
        # by Kernel for this specific review attempt.
        _payload_obj = {
            "schema": "validation-resume-review-input/1",
            "request_body_b64": base64.b64encode(formal_body).decode("ascii"),
            "candidate": {
                "body_b64": base64.b64encode(candidate.body).decode("ascii"),
                "status": int(candidate.status),
                "reason": str(candidate.reason),
                "headers": [[str(k), str(v)] for k, v in candidate.headers],
                "content_type": str(candidate.content_type),
                "is_stream": bool(candidate.is_stream),
                "sse_terminal_normalized": bool(candidate.sse_terminal_normalized),
            },
            "graph_signals": graph_signals,
            "context_contract": bridge_result.context_contract,
            "contract_metadata": bridge_result.envelope_metadata,
        }
        _payload = compact_json(_payload_obj)
        prepared = host.state.validation_resume_spool.prepare(
            run_step_id=_run_step_id,
            suspension_generation=generation,
            resume_phase=resume_phase,
            payload=_payload,
            metadata={
                "candidate_hash": candidate_hash,
                "transaction_id": transaction_id,
                "execution_id": execution_id,
                "node_id": node_id,
                "branch_id": branch_id,
            },
        )
        try:
            snap = host.state.durable_run_ledger.suspend_validation(
                _run_step_id, _execution_owner_epoch,
                semantic_incident_lineage_id=_durable_run_lineage_id(),
                suspension_kind="SUSPENDED_POST_GENERATION",
                resume_phase=resume_phase,
                typed_error_code=typed_error_code,
                failure_class=failure_class,
                candidate_hash=candidate_hash,
                validation_spool_id=str(prepared["spool_id"]),
                validation_spool_sha256=str(prepared["spool_sha256"]),
                validation_spool_committed=False,
            )
            host.state.validation_resume_spool.commit(
                str(prepared["spool_id"]),
                expected_spool_sha256=str(prepared["spool_sha256"]),
            )
            host.state.durable_run_ledger.mark_validation_spool_committed(
                _run_step_id,
                suspension_generation=int(snap["suspension_generation"]),
                spool_id=str(prepared["spool_id"]),
                spool_sha256=str(prepared["spool_sha256"]),
            )
            snap = host.state.durable_run_ledger.validation_snapshot(_run_step_id) or snap
            return snap
        except Exception:
            # PREPARED-but-unbound bytes are safe orphans and janitor-scrubbed.
            raise

    def _durable_run_abort_retryable(
        snap: dict[str, Any], *, code: str = "critic_validation_resume_exhausted",
        resume_phase: str,
        failure_summary: str | None = None,
    ) -> None:
        message="semantic validation resume attempts were exhausted; identical input cannot reacquire compute"
        if failure_summary:
            # Bounded codes/pointers only; response content never enters the
            # published control message.
            message=message+" last_failure="+str(failure_summary)[:256]
        control=host.state.durable_run_ledger.publish_review_control(
            _run_step_id, _execution_owner_epoch,
            suspension_generation=int(snap["suspension_generation"]),
            typed_error_code=code,
            resume_phase=resume_phase,
            message=message,
        )
        host.state.metrics.inc("validation_resume_exhausted_total")
        try:
            cleared = host.state.durable_run_ledger.clear_validation_suspension(
                _run_step_id,
                suspension_generation=int(snap["suspension_generation"]),
                reason="resume_exhausted_bounded_closure",
            )
            if cleared is not None:
                _sid = str(cleared.get("validation_spool_id") or "")
                if _sid:
                    host.state.validation_resume_spool.delete(_sid)
                    host.state.durable_run_ledger.mark_validation_spool_scrubbed(
                        _run_step_id, spool_id=_sid
                    )
        except Exception as exc:
            host.state.metrics.inc("validation_resume_exhausted_cleanup_error_total")
            log_event(
                "validation_resume_exhausted_cleanup_error",
                run_step_id=_run_step_id, error=type(exc).__name__,
                suspension_generation=int(snap["suspension_generation"]),
            )
        host.state.metrics.inc("validation_resume_exhausted_bounded_closure_total")
        host.state.metrics.inc("critic_validation_resume_exhausted_runstep_control_total")
        _finalize_request("ABORTED",code)
        host._deliver_control_publication(
            control,request_id,_ledger_result,_attachment,
            stream_handshake_started=bool(host._stream_handshake_started),
        )

    def _durable_run_resume_failure_metric(result_class: str) -> str:
        if result_class in {"CRITIC_TIMEOUT", "CRITIC_CAPACITY_UNAVAILABLE", "CRITIC_TRANSPORT_FAILURE"}:
            return "validation_resume_transient_failure_total"
        return "validation_resume_protocol_failure_total"

    def _durable_run_resume_post_candidate(
        *, candidate: Candidate, candidate_hash: str, graph_signals: dict[str, Any],
        trace_context: dict[str, Any], typed_error_code: str, failure_class: str,
        resume_phase: str, run_mode_for_review: RunMode,
    ) -> tuple[Any, dict[str, Any]] | None:
        # POST_GENERATION owns an exact private candidate checkpoint.  Resume
        # never calls Primary and validates the same candidate at most twice.
        # The suspension remains durable after ACCEPT until AuthorizedSpool
        # has committed (publication dominance); semantic reject/repair clears
        # it immediately because the candidate can no longer publish.
        try:
            _snap = _durable_run_suspend_post_generation(
                candidate=candidate, candidate_hash=candidate_hash,
                graph_signals=graph_signals, typed_error_code=typed_error_code,
                failure_class=failure_class, resume_phase=resume_phase,
            )
        except Exception as _suspend_exc:
            _finalize_request("ABORTED", f"validation_suspension_persist_failed_{type(_suspend_exc).__name__}")
            host._send_json(
                HTTPStatus.INTERNAL_SERVER_ERROR,
                {"error":{"code":"validation_suspension_persist_failed","message":"post-generation validation suspension could not be persisted safely"}},
                request_id,
            )
            return None

        _resume_floor_ms = int((
            max(0.0, float(_review_held_finalize_seconds))
            + float(host.state.cfg.transport_guard_seconds)
        ) * 1000)
        for _resume_ordinal in (1, 2):
            _claim = host.state.durable_run_ledger.claim_validation_resume_owner(
                _run_step_id,
                suspension_generation=int(_snap["suspension_generation"]),
                minimum_remaining_ms=_resume_floor_ms,
                owner_stale_after_ms=max(5000, int(host.state.cfg.outbound_timeout_seconds * 2000) + 5000),
            )
            if _claim is None:
                host.state.metrics.inc("validation_resume_budget_exhausted_total")
                break
            _resume_timeout = candidate_review_budget_seconds(
                supervisor.remaining_seconds(),
                held_finalize_seconds=_review_held_finalize_seconds,
                transport_guard_seconds=host.state.cfg.transport_guard_seconds,
                outbound_cap_seconds=host.state.cfg.outbound_timeout_seconds,
            )
            if _resume_timeout is None:
                host.state.durable_run_ledger.release_validation_resume_owner(
                    _run_step_id, suspension_generation=int(_snap["suspension_generation"]),
                    resume_owner_epoch=int(_claim["resume_owner_epoch"]), outcome="REVIEW_BUDGET_EXHAUSTED",
                )
                host.state.metrics.inc("validation_resume_budget_exhausted_total")
                break
            host.state.metrics.inc("validation_resume_started_total")
            try:
                host.set_phase("verify")
                _resume_eval = host.state.outbound_gate.evaluate(
                    request_body=formal_body,
                    candidate=candidate,
                    attempt=1 if run_mode_for_review is RunMode.ACT else 2,
                    graph_signals=graph_signals,
                    trace_context={**trace_context, "resume_attempt": str(_resume_ordinal), "resume_phase": resume_phase},
                    observation_context=_gate_observation_context(
                        _ledger_result, _attachment, edge_transaction_id, trace_context),
                    context_contract=bridge_result.context_contract,
                    contract_metadata=bridge_result.envelope_metadata,
                    critic_abort_handle=supervisor.critic_abort_handle,
                    cancel_check=supervisor.check_cancelled,
                    critic_timeout_seconds=_resume_timeout,
                    review_plan_handle=None,
                    critic_endpoint=_run_critic_endpoint,
                )
            except RequestCancelled as _cancel_exc:
                host.state.durable_run_ledger.release_validation_resume_owner(
                    _run_step_id, suspension_generation=int(_snap["suspension_generation"]),
                    resume_owner_epoch=int(_claim["resume_owner_epoch"]), outcome="REQUEST_CANCELLED",
                )
                _finalize_request("ABORTED", _cancel_exc.reason)
                return None
            except Exception as _local_exc:
                host.state.durable_run_ledger.release_validation_resume_owner(
                    _run_step_id, suspension_generation=int(_snap["suspension_generation"]),
                    resume_owner_epoch=int(_claim["resume_owner_epoch"]), outcome="LOCAL_FAILURE",
                )
                # A local review/spool correctness failure cannot remain
                # hidden behind a stale suspension. Clear the marker before the
                # explicit Kernel request-outcome path classifies the failure.
                host.state.metrics.inc("validation_resume_local_failure_total")
                try:
                    _durable_run_clear_suspension(_snap, reason=f"local_resume_failure_{type(_local_exc).__name__}")
                except Exception:
                    pass
                _finalize_request("ABORTED", f"validation_resume_local_{type(_local_exc).__name__}")
                host._send_json(
                    HTTPStatus.INTERNAL_SERVER_ERROR,
                    {"error":{"code":"validation_resume_local_failure","message":"local post-generation validation resume failed closed"}},
                    request_id,
                )
                return None

            _fence_ok, _fence_reason = host.state.durable_run_ledger.validation_resume_fence(
                _run_step_id,
                suspension_generation=int(_snap["suspension_generation"]),
                resume_owner_epoch=int(_claim["resume_owner_epoch"]),
                candidate_hash=candidate_hash,
            )
            if not _fence_ok:
                host.state.durable_run_ledger.note_stale_validation_resume_fenced(
                    _run_step_id, reason=_fence_reason
                )
                host.state.metrics.inc("validation_resume_stale_result_fenced_total")
                if _fence_reason == "DEADLINE_EXPIRED":
                    host.state.metrics.inc("validation_resume_authorized_after_deadline_total", 0)
                host.state.durable_run_ledger.release_validation_resume_owner(
                    _run_step_id, suspension_generation=int(_snap["suspension_generation"]),
                    resume_owner_epoch=int(_claim["resume_owner_epoch"]), outcome="FENCED",
                )
                continue
            if bool(getattr(_resume_eval, "semantic_degraded", False)):
                host.state.metrics.inc(_durable_run_resume_failure_metric(str(getattr(_resume_eval, "critic_result_class", "") or "")))
                host.state.durable_run_ledger.release_validation_resume_owner(
                    _run_step_id, suspension_generation=int(_snap["suspension_generation"]),
                    resume_owner_epoch=int(_claim["resume_owner_epoch"]), outcome="CRITIC_DEGRADED",
                )
                continue
            host.state.durable_run_ledger.release_validation_resume_owner(
                _run_step_id, suspension_generation=int(_snap["suspension_generation"]),
                resume_owner_epoch=int(_claim["resume_owner_epoch"]), outcome="SEMANTIC_RESULT",
            )
            host.state.metrics.inc("validation_resume_success_total")
            log_event(
                "validation_resume_semantic_recovered", request_id=request_id,
                transaction_id=transaction_id, run_step_id=_run_step_id,
                suspension_generation=int(_snap["suspension_generation"]),
                resume_owner_epoch=int(_claim["resume_owner_epoch"]),
                resume_phase=resume_phase, candidate_hash=candidate_hash,
                verdict=str(_resume_eval.verdict.get("verdict")),
            )
            _snap_applied = dict(_snap)
            _snap_applied["resume_owner_epoch_applied"] = int(_claim["resume_owner_epoch"])
            return _resume_eval, _snap_applied

        _durable_run_abort_retryable(
            _snap, code="critic_validation_resume_exhausted",
            resume_phase=resume_phase,
        )
        return None

    def _durable_run_clear_suspension(snap: dict[str, Any], *, reason: str, scrub_spool: bool = True) -> None:
        cleared = host.state.durable_run_ledger.clear_validation_suspension(
            _run_step_id,
            suspension_generation=int(snap["suspension_generation"]),
            reason=reason,
        )
        if scrub_spool and cleared is not None:
            _sid = str(cleared.get("validation_spool_id") or "")
            if _sid:
                host.state.validation_resume_spool.delete(_sid)
                host.state.durable_run_ledger.mark_validation_spool_scrubbed(
                    _run_step_id, spool_id=_sid
                )

    # Pre-migration obligations whose sample identities were lost can never
    # be reviewed or settled. They are never auto-released: the branch stays
    # blocked before any checkpoint or Primary admission until an explicitly
    # adjudicated disposition (no automatic release path exists).
    if int(_effect_observation.get("unresolved_debt") or 0) > 0:
        host.state.metrics.inc("effect_progress_unresolved_blocked_total")
        log_event(
            "effect_progress_unresolved_obligations", request_id=request_id, transaction_id=transaction_id,
            execution_id=execution_id, node_id=node_id, branch_id=branch_id,
            unresolved_debt=int(_effect_observation.get("unresolved_debt") or 0),
            unvalidated_debt=int(_effect_observation.get("unvalidated_debt") or 0),
        )
        _close_execution_without_task_terminal(
            "effect_progress_unresolved_obligations",
            "this branch carries pre-migration effect obligations whose identities were lost before settlement records existed; release requires an explicit adjudicated disposition",
            metric="effect_progress_unresolved_bounded_closure_total",
            terminal_reason="effect_progress_unresolved_obligations",
        )
        return

    # Mandatory post-result progress checkpoint. This happens
    # only after ExecutionGraph has verified effects that already occurred and
    # before the next Primary generation. It is not candidate review and not
    # AOT PREPARE. Execution novelty alone can never clear this debt.
    _effect_checkpoint_credit_granted = False
    _effect_checkpoint_replan_prepared = False
    _task_terminal_dispatched = False
    _effect_checkpoint_handled = not bool(_effect_observation.get("review_due"))
    _short_end_only = False
    if not bool(_effect_observation.get("review_due")):
        try:
            _pre_goal = project_goal(formal_body, max_chars=CRITIC_GOAL_MAX_CHARS * 2)
            _short_end_only = short_task_end_due(
                review_due=False,
                unvalidated_debt=int(_effect_observation.get("unvalidated_debt") or 0),
                unresolved_debt=int(_effect_observation.get("unresolved_debt") or 0),
                pending_tools=int((graph_request or {}).get("pending_tool_call_count") or 0),
                goal_texts=list(_pre_goal.get("review_texts") or []),
                goal_integrity=str(_pre_goal.get("integrity") or ""),
            )
        except Exception:
            _short_end_only = False
    _effect_projection: list[dict[str, Any]] = []

    _terminal_observed = {"value": False}

    def _terminal_event(**extra: Any) -> None:
        _terminal_observed["value"] = True
        log_task_terminal_decision(
            request_id=request_id,
            transaction_id=transaction_id,
            execution_id=execution_id,
            node_id=node_id,
            branch_id=branch_id,
            run_step_id=_run_step_id,
            owner_epoch=_execution_owner_epoch,
            branch_key=str(progress_turn.get("branch_key") or ""),
            **extra,
        )

    def _domain_fields(eval_obj: Any = None, *, consumed: bool = False) -> dict[str, Any]:
        fields: dict[str, Any] = {}
        checkpoint = _effect_input_sha256 if isinstance(_effect_input_sha256, str) and len(_effect_input_sha256) == 64 else None
        if checkpoint:
            fields["checkpoint_input_sha256"] = checkpoint
        if consumed and eval_obj is not None and not _effect_review_reused:
            critic = getattr(eval_obj, "review_input_sha256", None)
            response = getattr(eval_obj, "review_response_sha256", None)
            if isinstance(critic, str) and len(critic) == 64:
                fields["critic_payload_sha256"] = critic
            if isinstance(response, str) and len(response) == 64:
                fields["response_sha256"] = response
        return fields

    def _terminal_not_executed(eval_obj: Any = None) -> None:
        _terminal_event(
            phase="ADMISSION",
            admission="NOT_EXECUTED",
            reason="NOT_EXECUTED",
            protocol_result=getattr(eval_obj, "protocol_task_terminal_result", None) or "NOT_EXECUTED",
            task_terminal_presence=getattr(eval_obj, "task_terminal_presence", None) or "UNKNOWN",
            review_reused=bool(_effect_review_reused),
            review_attempt="REUSED" if _effect_review_reused else ("LIVE" if eval_obj is not None else "NOT_EXECUTED"),
            evidence_generation=int((_effect_snapshot or {}).get("review_snapshot_version") or graph_request.get("evidence_generation") or 0),
            record_source="NONE",
            catalog_commit="NOT_ATTEMPTED",
            eligibility="NOT_EVALUATED",
            finalize_entered=False,
            **_domain_fields(eval_obj, consumed=eval_obj is not None and not _effect_review_reused),
        )

    if bool(_effect_observation.get("review_due")) or _short_end_only:
        _effect_checkpoint_handled = True
        if _short_end_only:
            host.state.metrics.inc("call_closure_short_end_gate_total")
            log_event(
                "call_closure_short_end_gate",
                request_id=request_id, transaction_id=transaction_id,
                unvalidated_debt=int(_effect_observation.get("unvalidated_debt") or 0),
            )
        _effect_snapshot = host.state.progress_ledger.begin_effect_review(progress_turn["branch_key"])
        _effect_review_reused = False
        _effect_input_sha256 = None
        _pinned_evidence = [
            str(item.get("evidence_object_id"))
            for item in (_effect_snapshot.get("sample_records") or [])
            if isinstance(item, dict) and isinstance(item.get("evidence_object_id"), str)
        ]
        host.state.effect_evidence_store.pin(_pinned_evidence)
        try:
            _effect_projection = build_verified_effect_projection(
                request_body=formal_body,
                branch_key=progress_turn["branch_key"],
                sample_records=_effect_snapshot.get("sample_records", []),
                evidence_store=host.state.effect_evidence_store,
            )
            for _item in _effect_projection:
                if not isinstance(_item, dict) or not _item.get("legacy_backfill_eligible"):
                    continue
                _bundle = transcript_excerpt_for_call(formal_body, tool_call_id_sha256=str(_item.get("tool_call_id_sha256")))
                if _bundle is None:
                    continue
                _rec = host.state.effect_evidence_store.prepare(
                    branch_key=progress_turn["branch_key"],
                    sample_id=str(_item.get("effect_sample_id")),
                    tool_call_id_sha256=str(_item.get("tool_call_id_sha256")),
                    execution_id=execution_id,
                    node_id=node_id,
                    branch_id=branch_id,
                    fingerprint_sha256=str(_item.get("action_fingerprint_sha256")),
                    name_sha256=str(_bundle.get("name_sha256")),
                    arguments_sha256=str(_bundle.get("arguments_sha256")),
                    result_sha256=str(_item.get("result_sha256")),
                    source_sha256=str(_bundle.get("source_sha256")),
                    excerpt_sha256=str(_bundle.get("excerpt_sha256")),
                    excerpt=_bundle["excerpt"],
                    truncated=bool(_bundle.get("truncated")),
                )
                def _persist_legacy_evidence_ref(_item=_item, _rec=_rec):
                    return host.state.progress_ledger.observe_verified_effects(
                        branch_key=progress_turn["branch_key"],
                        progress_run_id=progress_turn["progress_run_id"],
                        evidence_generation=int(_item.get("evidence_generation") or 0),
                        verified_tool_results=[{
                            "tool_call_id_sha256": _item.get("tool_call_id_sha256"),
                            "result_sha256": _item.get("result_sha256"),
                            "fingerprint_sha256": _item.get("action_fingerprint_sha256"),
                            "evidence_object_id": _rec["object_id"],
                            "excerpt_sha256": _rec["excerpt_sha256"],
                            "source_sha256": _rec["source_sha256"],
                            "truncated": _rec["truncated"],
                        }],
                    )
                host.state.effect_evidence_store.release_prepared_after_durable_refs(
                    [_rec["object_id"]],
                    _persist_legacy_evidence_ref,
                )
            _effect_checkpoint_hash = effect_projection_digest(_effect_projection)
            _goal_snapshot = project_goal(formal_body, max_chars=CRITIC_GOAL_MAX_CHARS * 2)
            _goal_context = list(_goal_snapshot["review_texts"])
            _effect_input_sha256 = review_input_fingerprint(
                goal_context=_goal_context,
                goal_extract_version=str(_goal_snapshot["version"]),
                goal_snapshot_id=str(_goal_snapshot["snapshot_id"]),
                projection=_effect_projection,
                related_effect_refs=[str(x) for x in (_effect_snapshot.get("related_due") or []) if x],
                critic_identity={
                    "model_id": host.state.outbound_gate.config.model_id,
                    "model_generation_id": host.state.outbound_gate.config.model_generation_id,
                    "profile_id": host.state.outbound_gate.config.profile_id,
                    "review_policy": host.state.outbound_gate.config.review_policy,
                    "critic_slot_context_tokens": host.state.outbound_gate.config.critic_slot_context_tokens,
                },
            )
        except (EffectProjectionError, EffectEvidenceError) as exc:
            host.state.metrics.inc("effect_projection_grounding_mismatch_total")
            _code = str(getattr(exc, "code", type(exc).__name__) or type(exc).__name__)[:128]
            host.state.metrics.inc(f"effect_projection_grounding_mismatch_{_code.lower()}_total")
            # Checkpoint hash-only fingerprint detail is
            # emitted inline so incidents no longer require decrypting the
            # abnormal archive to identify the divergent sample.
            _checkpoint_details = {
                str(k): v for k, v in (getattr(exc, "details", {}) or {}).items()
                if isinstance(v, (str, int, float, bool)) or v is None
            }
            log_event(
                "effect_projection_grounding_mismatch", request_id=request_id, transaction_id=transaction_id,
                execution_id=execution_id, node_id=node_id, branch_id=branch_id,
                mismatch_code=_code, debt=int(_effect_snapshot.get("unvalidated_debt") or 0),
                sample_count=len(_effect_snapshot.get("sample_records", []) or []),
                **_checkpoint_details,
            )
            _terminal_not_executed()
            _close_execution_without_task_terminal(
                "effect_progress_projection_unavailable",
                "verified effect history could not be grounded; this RunStep was closed without generating a Primary action",
                metric="effect_progress_projection_bounded_closure_total",
                terminal_reason=f"effect_progress_projection_unavailable:{_code}",
            )
            return
        finally:
            host.state.effect_evidence_store.unpin(_pinned_evidence)

        # Preserve the ACT and FINALIZE floors while admitting semantic
        # checkpoint work. The admission ceiling is the shorter of the Step
        # wall remaining and this request's Supervisor remaining.
        _effect_budget_scope = host.state.budget_scope()
        _effect_budget_eval = host.state.budget_telemetry.evaluate(_effect_budget_scope)
        _effect_limit_ms, _effect_limiter = phase_budget_limit(
            _step_compute_deadline_ms, supervisor.remaining_seconds(),
        )
        _effect_step_remaining_ms = _step_compute_deadline_ms - int(time.time() * 1000)
        _effect_min_after_review_ms = int(_effect_budget_eval["minimum_usable_act_ms"]) + int(_effect_budget_eval["predicted_finalize_reserve_ms"])
        _effect_step_can_review = (_effect_step_remaining_ms - _effect_min_after_review_ms) > 0
        _effect_request_can_review = (_effect_limit_ms - _effect_min_after_review_ms) > 0
        if _effect_limiter == "request" and _effect_step_can_review and not _effect_request_can_review:
            _refuse_current_request("effect-review", _effect_limit_ms)
            return
        _effect_hard_remaining_ms = _effect_limit_ms
        _effect_review_budget_ms = _effect_hard_remaining_ms - _effect_min_after_review_ms
        if _effect_review_budget_ms <= 0:
            host.state.metrics.inc("effect_progress_checkpoint_budget_ineligible_total")
            log_event(
                "effect_progress_checkpoint_budget_ineligible", request_id=request_id, transaction_id=transaction_id,
                remaining_ms=_effect_hard_remaining_ms, minimum_after_review_ms=_effect_min_after_review_ms,
            )
            _terminal_not_executed()
            _send_nonterminal_candidate_failure(
                "insufficient_effect_progress_review_budget",
                "RunStep remaining budget cannot safely perform mandatory effect-progress validation and Primary compute",
                metric="effect_progress_checkpoint_budget_nonterminal_total",
            )
            return
        _effect_timeout_seconds = max(0.25, min(
            float(host.state.outbound_gate.config.timeout_seconds),
            float(_effect_review_budget_ms) / 1000.0,
        ))
        _effect_trace = {
            "request_id": request_id, "transaction_id": transaction_id,
            "execution_id": execution_id, "node_id": node_id, "branch_id": branch_id,
            "attempt": "effect-progress", "run_mode": "POST_RESULT_PROGRESS_CHECKPOINT",
        }
        try:
            _reuse = host.state.progress_ledger.lookup_review_reuse(
                progress_turn["branch_key"], str(_effect_input_sha256 or ""),
            )
            # R3A_REUSE_GATE_BEGIN
            # Durable reuse short-circuits only INSUFFICIENT reviews, and the
            # constructed evaluation does not copy stored gap notes. A cached
            # conclusive outcome that also records a gap must not be applied
            # from this record; leave it on disk and take the live review.
            if isinstance(_reuse, dict) and stored_review_conclusive_conflict(_reuse):
                host.state.metrics.inc("effect_progress_contradictory_reuse_refused_total")
                _reuse = None
            # R3A_REUSE_GATE_END
            if _reuse and _reuse.get("outcome") == "EFFECT_PROGRESS_INSUFFICIENT_EVIDENCE":
                _effect_review_reused = True
                _effect_eval = EffectProgressEvaluation(
                    "EFFECT_PROGRESS_INSUFFICIENT_EVIDENCE",
                    (),
                    False,
                    None,
                    "PASS",
                    0,
                    0,
                    (),
                    (),
                    True,
                    task_terminal=None,

                    task_terminal_presence="ABSENT",
                    protocol_task_terminal_result="NOT_EXECUTED",
                    review_input_sha256=_effect_input_sha256 if isinstance(_effect_input_sha256, str) else None,

                )
                if int(_effect_snapshot.get("pending_total") or 0) <= 6:
                    log_event(
                        "effect_progress_review_inputs_unchanged",
                        request_id=request_id, transaction_id=transaction_id,
                        input_sha256=_effect_input_sha256,
                        pending_total=int(_effect_snapshot.get("pending_total") or 0),
                    )
            else:
                _effect_eval = host.state.outbound_gate.review_effect_progress(
                request_body=formal_body,
                effect_projection=_effect_projection,
                trace_context=_effect_trace,
                critic_abort_handle=supervisor.critic_abort_handle,
                cancel_check=supervisor.check_cancelled,
                critic_timeout_seconds=_effect_timeout_seconds,
                deadline_seconds=_effect_timeout_seconds,
                critic_endpoint=_run_critic_endpoint,
            )
        except RequestCancelled as exc:
            _audit_effect_progress_cancel(
                "checkpoint",
                getattr(exc, "effect_progress_transport_audit", None),
            )
            _terminal_not_executed()
            _finalize_request("ABORTED", exc.reason)
            host._send_json(
                HTTPStatus.CONFLICT,
                {"error": {"code": "request_cancelled", "message": str(exc.reason or "request_cancelled")[:200]}},
                request_id,
            )
            return
        except Exception as exc:
            # Local projector/gate defects are correctness failures, not critic
            # infrastructure and therefore never earn CRITIC_RECOVERY degraded credit.
            host.state.metrics.inc("effect_progress_checkpoint_internal_error_total")
            log_event(
                "effect_progress_checkpoint_internal_error", request_id=request_id, transaction_id=transaction_id,
                error=type(exc).__name__,
            )
            _terminal_not_executed()
            _finalize_request("ABORTED", "effect_progress_checkpoint_internal_error")
            host._send_json(
                HTTPStatus.SERVICE_UNAVAILABLE,
                {"error": {
                    "code": "effect_progress_checkpoint_internal_error",
                    "message": "mandatory effect-progress validation failed closed before Primary generation",
                }},
                request_id,
            )
            return

        # R3A_APPLY_GATE_BEGIN
        # Last barrier before success counters, debt settlement, and incident
        # issue. A conclusive evaluation that still carries missing_evidence
        # is the existing protocol-failure disposition, not a new state.
        _r3a_missing = getattr(_effect_eval, "missing_evidence", ()) or ()
        if (
            not bool(getattr(_effect_eval, "semantic_degraded", False))
            and conclusive_outcome_carries_missing_evidence(
                str(getattr(_effect_eval, "outcome", "") or ""),
                _r3a_missing,
            )
        ):
            _effect_eval = EffectProgressEvaluation(
                None,
                (),
                True,
                "critic_missing_evidence_invalid",
                "CRITIC_PROTOCOL_FAILURE",
                int(getattr(_effect_eval, "protocol_attempts", 0) or 0),
                int(getattr(_effect_eval, "latency_ms", 0) or 0),
                (),
                (),
                False,
                ({
                    "code": "internal_conclusive_missing_evidence",
                    "pointer": "/missing_evidence",
                    "keyword": "consistency",
                    "expected": "omit missing_evidence when the outcome is conclusive",
                    "actual": {"type": "array", "length": len(_r3a_missing)},
                },),
                getattr(_effect_eval, "protocol_correction", None),
                int(getattr(_effect_eval, "protocol_admissions", 0) or 0),
                int(getattr(_effect_eval, "protocol_http_calls", 0) or 0),
                tuple(getattr(_effect_eval, "protocol_attempt_records", ()) or ()),
                None,

                str(getattr(_effect_eval, "task_terminal_presence", "") or "UNKNOWN"),
                "REJECTED",
                getattr(_effect_eval, "review_input_sha256", None),
                getattr(_effect_eval, "review_response_sha256", None),

            )
        # R3A_APPLY_GATE_END
        if _effect_eval.semantic_degraded:
            host.state.metrics.inc("effect_progress_checkpoint_infra_failure_total")
            _effect_exhaustion_metric = _critic_recovery_critic_exhaustion_metric(
                critic_result_class=_effect_eval.critic_result_class,
                semantic_error=_effect_eval.semantic_error,
            )
            if _effect_exhaustion_metric:
                host.state.metrics.inc(_effect_exhaustion_metric)
            try:
                _effect_credit_granted, _effect_credit_incident = host.state.progress_ledger.reserve_critic_degraded_credit(
                    turn=progress_turn,
                    graph_signals={
                        "evidence_generation": int(graph_request.get("evidence_generation") or 0),
                        "incident_action_fingerprints": [
                            str(x.get("fingerprint_sha256"))
                            for x in _effect_snapshot.get("sample_records", [])
                            if isinstance(x, dict) and isinstance(x.get("fingerprint_sha256"), str)
                        ],
                    },
                    candidate_hash=_effect_checkpoint_hash,
                    critic_failure_class=_effect_eval.critic_result_class,
                )
            except Exception as exc:
                # A local persistence failure is not critic infrastructure.
                _terminal_not_executed(_effect_eval)
                _finalize_request("ABORTED", f"effect_progress_credit_reservation_failed_{type(exc).__name__}")
                host._send_json(
                    HTTPStatus.SERVICE_UNAVAILABLE,
                    {"error": {
                        "code": "critic_infrastructure_validation_pending",
                        "message": "effect-progress validation credit could not be safely reserved; no Primary action was generated",
                    }},
                    request_id,
                )
                return

            if _effect_credit_granted:
                active_incident_id = _effect_credit_incident.incident_id
                _effect_checkpoint_credit_granted = True
                host.state.metrics.inc("critic_infrastructure_degraded_credit_granted_total")
                log_event(
                    "effect_progress_degraded_credit_granted", request_id=request_id, transaction_id=transaction_id,
                    critic_result_class=_effect_eval.critic_result_class, semantic_error=_effect_eval.semantic_error,
                    incident_id=active_incident_id, checkpoint_hash=_effect_checkpoint_hash,
                    replan_consumed=False, task_finalize_issued=False,
                )
                _terminal_not_executed(_effect_eval)
                # CRITIC_RECOVERY permits exactly one locally-safe action.  No additional
                # validation call is needed in this same Step merely because
                # the first critic call failed.
                run_mode = RunMode.ACT
                progress_incident_validation_required = False
            else:
                active_incident_id = _effect_credit_incident.incident_id if _effect_credit_incident else active_incident_id
                host.state.metrics.inc("critic_infrastructure_degraded_credit_denied_total")
                host.state.metrics.inc("critic_infrastructure_validation_pending_transient_total")
                _effect_failure_errors = [
                    dict(x) for x in (getattr(_effect_eval, "protocol_validation_errors", ()) or ())
                    if isinstance(x, dict)
                ]
                log_event(
                    "effect_progress_validation_pending", request_id=request_id, transaction_id=transaction_id,
                    critic_result_class=_effect_eval.critic_result_class, semantic_error=_effect_eval.semantic_error,
                    incident_id=active_incident_id, tool_publication_authorized=False,
                    replan_consumed=False, task_finalize_issued=False,
                    protocol_attempts=int(getattr(_effect_eval, "protocol_attempts", 0) or 0),
                    protocol_http_calls=int(getattr(_effect_eval, "protocol_http_calls", 0) or 0),
                    protocol_dispositions=[
                        str(x.get("disposition") or "")
                        for x in (getattr(_effect_eval, "protocol_attempt_records", ()) or ())
                        if isinstance(x, dict)
                    ][:4],
                    validation_error_codes=[str(x.get("code") or "") for x in _effect_failure_errors][:8],
                    validation_error_pointers=[str(x.get("pointer") or "")[:160] for x in _effect_failure_errors][:8],
                )

                # DURABLE_RUN PRE_GENERATION suspension: the Primary call has not yet
                # been consumed.  Resume is bounded to two same-projection Outbound
                # attempts and cannot be triggered/amplified by HTTP retry.
                try:
                    _effect_suspend = _durable_run_suspend_pre_generation(
                        projection_hash=_effect_checkpoint_hash,
                        typed_error_code="critic_infrastructure_validation_pending",
                        failure_class=str(_effect_eval.critic_result_class or "CRITIC_PROTOCOL_FAILURE"),
                        effect_projection=_effect_projection,
                    )
                except Exception as exc:
                    _finalize_request("ABORTED", f"validation_suspension_persist_failed_{type(exc).__name__}")
                    host._send_json(
                        HTTPStatus.INTERNAL_SERVER_ERROR,
                        {"error":{"code":"validation_suspension_persist_failed","message":"validation suspension could not be persisted safely"}},
                        request_id,
                    )
                    return

                _effect_recovered = False
                # DURABLE_RUN resume replays the same projection but now carries
                # the structured correction produced by the previous failure for
                # this exact input; it never widens attempt counts or authority.
                _effect_correction = getattr(_effect_eval, "protocol_correction", None)
                _effect_last_degraded_eval = _effect_eval
                for _resume_ordinal in (1, 2):
                    _claim = host.state.durable_run_ledger.claim_validation_resume_owner(
                        _run_step_id,
                        suspension_generation=int(_effect_suspend["suspension_generation"]),
                        minimum_remaining_ms=max(0, int(_effect_min_after_review_ms)),
                        owner_stale_after_ms=max(5000, int(host.state.cfg.outbound_timeout_seconds * 2000) + 5000),
                    )
                    if _claim is None:
                        host.state.metrics.inc("validation_resume_budget_exhausted_total")
                        break
                    host.state.metrics.inc("validation_resume_started_total")
                    _resume_limit_ms, _resume_limiter = phase_budget_limit(
                        _step_compute_deadline_ms, supervisor.remaining_seconds(),
                    )
                    _resume_step_ms = _step_compute_deadline_ms - int(time.time() * 1000)
                    if (
                        _resume_limiter == "request"
                        and (_resume_limit_ms - _effect_min_after_review_ms) <= 0
                        and (_resume_step_ms - _effect_min_after_review_ms) > 0
                    ):
                        host.state.durable_run_ledger.release_validation_resume_owner(
                            _run_step_id, suspension_generation=int(_effect_suspend["suspension_generation"]),
                            resume_owner_epoch=int(_claim["resume_owner_epoch"]), outcome="REQUEST_BUDGET_LIMITED",
                        )
                        _refuse_current_request("effect-review-resume", _resume_limit_ms)
                        return
                    _resume_budget_seconds = max(0.25, min(
                        float(host.state.outbound_gate.config.timeout_seconds),
                        max(0.25, (_resume_limit_ms - _effect_min_after_review_ms) / 1000.0),
                    ))
                    try:
                        _resume_eval = host.state.outbound_gate.review_effect_progress(
                            request_body=formal_body,
                            effect_projection=_effect_projection,
                            trace_context={**_effect_trace,"attempt":f"effect-progress-resume-{_resume_ordinal}"},
                            critic_abort_handle=supervisor.critic_abort_handle,
                            cancel_check=supervisor.check_cancelled,
                            critic_timeout_seconds=_resume_budget_seconds,
                            deadline_seconds=_resume_budget_seconds,
                            critic_endpoint=_run_critic_endpoint,
                            correction_context=_effect_correction,
                        )
                    except RequestCancelled as exc:
                        _audit_effect_progress_cancel(
                            "resume",
                            getattr(exc, "effect_progress_transport_audit", None),
                        )
                        _terminal_not_executed(_effect_eval)
                        host.state.durable_run_ledger.release_validation_resume_owner(
                            _run_step_id, suspension_generation=int(_effect_suspend["suspension_generation"]),
                            resume_owner_epoch=int(_claim["resume_owner_epoch"]), outcome="REQUEST_CANCELLED",
                        )
                        _finalize_request("ABORTED", exc.reason)
                        host._send_json(
                            HTTPStatus.CONFLICT,
                            {"error": {"code": "request_cancelled", "message": str(exc.reason or "request_cancelled")[:200]}},
                            request_id,
                        )
                        return
                    except Exception as exc:
                        host.state.durable_run_ledger.release_validation_resume_owner(
                            _run_step_id, suspension_generation=int(_effect_suspend["suspension_generation"]),
                            resume_owner_epoch=int(_claim["resume_owner_epoch"]), outcome="LOCAL_FAILURE",
                        )
                        # Local gate/projector correctness faults are permanent
                        # execution failures and must never be disguised as a
                        # resumable critic outage.
                        host.state.metrics.inc("validation_resume_local_failure_total")
                        _finalize_request("ABORTED", f"validation_resume_local_{type(exc).__name__}")
                        host._send_json(HTTPStatus.INTERNAL_SERVER_ERROR,{"error":{"code":"validation_resume_local_failure","message":"local validation resume failed closed"}},request_id)
                        return

                    _fence_ok, _fence_reason = host.state.durable_run_ledger.validation_resume_fence(
                        _run_step_id,
                        suspension_generation=int(_effect_suspend["suspension_generation"]),
                        resume_owner_epoch=int(_claim["resume_owner_epoch"]),
                        projection_hash=_effect_checkpoint_hash,
                    )
                    if not _fence_ok:
                        host.state.durable_run_ledger.note_stale_validation_resume_fenced(
                            _run_step_id, reason=_fence_reason
                        )
                        host.state.metrics.inc("validation_resume_stale_result_fenced_total")
                        if _fence_reason == "DEADLINE_EXPIRED":
                            host.state.metrics.inc("validation_resume_authorized_after_deadline_total",0)
                        host.state.durable_run_ledger.release_validation_resume_owner(
                            _run_step_id, suspension_generation=int(_effect_suspend["suspension_generation"]),
                            resume_owner_epoch=int(_claim["resume_owner_epoch"]), outcome="FENCED",
                        )
                        continue
                    if _resume_eval.semantic_degraded:
                        host.state.metrics.inc(_durable_run_resume_failure_metric(str(_resume_eval.critic_result_class or "")))
                        _resume_errors = [
                            dict(x) for x in (getattr(_resume_eval, "protocol_validation_errors", ()) or ())
                            if isinstance(x, dict)
                        ]
                        # Per-resume forensic record the incident ledger lacked:
                        # actual HTTP attempts and the structured failure
                        # sub-codes/pointers (metadata only, no content).
                        log_event(
                            "validation_resume_critic_degraded", request_id=request_id, transaction_id=transaction_id,
                            run_step_id=_run_step_id,
                            suspension_generation=int(_effect_suspend["suspension_generation"]),
                            resume_owner_epoch=int(_claim["resume_owner_epoch"]),
                            resume_ordinal=int(_resume_ordinal),
                            critic_result_class=str(_resume_eval.critic_result_class or ""),
                            semantic_error=str(_resume_eval.semantic_error or ""),
                            protocol_attempts=int(getattr(_resume_eval, "protocol_attempts", 0) or 0),
                            protocol_http_calls=int(getattr(_resume_eval, "protocol_http_calls", 0) or 0),
                            protocol_dispositions=[
                                str(x.get("disposition") or "")
                                for x in (getattr(_resume_eval, "protocol_attempt_records", ()) or ())
                                if isinstance(x, dict)
                            ][:4],
                            correction_carried=bool(_effect_correction is not None),
                            validation_error_codes=[str(x.get("code") or "") for x in _resume_errors][:8],
                            validation_error_pointers=[str(x.get("pointer") or "")[:160] for x in _resume_errors][:8],
                        )
                        _effect_correction = getattr(_resume_eval, "protocol_correction", None) or _effect_correction
                        _effect_failure_errors = _resume_errors or _effect_failure_errors
                        _effect_last_degraded_eval = _resume_eval
                        host.state.durable_run_ledger.release_validation_resume_owner(
                            _run_step_id, suspension_generation=int(_effect_suspend["suspension_generation"]),
                            resume_owner_epoch=int(_claim["resume_owner_epoch"]), outcome="CRITIC_DEGRADED",
                        )
                        continue
                    host.state.durable_run_ledger.release_validation_resume_owner(
                        _run_step_id, suspension_generation=int(_effect_suspend["suspension_generation"]),
                        resume_owner_epoch=int(_claim["resume_owner_epoch"]), outcome="SEMANTIC_RESULT",
                    )
                    _effect_eval = _resume_eval
                    _effect_recovered = True
                    host.state.metrics.inc("validation_resume_success_total")
                    _durable_run_clear_suspension(_effect_suspend, reason="effect_checkpoint_validation_recovered")
                    break

                if not _effect_recovered:
                    # Before bounded closure, retain the failed critic answer and
                    # its structured errors in the existing Primary-owned
                    # encrypted evidence store (bounded per-branch quota; GC by
                    # the existing live-reference protocol). Retention failure
                    # never blocks the control publication.
                    _final_correction = _effect_correction
                    if isinstance(_final_correction, dict) and isinstance(_effect_input_sha256, str) and len(_effect_input_sha256) == 64:
                        try:
                            _failure_rec = store_critic_protocol_failure(
                                host.state.effect_evidence_store,
                                branch_key=progress_turn["branch_key"],
                                input_sha256=_effect_input_sha256,
                                execution_id=execution_id,
                                node_id=node_id,
                                branch_id=branch_id,
                                correction=_final_correction,
                            )
                            def _persist_critic_failure_ref(_failure_rec=_failure_rec):
                                host.state.progress_ledger.attach_critic_failure_object(
                                    progress_turn["branch_key"],
                                    input_sha256=_effect_input_sha256,
                                    object_id=str(_failure_rec["object_id"]),
                                    excerpt_sha256=str(_failure_rec.get("excerpt_sha256") or ""),
                                    codes=[str(x.get("code") or "") for x in (_final_correction.get("validation_errors") or [])][:8],
                                )
                            host.state.effect_evidence_store.release_prepared_after_durable_refs(
                                [_failure_rec["object_id"]],
                                _persist_critic_failure_ref,
                            )
                            host.state.metrics.inc("critic_protocol_failure_evidence_retained_total")
                        except Exception as _retain_exc:
                            host.state.metrics.inc("critic_protocol_failure_evidence_retention_error_total")
                            log_event(
                                "critic_protocol_failure_retention_error", request_id=request_id,
                                transaction_id=transaction_id, error=type(_retain_exc).__name__,
                            )
                    _summary_error = str(getattr(_effect_last_degraded_eval, "semantic_error", None) or _effect_eval.semantic_error or "")
                    _summary_codes = ",".join(
                        [str(x.get("code") or "") for x in (_effect_failure_errors or [])][:4]
                    )
                    _terminal_not_executed(_effect_last_degraded_eval)
                    _durable_run_abort_retryable(
                        _effect_suspend,
                        code="critic_validation_resume_exhausted",
                        resume_phase="EFFECT_CHECKPOINT",
                        failure_summary=(_summary_error + ("[" + _summary_codes + "]" if _summary_codes else "")) or None,
                    )
                    return

        if not _effect_checkpoint_credit_granted:
            _effect_outcome = str(_effect_eval.outcome)
            host._lifecycle_fact("EFFECT_PROGRESS_OBSERVED",
                {"edge_transaction_id":edge_transaction_id,"request_id":request_id,"transaction_id":transaction_id,"run_step_id":_run_step_id},
                {"effect_class":_effect_outcome,"rule_version":"existing-effect-checkpoint/1"})
            host.state.metrics.inc("effect_progress_checkpoint_review_total")
            _effect_metric = {
                "EFFECT_PROGRESS_ADVANCE": "effect_progress_semantic_advance_total",
                "EFFECT_PROGRESS_STALL": "effect_progress_semantic_stall_total",
                "EFFECT_PROGRESS_CONTRADICTION": "effect_progress_semantic_contradiction_total",
                "EFFECT_PROGRESS_INSUFFICIENT_EVIDENCE": "effect_progress_insufficient_evidence_total",
            }[_effect_outcome]
            host.state.metrics.inc(_effect_metric)
            try:
                _effect_after = {
                    "previous_debt": int(_effect_observation.get("unvalidated_debt") or 0),
                    "unvalidated_debt": int(_effect_observation.get("unvalidated_debt") or 0),
                    "process_review_settled": False,
                } if _short_end_only else host.state.progress_ledger.apply_effect_progress_outcome(
                    progress_turn["branch_key"], _effect_outcome,
                    reviewed_sample_ids=[
                        str(x.get("effect_sample_id") or "")
                        for x in _effect_projection if isinstance(x, dict)
                    ],
                    snapshot_version=int(_effect_snapshot.get("review_snapshot_version") or 0),
                    input_sha256=_effect_input_sha256,
                    related_effect_refs=list(getattr(_effect_eval, "related_effect_refs", ()) or ()),
                    reused=bool(_effect_review_reused),
                    checkpoint_hash=_effect_checkpoint_hash if isinstance(_effect_checkpoint_hash, str) else None,
                )
            except Exception:
                # Settlement failed before terminal reception. The exception text
                # is not a catalog-commit result.

                _terminal_event(
                    phase="SETTLEMENT",
                    admission="NOT_EXECUTED",
                    reason="NOT_EXECUTED",
                    protocol_result="NOT_EXECUTED",
                    task_terminal_presence="UNKNOWN",
                    review_reused=bool(_effect_review_reused),
                    review_attempt="REUSED" if _effect_review_reused else "LIVE",
                    evidence_generation=int((_effect_snapshot or {}).get("review_snapshot_version") or 0),
                    record_source="NONE",
                    catalog_commit="NOT_ATTEMPTED",
                    eligibility="NOT_EVALUATED",
                    finalize_entered=False,
                    **_domain_fields(_effect_eval, consumed=not _effect_review_reused),
                )

                raise
            _missing_items = [
                dict(x) for x in (getattr(_effect_eval, "missing_evidence", ()) or ())
                if isinstance(x, dict)
            ]
            _missing_kinds = [str(x.get("kind") or "") for x in _missing_items]
            _missing_note_sha = None
            _missing_object_id = None
            if (
                _missing_items
                and not _effect_review_reused
                and isinstance(_effect_input_sha256, str)
                and len(_effect_input_sha256) == 64
            ):
                _note_rec = store_critic_missing_notes(
                    host.state.effect_evidence_store,
                    branch_key=progress_turn["branch_key"],
                    input_sha256=_effect_input_sha256,
                    execution_id=execution_id,
                    node_id=node_id,
                    branch_id=branch_id,
                    notes=_missing_items,
                    critic_fingerprint=_effect_input_sha256,
                )
                _missing_object_id = str(_note_rec["object_id"])
                _missing_note_sha = str(_note_rec.get("excerpt_sha256") or "")
                def _persist_critic_note_ref(_note_rec=_note_rec):
                    host.state.progress_ledger.attach_critic_missing_note(
                        progress_turn["branch_key"],
                        input_sha256=_effect_input_sha256,
                        object_id=str(_note_rec["object_id"]),
                        note_sha256=str(_note_rec.get("excerpt_sha256") or ""),
                        kinds=_missing_kinds,
                        count=len(_missing_items),
                    )
                host.state.effect_evidence_store.release_prepared_after_durable_refs(
                    [_note_rec["object_id"]],
                    _persist_critic_note_ref,
                )
            log_event(
                "effect_progress_checkpoint_reviewed", request_id=request_id, transaction_id=transaction_id,
                outcome=_effect_outcome, cited_effect_refs=list(_effect_eval.cited_effect_refs),
                previous_debt=int(_effect_after.get("previous_debt") or 0),
                remaining_debt=int(_effect_after.get("unvalidated_debt") or 0),
                checkpoint_hash=_effect_checkpoint_hash,
                review_input_sha256=_effect_input_sha256,
                review_reused=bool(_effect_review_reused),
                selected_sample_ids=list(_effect_snapshot.get("review_snapshot_ids") or []),
                pending_before=int(_effect_after.get("previous_debt") or 0),
                pending_after=int(_effect_after.get("unvalidated_debt") or 0),
                unreviewed_total=int(_effect_snapshot.get("unreviewed_total") or 0),
                evidence_truncated=sum(1 for x in _effect_projection if isinstance(x, dict) and x.get("evidence_truncated")),
                missing_evidence_count=len(_missing_items),
                missing_evidence_kinds=_missing_kinds,
                missing_note_sha256=_missing_note_sha,
                missing_note_object_id=_missing_object_id,
                latency_ms=int(getattr(_effect_eval, "latency_ms", 0) or 0),
            )
            _condition_ids, _goal_truncated = condition_inventory(
                list(_goal_context or []),
                truncated=bool(_goal_snapshot["truncated"]),
                integrity=str(_goal_snapshot["integrity"]),
            )
            _protocol_terminal = getattr(_effect_eval, "protocol_task_terminal_result", None) or "UNKNOWN"
            if _protocol_terminal == "REJECTED":
                # A schema or protocol failure never entered the receiver.
                # Recording it as omission would collapse two different facts.
                _task_decision_fact = {"admission": "NOT_EXECUTED", "reason": "NOT_EXECUTED", "record": None}
            else:
                _task_decision_fact = decide_task_terminal(
                getattr(_effect_eval, "task_terminal", None),
                effect_outcome=_effect_outcome,
                trusted_refs={
                    str(x.get("effect_ref"))
                    for x in _effect_projection
                    if isinstance(x, dict) and isinstance(x.get("effect_ref"), str)
                },
                goal_revision=goal_revision_of(_goal_context),
                condition_ids=_condition_ids,
                goal_truncated=_goal_truncated,
                goal_integrity=str(_goal_snapshot["integrity"]),
                goal_snapshot_id=str(_goal_snapshot["snapshot_id"]),
                branch_key=str(progress_turn["branch_key"]),
                run_step_id=str(_run_step_id),
                evidence_generation=int((_effect_snapshot or {}).get("review_snapshot_version") or 0),
                owner_epoch=int(_execution_owner_epoch),
                cancelled=bool(getattr(supervisor, "cancelled", False)),
                candidate_hash=_effect_checkpoint_hash if isinstance(_effect_checkpoint_hash, str) else None,
                review_identity=str(_effect_input_sha256 or ""),
                pending_tools=int(graph_request.get("pending_tool_call_count") or 0),
                verified_sources=list(_effect_projection or []),
            )
            _task_record = _task_decision_fact.get("record")
            _catalog_commit = "NOT_ATTEMPTED"
            _eligibility_result = "NOT_EVALUATED"
            _report_required = _task_record.get("report_required") if isinstance(_task_record, dict) else None
            _kernel_report = kernel_report_authority(record=None, committed=False, in_scope=False, eligible=None)
            if _task_record is not None:
                try:
                    host.state.progress_ledger.commit_task_terminal(progress_turn["branch_key"], _task_record)
                except Exception:
                    _catalog_commit = "FAILED"
                    _kernel_report = kernel_report_authority(
                        record=_task_record, committed=False, in_scope=True, eligible=None,
                    )
                    _terminal_event(
                        phase="CATALOG_COMMIT",
                        admission=str(_task_decision_fact.get("admission") or "UNKNOWN"),
                        reason=str(_task_decision_fact.get("reason") or "UNKNOWN"),
                        protocol_result=getattr(_effect_eval, "protocol_task_terminal_result", None) or "UNKNOWN",
                        task_terminal_presence=getattr(_effect_eval, "task_terminal_presence", None) or "UNKNOWN",
                        review_reused=bool(_effect_review_reused),
                        review_attempt="REUSED" if _effect_review_reused else "LIVE",
                        evidence_generation=int((_effect_snapshot or {}).get("review_snapshot_version") or 0),
                        record_digest=_task_record.get("digest"),
                        record_source="THIS_REVIEW",
                        catalog_commit="FAILED",
                        report_required=_report_required if isinstance(_report_required, bool) else None,
                        eligibility="NOT_EVALUATED",
                        finalize_entered=False,
                        **_kernel_report,
                        **_domain_fields(_effect_eval, consumed=not _effect_review_reused),
                    )
                    raise
                _catalog_commit = "COMMITTED"
                _kernel_report = kernel_report_authority(
                    record=_task_record, committed=True, in_scope=True, eligible=None,
                )

                _terminal_event(
                    phase="CATALOG_COMMIT",
                    admission=str(_task_decision_fact.get("admission") or "UNKNOWN"),
                    reason=str(_task_decision_fact.get("reason") or "UNKNOWN"),
                    protocol_result=getattr(_effect_eval, "protocol_task_terminal_result", None) or "UNKNOWN",
                    task_terminal_presence=getattr(_effect_eval, "task_terminal_presence", None) or "UNKNOWN",
                    review_reused=bool(_effect_review_reused),
                    review_attempt="REUSED" if _effect_review_reused else "LIVE",
                    evidence_generation=int((_effect_snapshot or {}).get("review_snapshot_version") or 0),
                    record_digest=_task_record.get("digest"),
                    record_source="THIS_REVIEW",
                    catalog_commit="COMMITTED",
                    report_required=_report_required if isinstance(_report_required, bool) else None,
                    eligibility="NOT_EVALUATED",
                    finalize_entered=False,
                    **_kernel_report,
                    **_domain_fields(_effect_eval, consumed=not _effect_review_reused),
                )

                try:
                    try:
                        _completion_remaining = float(supervisor.remaining_seconds())
                    except Exception:
                        _completion_remaining = 0.0
                    _completion_binding = freeze_completion_binding(
                        _task_record,
                        execution_id=str(execution_id or ""),
                        node_id=str(node_id or ""),
                        branch_id=str(branch_id or ""),
                        run_step_id=str(_run_step_id or ""),
                        owner_epoch=int(_execution_owner_epoch or 0),
                        sources=list(_effect_projection or []),
                        deadline_monotonic=time.monotonic() + max(0.0, _completion_remaining),
                        goal_texts=list(_goal_context or []),
                    )
                    _input_stop = user_input_proved(
                        _task_record, _sealed_execution_obligation(), _goal_context,
                    )
                    _finalize_projection = project_record(
                        _finalize_projection, _task_record, _completion_binding,
                        _sealed_execution_obligation(), _goal_context,
                    )
                    _task_reasons = ["USER_INPUT_REQUIRED"] if _input_stop else []
                    _task_decision = evaluate_terminal_eligibility(
                        _finalize_projection,
                        reason_codes=_task_reasons,
                        requires_user_input=_input_stop,
                    )
                    _eligibility_result = "ELIGIBLE" if _task_decision.eligible else "INELIGIBLE"
                    _kernel_report = kernel_report_authority(
                        record=_task_record,
                        committed=True,
                        in_scope=True,
                        eligible=_task_decision.eligible is True,
                    )
                    if _kernel_report["kernel_report_decision"] == "REQUIRED":
                        current_body, terminal_report_meta = _build_bounded_finalize(
                            reason_codes=_task_reasons,
                            incident_id=active_incident_id,
                            rejected_candidate_hash=None,
                            progress_evidence=None,
                            terminal_eligibility=_task_decision,
                            requires_user_input=_input_stop,
                        )
                        run_mode = RunMode.FINALIZE
                        _task_terminal_dispatched = True
                        log_event(
                            "task_terminal_finalize_started",
                            request_id=request_id, transaction_id=transaction_id,
                            disposition=_task_record["disposition"], digest=_task_record["digest"],
                        )
                except Exception:

                    _terminal_event(
                        phase="FINALIZE",
                        admission=str(_task_decision_fact.get("admission") or "UNKNOWN"),
                        reason=str(_task_decision_fact.get("reason") or "UNKNOWN"),
                        protocol_result=getattr(_effect_eval, "protocol_task_terminal_result", None) or "UNKNOWN",
                        task_terminal_presence=getattr(_effect_eval, "task_terminal_presence", None) or "UNKNOWN",
                        review_reused=bool(_effect_review_reused),
                        review_attempt="REUSED" if _effect_review_reused else "LIVE",
                        evidence_generation=int((_effect_snapshot or {}).get("review_snapshot_version") or 0),
                        record_digest=_task_record.get("digest"),
                        record_source="THIS_REVIEW",
                        catalog_commit="COMMITTED",
                        report_required=_report_required if isinstance(_report_required, bool) else None,
                        eligibility=_eligibility_result,
                        finalize_entered=False,
                        **_kernel_report,
                        **_domain_fields(_effect_eval, consumed=not _effect_review_reused),
                    )

                    raise
            _terminal_event(
                phase="OBSERVATION",
                admission=str(_task_decision_fact.get("admission") or "UNKNOWN"),
                reason=str(_task_decision_fact.get("reason") or "UNKNOWN"),
                protocol_result=getattr(_effect_eval, "protocol_task_terminal_result", None) or "UNKNOWN",
                task_terminal_presence=getattr(_effect_eval, "task_terminal_presence", None) or "UNKNOWN",
                review_reused=bool(_effect_review_reused),
                review_attempt="REUSED" if _effect_review_reused else "LIVE",
                evidence_generation=int((_effect_snapshot or {}).get("review_snapshot_version") or 0),
                record_digest=None if _task_record is None else _task_record.get("digest"),
                record_source="NONE" if _task_record is None else "THIS_REVIEW",
                catalog_commit=_catalog_commit,
                report_required=_report_required if isinstance(_report_required, bool) else None,
                eligibility=_eligibility_result,
                finalize_entered=bool(_task_terminal_dispatched),
                **_kernel_report,
                **_domain_fields(_effect_eval, consumed=not _effect_review_reused),
            )
            if (
                not _task_terminal_dispatched
                and _effect_outcome == "EFFECT_PROGRESS_ADVANCE"
                and active_incident_id
                and host.state.progress_ledger.is_critic_validation_pending(active_incident_id)
            ):
                if host.state.progress_ledger.resolve_incident(active_incident_id):
                    host.state.metrics.inc("critic_validation_pending_resolved_by_effect_checkpoint_total")
                active_incident_id = None
            if _task_terminal_dispatched and _effect_outcome == "EFFECT_PROGRESS_STALL":
                if not active_incident_id:
                    _stall_incident = host.state.progress_ledger.issue_effect_progress_replan(
                        turn=progress_turn,
                        reason_codes=["NO_PROGRESS"],
                        graph_signals=dict(graph_request),
                        checkpoint_hash=_effect_checkpoint_hash,
                        effect_refs=list(_effect_eval.cited_effect_refs),
                        outcome=_effect_outcome,
                    )
                    active_incident_id = _stall_incident.incident_id
                host.state.progress_ledger.issue_finalize(active_incident_id, candidate_hash=str(_task_record.get("digest") or ""))
            if not _short_end_only and not _task_terminal_dispatched and _effect_outcome in {"EFFECT_PROGRESS_STALL", "EFFECT_PROGRESS_CONTRADICTION"}:
                _effect_reasons = [
                    "NO_PROGRESS" if _effect_outcome == "EFFECT_PROGRESS_STALL" else "EVIDENCE_CONTRADICTION"
                ]
                _effect_graph_signals = dict(graph_request)
                _effect_graph_signals["incident_action_fingerprints"] = [
                    str(x.get("fingerprint_sha256"))
                    for x in _effect_snapshot.get("sample_records", [])
                    if isinstance(x, dict) and isinstance(x.get("fingerprint_sha256"), str)
                ][:16]
                _effect_incident = host.state.progress_ledger.issue_effect_progress_replan(
                    turn=progress_turn,
                    reason_codes=_effect_reasons,
                    graph_signals=_effect_graph_signals,
                    checkpoint_hash=_effect_checkpoint_hash,
                    effect_refs=list(_effect_eval.cited_effect_refs),
                    outcome=_effect_outcome,
                )
                active_incident_id = _effect_incident.incident_id
                current_body, _effect_directive_hash = build_run_control_request(
                    formal_body,
                    mode="REPLAN",
                    reason_codes=_effect_reasons,
                    incident_id=active_incident_id,
                    graph_signals=_effect_graph_signals,
                    rejected_candidate_hash=_effect_checkpoint_hash,
                    repair_packet=None,
                    grounded_repair_projection=None,
                    effect_progress_projection=_effect_projection,
                )
                host.state.progress_ledger.record_incident_directive_hash(
                    active_incident_id, _effect_directive_hash
                )
                resume_incident = _effect_incident
                run_mode = RunMode.REPLAN
                progress_incident_validation_required = False
                last_repair_signature = "effect:" + _effect_checkpoint_hash
                _effect_checkpoint_replan_prepared = True
                host.state.metrics.inc("agent_replan_started_total")
                log_event(
                    "effect_progress_grounded_replan_started", request_id=request_id, transaction_id=transaction_id,
                    incident_id=active_incident_id, outcome=_effect_outcome,
                    cited_effect_refs=list(_effect_eval.cited_effect_refs),
                    checkpoint_hash=_effect_checkpoint_hash,
                )
            elif (
                not _task_terminal_dispatched
                and _effect_outcome == "EFFECT_PROGRESS_ADVANCE"
                and isinstance(_task_record, dict)
                and _task_record.get("disposition") == "COMPLETED"
            ):
                _effect_reasons = ["FALSE_COMPLETION"]
                _effect_graph_signals = dict(graph_request)
                _effect_graph_signals["incident_action_fingerprints"] = [
                    str(x.get("fingerprint_sha256"))
                    for x in _effect_snapshot.get("sample_records", [])
                    if isinstance(x, dict) and isinstance(x.get("fingerprint_sha256"), str)
                ][:16]
                _effect_incident = host.state.progress_ledger.issue_effect_progress_replan(
                    turn=progress_turn,
                    reason_codes=_effect_reasons,
                    graph_signals=_effect_graph_signals,
                    checkpoint_hash=_effect_checkpoint_hash,
                    effect_refs=list(_effect_eval.cited_effect_refs),
                    outcome=_effect_outcome,
                )
                active_incident_id = _effect_incident.incident_id
                log_event(
                    "completion_acceptance_refused", request_id=request_id, transaction_id=transaction_id,
                    incident_id=active_incident_id, outcome=_effect_outcome,
                    disposition=_task_record.get("disposition"), digest=_task_record.get("digest"),
                )
                # A following generation can be authorized and published. That would
                # turn the refused suggestion into an ordinary answer, so this request
                # stops on the existing nonterminal control outcome.
                _send_nonterminal_candidate_failure(
                    "completion_acceptance_refused",
                    "COMPLETED suggestion has no kernel completion proof.",
                    metric="agent_replan_started_total",
                )
                return
            elif _effect_outcome == "EFFECT_PROGRESS_INSUFFICIENT_EVIDENCE":
                host.state.metrics.inc("effect_progress_validation_pending_total")

    if bool(host.state.progress_ledger.effect_progress_snapshot(progress_turn["branch_key"]).get("review_due")) and not _effect_checkpoint_handled:
        # Defensive impossible-state fence: no Primary generation may bypass a
        # due EFFECT_PROGRESS post-result checkpoint.
        host.state.metrics.inc("effect_progress_checkpoint_bypass_total")
        _finalize_request("ABORTED", "effect_progress_checkpoint_bypass")
        host._send_json(
            HTTPStatus.SERVICE_UNAVAILABLE,
            {"error": {"code": "effect_progress_checkpoint_bypass", "message": "mandatory effect-progress checkpoint was not executed"}},
            request_id,
        )
        return

    # Durable Agent Progress survives an exact HTTP retry/transcript replay.
    # Do not restart the same incident from ACT. Context Epoch is purposely
    # absent from this decision; only a new logical user turn supersedes it.
    if resume_incident is not None and not _effect_checkpoint_replan_prepared and not _task_terminal_dispatched:
        resume_signals = {
            "evidence_generation": int(resume_incident.evidence_generation),
            "verified_tool_results": [
                dict(item) for item in running.driving_results(graph_request.get("verified_tool_results", []))
                if isinstance(item, dict)
            ][:24],
            "incident_action_fingerprints": list(resume_incident.action_fingerprints)[:16],
        }
        active_incident_id = resume_incident.incident_id
        if resume_incident.state == "REPLAN_ISSUED":
            if _new_verified_tool_results > 0:
                # The one REPLAN already published a tool action and Cursor
                # returned new evidence. Let normal ACT consume that evidence,
                # but force an on-demand progress review before publication.
                # If it is still semantically defective, the new RunStep may
                # use its own one recovery slot under the verified-frontier fence.
                run_mode = RunMode.ACT
                progress_incident_validation_required = True
            else:
                run_mode = RunMode.REPLAN
        elif resume_incident.state == "FINALIZE_ISSUED":
            run_mode = RunMode.FINALIZE
        elif resume_incident.state == "DETECTED":
            run_mode = RunMode.ACT
            progress_incident_validation_required = True
        else:
            run_mode = RunMode.ACT
        if run_mode is not RunMode.ACT:
            if run_mode is RunMode.FINALIZE:
                _resume_snapshot = project_goal(formal_body, max_chars=CRITIC_GOAL_MAX_CHARS * 2)
                _resume_goal = _resume_snapshot["review_texts"]
                _resume_snap = host.state.progress_ledger.effect_progress_snapshot(progress_turn["branch_key"])
                _resume_reviewed = _resume_snap.get("reviewed_inputs") if isinstance(_resume_snap, dict) else {}
                _resume_record = None
                for _row in host.state.progress_ledger.task_terminals_for_branch(progress_turn["branch_key"]):
                    if str(_row.get("review_identity") or "") not in (_resume_reviewed or {}):
                        continue
                    _reviewed_row = (_resume_reviewed or {}).get(str(_row.get("review_identity") or ""))
                    _checkpoint = _reviewed_row.get("checkpoint_hash") if isinstance(_reviewed_row, dict) else None
                    _loss = None
                    if str(_row.get("run_step_id") or "") != str(_run_step_id):
                        _loss = host.state.durable_run_ledger.owner_loss_fact(str(_row.get("run_step_id") or ""))
                    _resume_record = restore_catalog_for_request(
                        formal_body,
                        _row,
                        branch_key=str(progress_turn["branch_key"]),
                        run_step_id=str(_run_step_id),
                        evidence_generation=int(_resume_snap.get("review_snapshot_version") or 0),
                        owner_epoch=int(_execution_owner_epoch),
                        review_identity=str(_row.get("review_identity") or ""),
                        cancelled=bool(getattr(supervisor, "cancelled", False)),
                        candidate_hash=_checkpoint if isinstance(_checkpoint, str) else None,
                        owner_loss=_loss,
                    )
                    if _resume_record is not None:
                        break
                if _resume_record is None:
                    host.state.metrics.inc("terminal_from_repair_exhaustion_without_predicate_total", 0)
                    _send_nonterminal_candidate_failure(
                        "semantic_candidate_repair_exhausted",
                        "FINALIZE_ISSUED has no task-terminal record matching the current step.",
                        metric="semantic_candidate_repair_exhausted_nonterminal_total",
                    )
                    return
                _resume_sources = [
                    dict(item) for item in (_resume_record.get("verified_sources") or []) if isinstance(item, dict)
                ]
                if not _resume_sources:
                    try:
                        _resume_sources = build_verified_effect_projection(
                            request_body=formal_body,
                            branch_key=str(progress_turn["branch_key"]),
                            sample_records=list((_resume_snap or {}).get("sample_records") or []),
                            evidence_store=host.state.effect_evidence_store,
                        )
                    except Exception:
                        _resume_sources = []
                try:
                    _resume_remaining = float(supervisor.remaining_seconds())
                except Exception:
                    _resume_remaining = 0.0
                if isinstance(_loss, dict):
                    note_ledger_handoff(_loss)
                _resume_binding = freeze_completion_binding(
                    _resume_record,
                    execution_id=str(execution_id or ""),
                    node_id=str(node_id or ""),
                    branch_id=str(branch_id or ""),
                    run_step_id=str(_run_step_id or ""),
                    owner_epoch=int(_execution_owner_epoch or 0),
                    sources=_resume_sources,
                    deadline_monotonic=time.monotonic() + max(0.0, _resume_remaining),
                    goal_texts=list(_resume_goal or []),
                    handoff=_loss if isinstance(_loss, dict) else None,
                )
                _resume_stop = user_input_proved(
                    _resume_record, _sealed_execution_obligation(), _resume_goal,
                )
                _finalize_projection = project_record(
                    _finalize_projection, _resume_record, _resume_binding,
                    _sealed_execution_obligation(), _resume_goal,
                )
                _resume_reasons = ["USER_INPUT_REQUIRED"] if _resume_stop else []
                _resume_terminal = evaluate_terminal_eligibility(
                    _finalize_projection,
                    reason_codes=_resume_reasons,
                    requires_user_input=_resume_stop,
                )
                _resume_kernel = kernel_report_authority(
                    record=_resume_record,
                    committed=True,
                    in_scope=True,
                    eligible=_resume_terminal.eligible is True,
                )
                if _resume_kernel["kernel_report_decision"] != "REQUIRED":
                    host.state.metrics.inc("terminal_from_repair_exhaustion_without_predicate_total", 0)
                    _send_nonterminal_candidate_failure(
                        "semantic_candidate_repair_exhausted",
                        "No verified task-terminal predicate exists for the prior repair state; retry requires a new semantic frontier or user turn.",
                        metric="semantic_candidate_repair_exhausted_nonterminal_total",
                    )
                    return
                current_body, terminal_report_meta = _build_bounded_finalize(
                    incident_id=active_incident_id,
                    reason_codes=_resume_reasons,
                    rejected_candidate_hash=resume_incident.last_candidate_hash,
                    terminal_eligibility=_resume_terminal,
                    progress_evidence={
                        "schema_version": PROGRESS_EVIDENCE_PROTOCOL,
                        "assessment": resume_incident.last_assessment or "REPLAN_REQUIRED",
                        "recommended_mode": "FINALIZE",
                        "reason_codes": list(resume_incident.reason_codes),
                        "verified_evidence_refs": list(resume_incident.verified_evidence_refs or []),
                        "candidate_action_refs": list(resume_incident.candidate_action_refs or []),
                        "evidence_generation": int(resume_incident.evidence_generation),
                    },
                )
                _terminal_event(
                    phase="RECOVERY",
                    admission="ACCEPTED",
                    reason="ACCEPTED",
                    protocol_result="NOT_EXECUTED",
                    task_terminal_presence="UNKNOWN",
                    review_attempt="NOT_EXECUTED",
                    evidence_generation=int(_resume_record.get("evidence_generation") or 0),
                    record_digest=_resume_record.get("digest"),
                    record_source="RESTORED_CATALOG",
                    catalog_commit="NOT_ATTEMPTED",
                    report_required=_resume_record.get("report_required") if isinstance(_resume_record.get("report_required"), bool) else None,
                    eligibility="ELIGIBLE" if _resume_terminal.eligible else "INELIGIBLE",
                    finalize_entered=True,
                    checkpoint_input_sha256=_resume_record.get("review_identity"),
                    source_run_step_id=str(_resume_record.get("run_step_id") or ""),
                    **_resume_kernel,
                )
            else:
                current_body, _resume_directive_hash = build_run_control_request(
                    formal_body,
                    mode=run_mode.value,
                    reason_codes=list(resume_incident.reason_codes) or ["PROGRESS_REPLAN_REQUIRED"],
                    incident_id=active_incident_id,
                    graph_signals=resume_signals,
                    rejected_candidate_hash=resume_incident.last_candidate_hash,
                    repair_packet=None,
                )
            host.state.metrics.inc("progress_incident_resumed_total")
            log_event(
                "progress_incident_resumed", request_id=request_id, transaction_id=transaction_id,
                incident_id=active_incident_id, progress_run_id=resume_incident.progress_run_id,
                incident_state=resume_incident.state, run_mode=run_mode.value,
            )

    if resume_incident is None and not _task_terminal_dispatched and run_mode is RunMode.ACT:
        _succ_snapshot = project_goal(formal_body, max_chars=CRITIC_GOAL_MAX_CHARS * 2)
        _succ_goal = _succ_snapshot["review_texts"]
        _succ_snap = host.state.progress_ledger.effect_progress_snapshot(progress_turn["branch_key"])
        _succ_reviewed = _succ_snap.get("reviewed_inputs") if isinstance(_succ_snap, dict) else {}
        for _row in host.state.progress_ledger.task_terminals_for_branch(progress_turn["branch_key"]):
            if str(_row.get("review_identity") or "") not in (_succ_reviewed or {}):
                continue
            if str(_row.get("run_step_id") or "") == str(_run_step_id):
                continue
            _reviewed_row = (_succ_reviewed or {}).get(str(_row.get("review_identity") or ""))
            _checkpoint = _reviewed_row.get("checkpoint_hash") if isinstance(_reviewed_row, dict) else None
            _loss = host.state.durable_run_ledger.owner_loss_fact(str(_row.get("run_step_id") or ""))
            _succ_record = restore_catalog_for_request(
                formal_body,
                _row,
                branch_key=str(progress_turn["branch_key"]),
                run_step_id=str(_run_step_id),
                evidence_generation=int(_succ_snap.get("review_snapshot_version") or 0),
                owner_epoch=int(_execution_owner_epoch),
                review_identity=str(_row.get("review_identity") or ""),
                cancelled=bool(getattr(supervisor, "cancelled", False)),
                candidate_hash=_checkpoint if isinstance(_checkpoint, str) else None,
                owner_loss=_loss,
            )
            if _succ_record is None:
                continue
            _succ_sources = [
                dict(item) for item in (_succ_record.get("verified_sources") or []) if isinstance(item, dict)
            ]
            if not _succ_sources:
                try:
                    _succ_sources = build_verified_effect_projection(
                        request_body=formal_body,
                        branch_key=str(progress_turn["branch_key"]),
                        sample_records=list((_succ_snap or {}).get("sample_records") or []),
                        evidence_store=host.state.effect_evidence_store,
                    )
                except Exception:
                    _succ_sources = []
            try:
                _succ_remaining = float(supervisor.remaining_seconds())
            except Exception:
                _succ_remaining = 0.0
            if isinstance(_loss, dict):
                note_ledger_handoff(_loss)
            _succ_binding = freeze_completion_binding(
                _succ_record,
                execution_id=str(execution_id or ""),
                node_id=str(node_id or ""),
                branch_id=str(branch_id or ""),
                run_step_id=str(_run_step_id or ""),
                owner_epoch=int(_execution_owner_epoch or 0),
                sources=_succ_sources,
                deadline_monotonic=time.monotonic() + max(0.0, _succ_remaining),
                goal_texts=list(_succ_goal or []),
                handoff=_loss if isinstance(_loss, dict) else None,
            )
            _succ_stop = user_input_proved(
                _succ_record, _sealed_execution_obligation(), _succ_goal,
            )
            _finalize_projection = project_record(
                _finalize_projection, _succ_record, _succ_binding,
                _sealed_execution_obligation(), _succ_goal,
            )
            _succ_reasons = ["USER_INPUT_REQUIRED"] if _succ_stop else []
            _succ_terminal = evaluate_terminal_eligibility(
                _finalize_projection,
                reason_codes=_succ_reasons,
                requires_user_input=_succ_stop,
            )
            _succ_kernel = kernel_report_authority(
                record=_succ_record,
                committed=True,
                in_scope=True,
                eligible=_succ_terminal.eligible is True,
            )
            if _succ_kernel["kernel_report_decision"] != "REQUIRED":
                continue
            current_body, terminal_report_meta = _build_bounded_finalize(
                incident_id=None,
                reason_codes=_succ_reasons,
                rejected_candidate_hash=None,
                terminal_eligibility=_succ_terminal,
                progress_evidence=None,
                requires_user_input=_succ_stop,
            )
            run_mode = RunMode.FINALIZE
            _task_terminal_dispatched = True
            log_event(
                "task_terminal_successor_restored",
                request_id=request_id, transaction_id=transaction_id,
                prior_step=str(_succ_record.get("run_step_id") or ""),
                disposition=_succ_record["disposition"], digest=_succ_record["digest"],
            )
            _terminal_event(
                phase="RECOVERY",
                admission="ACCEPTED",
                reason="ACCEPTED",
                protocol_result="NOT_EXECUTED",
                task_terminal_presence="UNKNOWN",
                review_attempt="NOT_EXECUTED",
                evidence_generation=int(_succ_record.get("evidence_generation") or 0),
                record_digest=_succ_record.get("digest"),
                record_source="RESTORED_CATALOG",
                catalog_commit="NOT_ATTEMPTED",
                report_required=_succ_record.get("report_required") if isinstance(_succ_record.get("report_required"), bool) else None,
                eligibility="ELIGIBLE" if _succ_terminal.eligible else "INELIGIBLE",
                finalize_entered=True,
                checkpoint_input_sha256=_succ_record.get("review_identity"),
                source_run_step_id=str(_row.get("run_step_id") or ""),
                **_succ_kernel,
            )
            break

    if not _terminal_observed["value"] and not bool(_effect_observation.get("review_due")):
        _terminal_event(
            phase="OBSERVATION",
            admission="NOT_EXECUTED",
            reason="NOT_EXECUTED",
            protocol_result="NOT_EXECUTED",
            task_terminal_presence="UNKNOWN",
            review_attempt="NOT_EXECUTED",
            evidence_generation=int(graph_request.get("evidence_generation") or 0),
            record_source="NONE",
            catalog_commit="NOT_ATTEMPTED",
            eligibility="NOT_EVALUATED",
            finalize_entered=False,
        )

    # PROGRESS_REVIEW: mandatory/AOT critic PREPARE is removed from the Golden Path.
    # Outbound is invoked only by OutboundPublicationGate.evaluate() after the
    # candidate exists and deterministic Runtime scope says semantic/progress
    # judgment is useful. This avoids critic work on ordinary L0-clean turns.
    critic_prepare_handle = None

    stream_handshake_attempted = False
    _primary_conflict_phase = {"value": "primary_call_admit"}
    _closure_force_protocol_repair = False
    _pre_queue_soft_budget = None
    _review_held_finalize_seconds = 0.0

    def _evaluation_for_admission(scope: TelemetryScope, phase: str) -> dict[str, Any]:
        """Live estimate, except the one private-thinking handoff already planned.

        The snapshot retains the original action and finalization estimates. The
        caller still passes the shorter live Step/request remainder into
        decide_primary_start. A missing or foreign snapshot is not a permit.
        """
        if not (_generation_stall_action_recovery_pending and run_mode is RunMode.PROTOCOL_REPAIR):
            return host.state.budget_telemetry.evaluate(scope)
        mode = repair_handoff_snapshot_mode()
        if mode == "live":
            return host.state.budget_telemetry.evaluate(scope)
        snapshot = _repair_handoff_snapshot["value"]
        if mode == "drop" or not repair_handoff_snapshot_matches(
            snapshot,
            run_step_id=_run_step_id,
            execution_owner_epoch=int(_execution_owner_epoch),
            scope_key=scope.key,
            endpoint=str(_run_primary_endpoint),
        ):
            raise RepairHandoffUnbound(phase)
        evaluation = snapshot["evaluation"]
        guard_ms = int(host.state.cfg.transport_guard_seconds * 1000)
        live = host.state.budget_telemetry.evaluate(scope)
        log_event(
            "primary_repair_handoff_snapshot_used",
            request_id=request_id,
            transaction_id=transaction_id,
            run_step_id=_run_step_id,
            execution_owner_epoch=int(_execution_owner_epoch),
            scope_key=scope.key,
            consumer_scope=scope.key,
            snapshot_scope=str(snapshot.get("scope_key") or ""),
            evaluation_scope=str(evaluation.get("scope") or ""),
            phase=phase,
            snapshot_admission_ms=protocol_repair_admission_ms(evaluation, guard_ms),
            live_evaluation_admission_ms=protocol_repair_admission_ms(live, guard_ms),
            plan_is_dispatch_permit=False,
        )
        return evaluation

    def _close_unbound_handoff(phase: str) -> None:
        snapshot = _repair_handoff_snapshot["value"]
        evaluation = snapshot.get("evaluation") if isinstance(snapshot, dict) else None
        consumer = host.state.budget_scope()
        guard_ms = int(host.state.cfg.transport_guard_seconds * 1000)
        live = host.state.budget_telemetry.evaluate(consumer)
        log_event(
            "primary_repair_handoff_unbound",
            request_id=request_id,
            transaction_id=transaction_id,
            run_step_id=_run_step_id,
            execution_owner_epoch=int(_execution_owner_epoch),
            phase=phase,
            consumer_scope=consumer.key,
            snapshot_scope=None if not isinstance(snapshot, dict) else snapshot.get("scope_key"),
            evaluation_scope=None if not isinstance(evaluation, dict) else evaluation.get("scope"),
            snapshot_admission_ms=None if not isinstance(evaluation, dict) else protocol_repair_admission_ms(evaluation, guard_ms),
            live_evaluation_admission_ms=protocol_repair_admission_ms(live, guard_ms),
            plan_is_dispatch_permit=False,
        )
        _close_execution_without_task_terminal(
            "primary_action_recovery_ineligible",
            "Phase-aware action recovery was not eligible for this Primary phase.",
            metric="primary_action_recovery_ineligible_total",
            terminal_reason="primary_action_recovery_ineligible",
            sink=sink,
        )
    # Only the handler drains delivery commands and writes them to its socket.
    for primary_call in (1, 2, 3, 4):
        _primary_conflict_phase["value"] = "primary_call_admit"
        try:
            supervisor.check_cancelled()
            _budget_scope = host.state.budget_scope()
            try:
                _budget_eval = _evaluation_for_admission(_budget_scope, "primary-start")
            except RepairHandoffUnbound:
                _close_unbound_handoff("primary-start")
                return
            _phase_limit_ms, _phase_limiter = phase_budget_limit(
                _step_compute_deadline_ms, supervisor.remaining_seconds(),
            )
            _step_only_remaining_ms = _step_compute_deadline_ms - int(time.time() * 1000)
            _step_only_status, _step_only_code = host.state.budget_telemetry.decide_primary_start(
                mode=run_mode.value,
                remaining_ms=_step_only_remaining_ms,
                evaluation=_budget_eval,
                transport_guard_ms=int(host.state.cfg.transport_guard_seconds * 1000),
            )
            if _phase_limiter == "request" and _step_only_status == 200 and _phase_limit_ms <= 0:
                _refuse_current_request("primary-start", _phase_limit_ms)
                return
            if _phase_limiter == "request" and _step_only_status == 200 and _phase_limit_ms > 0:
                _request_status, _request_code = host.state.budget_telemetry.decide_primary_start(
                    mode=run_mode.value,
                    remaining_ms=_phase_limit_ms,
                    evaluation=_budget_eval,
                    transport_guard_ms=int(host.state.cfg.transport_guard_seconds * 1000),
                )
                if _request_status != 200:
                    _refuse_current_request("primary-start", _phase_limit_ms)
                    return
                _hard_step_remaining_ms = _phase_limit_ms
                _budget_status, _budget_code = _request_status, _request_code
            else:
                _hard_step_remaining_ms = _phase_limit_ms
                _budget_status, _budget_code = _step_only_status, _step_only_code
            if _generation_stall_action_recovery_pending and run_mode is RunMode.PROTOCOL_REPAIR:
                log_event(
                    "primary_repair_readmission",
                    request_id=request_id,
                    transaction_id=transaction_id,
                    attempt=primary_call,
                    run_mode=run_mode.value,
                    remaining_ms=_hard_step_remaining_ms,
                    admission_status=_budget_status,
                    admission_code=_budget_code,
                    plan_is_dispatch_permit=False,
                )
            if _budget_status != 200:
                host.state.metrics.inc(f"budget_admission_{_budget_code}_total")
                log_event(
                    "budget_admission_primary_start_rejected", request_id=request_id, transaction_id=transaction_id,
                    attempt=primary_call, run_mode=run_mode.value, remaining_ms=_hard_step_remaining_ms,
                    error_code=_budget_code, budget_evaluation=_budget_eval,
                )
                if _budget_status == 410:
                    _finalize_request("ABORTED", "run_step_expired")
                    sink.post_json(status=HTTPStatus.GONE, body={"error": {"code": "run_step_expired", "message": "RunStep compute deadline expired"}}, request_id=request_id)
                else:
                    _close_execution_without_task_terminal(
                        _budget_code,
                        "RunStep remaining budget is insufficient to start Primary compute; the Step was closed without retry amplification",
                        metric=f"budget_admission_{_budget_code}_bounded_closure_total",
                        terminal_reason=_budget_code,
                    )
                return
            _this_primary_call_is_secondary = bool(_next_additional_call_is_secondary)
            try:
                _finalize_builder = None
                if run_mode is RunMode.FINALIZE:
                    _finalize_builder = (terminal_report_meta or {}).get("builder_inputs")
                _authority_fact = authority_snapshot.validate_internal_request(
                    current_body, run_mode.value, finalize_builder=_finalize_builder,
                )
                if _authority_fact.get("private_message_replacement"):
                    log_event(
                        "private_finalize_surface_accepted",
                        request_id=request_id, transaction_id=transaction_id,
                        run_mode=run_mode.value,
                        private_message_replacement=_authority_fact["private_message_replacement"],
                        messages_preserved=False,
                    )
            except AuthorityProfileError as exc:
                host.state.metrics.inc("p3_authority_invariant_violation_total")
                log_event(
                    "p3_authority_invariant_violation", request_id=request_id,
                    transaction_id=transaction_id, run_mode=run_mode.value,
                    error_code=exc.code, cursor_task_authority=False,
                    tool_execution_authority=False,
                )
                _send_nonterminal_candidate_failure(
                    "cursor_authority_profile_violation",
                    "Gateway refused an internal generation request that changed Cursor-owned authority state.",
                    metric="p3_authority_invariant_violation_nonterminal_total",
                )
                return
            attempt_obj = json.loads(current_body)
            backend_obj = backend_wire_request(
                host.state.primary_model_adapter.render_request(attempt_obj)
            )
            # Preserve explicit client cap independently of derived prequeue values.
            if 'max_completion_tokens' in attempt_obj:
                backend_obj['max_completion_tokens'] = attempt_obj['max_completion_tokens']
            _original_budget_request = dict(backend_obj)
            _output_budget_identity = (
                str(_run_primary_endpoint) + ':' +
                host.state.primary_model_contract.runtime_fingerprint + ':' +
                str(host.state.budget_scope()) + ':' +
                str(host.state.primary_compute_pool.limit))
            if run_mode in {RunMode.PROTOCOL_REPAIR, RunMode.REPLAN}:
                _repair_template = backend_obj.get("chat_template_kwargs")
                if not isinstance(_repair_template, dict) or _repair_template.get("enable_thinking") is not False:
                    raise AdapterError("corrective-output generation contract did not disable private thinking")
                host.state.metrics.inc("corrective_output_reasoning_disabled_total")
                if run_mode is RunMode.PROTOCOL_REPAIR:
                    host.state.metrics.inc("protocol_repair_reasoning_disabled_total")
                else:
                    host.state.metrics.inc("replan_reasoning_disabled_total")
            if run_mode is RunMode.FINALIZE:
                _typed_template = backend_obj.get("chat_template_kwargs")
                if not isinstance(_typed_template, dict) or _typed_template.get("enable_thinking") is not False:
                    raise AdapterError("typed-output generation contract did not disable private thinking")
                host.state.metrics.inc("terminal_report_reasoning_disabled_total")
            _dynamic_finalize_reserve_seconds = float(_budget_eval["predicted_finalize_reserve_ms"]) / 1000.0
            _phase_ceiling_seconds = max(0.0, _hard_step_remaining_ms / 1000.0)
            _bounded_request_seconds = min(supervisor.remaining_seconds(), _phase_ceiling_seconds)
            if _generation_stall_action_recovery_pending and run_mode is RunMode.PROTOCOL_REPAIR:
                # This recovery publishes an action candidate. It does not leave
                # a FINALIZE reserve, and the later review must not subtract one.
                _review_held_finalize_seconds = 0.0
                _primary_soft_budget = max(
                    0.0,
                    _bounded_request_seconds - host.state.cfg.transport_guard_seconds,
                )
            else:
                _review_held_finalize_seconds = (
                    0.0 if run_mode is RunMode.FINALIZE else _dynamic_finalize_reserve_seconds
                )
                _primary_soft_budget = primary_call_soft_budget_seconds(
                    run_mode, _bounded_request_seconds,
                    finalize_reserve_seconds=_dynamic_finalize_reserve_seconds,
                    phase_max_lease_seconds=host.state.cfg.primary_phase_max_lease_seconds,
                    transport_guard_seconds=host.state.cfg.transport_guard_seconds,
                )
            backend_obj, _output_shape = shape_nonfinalize_backend_output(
                backend_obj, run_mode, soft_budget_seconds=_primary_soft_budget,
                repair_evaluation=_budget_eval,
                transport_guard_ms=int(host.state.cfg.transport_guard_seconds * 1000),
                reserves_already_deducted=(
                    ("transport_guard",)
                    if _generation_stall_action_recovery_pending and run_mode is RunMode.PROTOCOL_REPAIR
                    else ("finalize_reserve", "transport_guard")
                ),
            )
            _effective_call_budget = _output_shape.get("effective_call_budget_seconds")
            if isinstance(_effective_call_budget, (int, float)):
                _primary_soft_budget = float(_effective_call_budget)
            if bool(_output_shape.get("changed")):
                host.state.metrics.inc("primary_nonfinalize_output_shaped_total")
                log_event(
                    "primary_nonfinalize_output_shaped",
                    request_id=request_id, transaction_id=transaction_id,
                    attempt=primary_call, run_mode=run_mode.value,
                    requested_max_tokens=_output_shape.get("requested_max_tokens"),
                    effective_max_tokens=_output_shape.get("effective_max_tokens"),
                    soft_budget_seconds=_output_shape.get("soft_budget_seconds"),
                    effective_call_budget_seconds=_output_shape.get("effective_call_budget_seconds"),
                    action_surface=_output_shape.get("action_surface"),
                    corrective_reserve_seconds=_output_shape.get("corrective_reserve_seconds"),
                    output_budget_tps=_output_shape.get("output_budget_tps"),
                    budget_token_cap=_output_shape.get("budget_token_cap"),
                    recovery_output_tokens=_output_shape.get("recovery_output_tokens"),
                    recovery_reserve_seconds=_output_shape.get("recovery_reserve_seconds"),
                    reasoning_decision_after_seconds=_output_shape.get("reasoning_decision_after_seconds"),
                    phase_enforcement=_output_shape.get("phase_enforcement"),
                    adaptive_generation_policy=ADAPTIVE_GENERATION_POLICY,
                )

            # Admission occurs before the durable Primary-call
            # accounting boundary. A rejected prompt therefore consumes zero
            # Primary ACT/REPLAN compute and cannot poison Exact-Retry counts.
            # FINALIZE keeps a null phase soft budget so another finalize reserve
            # is not subtracted. The token authority still receives the finite
            # hard remaining deadline; null is not an unlimited deadline.
            if run_mode is RunMode.FINALIZE:
                _budget_decision_seconds = float(_bounded_request_seconds)
            elif isinstance(_primary_soft_budget, (int, float)) and not isinstance(_primary_soft_budget, bool):
                _budget_decision_seconds = float(_primary_soft_budget)
            else:
                _budget_decision_seconds = None
            _depth_admission_context = None
            try:
                backend_obj, _depth_admission_context, _depth_admission = host.state.depth_admission.evaluate(
                    backend_obj,
                    run_mode=run_mode.value,
                    soft_budget_seconds=_budget_decision_seconds,
                    identity=_output_budget_identity,
                    model_output_cap=host.state.primary_model_contract.max_output_tokens,
                )
            except DepthAdmissionError as _depth_exc:
                host.state.metrics.inc("primary_depth_admission_rejected_total")
                if _depth_exc.code == "primary_depth_admission_estimator_unavailable":
                    host.state.metrics.inc("primary_depth_admission_estimator_error_total")
                if _depth_exc.code == "template_binding_rejected":
                    host.state.metrics.inc("template_binding_estimate_rejected_total")
                log_event(
                    "primary_depth_admission_rejected",
                    request_id=request_id, transaction_id=transaction_id,
                    attempt=primary_call, run_mode=run_mode.value,
                    error_code=_depth_exc.code,
                    admission=_depth_exc.telemetry,
                    cache_class=str((_depth_exc.telemetry or {}).get("cache_class") or ""),
                    warm_proven=bool((_depth_exc.telemetry or {}).get("warm_proven")),
                    time_feasibility_proven=bool((_depth_exc.telemetry or {}).get("time_feasibility_proven")),
                    primary_compute_started=False,
                )
                _close_execution_without_task_terminal(
                    _depth_exc.code,
                    _depth_exc.message,
                    metric="primary_depth_admission_bounded_closure_total",
                    terminal_reason=_depth_exc.code,
                    http_status=HTTPStatus.CONFLICT,
                )
                return
            if int(_depth_admission.get("effective_max_tokens") or 0) < int(_output_shape.get("effective_max_tokens") or 0):
                host.state.metrics.inc("primary_depth_dynamic_output_shaped_total")
            log_event(
                "primary_depth_admission",
                request_id=request_id, transaction_id=transaction_id,
                attempt=primary_call, run_mode=run_mode.value,
                admission=_depth_admission,
                cache_class=str(_depth_admission.get("cache_class") or ""),
                cache_candidate=bool(_depth_admission.get("cache_candidate")),
                warm_proven=bool(_depth_admission.get("warm_proven")),
                reuse_guarantee=str(_depth_admission.get("reuse_guarantee") or ""),
                restart_identity=str(_depth_admission.get("restart_identity") or ""),
                primary_compute_started=False,
            )

            if isinstance(_primary_soft_budget, (int, float)) and not isinstance(_primary_soft_budget, bool):
                _pre_queue_soft_budget = float(_primary_soft_budget)
            else:
                _pre_queue_soft_budget = None
            with host.state.primary_compute_pool.lease(
                check_cancelled=supervisor.check_cancelled,
                remaining_seconds=supervisor.remaining_seconds,
            ), host.state.depth_admission.output_budget.dispatch(
                identity=_output_budget_identity,
                prompt_tokens=_depth_admission.get('estimated_context_tokens'),
                mode=run_mode.value,
            ) as _output_budget_ticket:
                # Capacity wait consumes both clocks. The post-queue ceiling is
                # the shorter remaining duration. A request limit does not enter
                # the Step-only expiry gate.
                try:
                    _post_queue_scope = host.state.budget_scope()
                    _budget_eval = _evaluation_for_admission(_post_queue_scope, "post-queue")
                except RepairHandoffUnbound:
                    _close_unbound_handoff("post-queue")
                    return
                _handoff_source_scope = str(_budget_eval.get("scope") or _post_queue_scope.key)
                _handoff_source_endpoint = str(_run_primary_endpoint)
                _post_limit_ms, _post_limiter = phase_budget_limit(
                    _step_compute_deadline_ms, supervisor.remaining_seconds(),
                )
                _post_step_remaining_ms = _step_compute_deadline_ms - int(time.time() * 1000)
                _post_step_status, _post_step_code = host.state.budget_telemetry.decide_primary_start(
                    mode=run_mode.value,
                    remaining_ms=_post_step_remaining_ms,
                    evaluation=_budget_eval,
                    transport_guard_ms=int(host.state.cfg.transport_guard_seconds * 1000),
                )
                if _post_limiter == "request" and _post_step_status == 200 and _post_limit_ms <= 0:
                    _refuse_current_request("post-queue", _post_limit_ms)
                    return
                if _post_limiter == "request" and _post_step_status == 200 and _post_limit_ms > 0:
                    _post_request_status, _post_request_code = host.state.budget_telemetry.decide_primary_start(
                        mode=run_mode.value,
                        remaining_ms=_post_limit_ms,
                        evaluation=_budget_eval,
                        transport_guard_ms=int(host.state.cfg.transport_guard_seconds * 1000),
                    )
                    if _post_request_status != 200:
                        _refuse_current_request("post-queue", _post_limit_ms)
                        return
                    _post_queue_remaining_ms = _post_limit_ms
                    _post_queue_status, _post_queue_code = _post_request_status, _post_request_code
                else:
                    _post_queue_remaining_ms = _post_limit_ms
                    _post_queue_status, _post_queue_code = _post_step_status, _post_step_code
                if _post_queue_status != 200:
                    host.state.metrics.inc(f"budget_admission_{_post_queue_code}_after_capacity_wait_total")
                    if _generation_stall_action_recovery_pending and run_mode is RunMode.PROTOCOL_REPAIR:
                        log_event(
                            "budget_admission_primary_start_rejected",
                            request_id=request_id, transaction_id=transaction_id,
                            attempt=primary_call, run_mode=run_mode.value,
                            remaining_ms=_post_queue_remaining_ms, error_code=_post_queue_code,
                            budget_evaluation=_budget_eval, phase="post-queue",
                            plan_is_dispatch_permit=False,
                        )
                        _close_execution_without_task_terminal(
                            _post_queue_code,
                            "RunStep remaining budget is insufficient to start Primary compute; the Step was closed without retry amplification",
                            metric=f"budget_admission_{_post_queue_code}_bounded_closure_total",
                            terminal_reason=_post_queue_code,
                            sink=sink,
                        )
                        return
                    raise PrimaryCallBudgetExhausted(
                        run_mode.value, max(0.0, _post_queue_remaining_ms / 1000.0)
                    )
                _dynamic_finalize_reserve_seconds = float(
                    _budget_eval["predicted_finalize_reserve_ms"]
                ) / 1000.0
                _post_ceiling_seconds = max(0.0, _post_queue_remaining_ms / 1000.0)
                _post_bounded_seconds = min(supervisor.remaining_seconds(), _post_ceiling_seconds)
                if _generation_stall_action_recovery_pending and run_mode is RunMode.PROTOCOL_REPAIR:
                    _primary_soft_budget = max(
                        0.0,
                        _post_bounded_seconds - host.state.cfg.transport_guard_seconds,
                    )
                else:
                    _primary_soft_budget = primary_call_soft_budget_seconds(
                        run_mode,
                        _post_bounded_seconds,
                        finalize_reserve_seconds=_dynamic_finalize_reserve_seconds,
                        phase_max_lease_seconds=host.state.cfg.primary_phase_max_lease_seconds,
                        transport_guard_seconds=host.state.cfg.transport_guard_seconds,
                    )
                if (
                    _pre_queue_soft_budget is not None
                    and isinstance(_primary_soft_budget, (int, float))
                    and not isinstance(_primary_soft_budget, bool)
                    and _primary_soft_budget > _pre_queue_soft_budget
                ):
                    _primary_soft_budget = _pre_queue_soft_budget
                if run_mode is RunMode.FINALIZE:
                    _budget_decision_seconds = float(_post_bounded_seconds)
                elif isinstance(_primary_soft_budget, (int, float)) and not isinstance(_primary_soft_budget, bool):
                    _budget_decision_seconds = float(_primary_soft_budget)
                else:
                    _budget_decision_seconds = None
                _before_observation_soft = _primary_soft_budget
                _before_observation_decision = _budget_decision_seconds

                def _refresh_budget_after_observation() -> float | None:
                    """Re-read the original deadline after cache probes return.

                    The value passed into admission before those probes is not
                    reused. A tighter remainder can refuse the phase or the
                    cold cost. It cannot restore the pre-observation duration.
                    """
                    supervisor.check_cancelled()
                    try:
                        _fresh_eval = _evaluation_for_admission(host.state.budget_scope(), "post-observation")
                    except RepairHandoffUnbound as unbound_exc:
                        raise DepthAdmissionError(
                            "primary_action_recovery_ineligible",
                            "Phase-aware action recovery was not eligible for this Primary phase.",
                            {"queue_phase": "post-observation"},
                        ) from unbound_exc
                    _fresh_limit_ms, _fresh_limiter = phase_budget_limit(
                        _step_compute_deadline_ms, supervisor.remaining_seconds(),
                    )
                    _fresh_step_remaining_ms = _step_compute_deadline_ms - int(time.time() * 1000)
                    _fresh_step_status, _fresh_step_code = host.state.budget_telemetry.decide_primary_start(
                        mode=run_mode.value,
                        remaining_ms=_fresh_step_remaining_ms,
                        evaluation=_fresh_eval,
                        transport_guard_ms=int(host.state.cfg.transport_guard_seconds * 1000),
                    )
                    if _fresh_limiter == "request" and _fresh_step_status == 200 and _fresh_limit_ms <= 0:
                        raise DepthAdmissionError(
                            "gateway_deadline_exceeded",
                            "current request deadline expired during cache observation",
                            {"remaining_ms": int(_fresh_limit_ms), "limiter": "request", "queue_phase": "post-observation"},
                        )
                    if _fresh_limiter == "request" and _fresh_step_status == 200 and _fresh_limit_ms > 0:
                        _fresh_status, _fresh_code = host.state.budget_telemetry.decide_primary_start(
                            mode=run_mode.value,
                            remaining_ms=_fresh_limit_ms,
                            evaluation=_fresh_eval,
                            transport_guard_ms=int(host.state.cfg.transport_guard_seconds * 1000),
                        )
                    else:
                        _fresh_status, _fresh_code = _fresh_step_status, _fresh_step_code
                        _fresh_limit_ms = _fresh_step_remaining_ms if _fresh_limiter != "request" else _fresh_limit_ms
                    if _fresh_status != 200:
                        _reserve = float(_fresh_eval["predicted_finalize_reserve_ms"]) / 1000.0
                        _ceiling = max(0.0, float(_fresh_limit_ms) / 1000.0)
                        _bounded_now = min(supervisor.remaining_seconds(), _ceiling)
                        _soft_now = primary_call_soft_budget_seconds(
                            run_mode, _bounded_now,
                            finalize_reserve_seconds=_reserve,
                            phase_max_lease_seconds=host.state.cfg.primary_phase_max_lease_seconds,
                            transport_guard_seconds=host.state.cfg.transport_guard_seconds,
                        )
                        raise DepthAdmissionError(
                            _fresh_code,
                            "remaining budget after cache observation cannot start this phase",
                            {
                                "remaining_ms": int(_fresh_limit_ms),
                                "limiter": _fresh_limiter,
                                "queue_phase": "post-observation",
                                "refreshed_soft_seconds": None if _soft_now is None else round(float(_soft_now), 3),
                                "refreshed_hard_remaining_seconds": round(_bounded_now, 3),
                            },
                        )
                    _reserve = float(_fresh_eval["predicted_finalize_reserve_ms"]) / 1000.0
                    _ceiling = max(0.0, float(_fresh_limit_ms) / 1000.0)
                    _bounded_now = min(supervisor.remaining_seconds(), _ceiling)
                    if _generation_stall_action_recovery_pending and run_mode is RunMode.PROTOCOL_REPAIR:
                        _soft_now = max(0.0, _bounded_now - host.state.cfg.transport_guard_seconds)
                    else:
                        _soft_now = primary_call_soft_budget_seconds(
                            run_mode, _bounded_now,
                            finalize_reserve_seconds=_reserve,
                            phase_max_lease_seconds=host.state.cfg.primary_phase_max_lease_seconds,
                            transport_guard_seconds=host.state.cfg.transport_guard_seconds,
                        )
                    if run_mode is RunMode.FINALIZE:
                        refreshed_seconds = float(_bounded_now)
                        if isinstance(_before_observation_decision, (int, float)) and not isinstance(_before_observation_decision, bool):
                            refreshed_seconds = min(refreshed_seconds, float(_before_observation_decision))
                        return refreshed_seconds
                    if isinstance(_soft_now, (int, float)) and not isinstance(_soft_now, bool):
                        refreshed_seconds = float(_soft_now)
                    else:
                        return None
                    if isinstance(_before_observation_soft, (int, float)) and not isinstance(_before_observation_soft, bool):
                        refreshed_seconds = min(refreshed_seconds, float(_before_observation_soft))
                    return refreshed_seconds

                try:
                    _final_budget_request, _final_output_decision = host.state.depth_admission.readmit_before_dispatch(
                        _original_budget_request, mode=run_mode.value,
                        soft_seconds=_budget_decision_seconds, admission=_depth_admission,
                        identity=_output_budget_identity, ticket=_output_budget_ticket,
                        model_output_cap=host.state.primary_model_contract.max_output_tokens,
                        observation_remaining_seconds=supervisor.remaining_seconds(),
                        refresh_budget=_refresh_budget_after_observation)
                except DepthAdmissionError as exc:
                    _refusal_status = {
                        "run_step_expired": HTTPStatus.GONE,
                        "gateway_deadline_exceeded": HTTPStatus.GATEWAY_TIMEOUT,
                        "insufficient_request_budget": HTTPStatus.SERVICE_UNAVAILABLE,
                        "insufficient_run_step_budget": HTTPStatus.SERVICE_UNAVAILABLE,
                        "insufficient_finalize_budget": HTTPStatus.SERVICE_UNAVAILABLE,
                    }.get(exc.code, HTTPStatus.CONFLICT)
                    log_event(
                        "cache_readmit_refused",
                        request_id=request_id, transaction_id=transaction_id,
                        attempt=primary_call, run_mode=run_mode.value,
                        error_code=exc.code,
                        cache_class="cold", warm_proven=False,
                        reuse_guarantee="unavailable",
                        restart_identity="unavailable",
                        observation_elapsed_seconds=exc.telemetry.get("observation_elapsed_seconds"),
                        refreshed_soft_seconds=exc.telemetry.get("refreshed_soft_seconds"),
                        refreshed_hard_remaining_seconds=exc.telemetry.get("refreshed_hard_remaining_seconds"),
                        remaining_ms=exc.telemetry.get("remaining_ms"),
                        pre_observation_soft_seconds=None if _before_observation_soft is None else round(float(_before_observation_soft), 3),
                        primary_compute_started=False,
                    )
                    _close_execution_without_task_terminal(
                        exc.code, exc.message,
                        metric="primary_depth_admission_bounded_closure_total",
                        terminal_reason=exc.code,
                        http_status=_refusal_status,
                        sink=sink,
                    )
                    return
                log_event(
                    "cache_readmit_before_dispatch",
                    request_id=request_id, transaction_id=transaction_id,
                    attempt=primary_call, run_mode=run_mode.value,
                    pre_queue_cache_class=str(_final_output_decision.get("pre_queue_cache_class") or ""),
                    cache_class=str(_final_output_decision.get("cache_class") or ""),
                    cache_candidate=bool(_final_output_decision.get("cache_candidate")),
                    warm_proven=bool(_final_output_decision.get("warm_proven")),
                    reuse_guarantee=str(_final_output_decision.get("reuse_guarantee") or ""),
                    restart_identity=str(_final_output_decision.get("restart_identity") or ""),
                    cold_cost_source=str(_final_output_decision.get("cold_cost_source") or ""),
                    cache_revoke_reasons=[str(item) for item in (_final_output_decision.get("cache_revoke_reasons") or [])],
                    prefill_reserve_seconds=_final_output_decision.get("prefill_reserve_seconds"),
                    effective_max_tokens=_final_output_decision.get("effective_max_tokens"),
                    observation_elapsed_seconds=_final_output_decision.get("observation_elapsed_seconds"),
                    dispatch_budget_seconds=_final_output_decision.get("dispatch_budget_seconds"),
                    pre_observation_soft_seconds=None if _before_observation_soft is None else round(float(_before_observation_soft), 3),
                )
                if run_mode is not RunMode.FINALIZE:
                    _dispatch_budget = _final_output_decision.get("dispatch_budget_seconds")
                    if isinstance(_dispatch_budget, (int, float)) and not isinstance(_dispatch_budget, bool):
                        _primary_soft_budget = float(_dispatch_budget)
                _prior_tokens = _depth_admission.get("effective_max_tokens")
                _next_tokens = _final_budget_request.get("max_tokens")
                if (
                    isinstance(_prior_tokens, int) and not isinstance(_prior_tokens, bool)
                    and isinstance(_next_tokens, int) and not isinstance(_next_tokens, bool)
                    and _next_tokens > _prior_tokens
                ):
                    _next_tokens = _prior_tokens
                    _final_budget_request["max_tokens"] = _prior_tokens
                    _final_output_decision["effective_max_tokens"] = _prior_tokens
                    _final_output_decision["post_queue_tightened"] = True
                _client_output_cap = None
                for _cap_key in ("max_tokens", "max_completion_tokens"):
                    _cap_value = _original_budget_request.get(_cap_key)
                    if isinstance(_cap_value, int) and not isinstance(_cap_value, bool) and _cap_value > 0:
                        _client_output_cap = _cap_value if _client_output_cap is None else min(_client_output_cap, _cap_value)
                if (
                    isinstance(_client_output_cap, int)
                    and isinstance(_next_tokens, int) and not isinstance(_next_tokens, bool)
                    and _next_tokens > _client_output_cap
                ):
                    _next_tokens = _client_output_cap
                    _final_budget_request["max_tokens"] = _client_output_cap
                    _final_output_decision["effective_max_tokens"] = _client_output_cap
                    _final_output_decision["client_cap_preserved"] = True
                if isinstance(_next_tokens, int) and not isinstance(_next_tokens, bool):
                    backend_obj['max_tokens'] = _next_tokens
                    backend_obj.pop('max_completion_tokens', None)
                if run_mode is RunMode.FINALIZE:
                    # No tokenizer bound to this model is available. Byte length
                    # is not a token minimum, so the decided allowance is sent.
                    # A truncated or invalid envelope fails the existing report check.
                    _final_output_decision["typed_output_token_fit"] = "unproven"
                backend_obj, _post_queue_shape = shape_nonfinalize_backend_output(
                    backend_obj, run_mode, soft_budget_seconds=_primary_soft_budget,
                    decision=_final_output_decision,
                    repair_evaluation=_budget_eval,
                    transport_guard_ms=int(host.state.cfg.transport_guard_seconds * 1000),
                    reserves_already_deducted=(
                        ("transport_guard",)
                        if _generation_stall_action_recovery_pending and run_mode is RunMode.PROTOCOL_REPAIR
                        else ("finalize_reserve", "transport_guard")
                    ),
                )
                log_event('primary_output_budget_decision',
                          request_id=request_id, transaction_id=transaction_id,
                          attempt=primary_call, run_mode=run_mode.value,
                          **{k: v for k, v in _final_output_decision.items() if k != 'mode'})
                _effective_call_budget = _post_queue_shape.get("effective_call_budget_seconds")
                if isinstance(_effective_call_budget, (int, float)):
                    _primary_soft_budget = float(_effective_call_budget)
                if bool(_post_queue_shape.get("changed")):
                    host.state.metrics.inc("primary_output_reshaped_after_capacity_wait_total")

                # The success stream is a publication boundary.  Do not
                # cross it until semantic admission, budget admission and
                # physical Primary capacity are all owned.  A request that
                # expires in the capacity queue therefore remains a normal
                # HTTP error instead of a silent, already-open SSE stream.
                if client_requested_stream and not stream_handshake_attempted:
                    stream_handshake_attempted = True
                    try:
                        supervisor.check_cancelled()
                        sink.post_stream_handshake()
                    except RequestCancelled as exc:
                        _finalize_request("ABORTED", exc.reason)
                        if exc.source in {"deadline", "janitor_deadline"}:
                            try:
                                if _run_step_deadline_is_binding:
                                    sink.post_json(status=HTTPStatus.GONE, body={"error": {"code": "run_step_expired", "message": "RunStep compute deadline expired"}}, request_id=request_id)
                                else:
                                    sink.post_json(status=HTTPStatus.GATEWAY_TIMEOUT, body={"error": {"code": "gateway_deadline_exceeded", "message": "request deadline exceeded"}}, request_id=request_id)
                            except Exception:
                                pass
                        return
                    except (BrokenPipeError, ConnectionResetError, OSError) as exc:
                        # Hop transport vanished after owner acquisition. This is
                        # a detach, not RunStep cancellation. Compute continues
                        # under the same owner and the handshake is not retried.
                        try:
                            with host.state.durable_run_runtime.delivery_guard(_run_step_id):
                                host.state.durable_run_ledger.detach(
                                    _run_step_id, attachment_id=str(_attachment["attachment_id"]),
                                    attachment_epoch=int(_attachment["attachment_epoch"]),
                                    reason="write_failure",
                                    expected_agent_run_id=str(_ledger_result["agent_run_id"]),
                                    expected_edge_transaction_id=edge_transaction_id,
                                )
                        except Exception:
                            pass
                        sink.stream_handshake_started = False
                        host.state.metrics.inc("stream_handshake_detached_total")
                        log_event("stream_handshake_detached", request_id=request_id, run_step_id=_run_step_id, error=type(exc).__name__)
                    except Exception as exc:
                        _finalize_request("ABORTED", f"stream_handshake_failed_{type(exc).__name__}")
                        return

                host.state.compute_reuse_observer.observe_preflight(
                    request_id=request_id,
                    transaction_id=transaction_id,
                    execution_id=execution_id,
                    node_id=node_id,
                    branch_id=branch_id,
                    attempt=primary_call,
                    original_body=bridge_result.original_body,
                    formal_obj=attempt_obj,
                    backend_obj=backend_obj,
                    contract_hash=getattr(bridge_result, "contract_hash", None),
                    source_pack_sha256=bridge_result.envelope_metadata.get("source_pack_sha256"),
                )
                backend_body = compact_json(backend_obj)
                if backend_body != current_body:
                    host.state.metrics.inc("primary_backend_request_adapter_total")
                _reader_hard_budget = max(
                    0.0,
                    supervisor.remaining_seconds() - host.state.cfg.transport_guard_seconds,
                )
                if isinstance(_primary_soft_budget, (int, float)) and not isinstance(_primary_soft_budget, bool):
                    # The post-observation decision already removed tail and
                    # observation time. The reader must not grow back to the
                    # earlier hard horizon.
                    _reader_hard_budget = min(_reader_hard_budget, float(_primary_soft_budget))
                _repair_horizon = _reader_hard_budget
                _reader_hard_budget = max(PRIMARY_SOFT_TIMEOUT_MIN_SECONDS, _reader_hard_budget)
                _post_queue_shape = apply_reader_repair_plan(
                    _post_queue_shape,
                    horizon_seconds=_repair_horizon,
                    evaluation=_budget_eval if run_mode is RunMode.ACT else None,
                    transport_guard_ms=int(host.state.cfg.transport_guard_seconds * 1000),
                    reserves_already_deducted=("finalize_reserve", "transport_guard"),
                )
                log_event(
                    "primary_call_liveness_budget",
                    request_id=request_id,
                    transaction_id=transaction_id,
                    attempt=primary_call,
                    run_mode=run_mode.value,
                    soft_budget_seconds=None if _primary_soft_budget is None else round(_primary_soft_budget, 3),
                    hard_remaining_seconds=round(supervisor.remaining_seconds(), 3),
                    reader_hard_budget_seconds=round(_reader_hard_budget, 3),
                    finalize_reserve_seconds=round(_dynamic_finalize_reserve_seconds, 3),
                    minimum_usable_act_seconds=round(float(_budget_eval["minimum_usable_act_ms"]) / 1000.0, 3),
                    repair_feasible=_post_queue_shape.get("repair_feasible"),
                    repair_window_start_seconds=_post_queue_shape.get("reasoning_decision_after_seconds"),
                    repair_window_end_seconds=_post_queue_shape.get("repair_window_end_seconds"),
                    repair_admission_ms=_post_queue_shape.get("repair_admission_ms"),
                    repair_required_horizon_seconds=_post_queue_shape.get("repair_required_horizon_seconds"),
                    repair_handoff_width_seconds=_post_queue_shape.get("repair_handoff_width_seconds"),
                    repair_inequality=_post_queue_shape.get("repair_inequality"),
                    repair_plan_is_dispatch_permit=False,
                )
                if (
                    run_mode is RunMode.ACT
                    and primary_call == 1
                    and repair_handoff_snapshot_mode() != "live"
                    and isinstance(_budget_eval, dict)
                ):
                    if repair_handoff_snapshot_mode() == "relabel":
                        _label_scope = host.state.budget_scope().key
                        _label_endpoint = str(_run_primary_endpoint)
                    else:
                        _label_scope = _handoff_source_scope
                        _label_endpoint = _handoff_source_endpoint
                    _frozen_eval = freeze_repair_handoff_evaluation(_budget_eval)
                    _repair_handoff_snapshot["value"] = {
                        "run_step_id": _run_step_id,
                        "execution_owner_epoch": int(_execution_owner_epoch),
                        "scope_key": _label_scope,
                        "endpoint": _label_endpoint,
                        "evaluation": _frozen_eval,
                    }
                    log_event(
                        "primary_repair_handoff_snapshot_bound",
                        request_id=request_id,
                        transaction_id=transaction_id,
                        run_step_id=_run_step_id,
                        execution_owner_epoch=int(_execution_owner_epoch),
                        scope_key=_label_scope,
                        evaluation_scope=str(_frozen_eval.get("scope") or ""),
                        repair_admission_ms=protocol_repair_admission_ms(
                            _frozen_eval, int(host.state.cfg.transport_guard_seconds * 1000),
                        ),
                        plan_is_dispatch_permit=False,
                    )
                # Primary-call authority is consumed only after every semantic,
                # budget and physical-capacity gate has admitted this dispatch.
                if host.state.model_dispatch_block_reason:
                    host.state.metrics.inc("owner_loss_dispatch_denied_total")
                    _finalize_request("ABORTED", "owner_loss_reconcile_unclosed")
                    sink.post_json(status=HTTPStatus.CONFLICT, body={"error": {
                        "code": "owner_loss_reconcile_unclosed",
                        "message": "boot owner-loss reconcile did not establish a dispatch fence",
                    }}, request_id=request_id)
                    return
                try:
                    if primary_call == 1:
                        host.state.durable_run_ledger.record_initial_primary_call(
                            _run_step_id, _execution_owner_epoch, mode=run_mode.value,
                        )
                    else:
                        host.state.durable_run_ledger.record_additional_primary_call(
                            _run_step_id,
                            _execution_owner_epoch,
                            mode=run_mode.value,
                            secondary_semantic_repair=_this_primary_call_is_secondary,
                        )
                except RunOwnerConflict as admit_exc:
                    if "owner_loss_reconcile_unclosed" not in str(admit_exc):
                        raise
                    host.state.metrics.inc("owner_loss_dispatch_denied_total")
                    _finalize_request("ABORTED", "owner_loss_reconcile_unclosed")
                    sink.post_json(status=HTTPStatus.CONFLICT, body={"error": {
                        "code": "owner_loss_reconcile_unclosed",
                        "message": "boot owner-loss reconcile did not clear this step for a new model call",
                    }}, request_id=request_id)
                    return
                _core_started = host.state.core.start_primary(transaction_id, run_mode)
                log_event(
                    "primary_call_admitted",
                    request_id=request_id,
                    transaction_id=transaction_id,
                    run_step_id=_run_step_id,
                    attempt=primary_call,
                    run_mode=run_mode.value,
                    core_state=_core_started.get("state"),
                    core_primary_calls=_core_started.get("primary_calls"),
                    core_recovery_used=_core_started.get("recovery_used"),
                    core_secondary_recovery_used=_core_started.get("secondary_recovery_used"),
                    core_secondary_recovery_pending=_core_started.get("secondary_recovery_pending"),
                    secondary_semantic_repair=bool(_this_primary_call_is_secondary),
                    phase=_primary_conflict_phase["value"],
                )
                _next_additional_call_is_secondary = False
                _recovery_dispatch_pending = bool(
                    _generation_stall_action_recovery_pending and run_mode is RunMode.PROTOCOL_REPAIR
                )
                _generation_stall_action_recovery_pending = False
                _output_budget_ticket.started = True
                _backend_wall_started = time.monotonic()
                host.set_phase("generate")

                def _observe_primary_send() -> None:
                    _primary_conflict_phase["value"] = "after_upstream_send"
                    host.session.record_send()
                    if _recovery_dispatch_pending:
                        host.state.metrics.inc("primary_action_recovery_dispatched_total")
                        log_event(
                            "primary_action_recovery_dispatched",
                            request_id=request_id,
                            transaction_id=transaction_id,
                            attempt=primary_call,
                            run_mode=run_mode.value,
                            plan_is_dispatch_permit=False,
                        )

                try:
                    candidate, _phase_observation = read_primary_candidate_with_soft_budget(
                        _run_primary_endpoint,
                        host.state.cfg.formal_timeout_seconds,
                        backend_binding_upstream_path(backend_body, host.path), host.headers, backend_body,
                        min(host.state.cfg.max_out_bytes, host.state.outbound_gate.max_candidate_bytes),
                        supervisor=supervisor,
                        run_mode=run_mode,
                        budget_seconds=_primary_soft_budget,
                        hard_budget_seconds=_reader_hard_budget,
                        phase_contract=_post_queue_shape,
                        archive_context={"request_id": request_id, "transaction_id": transaction_id,
                                         "edge_transaction_id": edge_transaction_id, "run_step_id": _run_step_id,
                                         "attempt": primary_call, "run_mode": run_mode.value},
                        send_observer=_observe_primary_send,
                    )
                except BindingWireError as exc:
                    _send_nonterminal_candidate_failure(
                        "template_binding_rejected",
                        "template binding rejected before generation: " + exc.code,
                        metric="template_binding_rejected_total",
                    )
                    return
                if candidate.status == 200:
                    _output_budget_ticket.timing = host.state.compute_reuse_observer._extract_timings(candidate)
                log_event(
                    "primary_generation_phase_observation",
                    request_id=request_id,
                    transaction_id=transaction_id,
                    attempt=primary_call,
                    run_mode=run_mode.value,
                    observation=_phase_observation,
                )
            host.state.metrics.inc("primary_transport_response_complete_total")
            log_event(
                "primary_egress_transport_outcome",
                request_id=request_id,
                transaction_id=transaction_id,
                run_step_id=_run_step_id,
                attempt=primary_call,
                run_mode=run_mode.value,
                dispatch_outcome=DispatchOutcome.RESPONSE_COMPLETE.value,
                transport_phase="RESPONSE_BODY_COMPLETE",
            )
            _upstream_candidate_raw_sha256 = candidate.upstream_raw_sha256
            _backend_wall_ms = (time.monotonic() - _backend_wall_started) * 1000.0
            supervisor.check_cancelled()
            candidate = require_success_backend_candidate(
                candidate,
                tools_present=bool(isinstance(attempt_obj, dict) and attempt_obj.get("tools")),
            )
            _backend_timing_event = host.state.compute_reuse_observer.observe_backend(
                request_id=request_id, transaction_id=transaction_id,
                execution_id=execution_id, node_id=node_id, branch_id=branch_id,
                attempt=primary_call, candidate=candidate,
                backend_wall_ms=_backend_wall_ms,
            )
            if _backend_timing_event.get('finish_reason') == 'length':
                _length_kind = (
                    'tool_arguments_truncated' if _phase_observation.get('tool_fragments', 0) else
                    'public_text_truncated' if _phase_observation.get('visible_chars', 0) else
                    'reasoning_only_exhausted' if _phase_observation.get('reasoning_chars', 0) else
                    'output_length_exhausted')
                log_event('primary_output_budget_exhaustion', request_id=request_id,
                          transaction_id=transaction_id, attempt=primary_call,
                          run_mode=run_mode.value, exhaustion_kind=_length_kind,
                          completion_tokens=_backend_timing_event.get('usage_completion_tokens'),
                          effective_max_tokens=backend_obj.get('max_tokens'))
            host.state.budget_telemetry.observe_backend(
                _budget_scope, mode=run_mode.value,
                backend_wall_ms=float(_backend_timing_event["backend_wall_ms"])
                    if isinstance(_backend_timing_event.get("backend_wall_ms"), (int, float)) else None,
                queue_admission_upper_bound_ms=float(_backend_timing_event["queue_admission_upper_bound_ms"])
                    if isinstance(_backend_timing_event.get("queue_admission_upper_bound_ms"), (int, float)) else None,
            )
            try:
                _depth_history = host.state.depth_admission.commit_success(
                    _depth_admission_context, _backend_timing_event
                )
                log_event(
                    "primary_depth_admission_history",
                    request_id=request_id, transaction_id=transaction_id,
                    attempt=primary_call, run_mode=run_mode.value,
                    **_depth_history,
                )
            except Exception as _depth_history_exc:
                # History is an optimization input. Failure only makes future
                # admission fall back to conservative cold-prompt prediction.
                host.state.metrics.inc("primary_depth_history_commit_error_total")
                log_event(
                    "primary_depth_admission_history_error",
                    request_id=request_id, transaction_id=transaction_id,
                    attempt=primary_call, error=type(_depth_history_exc).__name__,
                )
            if not candidate.is_stream:
                wire_payload = json.loads(candidate.body)
                normalized_payload = host.state.primary_model_adapter.normalize_nonstream_response_wire(wire_payload, attempt_obj)
                normalized_body = compact_json(normalized_payload)
                if normalized_body != candidate.body:
                    candidate = Candidate(
                        body=normalized_body, status=candidate.status, reason=candidate.reason,
                        headers=candidate.headers, content_type=candidate.content_type, is_stream=False,
                        sse_terminal_normalized=candidate.sse_terminal_normalized,
                        private_reasoning_stripped_fields=candidate.private_reasoning_stripped_fields,
                    )
                    host.state.metrics.inc("primary_backend_response_adapter_total")
            candidate = prepare_candidate(candidate, host.state.cfg.private_reasoning_mode)
            candidate = normalize_candidate_model(candidate, str(model_alias["requested_model"]))
            if candidate.is_stream and not stream_candidate_complete(candidate):
                raise IncompletePrimaryCandidate(
                    "Primary SSE was not protocol-complete after deterministic terminal normalization"
                )
            terminal_report_value: dict[str, Any] | None = None
            if run_mode is RunMode.FINALIZE:
                if terminal_report_meta is None:
                    raise RuntimeError("terminal report metadata missing")
                candidate, terminal_report_value = normalize_terminal_report_candidate(
                    candidate,
                    projection=terminal_report_meta["projection"],
                )
                _predicate = str(terminal_report_meta.get("terminal_predicate") or NOT_TERMINAL)
                try:
                    require_terminal_outcome(_predicate, str(terminal_report_value.get("outcome") or ""))
                except ValueError as exc:
                    if _predicate not in {COMPLETION_PROVED, BLOCKER_PROVED, USER_INPUT_REQUIRED_PROVED}:
                        host.state.metrics.inc("task_terminal_without_verified_predicate_total")
                        raise TerminalReportError("TASK_TERMINAL_WITHOUT_VERIFIED_PREDICATE") from exc
                    host.state.metrics.inc("terminal_predicate_outcome_mismatch_total")
                    raise TerminalReportError("TERMINAL_PREDICATE_OUTCOME_MISMATCH") from exc
                candidate = project_terminal_report_for_client_stream(
                    candidate, client_requested_stream=client_requested_stream
                )
                if client_requested_stream:
                    host.state.metrics.inc("terminal_report_stream_projection_total")
                host.state.metrics.inc("terminal_report_backend_valid_total")
                log_event(
                    "terminal_report_backend_valid", request_id=request_id, transaction_id=transaction_id,
                    outcome=terminal_report_value.get("outcome"),
                    terminal_context_sha256=terminal_report_meta.get("context_sha256"),
                )
            if candidate.sse_terminal_normalized:
                host.state.metrics.inc("sse_synthetic_terminal_total")
            if candidate.private_reasoning_stripped_fields:
                host.state.metrics.inc("private_reasoning_stripped_fields_total", candidate.private_reasoning_stripped_fields)
            host.state.metrics.inc("formal_requests_total")
            log_event(
                "primary_attempt_completed",
                request_id=request_id, transaction_id=transaction_id,
                execution_id=execution_id, node_id=node_id, branch_id=branch_id,
                attempt=primary_call, run_mode=run_mode.value,
                candidate_sha256=hashlib.sha256(candidate.body).hexdigest(),
                upstream_candidate_raw_sha256=_upstream_candidate_raw_sha256,
                candidate_bytes=len(candidate.body),
                private_reasoning_stripped_fields=candidate.private_reasoning_stripped_fields,
            )
            host.state.core.candidate_ready(transaction_id, candidate.body)
            host.state.durable_run_ledger.mark_reviewing(
                _run_step_id,
                _execution_owner_epoch,
                candidate_hash=hashlib.sha256(candidate.body).hexdigest(),
            )
            host.state.core.start_review(transaction_id)
            candidate_view = candidate_snapshot(candidate)
            graph_signals = host.state.execution_graph.candidate_signals(
                execution_id=execution_id, node_id=node_id, branch_id=branch_id,
                candidate_tool_calls=candidate_view.get("tool_calls", []) if isinstance(candidate_view.get("tool_calls"), list) else [],
                candidate_text=str(candidate_view.get("content") or ""),
                request_new_tool_results=int(graph_request.get("new_tool_results") or 0),
                user_explicit_retry=bool(graph_request.get("user_explicit_retry")),
                current_turn_target_reread=bool(graph_request.get("current_turn_target_reread")),
                current_turn_requested_objects=graph_request.get("current_turn_requested_objects") or [],
                natural_language_repeat_review=bool(graph_request.get("natural_language_repeat_review")),
            )
            graph_signals["verified_tool_results"] = [
                dict(item) for item in running.driving_results(graph_request.get("verified_tool_results", [])) if isinstance(item, dict)
            ][:24]
            graph_signals["tool_effect_profiles"] = profiles_for_request(attempt_obj)
            # PROGRESS_REVIEW progress-review scheduling is anchored to the durable RunStep
            # ordinal, not the model-visible transcript. Context compaction may
            # summarize/remove old assistant/tool messages, but it cannot reset
            # semantic continuation depth inside the AgentRun. Exact retry reuses
            # the same RunStep and therefore cannot advance this checkpoint.
            graph_signals["progress_checkpoint_ordinal"] = int(_ledger_result.get("step_ordinal") or 0)
            graph_signals["progress_incident_validation_required"] = bool(progress_incident_validation_required)
            graph_signals["evidence_gain_early_review_due"] = bool(_evidence_gain.get("early_review_due"))
            _qa_path = classify_client_candidate(
                request=_client_canonical_request,
                candidate_has_tool_call=bool(candidate_view.get("tool_calls")),
                candidate_fully_normalized=True,
                new_verified_tool_results=_new_verified_tool_results,
                active_progress_incident_same_lineage=active_incident_id is not None,
                current_tool_result_frontier_present=bool(graph_request.get("verified_tool_results")),
                pending_tool_owner_count_same_lineage=int(graph_signals.get("pending_tool_call_count") or 0),
                frontier_ambiguity=False,
            )
            graph_signals["qa_review_path"] = _qa_path.value
            if _qa_path is ReviewPath.HARD_BYPASS:
                host.state.metrics.inc("qa_hard_bypass_selected_total")
            elif _qa_path is ReviewPath.CHEAP_REVIEW:
                host.state.metrics.inc("qa_cheap_review_selected_total")
            else:
                host.state.metrics.inc("qa_full_review_selected_total")
            last_graph_signals = graph_signals

            if run_mode is RunMode.FINALIZE:
                # FINALIZE is now a dedicated bounded Terminal Report protocol,
                # not a full Agent chat with tools merely hidden from the backend.
                final_view = compact_candidate(candidate_view)
                if final_view.get("tool_calls") or not str(final_view.get("content") or "").strip():
                    raise RuntimeError("projected terminal report violated output contract")
                if terminal_report_value is None:
                    host.state.metrics.inc("finalize_public_template_violation_total")
                    raise RuntimeError("terminal report authorization lacked typed validation")
                try:
                    assert_frozen_terminal_public_candidate(
                        candidate, outcome=str(terminal_report_value.get("outcome") or "")
                    )
                except Exception:
                    host.state.metrics.inc("finalize_public_template_violation_total")
                    _projection = terminal_report_meta.get("projection") if terminal_report_meta else None
                    _visible = str(final_view.get("content") or "")
                    if _projection is not None:
                        _private_texts = [x.text for x in _projection.catalog if getattr(x, "text", "")]
                        if getattr(_projection, "incident_summary", ""):
                            _private_texts.append(_projection.incident_summary)
                        if any(text and text in _visible for text in _private_texts):
                            host.state.metrics.inc("finalize_private_projection_echo_total")
                    raise RuntimeError("FINALIZATION FINALIZE public template invariant failed")
                host.state.core.apply_verdict(transaction_id, Verdict.ACCEPT, [])
                host.state.metrics.inc("agent_terminal_report_success_total")
                # ProgressIncident is Agent Authority state, not DeliveryState.
                # FINALIZE becomes terminal when its candidate is deterministically
                # accepted for publication; current Attachment settlement may race,
                # detach, or be replayed by RUNSTEP without reopening semantic progress.
                if active_incident_id:
                    host.state.progress_ledger.finalized(active_incident_id)
                    log_event(
                        "progress_incident_finalized_on_authorization",
                        request_id=request_id, transaction_id=transaction_id,
                        incident_id=active_incident_id,
                    )
                published_calls: list[Any] = []
                _candidate_sha = hashlib.sha256(candidate.body).hexdigest()
                _publication = AuthorizedPublication(candidate=candidate, candidate_sha256=_candidate_sha, publication_id=transaction_id, execution_id=execution_id, node_id=node_id, branch_id=branch_id, parent_node_id=parent_node_id, identity_authority=identity_authority, candidate_tool_calls=tuple(published_calls))
                host._commit_authorized_publication(_run_step_id, _execution_owner_epoch, _publication)
                host.state.metrics.inc("terminal_report_authorized_typed_total")
                sink.post_authorized_publication(publication=_publication)
                log_event(
                    "execution_authorized_handed_off",
                    request_id=request_id, transaction_id=transaction_id,
                    run_step_id=_run_step_id, thread_ident=threading.get_ident(),
                )
                _release = supervisor.release_execution()
                log_event(
                    "execution_resources_released",
                    request_id=request_id, transaction_id=transaction_id,
                    release=_release, thread_ident=threading.get_ident(),
                )
                host.state.durable_run_runtime.scrub(_run_step_id)
                if _release == "attachment_left":
                    _finalize_request("UNSETTLED", "attachment_left_before_settlement")
                return

            trace_context = {
                "request_id": request_id, "transaction_id": transaction_id,
                "execution_id": execution_id, "node_id": node_id,
                "branch_id": branch_id, "attempt": str(primary_call), "run_mode": run_mode.value,
            }
            log_event("outbound_review_started", **trace_context)
            host.set_phase("verify")
            _review_budget = candidate_review_budget_seconds(
                supervisor.remaining_seconds(),
                held_finalize_seconds=_review_held_finalize_seconds,
                transport_guard_seconds=host.state.cfg.transport_guard_seconds,
                outbound_cap_seconds=host.state.cfg.outbound_timeout_seconds,
            )
            if _review_budget is None:
                log_event(
                    "candidate_review_budget_refused",
                    request_id=request_id,
                    transaction_id=transaction_id,
                    run_mode=run_mode.value,
                    remaining_seconds=round(supervisor.remaining_seconds(), 3),
                    held_finalize_seconds=round(_review_held_finalize_seconds, 3),
                    transport_guard_seconds=host.state.cfg.transport_guard_seconds,
                    critic_called=False,
                )
                _send_nonterminal_candidate_failure(
                    "insufficient_candidate_review_budget",
                    "The remaining deadline cannot fund a mandatory candidate review, so the critic was not called.",
                    metric="candidate_review_budget_refused_total",
                )
                return
            evaluation = host.state.outbound_gate.evaluate(
                request_body=formal_body,
                candidate=candidate,
                attempt=1 if run_mode is RunMode.ACT else 2,
                graph_signals=graph_signals,
                trace_context=trace_context,
                observation_context=_gate_observation_context(
                    _ledger_result, _attachment, edge_transaction_id, trace_context),
                context_contract=bridge_result.context_contract,
                contract_metadata=bridge_result.envelope_metadata,
                critic_abort_handle=supervisor.critic_abort_handle,
                cancel_check=supervisor.check_cancelled,
                critic_timeout_seconds=_review_budget,
                review_plan_handle=None,
                critic_endpoint=_run_critic_endpoint,
            )
            log_event(
                "outbound_review_completed", **trace_context,
                verdict=evaluation.verdict.get("verdict"),
                decision_source=host.state.outbound_gate.safe_status().get("last", {}).get("decision_source"),
                candidate_sha256=evaluation.candidate_hash,
                verdict_sha256=evaluation.verdict_hash,
                latency_ms=evaluation.latency_ms,
            )
            _p2_candidate_view = candidate_snapshot(candidate)
            _p2_status = host.state.outbound_gate.safe_status().get("last", {})
            _p2_embedded_review = {
                "verdict": evaluation.verdict.get("verdict"),
                "candidate_hash": evaluation.candidate_hash,
                "verdict_hash": evaluation.verdict_hash,
                "decision_source": _p2_status.get("decision_source"),
            }
            _p2_embedded_accept = str(evaluation.verdict.get("verdict") or "") == "ACCEPT"
            if (p2_canary_repair_used or p3_production_repair_used) and run_mode in {RunMode.PROTOCOL_REPAIR, RunMode.REPLAN} and not _p2_embedded_accept:
                host.state.metrics.inc("p3_repaired_candidate_embedded_rejected_total")
                _send_nonterminal_candidate_failure(
                    "p3_semantic_repair_exhausted",
                    "The bounded semantic repair candidate failed the existing embedded publication gate.",
                    metric="p3_semantic_repair_exhausted_nonterminal_total",
                )
                return
            _p2_result = None
            _p2_origin = None
            _p2_enforcement_mode = None
            _p2_production_wrapper = None
            _p2_explicit_canary_expected = host.state.p2_shadow.explicit_canary_selected(formal_body)
            try:
                if _p2_embedded_accept:
                    _p2_remaining_ms = int(max(0.0, supervisor.remaining_seconds() - _dynamic_finalize_reserve_seconds - 5.0) * 1000)
                    _p2_result = host.state.p2_shadow.review_canary(
                        request_body=formal_body,
                        candidate_view=_p2_candidate_view,
                        graph_signals=graph_signals,
                        embedded_review=_p2_embedded_review,
                        trace_context=trace_context,
                        timeout_ms=_p2_remaining_ms,
                    )
                    if _p2_result is not None:
                        _p2_origin = "explicit_canary"
                        _p2_enforcement_mode = "bounded_repair"
                    elif _p2_explicit_canary_expected:
                        raise P2CanaryError(
                            "p2_explicit_canary_result_missing",
                            "explicit P2 canary selection returned no bound result",
                        )
                    else:
                        _p2_production_wrapper = host.state.p2_shadow.review_production(
                            request_body=formal_body,
                            candidate_view=_p2_candidate_view,
                            graph_signals=graph_signals,
                            embedded_review=_p2_embedded_review,
                            trace_context=trace_context,
                            timeout_ms=_p2_remaining_ms,
                            force_revalidation=bool(
                                p3_production_repair_used
                                and run_mode in {RunMode.PROTOCOL_REPAIR, RunMode.REPLAN}
                            ),
                        )
                        if _p2_production_wrapper is not None:
                            _p2_result = _p2_production_wrapper["result"]
                            _p2_origin = "production_risk"
                            _p2_enforcement_mode = str(_p2_production_wrapper.get("enforcement_mode") or "observe")
                if _p2_result is None:
                    _p2_enqueued = host.state.p2_shadow.submit(
                        request_body=formal_body,
                        candidate_view=_p2_candidate_view,
                        graph_signals=graph_signals,
                        embedded_review=_p2_embedded_review,
                        trace_context=trace_context,
                    )
                    host.state.metrics.inc("p2_shadow_candidate_enqueued_total" if _p2_enqueued else "p2_shadow_candidate_not_enqueued_total")
            except P2CanaryError as _p2_exc:
                host.state.metrics.inc("p3_sync_review_error_total")
                _p3_mode = str(getattr(host.state.p2_shadow.p3_policy, "mode", "off"))
                log_event(
                    "p3_sync_review_error", request_id=request_id, transaction_id=transaction_id,
                    error_code=_p2_exc.code, enforcement_mode=_p3_mode,
                    publication_authority=False, tool_execution_authority=False,
                )
                if _p3_mode == "observe" and not _p2_explicit_canary_expected:
                    host.state.metrics.inc("p3_observe_review_degraded_total")
                    try:
                        _p2_fallback_enqueued = host.state.p2_shadow.submit(
                            request_body=formal_body,
                            candidate_view=_p2_candidate_view,
                            graph_signals=graph_signals,
                            embedded_review=_p2_embedded_review,
                            trace_context=trace_context,
                        )
                        host.state.metrics.inc(
                            "p3_observe_async_fallback_enqueued_total"
                            if _p2_fallback_enqueued
                            else "p3_observe_async_fallback_not_enqueued_total"
                        )
                    except Exception as _p2_fallback_exc:
                        host.state.metrics.inc("p3_observe_async_fallback_error_total")
                        log_event(
                            "p3_observe_async_fallback_error", request_id=request_id,
                            transaction_id=transaction_id, error=type(_p2_fallback_exc).__name__,
                            publication_authority=False, tool_execution_authority=False,
                        )
                else:
                    _send_nonterminal_candidate_failure(
                        "p3_semantic_review_unavailable",
                        "The selected semantic repair path could not obtain a bound review result.",
                        metric="p3_semantic_review_unavailable_total",
                    )
                    return
            except Exception as _p2_exc:
                host.state.metrics.inc("p2_shadow_submission_error_total")
                log_event("p2_shadow_submission_error", request_id=request_id, transaction_id=transaction_id, error=type(_p2_exc).__name__, publication_authority=False)

            if _p2_result is not None:
                _p2_verdict = str(_p2_result.get("verdict") or "")
                _p2_defects = sorted({str(x) for x in _p2_result.get("defect_codes", []) if str(x)})
                log_event(
                    "p3_semantic_review_completed", request_id=request_id, transaction_id=transaction_id,
                    run_mode=run_mode.value, origin=_p2_origin, enforcement_mode=_p2_enforcement_mode,
                    verdict=_p2_verdict, defect_codes=_p2_defects,
                    candidate_sha256=_p2_result.get("candidate_sha256"),
                    review_context_sha256=_p2_result.get("review_context_sha256"),
                    result_sha256=_p2_result.get("result_sha256"),
                    publication_authority=False, tool_execution_authority=False,
                    cursor_task_authority=False,
                )
                if _p2_enforcement_mode == "observe":
                    host.state.metrics.inc("p3_observe_review_pass_total" if _p2_verdict == "PASS" else "p3_observe_review_nonpass_total")
                elif _p2_verdict != "PASS":
                    _already_repaired = p2_canary_repair_used or p3_production_repair_used
                    if run_mode is RunMode.ACT and not _already_repaired:
                        try:
                            host.state.core.request_recovery(transaction_id, _p2_defects)
                            current_body, _p2_directive_hash = build_run_control_request(
                                formal_body,
                                mode="PROTOCOL_REPAIR",
                                reason_codes=_p2_defects,
                                incident_id=None,
                                graph_signals=graph_signals,
                                rejected_candidate_hash=evaluation.candidate_hash,
                                repair_packet=canary_repair_packet(_p2_result),
                            )
                            if _p2_origin == "explicit_canary":
                                p2_canary_repair_used = True
                            else:
                                p3_production_repair_used = True
                            run_mode = RunMode.PROTOCOL_REPAIR
                            host.state.metrics.inc("p3_bounded_repair_started_total")
                            log_event(
                                "p3_bounded_repair_started", request_id=request_id, transaction_id=transaction_id,
                                origin=_p2_origin, defect_codes=_p2_defects, directive_hash=_p2_directive_hash,
                                candidate_sha256=evaluation.candidate_hash, max_repairs=1,
                                cursor_task_authority=False, tool_execution_authority=False,
                            )
                            continue
                        except Exception as _p2_repair_exc:
                            host.state.metrics.inc("p3_bounded_repair_build_error_total")
                            _send_nonterminal_candidate_failure(
                                "p3_semantic_repair_internal_error",
                                f"Gateway could not construct the bounded semantic repair: {type(_p2_repair_exc).__name__}",
                                metric="p3_semantic_repair_internal_error_total",
                            )
                            return
                    host.state.metrics.inc("p3_bounded_repair_exhausted_total")
                    _send_nonterminal_candidate_failure(
                        "p3_semantic_repair_exhausted",
                        "The candidate remained semantically defective after the single bounded repair.",
                        metric="p3_semantic_repair_exhausted_nonterminal_total",
                    )
                    return
                elif (p2_canary_repair_used or p3_production_repair_used) and run_mode in {RunMode.PROTOCOL_REPAIR, RunMode.REPLAN}:
                    host.state.metrics.inc("p3_bounded_repair_success_total")
                    log_event(
                        "p3_bounded_repair_success", request_id=request_id, transaction_id=transaction_id,
                        origin=_p2_origin, candidate_sha256=evaluation.candidate_hash,
                        result_sha256=_p2_result.get("result_sha256"), publication_authority=False,
                    )
            progress_evidence = normalize_progress_evidence(evaluation, graph_signals)
            host.state.metrics.inc("progress_evidence_normalized_total")
            if (
                bool(_evidence_gain.get("early_review_due"))
                and str(progress_evidence.get("critic_result_class") or "") in {"PASS", "SEMANTIC_NO_PROGRESS"}
            ):
                host.state.progress_ledger.acknowledge_evidence_gain_review(progress_turn["progress_run_id"])
                host.state.metrics.inc("evidence_gain_early_review_completed_total")
            log_event(
                "progress_evidence_normalized", **trace_context,
                schema_version=progress_evidence["schema_version"],
                assessment=progress_evidence["assessment"],
                recommended_mode=progress_evidence["recommended_mode"],
                evidence_sha256=progress_evidence["evidence_sha256"],
            )
        except TerminalReportError as exc:
            host.state.metrics.inc("terminal_report_invalid_backend_response_total")
            log_event(
                "terminal_report_invalid_backend_response", request_id=request_id,
                transaction_id=transaction_id, attempt=primary_call, error=str(exc),
            )
            _finalize_request("ABORTED", "formal_upstream_invalid_terminal_report")
            sink.post_json(status=HTTPStatus.BAD_GATEWAY, body={"error": {
                    "code": "formal_upstream_invalid_terminal_report",
                    "message": "formal upstream violated the Terminal Report response contract",
                }}, request_id=request_id)
            return
        except PrimaryBackendStatusError as exc:
            host.state.metrics.inc("primary_backend_http_error_total")
            if run_mode is RunMode.FINALIZE:
                host.state.metrics.inc("terminal_report_backend_http_error_total")
            log_event(
                "primary_backend_http_error", request_id=request_id, transaction_id=transaction_id,
                attempt=primary_call, run_mode=run_mode.value, upstream_status=exc.status,
                upstream_error_cause=getattr(exc, "cause", "unknown"),
                binding_code=getattr(exc, "binding_code", None) or "",
            )
            if getattr(exc, "binding_code", None):
                _send_nonterminal_candidate_failure(
                    "template_binding_rejected",
                    "template binding rejected before generation: " + str(exc.binding_code),
                    metric="template_binding_rejected_total",
                )
                return
            if (
                host.state.cfg.tool_contract_compat_enabled
                and int(exc.status) == 400
                and getattr(exc, "cause", "unknown") == "backend_schema"
            ):
                _send_nonterminal_candidate_failure(
                    "backend_schema_rejected",
                    "configured backend rejected the generated tool schema; the RunStep was not terminalized",
                    metric="primary_backend_retryable_nonterminal_total",
                )
                return
            _send_nonterminal_candidate_failure(
                "formal_upstream_bad_status",
                "formal upstream returned a non-success status; the RunStep was not terminalized",
                metric="primary_backend_retryable_nonterminal_total",
            )
            return
        except EgressTransportError as exc:
            log_event(
                "primary_egress_transport_outcome",
                request_id=request_id,
                transaction_id=transaction_id,
                run_step_id=_run_step_id,
                attempt=primary_call,
                run_mode=run_mode.value,
                dispatch_outcome=exc.outcome.value,
                transport_phase=exc.phase,
                cause_type=exc.cause_type,
            )
            if exc.outcome is DispatchOutcome.NOT_DISPATCHED:
                host.state.metrics.inc("primary_transport_not_dispatched_total")
                _send_nonterminal_candidate_failure(
                    "formal_upstream_not_dispatched",
                    "formal upstream connection failed before request dispatch; the RunStep remains retryable",
                    metric="primary_backend_retryable_nonterminal_total",
                )
                return
            if exc.outcome is DispatchOutcome.UNKNOWN_DISPATCH:
                host.state.metrics.inc("primary_transport_unknown_dispatch_total")
                _close_execution_without_task_terminal(
                    "formal_upstream_dispatch_unknown",
                    "formal upstream may have received the request but no authoritative response was observed; transparent retry is denied",
                    metric="primary_unknown_dispatch_bounded_closure_total",
                    terminal_reason="formal_upstream_dispatch_unknown",
                    http_status=HTTPStatus.BAD_GATEWAY,
                )
                return
            host.state.metrics.inc("primary_transport_response_incomplete_total")
            _close_execution_without_task_terminal(
                "formal_upstream_response_incomplete",
                "formal upstream response started but did not complete; transparent retry is denied",
                metric="primary_incomplete_response_bounded_closure_total",
                terminal_reason="formal_upstream_response_incomplete",
                http_status=HTTPStatus.BAD_GATEWAY,
            )
            return
        except AdapterError as exc:
            host.state.metrics.inc("primary_backend_adapter_error_total")
            _finalize_request("ABORTED", "primary_backend_adapter_error")
            if host.state.cfg.tool_contract_compat_enabled:
                _adapter_code = getattr(exc, "code", None) or "unsupported_backend_request"
                _adapter_error = {
                    "code": _adapter_code,
                    "message": (
                        "declared tool schema cannot be expressed by the configured backend adapter"
                        if _adapter_code == "backend_tool_schema_unsupported"
                        else "request cannot be rendered for the configured backend adapter"
                    ),
                }
                if getattr(exc, "param", None):
                    _adapter_error["param"] = exc.param
                if _adapter_code == "backend_tool_schema_unsupported":
                    _adapter_error["category"] = "backend_capability_unsupported"
                    _adapter_error["phase"] = "primary_schema_compile"
                sink.post_json(status=HTTPStatus.BAD_REQUEST, body={"error": _adapter_error}, request_id=request_id)
            else:
                sink.post_json(status=HTTPStatus.BAD_REQUEST, body={"error": {"code": "unsupported_backend_request", "message": str(exc)}}, request_id=request_id)
            return
        except ComputeLeaseTimeout:
            # Defensive race closure: the normal path raises
            # RequestCancelled from the supervisor.  If the Step clock
            # reaches zero between polling intervals, preserve the same
            # public deadline semantics and consume no Primary authority.
            _finalize_request("ABORTED", "primary_capacity_wait_expired")
            if _run_step_deadline_is_binding:
                sink.post_json(status=HTTPStatus.GONE, body={"error": {"code": "run_step_expired", "message": "RunStep compute deadline expired while waiting for Primary capacity"}}, request_id=request_id)
            else:
                sink.post_json(status=HTTPStatus.GATEWAY_TIMEOUT, body={"error": {"code": "gateway_deadline_exceeded", "message": "request deadline exceeded while waiting for Primary capacity"}}, request_id=request_id)
            return
        except PrimaryActionRecoveryRequired as exc:
            try:
                supervisor.check_cancelled()
                supervisor.reset_primary_abort_after_soft_timeout()
            except RequestCancelled as cancel_exc:
                _finalize_request("ABORTED", cancel_exc.reason)
                return
            host.state.metrics.inc("primary_private_reasoning_only_recovery_total")
            log_event(
                "primary_private_reasoning_only_recovery",
                request_id=request_id,
                transaction_id=transaction_id,
                attempt=primary_call,
                run_mode=run_mode.value,
                soft_budget_seconds=round(exc.budget_seconds, 3),
                hard_remaining_seconds=round(supervisor.remaining_seconds(), 3),
                observation=exc.observation,
                cursor_task_authority=False,
                tool_execution_authority=False,
            )
            if run_mode is not RunMode.ACT or primary_call != 1:
                _close_execution_without_task_terminal(
                    "primary_action_recovery_ineligible",
                    "Phase-aware action recovery was not eligible for this Primary phase.",
                    metric="primary_action_recovery_ineligible_total",
                    terminal_reason="primary_action_recovery_ineligible",
                )
                return
            try:
                # Build the private corrective request before consuming the
                # one recovery state transition.  A local serialization or
                # projection failure must not strand TransactionCore in
                # RECOVERY_REQUIRED without a dispatchable request.
                _stall_signals = dict(last_graph_signals) if last_graph_signals else {
                    "evidence_generation": int(graph_request.get("evidence_generation") or 0),
                    "verified_tool_results": [
                        dict(item) for item in running.driving_results(graph_request.get("verified_tool_results", []))
                        if isinstance(item, dict)
                    ][:24],
                }
                _stall_body, _stall_directive_hash = build_run_control_request(
                    formal_body,
                    mode="PROTOCOL_REPAIR",
                    reason_codes=["PRIVATE_REASONING_ONLY_ACTION_RECOVERY"],
                    incident_id=active_incident_id,
                    graph_signals=_stall_signals,
                    rejected_candidate_hash=None,
                    repair_packet={
                        "required_constraints": [
                            "The original goal and the tool results already in this conversation are the evidence for this step.",
                            _RETURNED_RESULT_CONSTRAINT,
                            "Produce one client-visible answer or one valid tool call. Do not emit private reasoning or invent tool results.",
                        ]
                    },
                    effect_progress_projection=_stall_effect_projection(formal_body, _stall_signals),
                )
                host.state.core.request_recovery_from_generation_stall(
                    transaction_id, ["PRIVATE_REASONING_ONLY_ACTION_RECOVERY"]
                )
                current_body = _stall_body
                run_mode = RunMode.PROTOCOL_REPAIR
                _generation_stall_action_recovery_pending = True
                host.state.metrics.inc("primary_action_recovery_scheduled_total")
                log_event(
                    "primary_action_recovery_scheduled",
                    request_id=request_id,
                    transaction_id=transaction_id,
                    directive_hash=_stall_directive_hash,
                    remaining_seconds=round(supervisor.remaining_seconds(), 3),
                    plan_is_dispatch_permit=False,
                )
                continue
            except Exception as recovery_exc:
                _finalize_request(
                    "ABORTED", f"primary_action_recovery_build_failed_{type(recovery_exc).__name__}"
                )
                sink.post_json(status=HTTPStatus.INTERNAL_SERVER_ERROR, body={"error": {
                        "code": "gateway_primary_action_recovery_internal_error",
                        "message": "Gateway could not construct bounded action recovery",
                    }}, request_id=request_id)
                return

        except PrimaryCallBudgetExhausted as exc:
            # A soft Primary-call horizon is not RunStep expiry and does not
            # create a new ACT owner.  With no candidate to review/repair, the
            # only legal liveness escape is one evidence-grounded FINALIZE call.
            try:
                supervisor.check_cancelled()
                supervisor.reset_primary_abort_after_soft_timeout()
            except RequestCancelled as cancel_exc:
                _finalize_request("ABORTED", cancel_exc.reason)
                if cancel_exc.source in {"deadline", "janitor_deadline"}:
                    try:
                        if _run_step_deadline_is_binding:
                            sink.post_json(status=HTTPStatus.GONE, body={"error": {"code": "run_step_expired", "message": "RunStep compute deadline expired"}}, request_id=request_id)
                        else:
                            sink.post_json(status=HTTPStatus.GATEWAY_TIMEOUT, body={"error": {"code": "gateway_deadline_exceeded", "message": "request deadline exceeded"}}, request_id=request_id)
                    except Exception:
                        pass
                return
            host.state.metrics.inc("primary_generation_budget_exhausted_total")
            host.state.metrics.inc(f"primary_generation_budget_exhausted_{run_mode.value.lower()}_total")
            try:
                diagnosis = budget_exhaustion_diagnosis(getattr(exc, "observation", None))
            except Exception:
                diagnosis = unknown_budget_exhaustion_diagnosis()
            log_event(
                "primary_generation_budget_exhausted", request_id=request_id, transaction_id=transaction_id,
                attempt=primary_call, run_mode=run_mode.value,
                soft_budget_seconds=round(exc.budget_seconds, 3),
                hard_remaining_seconds=round(supervisor.remaining_seconds(), 3),
                action="TERMINAL_ELIGIBILITY",
                **diagnosis,
            )
            if run_mode is RunMode.FINALIZE:
                _send_nonterminal_candidate_failure(
                    "primary_finalize_budget_exhausted",
                    "Primary FINALIZE generation budget was exhausted before a durable terminal report could be authorized",
                    metric="primary_finalize_budget_nonterminal_total",
                )
                return
            try:
                _liveness_terminal = _terminal_eligibility([PRIMARY_GENERATION_BUDGET_REASON])
                if _liveness_terminal.predicate == NOT_TERMINAL:
                    log_event(
                        "primary_liveness_nonterminal_failure", request_id=request_id, transaction_id=transaction_id,
                        attempt=primary_call, run_mode=run_mode.value, hard_remaining_seconds=round(supervisor.remaining_seconds(), 3),
                        closure="CANCELLED_NO_TASK_TERMINAL",
                    )
                    _close_execution_without_task_terminal(
                        "primary_generation_soft_horizon_closed",
                        "Primary generation reached the bounded non-FINALIZE horizon without a verified task-terminal predicate; the RunStep was closed without retry amplification",
                        metric="primary_liveness_bounded_closure_total",
                        terminal_reason="primary_generation_budget_exhausted",
                    )
                    return
                host.state.core.request_finalize_from_primary_liveness(
                    transaction_id, [PRIMARY_GENERATION_BUDGET_REASON]
                )
                _liveness_verified = [
                    dict(item) for item in running.driving_results(graph_request.get("verified_tool_results", []))
                    if isinstance(item, dict)
                ][:24]
                _liveness_progress = deterministic_liveness_progress_evidence(
                    evidence_generation=int(graph_request.get("evidence_generation") or 0),
                    verified_tool_results=_liveness_verified,
                    reason_code=PRIMARY_GENERATION_BUDGET_REASON,
                )
                _liveness_signals = dict(last_graph_signals) if last_graph_signals else {
                    "evidence_generation": int(graph_request.get("evidence_generation") or 0),
                    "verified_tool_results": _liveness_verified,
                }
                current_body, terminal_report_meta = _build_bounded_finalize(
                    incident_id=active_incident_id,
                    reason_codes=[PRIMARY_GENERATION_BUDGET_REASON],
                    rejected_candidate_hash=None,
                    progress_evidence=_liveness_progress,
                    terminal_eligibility=_liveness_terminal,
                )
                run_mode = RunMode.FINALIZE
                host.state.metrics.inc("agent_terminal_report_started_by_primary_liveness_total")
                log_event(
                    "agent_terminal_report_started_by_primary_liveness",
                    request_id=request_id, transaction_id=transaction_id,
                    incident_id=active_incident_id,
                    terminal_context_sha256=terminal_report_meta.get("context_sha256"),
                    hard_remaining_seconds=round(supervisor.remaining_seconds(), 3),
                )
                continue
            except Exception as build_exc:
                _finalize_request("ABORTED", f"primary_liveness_finalize_build_failed_{type(build_exc).__name__}")
                sink.post_json(status=HTTPStatus.INTERNAL_SERVER_ERROR, body={"error": {"code": "gateway_primary_liveness_finalize_internal_error", "message": "Gateway could not construct bounded liveness FINALIZE"}}, request_id=request_id)
                return
        except RequestCancelled as exc:
            _finalize_request("ABORTED", exc.reason)
            host.state.metrics.inc("primary_request_cancelled_total")
            if exc.source in {"deadline", "janitor_deadline"}:
                try:
                    if _run_step_deadline_is_binding:
                        sink.post_json(status=HTTPStatus.GONE, body={"error": {"code": "run_step_expired", "message": "RunStep compute deadline expired"}}, request_id=request_id)
                    else:
                        sink.post_json(status=HTTPStatus.GATEWAY_TIMEOUT, body={"error": {"code": "gateway_deadline_exceeded", "message": "request deadline exceeded"}}, request_id=request_id)
                except Exception:
                    pass
            elif exc.source == "signed_edge_cancel":
                sink.post_json(status=HTTPStatus.CONFLICT, body={"error": {"code": "request_cancelled", "message": exc.reason or "request_cancelled"}}, request_id=request_id)
            return
        except IncompletePrimaryCandidate as exc:
            host.state.metrics.inc("primary_incomplete_candidate_stream_total")
            log_event(
                "primary_incomplete_candidate_stream",
                request_id=request_id, transaction_id=transaction_id,
                attempt=primary_call, run_mode=run_mode.value,
            )
            _close_execution_without_task_terminal(
                "primary_incomplete_candidate_stream",
                "Primary stream ended before a complete candidate checkpoint; partial bytes were discarded",
                metric="primary_incomplete_candidate_bounded_closure_total",
                terminal_reason="primary_incomplete_candidate_stream",
                http_status=HTTPStatus.BAD_GATEWAY,
            )
            return
        except OverflowError:
            host.state.metrics.inc("candidate_oversize_total")
            _finalize_request("ABORTED", "candidate_too_large")
            sink.post_json(status=HTTPStatus.BAD_GATEWAY, body={"error": {"code": "gateway_candidate_too_large", "message": "private candidate exceeds publication buffer"}}, request_id=request_id)
            return
        except GateError as exc:
            host.state.metrics.inc("outbound_gate_error_total")
            _finalize_request("ABORTED", exc.code)
            # A critic implementation/protocol failure should normally degrade
            # inside the gate. Reaching here is a real Gateway internal failure.
            sink.post_json(status=HTTPStatus.INTERNAL_SERVER_ERROR, body={"error": {"code": "gateway_output_gate_internal_error", "message": "outbound gate failed internally"}}, request_id=request_id)
            return
        except (RunStepExpired, RunOwnerConflict, InvariantError, RunLedgerError) as exc:
            mapped = nonterminal_internal_conflict(exc)
            if mapped is None:
                raise
            code, message, metric = mapped
            log_event(
                "primary_internal_conflict",
                request_id=request_id,
                transaction_id=transaction_id,
                run_step_id=_run_step_id,
                attempt=primary_call,
                run_mode=run_mode.value,
                error_code=code,
                phase=_primary_conflict_phase["value"],
                exception_class=type(exc).__name__,
            )
            _connection_status = conflict_connection_status(code)
            if _connection_status is not None:
                # The ledger already rejected this owner or deadline. Do not
                # call suspend_validation or publish_review_control with it.
                host.state.metrics.inc(metric)
                supervisor.finalize_once("ABORTED", code)
                sink.post_json(
                    status=_connection_status,
                    body={"error": {"code": code, "message": message}},
                    request_id=request_id,
                )
                return
            _send_nonterminal_candidate_failure(code, message, metric=metric)
            return
        except Exception as exc:
            if supervisor.cancelled:
                host.state.metrics.inc("primary_request_cancelled_total")
                final_state = "UNSETTLED" if supervisor.publication_started else "ABORTED"
                _finalize_request(final_state, supervisor.cancel_reason or "request_cancelled")
                if supervisor.cancel_source == "signed_edge_cancel":
                    sink.post_json(status=HTTPStatus.CONFLICT, body={"error": {"code": "request_cancelled", "message": supervisor.cancel_reason or "request_cancelled"}}, request_id=request_id)
                    return
                if supervisor.cancel_source in {"deadline", "janitor_deadline"}:
                    try:
                        if _run_step_deadline_is_binding:
                            sink.post_json(status=HTTPStatus.GONE, body={"error": {"code": "run_step_expired", "message": "RunStep compute deadline expired"}}, request_id=request_id)
                        else:
                            sink.post_json(status=HTTPStatus.GATEWAY_TIMEOUT, body={"error": {"code": "gateway_deadline_exceeded", "message": "request deadline exceeded"}}, request_id=request_id)
                    except Exception:
                        pass
                return
            host.state.metrics.inc("formal_upstream_error_total")
            _send_nonterminal_candidate_failure(
                "formal_upstream_unreachable",
                f"formal upstream failed transiently: {type(exc).__name__}; the RunStep was not terminalized",
                metric="primary_backend_retryable_nonterminal_total",
            )
            return

        verdict_name = str(evaluation.verdict.get("verdict"))
        defects = run_defect_codes(evaluation)

        # >>> CONTRACT_ORIGIN_CONTROL
        _contract_origins: list[str] = []
        _allowed_contract_origins = {
            "candidate_deterministic_violation",
            "schema_input_capability_limit",
            "validation_incomplete",
        }
        _origin_sources = list(getattr(evaluation, "l0_defects", ()) or ())
        if isinstance(evaluation.verdict, dict):
            _origin_sources.extend(evaluation.verdict.get("defects") or [])
        for _origin_item in _origin_sources:
            if not isinstance(_origin_item, dict) or "contract_origin" not in _origin_item:
                continue
            _origin_value = _origin_item.get("contract_origin")
            if _origin_value not in _allowed_contract_origins:
                _origin_value = "validation_incomplete"
            _contract_origins.append(str(_origin_value))
        if "schema_input_capability_limit" in _contract_origins or "validation_incomplete" in _contract_origins:
            try:
                supervisor.check_cancelled()
            except RequestCancelled as _origin_cancel:
                _finalize_request("ABORTED", _origin_cancel.reason)
                host.state.metrics.inc("primary_request_cancelled_total")
                if _origin_cancel.source in {"deadline", "janitor_deadline"}:
                    try:
                        if _run_step_deadline_is_binding:
                            sink.post_json(status=HTTPStatus.GONE, body={"error": {"code": "run_step_expired", "message": "RunStep compute deadline expired"}}, request_id=request_id)
                        else:
                            sink.post_json(status=HTTPStatus.GATEWAY_TIMEOUT, body={"error": {"code": "gateway_deadline_exceeded", "message": "request deadline exceeded"}}, request_id=request_id)
                    except Exception:
                        pass
                elif _origin_cancel.source == "signed_edge_cancel":
                    sink.post_json(status=HTTPStatus.CONFLICT, body={"error": {"code": "request_cancelled", "message": _origin_cancel.reason or "request_cancelled"}}, request_id=request_id)
                return
            if "validation_incomplete" in _contract_origins:
                _origin_code = "original_contract_validation_incomplete"
                _origin_message = "original contract validation did not complete"
            else:
                _origin_code = "original_contract_input_limit"
                _origin_message = "original contract input exceeds the validation capability limit"
            _send_nonterminal_candidate_failure(
                _origin_code,
                _origin_message,
                metric=f"{_origin_code}_total",
                sink=sink,
            )
            return
        # <<< CONTRACT_ORIGIN_CONTROL

        # Critic infrastructure state is not task
        # terminal semantics, but degraded publication is no longer an
        # unlimited authority. The first locally admissible ACT/REPLAN tool
        # action may consume exactly one durable validation-pending credit.
        # Any active semantic incident (including a prior degraded credit)
        # makes subsequent critic failure a typed transient with zero REPLAN
        # and zero task FINALIZE.
        _critic_infra_degraded_action = False
        _critic_degraded_credit_reserved = False
        _durable_run_post_resume_snapshot: dict[str, Any] | None = None
        _critic_result_class = str(progress_evidence.get("critic_result_class") or "")
        _candidate_view_for_critic_resilience = candidate_snapshot(candidate)
        _critic_resilience_disposition = _critic_resilience_critic_infra_disposition(
            run_mode=run_mode,
            verdict_name=verdict_name,
            l0_defects=tuple(getattr(evaluation, "l0_defects", ()) or ()),
            critic_result_class=_critic_result_class,
            candidate_view=_candidate_view_for_critic_resilience,
        )

        _exhaustion_metric = _critic_recovery_critic_exhaustion_metric(
            critic_result_class=_critic_result_class,
            semantic_error=getattr(evaluation, "semantic_error", None),
        )
        if _exhaustion_metric:
            host.state.metrics.inc(_exhaustion_metric)

        if _critic_resilience_disposition == "DEGRADED_ACTION_CONTINUATION":
            try:
                _credit_granted, _credit_incident = host.state.progress_ledger.reserve_critic_degraded_credit(
                    turn=progress_turn,
                    graph_signals=graph_signals,
                    candidate_hash=evaluation.candidate_hash,
                    critic_failure_class=_critic_result_class,
                )
            except Exception as exc:
                _finalize_request("ABORTED", f"critic_degraded_credit_reservation_failed_{type(exc).__name__}")
                sink.post_json(status=HTTPStatus.SERVICE_UNAVAILABLE, body={"error": {
                        "code": "critic_infrastructure_validation_pending",
                        "message": "semantic validation credit could not be safely reserved; no tool action was published",
                    }}, request_id=request_id)
                return
            _critic_disposition = _critic_recovery_validation_pending_disposition(
                critic_resilience_disposition=_critic_resilience_disposition, credit_granted=bool(_credit_granted)
            )
            if _credit_granted:
                active_incident_id = _credit_incident.incident_id
                progress_incident_validation_required = True
                _critic_degraded_credit_reserved = True
                _critic_infra_degraded_action = True
                host.state.metrics.inc("critic_infrastructure_degraded_credit_granted_total")
                host.state.metrics.inc("primary_replan_started_due_to_critic_infrastructure_failure_total", 0)
                log_event(
                    "critic_infrastructure_degraded_credit_granted",
                    request_id=request_id, transaction_id=transaction_id,
                    critic_result_class=_critic_result_class,
                    semantic_error=getattr(evaluation, "semantic_error", None),
                    primary_call=primary_call, run_mode=run_mode.value,
                    tool_call_count=len(_candidate_view_for_critic_resilience.get("tool_calls", []) or []),
                    replan_consumed=False, task_finalize_issued=False,
                    incident_id=active_incident_id,
                )
                log_event(
                    "critic_infrastructure_degraded_action_selected",
                    request_id=request_id, transaction_id=transaction_id,
                    critic_result_class=_critic_result_class,
                    primary_call=primary_call, run_mode=run_mode.value,
                    tool_call_count=len(_candidate_view_for_critic_resilience.get("tool_calls", []) or []),
                    replan_consumed=False, task_finalize_issued=False,
                    incident_id=active_incident_id,
                )
            else:
                active_incident_id = _credit_incident.incident_id if _credit_incident else active_incident_id
                host.state.metrics.inc("critic_infrastructure_degraded_credit_denied_total")
                host.state.metrics.inc("critic_infrastructure_validation_pending_transient_total")
                host.state.metrics.inc("primary_replan_started_due_to_critic_infrastructure_failure_total", 0)
                log_event(
                    "critic_infrastructure_validation_pending",
                    request_id=request_id, transaction_id=transaction_id,
                    critic_result_class=_critic_result_class,
                    semantic_error=getattr(evaluation, "semantic_error", None),
                    primary_call=primary_call, run_mode=run_mode.value,
                    incident_id=active_incident_id,
                    replan_consumed=False, task_finalize_issued=False, tool_publication_authorized=False,
                )
                _resume = _durable_run_resume_post_candidate(
                    candidate=candidate, candidate_hash=evaluation.candidate_hash,
                    graph_signals=graph_signals, trace_context=trace_context,
                    typed_error_code="critic_infrastructure_validation_pending",
                    failure_class=_critic_result_class or "CRITIC_PROTOCOL_FAILURE",
                    resume_phase="CANDIDATE_REVIEW", run_mode_for_review=run_mode,
                )
                if _resume is None:
                    return
                evaluation, _durable_run_post_resume_snapshot = _resume
                progress_evidence = normalize_progress_evidence(evaluation, graph_signals)
                host.state.metrics.inc("progress_evidence_normalized_total")
                verdict_name = str(evaluation.verdict.get("verdict"))
                defects = run_defect_codes(evaluation)
                _critic_result_class = str(progress_evidence.get("critic_result_class") or "")
                _critic_disposition = "SEMANTIC_RESUMED"
                _candidate_view_for_critic_resilience = candidate_snapshot(candidate)
                log_event(
                    "progress_evidence_normalized", **trace_context,
                    schema_version=progress_evidence["schema_version"],
                    assessment=progress_evidence["assessment"],
                    recommended_mode=progress_evidence["recommended_mode"],
                    evidence_sha256=progress_evidence["evidence_sha256"],
                    durable_run_validation_resume=True,
                )
        else:
            _critic_disposition = _critic_resilience_disposition

        if _critic_disposition == "TRANSIENT_INFRA_FAILURE":
            _critic_code = _critic_resilience_critic_infra_error_code(_critic_result_class)
            host.state.metrics.inc("critic_infrastructure_transient_failure_total")
            host.state.metrics.inc("primary_replan_started_due_to_critic_infrastructure_failure_total", 0)
            log_event(
                "critic_infrastructure_transient_failure",
                request_id=request_id, transaction_id=transaction_id,
                critic_result_class=_critic_result_class,
                semantic_error=getattr(evaluation, "semantic_error", None),
                primary_call=primary_call, run_mode=run_mode.value,
                error_code=_critic_code, replan_consumed=False, task_finalize_issued=False,
                incident_id=active_incident_id,
            )
            _resume = _durable_run_resume_post_candidate(
                candidate=candidate, candidate_hash=evaluation.candidate_hash,
                graph_signals=graph_signals, trace_context=trace_context,
                typed_error_code=_critic_code,
                failure_class=_critic_result_class or "CRITIC_PROTOCOL_FAILURE",
                resume_phase="CANDIDATE_REVIEW", run_mode_for_review=run_mode,
            )
            if _resume is None:
                return
            evaluation, _durable_run_post_resume_snapshot = _resume
            progress_evidence = normalize_progress_evidence(evaluation, graph_signals)
            host.state.metrics.inc("progress_evidence_normalized_total")
            verdict_name = str(evaluation.verdict.get("verdict"))
            defects = run_defect_codes(evaluation)
            _critic_result_class = str(progress_evidence.get("critic_result_class") or "")
            _critic_disposition = "SEMANTIC_RESUMED"
            _candidate_view_for_critic_resilience = candidate_snapshot(candidate)
            log_event(
                "progress_evidence_normalized", **trace_context,
                schema_version=progress_evidence["schema_version"],
                assessment=progress_evidence["assessment"],
                recommended_mode=progress_evidence["recommended_mode"],
                evidence_sha256=progress_evidence["evidence_sha256"],
                durable_run_validation_resume=True,
            )

        # Once a valid resumed semantic verdict rejects/repairs the candidate,
        # the private checkpoint has no further authority and is scrubbed before
        # entering any existing SEMANTIC_QUARANTINE/SEMANTIC_RECOVERY recovery lane.  ACCEPT retains it until
        # AuthorizedSpool is durably committed below.
        if _durable_run_post_resume_snapshot is not None and (
            verdict_name != "ACCEPT" or progress_evidence.get("recommended_mode") == "REPLAN"
        ):
            _durable_run_clear_suspension(
                _durable_run_post_resume_snapshot,
                reason="post_generation_semantic_validation_rejected_candidate",
            )
            _durable_run_post_resume_snapshot = None

        # Content-range contradiction authority does not imply
        # authority over sibling tool_calls.
        _semantic_content_quarantine_action = False
        _semantic_content_quarantine_removed_bytes = 0
        _semantic_content_quarantine_original_verdict = verdict_name
        _semantic_quarantine_disposition = _semantic_quarantine_semantic_content_quarantine_disposition(
            run_mode=run_mode,
            verdict_name=verdict_name,
            defect_codes=defects,
            l0_defects=tuple(getattr(evaluation, "l0_defects", ()) or ()),
            evaluation=evaluation,
            candidate_view=_candidate_view_for_critic_resilience,
        )
        if _semantic_quarantine_disposition == "CONTENT_QUARANTINE_ACTION_CONTINUATION":
            try:
                candidate, _semantic_content_quarantine_removed_bytes = quarantine_public_content(candidate)
            except GateError as exc:
                host.state.metrics.inc("semantic_content_quarantine_transform_error_total")
                _finalize_request("ABORTED", exc.code)
                sink.post_json(status=HTTPStatus.INTERNAL_SERVER_ERROR, body={"error": {"code": exc.code, "message": "semantic content quarantine failed closed"}}, request_id=request_id)
                return
            try:
                # Keep TransactionCore's private candidate identical to the
                # payload that can later receive publication authorization.
                host.state.core.replace_candidate_kernel(transaction_id, candidate.body)
                host.state.metrics.inc("semantic_content_quarantine_core_replace_total")
            except Exception as exc:
                host.state.metrics.inc("semantic_content_quarantine_transform_error_total")
                _finalize_request("ABORTED", f"semantic_content_quarantine_core_replace_{type(exc).__name__}")
                sink.post_json(status=HTTPStatus.INTERNAL_SERVER_ERROR, body={"error": {"code": "semantic_content_quarantine_core_replace_failed", "message": "SEMANTIC_QUARANTINE candidate replacement failed closed"}}, request_id=request_id)
                return
            _semantic_content_quarantine_action = True
            verdict_name = "ACCEPT"
            progress_evidence = dict(progress_evidence)
            progress_evidence["assessment"] = "CONTENT_CONTRADICTION_QUARANTINED"
            progress_evidence["recommended_mode"] = "PUBLISH"
            progress_evidence["critic_result_class"] = "CONTENT_CONTRADICTION_QUARANTINED"
            _pe_hash_value = dict(progress_evidence)
            _pe_hash_value.pop("evidence_sha256", None)
            progress_evidence["evidence_sha256"] = hashlib.sha256(
                json.dumps(_pe_hash_value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
            ).hexdigest()
            try:
                _pending_incident = host.state.progress_ledger.note_content_quarantine(
                    turn=progress_turn,
                    active_incident_id=active_incident_id,
                    graph_signals=graph_signals,
                    candidate_hash=evaluation.candidate_hash,
                    progress_evidence=progress_evidence,
                )
                active_incident_id = _pending_incident.incident_id
                progress_incident_validation_required = True
            except Exception as exc:
                _finalize_request("ABORTED", f"semantic_content_quarantine_progress_state_{type(exc).__name__}")
                sink.post_json(status=HTTPStatus.INTERNAL_SERVER_ERROR, body={"error": {"code": "semantic_content_quarantine_progress_state_failed", "message": "SEMANTIC_QUARANTINE validation-pending state could not be persisted"}}, request_id=request_id)
                return
            host.state.metrics.inc("semantic_tool_action_defect_bypass_total", 0)
            log_event(
                "semantic_content_quarantine_selected",
                request_id=request_id, transaction_id=transaction_id,
                primary_call=primary_call, run_mode=run_mode.value,
                original_verdict=_semantic_content_quarantine_original_verdict,
                removed_bytes=_semantic_content_quarantine_removed_bytes,
                semantic_disposition_class="CONTENT_CONTRADICTION_QUARANTINED",
                incident_id=active_incident_id,
                replan_consumed=False, task_finalize_issued=False,
            )

        # A ProgressIncident is AgentRun-scoped, but the recovery-call budget is
        # RunStep-local. A new verified tool frontier therefore re-arms exactly one
        # REPLAN for this new RunStep; it does not erase the Incident. If that
        # REPLAN candidate fails before another verified frontier arrives, the
        # normal REPLAN -> FINALIZE branch below still converges in this RunStep.
        _incident_validation_disposition = (
            "NOT_APPLICABLE"
            if _semantic_content_quarantine_action
            else _active_incident_validation_disposition(
                run_mode=run_mode,
                active_incident_id=active_incident_id,
                progress_incident_validation_required=progress_incident_validation_required,
                new_verified_tool_results=_new_verified_tool_results,
                recommended_mode=progress_evidence.get("recommended_mode"),
                progress_evaluation=is_progress_evaluation(evaluation),
            )
        )
        if _incident_validation_disposition == "REPLAN_NEW_VERIFIED_FRONTIER":
            try:
                _replan_defects = defects or ["NO_PROGRESS"]
                _grounded_projection = _grounded_repair_or_none(
                    candidate=candidate, evaluation=evaluation, defect_codes=_replan_defects, graph_signals=graph_signals
                )
                if str(getattr(evaluation, "semantic_recommended_action", "") or "") == "REPAIR":
                    last_repair_signature = grounded_repair_signature(evaluation, _replan_defects)
                host.state.core.request_recovery(transaction_id, _replan_defects)
                preview_body, directive_hash = build_run_control_request(
                    formal_body, mode="REPLAN", reason_codes=_replan_defects,
                    incident_id=active_incident_id, graph_signals=graph_signals,
                    rejected_candidate_hash=evaluation.candidate_hash,
                    repair_packet=evaluation.verdict.get("repair_packet") if isinstance(evaluation.verdict, dict) else None,
                    grounded_repair_projection=_grounded_projection,
                )
                host.state.progress_ledger.reissue_replan_after_verified_frontier(
                    active_incident_id,
                    reason_codes=_replan_defects,
                    graph_signals=graph_signals,
                    candidate_hash=evaluation.candidate_hash,
                    directive_hash=directive_hash,
                    progress_evidence=progress_evidence,
                )
                current_body = preview_body
                run_mode = RunMode.REPLAN
                progress_incident_validation_required = False
                host.state.metrics.inc("agent_replan_started_total")
                host.state.metrics.inc("progress_incident_new_frontier_replan_total")
                log_event(
                    "progress_incident_new_frontier_replan", request_id=request_id,
                    transaction_id=transaction_id, incident_id=active_incident_id,
                    defect_codes=_replan_defects,
                    evidence_generation=int(graph_signals.get("evidence_generation") or 0),
                    new_verified_tool_results=int(_new_verified_tool_results),
                )
                continue
            except Exception as exc:
                _finalize_request("ABORTED", f"progress_incident_replan_build_failed_{type(exc).__name__}")
                sink.post_json(status=HTTPStatus.INTERNAL_SERVER_ERROR, body={"error": {"code": "gateway_agent_recovery_internal_error", "message": "Gateway could not construct bounded recovery"}}, request_id=request_id)
                return
        if _incident_validation_disposition in {"FINALIZE", "FINALIZE_SAME_FRONTIER"}:
            try:
                _incident_reasons = defects or ["NO_PROGRESS"]
                _incident_terminal = _terminal_eligibility(_incident_reasons)
                if _incident_terminal.predicate == NOT_TERMINAL:
                    host.state.metrics.inc("terminal_from_repair_exhaustion_without_predicate_total", 0)
                    _send_nonterminal_candidate_failure(
                        "semantic_candidate_repair_exhausted",
                        "Progress validation rejected the candidate but did not prove a task-terminal state.",
                        metric="semantic_candidate_repair_exhausted_nonterminal_total",
                    )
                    return
                host.state.core.request_finalize(transaction_id, _incident_reasons)
                host.state.progress_ledger.issue_finalize(
                    active_incident_id, candidate_hash=evaluation.candidate_hash
                )
                current_body, terminal_report_meta = _build_bounded_finalize(
                    incident_id=active_incident_id,
                    reason_codes=_incident_reasons,
                    rejected_candidate_hash=evaluation.candidate_hash,
                    progress_evidence=progress_evidence,
                    terminal_eligibility=_incident_terminal,
                )
                run_mode = RunMode.FINALIZE
                progress_incident_validation_required = False
                host.state.metrics.inc("progress_incident_second_stall_finalize_total")
                log_event(
                    "progress_incident_second_stall_finalize", request_id=request_id,
                    transaction_id=transaction_id, incident_id=active_incident_id,
                    defect_codes=_incident_reasons, terminal_predicate=_incident_terminal.predicate,
                )
                continue
            except Exception as exc:
                _finalize_request("ABORTED", f"progress_incident_finalize_build_failed_{type(exc).__name__}")
                sink.post_json(status=HTTPStatus.INTERNAL_SERVER_ERROR, body={"error": {"code": "gateway_agent_finalize_internal_error", "message": "Gateway could not construct bounded FINALIZE"}}, request_id=request_id)
                return
        # A Outbound soft failure normally degrades to ACCEPT, preserving the
        # Golden Spine. For an exact deterministic no-progress replay,
        # however, blind ACCEPT would recreate the same Agent loop. The
        # canonical Progress adapter may therefore request bounded REPLAN.
        # This is control flow, not an L0 hard defect and never a 5xx.
        if verdict_name == "ACCEPT" and progress_evidence.get("recommended_mode") == "REPLAN":
            verdict_name = "REPLAN_REQUIRED"
            defects = [str(x) for x in progress_evidence.get("reason_codes", [])] or ["REPEATED_ACTION"]
            host.state.metrics.inc("progress_degraded_exact_repeat_replan_total")
            log_event(
                "progress_degraded_exact_repeat_replan", request_id=request_id, transaction_id=transaction_id,
                run_mode=run_mode.value, defect_codes=defects,
            )
        if verdict_name == "ACCEPT":
            _closure_request = attempt_obj if isinstance(attempt_obj, dict) else {}
            if isinstance(formal_body, (bytes, bytearray)):
                try:
                    _closure_request = json.loads(formal_body)
                except Exception:
                    pass
            elif isinstance(formal_body, str):
                try:
                    _closure_request = json.loads(formal_body)
                except Exception:
                    pass
            try:
                _closure_goal = project_goal(formal_body, max_chars=CRITIC_GOAL_MAX_CHARS * 2)
            except Exception:
                _closure_goal = {"review_texts": [], "integrity": ""}
            _sealed_obligation = None
            if bridge_result is not None:
                _sealed_meta = getattr(bridge_result, "envelope_metadata", None)
                if isinstance(_sealed_meta, dict):
                    _sealed_obligation = _sealed_meta.get("execution_obligation")
            _closure_action = publication_disposition(
                candidate=candidate_snapshot(candidate),
                request=_closure_request if isinstance(_closure_request, dict) else {},
                goal_texts=list(_closure_goal.get("review_texts") or []),
                goal_integrity=str(_closure_goal.get("integrity") or ""),
                verified_effects=int((_effect_observation or {}).get("unvalidated_debt") or 0),
                terminal_dispatched=bool(_task_terminal_dispatched),
                repair_used=run_mode is not RunMode.ACT or _closure_force_protocol_repair,
                sealed_obligation=_sealed_obligation if isinstance(_sealed_obligation, dict) else None,
            )
            if _closure_action == "repair_no_action":
                verdict_name = "REPAIR_REQUIRED"
                defects = ["EXECUTION_NO_ACTION"]
                _closure_force_protocol_repair = True
                progress_evidence = dict(progress_evidence)
                progress_evidence["recommended_mode"] = "ACT"
                host.state.metrics.inc("call_closure_no_action_repair_total")
                log_event("call_closure_no_action_repair", request_id=request_id, transaction_id=transaction_id, run_mode=run_mode.value)
            elif _closure_action == "repair_truncated":
                verdict_name = "REPAIR_REQUIRED"
                defects = ["TRUNCATED_TOOL_CALL"]
                _closure_force_protocol_repair = True
                progress_evidence = dict(progress_evidence)
                progress_evidence["recommended_mode"] = "ACT"
                host.state.metrics.inc("call_closure_truncated_repair_total")
                log_event("call_closure_truncated_repair", request_id=request_id, transaction_id=transaction_id, run_mode=run_mode.value)
            elif _closure_action == "fail_tool_forbidden":
                _send_nonterminal_candidate_failure(
                    "execution_tool_forbidden",
                    "admitted execution goal remains, but tool_choice none forbids a tool call and no completion evidence is available",
                    metric="call_closure_visible_failure_total",
                    sink=sink,
                )
                return
            elif _closure_action == "fail_no_action":
                _send_nonterminal_candidate_failure(
                    "execution_no_action",
                    "admitted execution request ended without a tool call, a verified result, or an explicit block",
                    metric="call_closure_visible_failure_total",
                    sink=sink,
                )
                return
            elif _closure_action == "fail_truncated":
                _send_nonterminal_candidate_failure(
                    "truncated_tool_call",
                    "truncated or incomplete tool call was not published",
                    metric="call_closure_visible_failure_total",
                    sink=sink,
                )
                return
            elif _closure_action == "fail_obligation_mismatch":
                _send_nonterminal_candidate_failure(
                    "execution_obligation_unbound",
                    "signed execution obligation does not match this request goal",
                    metric="call_closure_visible_failure_total",
                    sink=sink,
                )
                return
            elif _closure_action == "report_executed_unaccepted":
                log_event(
                    "execution_reported_unaccepted",
                    request_id=request_id,
                    transaction_id=transaction_id,
                    completion_signed=False,
                    obligation_source="local-operator-binding",
                )
                _send_nonterminal_candidate_failure(
                    "execution_reported_unaccepted",
                    "Verified tool effects are recorded. No mechanical acceptor is bound, so completion is not signed.",
                    metric="call_closure_visible_failure_total",
                    sink=sink,
                )
                return
            elif _closure_action == "unaccepted":
                _send_nonterminal_candidate_failure(
                    "executed_unaccepted",
                    "verified execution was not accepted as task completion",
                    metric="call_closure_visible_failure_total",
                    sink=sink,
                )
                return
        if verdict_name == "ACCEPT":
            # CRITIC_RECOVERY hard fence: a degraded action can reach publication only if
            # its one-time credit was durably reserved before authorization.
            if _critic_infra_degraded_action and not _critic_degraded_credit_reserved:
                host.state.metrics.inc("critic_infrastructure_overcredit_publication_total")
                _finalize_request("ABORTED", "critic_infrastructure_overcredit_publication")
                sink.post_json(status=HTTPStatus.SERVICE_UNAVAILABLE, body={"error": {
                        "code": "critic_infrastructure_validation_pending",
                        "message": "degraded semantic publication lacked a durable credit reservation",
                    }}, request_id=request_id)
                return
            try:
                host.state.core.apply_verdict(transaction_id, Verdict.ACCEPT, defects)
            except Exception as exc:
                host.state.metrics.inc("transaction_verdict_error_total")
                _finalize_request("ABORTED", f"transaction_verdict_error_{type(exc).__name__}")
                sink.post_json(status=HTTPStatus.INTERNAL_SERVER_ERROR, body={"error": {"code": "gateway_transaction_state_error", "message": "transaction state transition failed"}}, request_id=request_id)
                return
            host.state.metrics.inc(f"accepted_primary_call_{primary_call}_total")
            if _this_primary_call_is_secondary:
                host.state.metrics.inc("secondary_semantic_repair_success_total")
                log_event(
                    "secondary_semantic_repair_success", request_id=request_id, transaction_id=transaction_id,
                    primary_call=primary_call, run_mode=run_mode.value, incident_id=active_incident_id,
                )
            published_view = candidate_snapshot(candidate)
            published_calls = published_view.get("tool_calls", []) if isinstance(published_view.get("tool_calls"), list) else []
            if published_calls:
                try:
                    host.state.durable_run_ledger.require_agent_run_continuation_live(str(_run_step_id))
                except AgentRunContinuationExpired:
                    _finalize_request("ABORTED", "agent_run_continuation_expired")
                    sink.post_json(status=HTTPStatus.GONE, body={"error": {"code": "agent_run_continuation_expired", "message": "AgentRun semantic continuation idle lease expired"}}, request_id=request_id)
                    return
                except Exception as _deadline_precheck_exc:
                    _finalize_request("ABORTED", "run_ledger_unavailable")
                    sink.post_json(status=HTTPStatus.SERVICE_UNAVAILABLE, body={"error": {"code": "run_ledger_unavailable", "message": f"deadline authority precheck failed: {type(_deadline_precheck_exc).__name__}"}}, request_id=request_id)
                    return
            try:
                host.state.execution_graph.stage_published_candidate(
                    publication_id=transaction_id,
                    execution_id=execution_id, node_id=node_id, branch_id=branch_id,
                    parent_node_id=parent_node_id, identity_authority=identity_authority,
                    candidate_tool_calls=published_calls,
                    candidate_sha256=hashlib.sha256(candidate.body).hexdigest(),
                    edge_transaction_id=edge_transaction_id if isinstance(edge_transaction_id, str) else None,
                    request_hash=bridge_result.request_hash,
                )
            except GraphError as exc:
                host.state.metrics.inc("execution_graph_publish_reservation_error_total")
                _finalize_request("ABORTED", exc.code)
                sink.post_json(status=HTTPStatus.CONFLICT, body={"error": {"code": exc.code, "message": exc.message}}, request_id=request_id)
                return
            _candidate_sha = hashlib.sha256(candidate.body).hexdigest()
            _publication = AuthorizedPublication(
                candidate=candidate, candidate_sha256=_candidate_sha, publication_id=transaction_id,
                execution_id=execution_id, node_id=node_id, branch_id=branch_id,
                parent_node_id=parent_node_id, identity_authority=identity_authority,
                candidate_tool_calls=tuple(published_calls),
            )
            try:
                if _durable_run_post_resume_snapshot is not None:
                    _resume_fence_ok, _resume_fence_reason = host.state.durable_run_ledger.validation_resume_fence(
                        _run_step_id,
                        suspension_generation=int(_durable_run_post_resume_snapshot["suspension_generation"]),
                        resume_owner_epoch=int(_durable_run_post_resume_snapshot["resume_owner_epoch_applied"]),
                        candidate_hash=_candidate_sha,
                    )
                    if not _resume_fence_ok:
                        host.state.durable_run_ledger.note_stale_validation_resume_fenced(
                            _run_step_id, reason=_resume_fence_reason
                        )
                        host.state.metrics.inc("validation_resume_stale_result_fenced_total")
                        if _resume_fence_reason == "DEADLINE_EXPIRED":
                            host.state.metrics.inc("validation_resume_authorized_after_deadline_total", 0)
                            raise RunStepExpired("RunStep compute deadline expired before resumed publication authorization")
                        raise RunOwnerConflict(f"validation resume publication fence failed: {_resume_fence_reason}")
                host._commit_authorized_publication(
                    _run_step_id, _execution_owner_epoch, _publication,
                    retain_spool_on_ledger_error=(_durable_run_post_resume_snapshot is not None),
                )
                if _durable_run_post_resume_snapshot is not None:
                    _durable_run_clear_suspension(
                        _durable_run_post_resume_snapshot,
                        reason="authorized_spool_committed_after_validation_resume",
                    )
                    _durable_run_post_resume_snapshot = None
            except RunStepExpired:
                if published_calls:
                    try:
                        host.state.execution_graph.discard_staged_candidate(publication_id=transaction_id, expected_count=len(published_calls), candidate_sha256=_candidate_sha)
                    except GraphError as _discard_exc:
                        host.state.metrics.inc("execution_graph_deadline_rollback_error_total")
                        _finalize_request("ABORTED", _discard_exc.code)
                        sink.post_json(status=HTTPStatus.INTERNAL_SERVER_ERROR, body={"error": {"code": "deadline_publication_rollback_failed", "message": "cannot safely rollback staged tool authority before publication authorization"}}, request_id=request_id)
                        return
                _finalize_request("ABORTED", "run_step_expired")
                sink.post_json(status=HTTPStatus.GONE, body={"error": {"code": "run_step_expired", "message": "RunStep compute deadline expired"}}, request_id=request_id)
                return
            except AgentRunContinuationExpired:
                if published_calls:
                    try:
                        host.state.execution_graph.discard_staged_candidate(publication_id=transaction_id, expected_count=len(published_calls), candidate_sha256=_candidate_sha)
                    except GraphError as _discard_exc:
                        host.state.metrics.inc("execution_graph_deadline_rollback_error_total")
                        _finalize_request("ABORTED", _discard_exc.code)
                        sink.post_json(status=HTTPStatus.INTERNAL_SERVER_ERROR, body={"error": {"code": "deadline_publication_rollback_failed", "message": "cannot safely rollback staged tool authority before publication authorization"}}, request_id=request_id)
                        return
                _finalize_request("ABORTED", "agent_run_continuation_expired")
                sink.post_json(status=HTTPStatus.GONE, body={"error": {"code": "agent_run_continuation_expired", "message": "AgentRun semantic continuation idle lease expired"}}, request_id=request_id)
                return
            except AuthorizedSpoolTooLarge:
                if published_calls:
                    try:
                        host.state.execution_graph.discard_staged_candidate(publication_id=transaction_id, expected_count=len(published_calls), candidate_sha256=_candidate_sha)
                    except GraphError as _discard_exc:
                        host.state.metrics.inc("execution_graph_deadline_rollback_error_total")
                        _finalize_request("ABORTED", _discard_exc.code)
                        sink.post_json(status=HTTPStatus.INTERNAL_SERVER_ERROR, body={"error": {"code": "deadline_publication_rollback_failed", "message": "cannot safely rollback staged tool authority before publication authorization"}}, request_id=request_id)
                        return
                _finalize_request("ABORTED", "authorized_spool_too_large")
                sink.post_json(status=HTTPStatus.INSUFFICIENT_STORAGE, body={"error":{"code":"authorized_spool_too_large","message":"authorized candidate exceeds 16 MiB RUNSTEP spool bound"}}, request_id=request_id)
                return
            except Exception as exc:
                if published_calls:
                    try:
                        host.state.execution_graph.discard_staged_candidate(publication_id=transaction_id, expected_count=len(published_calls), candidate_sha256=_candidate_sha)
                    except GraphError as _discard_exc:
                        host.state.metrics.inc("execution_graph_deadline_rollback_error_total")
                        _finalize_request("ABORTED", _discard_exc.code)
                        sink.post_json(status=HTTPStatus.INTERNAL_SERVER_ERROR, body={"error": {"code": "deadline_publication_rollback_failed", "message": "cannot safely rollback staged tool authority before publication authorization"}}, request_id=request_id)
                        return
                if isinstance(exc, RequestCancelled):
                    _finalize_request("ABORTED", exc.reason)
                    sink.post_json(status=HTTPStatus.CONFLICT, body={"error": {"code": "request_cancelled", "message": exc.reason}}, request_id=request_id)
                    return
                _finalize_request("ABORTED", "authorized_spool_commit_failed")
                sink.post_json(status=HTTPStatus.INTERNAL_SERVER_ERROR, body={"error":{"code":"authorized_spool_commit_failed","message":type(exc).__name__}}, request_id=request_id)
                return
            if _critic_infra_degraded_action:
                host.state.metrics.inc("critic_infrastructure_degraded_action_publication_total")
                host.state.metrics.inc("primary_replan_started_due_to_critic_infrastructure_failure_total", 0)
                log_event(
                    "critic_infrastructure_degraded_action_publication",
                    request_id=request_id, transaction_id=transaction_id,
                    critic_result_class=_critic_result_class,
                    primary_call=primary_call, run_mode=run_mode.value,
                    tool_call_count=len(published_calls),
                    replan_consumed=False, task_finalize_issued=False,
                    incident_id=active_incident_id,
                )
            if _semantic_content_quarantine_action:
                host.state.metrics.inc("semantic_content_quarantine_action_publication_total")
                host.state.metrics.inc("semantic_content_quarantine_bytes_total", _semantic_content_quarantine_removed_bytes)
                host.state.metrics.inc("semantic_content_quarantine_replan_avoided_total")
                host.state.metrics.inc("semantic_tool_action_defect_bypass_total", 0)
                log_event(
                    "semantic_content_quarantine_action_publication",
                    request_id=request_id, transaction_id=transaction_id,
                    primary_call=primary_call, run_mode=run_mode.value,
                    original_verdict=_semantic_content_quarantine_original_verdict,
                    semantic_disposition_class="CONTENT_CONTRADICTION_QUARANTINED",
                    removed_bytes=_semantic_content_quarantine_removed_bytes,
                    tool_call_count=len(published_calls),
                    replan_consumed=False, task_finalize_issued=False,
                    incident_id=active_incident_id,
                )
            # ProgressIncident terminality follows publication authorization,
            # not client delivery. A REPLAN that merely publishes another
            # tool action stays active across the resulting tool continuation.
            # A continuation ACT that passed forced progress validation, or a
            # REPLAN that returns a terminal/content answer, resolves it here.
            if active_incident_id:
                _resolve_progress_incident = _should_resolve_progress_incident_after_authorization(
                    active_incident_id=active_incident_id,
                    progress_incident_validation_required=progress_incident_validation_required,
                    run_mode=run_mode,
                    published_calls=published_calls,
                    critic_infra_degraded_action=(_critic_infra_degraded_action or _effect_checkpoint_credit_granted),
                    semantic_content_quarantine_action=_semantic_content_quarantine_action,
                )
                if _resolve_progress_incident:
                    _active_obj = host.state.progress_ledger.get_incident(active_incident_id)
                    if (
                        _active_obj is not None
                        and host.state.progress_ledger.is_critic_validation_pending(active_incident_id)
                        and _active_obj.progress_run_id != progress_turn["progress_run_id"]
                    ):
                        _resolved = 1 if host.state.progress_ledger.resolve_incident(active_incident_id) else 0
                    else:
                        _resolved = host.state.progress_ledger.resolve_run(progress_turn["progress_run_id"])
                    if _resolved:
                        host.state.metrics.inc("progress_incident_resolved_on_authorization_total", _resolved)
                        log_event(
                            "progress_incident_resolved_on_authorization",
                            request_id=request_id, transaction_id=transaction_id,
                            incident_id=active_incident_id, resolved_count=_resolved,
                            run_mode=run_mode.value,
                        )
                    active_incident_id = None
                    progress_incident_validation_required = False
                elif _semantic_content_quarantine_action:
                    host.state.metrics.inc("progress_incident_semantic_content_validation_deferred_total")
                    log_event(
                        "progress_incident_semantic_content_validation_deferred",
                        request_id=request_id, transaction_id=transaction_id,
                        incident_id=active_incident_id, run_mode=run_mode.value,
                        semantic_disposition_class="CONTENT_CONTRADICTION_QUARANTINED",
                    )
                elif _critic_infra_degraded_action or _effect_checkpoint_credit_granted:
                    host.state.metrics.inc("progress_incident_critic_infra_validation_deferred_total")
                    log_event(
                        "progress_incident_critic_infra_validation_deferred",
                        request_id=request_id, transaction_id=transaction_id,
                        incident_id=active_incident_id, run_mode=run_mode.value,
                        critic_result_class=(
                            _critic_result_class if _critic_infra_degraded_action else "EFFECT_PROGRESS_EFFECT_CHECKPOINT_INFRA_FAILURE"
                        ),
                    )
                elif run_mode is RunMode.REPLAN and published_calls:
                    host.state.metrics.inc("progress_incident_replan_action_authorized_total")
                    log_event(
                        "progress_incident_replan_action_authorized",
                        request_id=request_id, transaction_id=transaction_id,
                        incident_id=active_incident_id,
                    )
            sink.post_authorized_publication(publication=_publication)
            log_event(
                "execution_authorized_handed_off",
                request_id=request_id, transaction_id=transaction_id,
                run_step_id=_run_step_id, thread_ident=threading.get_ident(),
            )
            _release = supervisor.release_execution()
            log_event(
                "execution_resources_released",
                request_id=request_id, transaction_id=transaction_id,
                release=_release, thread_ident=threading.get_ident(),
            )
            host.state.durable_run_runtime.scrub(_run_step_id)
            if _release == "attachment_left":
                _finalize_request("UNSETTLED", "attachment_left_before_settlement")
            return

        if run_mode is RunMode.ACT:
            recovery_mode = (
                RunMode.PROTOCOL_REPAIR
                if _closure_force_protocol_repair or bool(graph_signals.get("returned_batch_repeat"))
                else (
                    RunMode.REPLAN
                    if progress_evidence.get("recommended_mode") == "REPLAN" or is_progress_evaluation(evaluation)
                    else RunMode.PROTOCOL_REPAIR
                )
            )
            # BUDGET_ADMISSION does not opportunistically convert an under-budget REPLAN
            # into model FINALIZE. The next Primary-start iteration applies the
            # typed 503/410 boundary before recovery compute begins.
            try:
                _grounded_projection = _grounded_repair_or_none(
                    candidate=candidate, evaluation=evaluation, defect_codes=defects, graph_signals=graph_signals
                )
                if str(getattr(evaluation, "semantic_recommended_action", "") or "") == "REPAIR":
                    last_repair_signature = grounded_repair_signature(evaluation, defects)
                host.state.core.request_recovery(transaction_id, defects)
                _recovery_packet = evaluation.verdict.get("repair_packet") if isinstance(evaluation.verdict, dict) else None
                preview_body, directive_hash = build_run_control_request(
                    formal_body,
                    mode=recovery_mode.value,
                    reason_codes=defects,
                    incident_id=None,
                    graph_signals=graph_signals,
                    rejected_candidate_hash=evaluation.candidate_hash,
                    repair_packet=_with_returned_result_instruction(formal_body, _recovery_packet),
                    grounded_repair_projection=_grounded_projection,
                    effect_progress_projection=_stall_effect_projection(formal_body, graph_signals),
                )
                if recovery_mode is RunMode.REPLAN:
                    incident = host.state.progress_ledger.issue_replan(
                        turn=progress_turn, reason_codes=defects,
                        graph_signals=graph_signals,
                        candidate_hash=evaluation.candidate_hash,
                        directive_hash=directive_hash,
                        progress_evidence=progress_evidence,
                    )
                    active_incident_id = incident.incident_id
                    # Rebuild with the durable incident id in the private tail.
                    preview_body, directive_hash = build_run_control_request(
                        formal_body, mode="REPLAN", reason_codes=defects,
                        incident_id=active_incident_id, graph_signals=graph_signals,
                        rejected_candidate_hash=evaluation.candidate_hash,
                        repair_packet=evaluation.verdict.get("repair_packet") if isinstance(evaluation.verdict, dict) else None,
                        grounded_repair_projection=_grounded_projection,
                    )
                current_body = preview_body
                run_mode = recovery_mode
                host.state.metrics.inc("agent_replan_started_total" if recovery_mode is RunMode.REPLAN else "protocol_repair_started_total")
                log_event(
                    "agent_recovery_started", request_id=request_id, transaction_id=transaction_id,
                    recovery_mode=recovery_mode.value, defect_codes=defects,
                    incident_id=active_incident_id,
                )
                continue
            except Exception as exc:
                _finalize_request("ABORTED", f"agent_recovery_build_failed_{type(exc).__name__}")
                sink.post_json(status=HTTPStatus.INTERNAL_SERVER_ERROR, body={"error": {"code": "gateway_agent_recovery_internal_error", "message": "Gateway could not construct bounded recovery"}}, request_id=request_id)
                return

        if run_mode in {RunMode.PROTOCOL_REPAIR, RunMode.REPLAN}:
            if _closure_force_protocol_repair and any(code in {"EXECUTION_NO_ACTION", "TRUNCATED_TOOL_CALL"} for code in defects):
                _closure_code = "execution_no_action" if "EXECUTION_NO_ACTION" in defects else "truncated_tool_call"
                _send_nonterminal_candidate_failure(
                    _closure_code,
                    "admitted execution request ended without a tool call, a verified result, or an explicit block"
                    if _closure_code == "execution_no_action" else "truncated or incomplete tool call was not published",
                    metric="call_closure_visible_failure_total",
                    sink=sink,
                )
                return
            try:
                # A structurally repaired candidate may surface a semantic progress
                # defect only after ACT. Keep the AgentRun-scoped incident for audit,
                # but never use its historical replan_count as RunStep quota authority.
                if active_incident_id is None and (
                    progress_evidence.get("recommended_mode") == "REPLAN" or is_progress_evaluation(evaluation)
                ):
                    _tmp_grounded = _grounded_repair_or_none(
                        candidate=candidate, evaluation=evaluation, defect_codes=defects, graph_signals=graph_signals
                    )
                    _tmp_body, directive_hash = build_run_control_request(
                        formal_body, mode="REPLAN", reason_codes=defects, incident_id=None,
                        graph_signals=graph_signals, rejected_candidate_hash=evaluation.candidate_hash,
                        repair_packet=evaluation.verdict.get("repair_packet") if isinstance(evaluation.verdict, dict) else None,
                        grounded_repair_projection=_tmp_grounded,
                    )
                    incident = host.state.progress_ledger.issue_replan(
                        turn=progress_turn, reason_codes=defects, graph_signals=graph_signals,
                        candidate_hash=evaluation.candidate_hash, directive_hash=directive_hash,
                        progress_evidence=progress_evidence,
                    )
                    active_incident_id = incident.incident_id

                _current_signature = grounded_repair_signature(evaluation, defects) if defects else None
                _secondary_minimum_ms = int(_budget_eval["minimum_usable_act_ms"]) + int(_budget_eval["predicted_finalize_reserve_ms"])
                _secondary_remaining_ms = int(supervisor.remaining_seconds() * 1000)
                _secondary_disposition = _semantic_recovery_secondary_semantic_repair_disposition(
                    run_mode=run_mode,
                    secondary_used=secondary_semantic_repair_used,
                    critic_result_class=str(getattr(evaluation, "critic_result_class", "PASS") or "PASS"),
                    semantic_recommended_action=getattr(evaluation, "semantic_recommended_action", None),
                    l0_defects=getattr(evaluation, "l0_defects", ()),
                    defect_codes=defects,
                    prior_signature=last_repair_signature,
                    current_signature=_current_signature,
                    hard_remaining_ms=_secondary_remaining_ms,
                    minimum_required_ms=_secondary_minimum_ms,
                    critic_infra_degraded_action=_critic_infra_degraded_action,
                    semantic_content_quarantine_action=_semantic_content_quarantine_action,
                )
                if _secondary_disposition == "SECONDARY_REPAIR":
                    _secondary_grounded = _grounded_repair_or_none(
                        candidate=candidate, evaluation=evaluation, defect_codes=defects, graph_signals=graph_signals
                    )
                    host.state.core.request_secondary_recovery(transaction_id, defects)
                    current_body, _secondary_directive_hash = build_run_control_request(
                        formal_body, mode="REPLAN", reason_codes=defects,
                        incident_id=active_incident_id, graph_signals=graph_signals,
                        rejected_candidate_hash=evaluation.candidate_hash,
                        repair_packet=evaluation.verdict.get("repair_packet") if isinstance(evaluation.verdict, dict) else None,
                        grounded_repair_projection=_secondary_grounded,
                    )
                    last_repair_signature = _current_signature
                    secondary_semantic_repair_used = True
                    _next_additional_call_is_secondary = True
                    host.state.metrics.inc("secondary_semantic_repair_started_total")
                    log_event(
                        "secondary_semantic_repair_started", request_id=request_id, transaction_id=transaction_id,
                        incident_id=active_incident_id, defect_codes=defects,
                        remaining_ms=_secondary_remaining_ms, minimum_required_ms=_secondary_minimum_ms,
                        repair_signature=_current_signature,
                    )
                    continue
                if _secondary_disposition == "SAME_REPAIR_SIGNATURE":
                    host.state.metrics.inc("secondary_semantic_repair_ineligible_same_signature_total")
                    log_event(
                        "secondary_semantic_repair_ineligible_same_signature",
                        request_id=request_id, transaction_id=transaction_id,
                        incident_id=active_incident_id, defect_codes=defects,
                    )
                elif _secondary_disposition == "INSUFFICIENT_BUDGET":
                    host.state.metrics.inc("secondary_semantic_repair_budget_ineligible_total")
                    log_event(
                        "secondary_semantic_repair_budget_ineligible", request_id=request_id, transaction_id=transaction_id,
                        remaining_ms=_secondary_remaining_ms, minimum_required_ms=_secondary_minimum_ms,
                    )

                # Rejected/repaired candidate exhaustion is not task
                # terminality. FINALIZE is legal only with an independent verified
                # terminal predicate from the bounded FinalizeProjection.
                _repair_terminal = _terminal_eligibility(defects or ["SEMANTIC_CANDIDATE_REPAIR_EXHAUSTED"])
                if _repair_terminal.predicate == NOT_TERMINAL:
                    if secondary_semantic_repair_used:
                        host.state.metrics.inc("secondary_semantic_repair_exhausted_total")
                    host.state.metrics.inc("terminal_from_repair_exhaustion_without_predicate_total", 0)
                    _send_nonterminal_candidate_failure(
                        "semantic_candidate_repair_exhausted",
                        "Candidate repair was exhausted without a verified task-terminal predicate.",
                        metric="semantic_candidate_repair_exhausted_nonterminal_total",
                    )
                    return

                host.state.core.request_finalize(transaction_id, defects)
                if active_incident_id:
                    host.state.progress_ledger.issue_finalize(active_incident_id, candidate_hash=evaluation.candidate_hash)
                current_body, terminal_report_meta = _build_bounded_finalize(
                    incident_id=active_incident_id,
                    reason_codes=defects or ["RECOVERY_EXHAUSTED"],
                    rejected_candidate_hash=evaluation.candidate_hash,
                    progress_evidence=progress_evidence,
                    terminal_eligibility=_repair_terminal,
                )
                run_mode = RunMode.FINALIZE
                host.state.metrics.inc("agent_terminal_report_started_total")
                log_event(
                    "agent_terminal_report_started", request_id=request_id, transaction_id=transaction_id,
                    defect_codes=defects, incident_id=active_incident_id,
                    terminal_context_sha256=terminal_report_meta.get("context_sha256"),
                    terminal_predicate=_repair_terminal.predicate,
                )
                continue
            except Exception as exc:
                _finalize_request("ABORTED", f"agent_finalize_build_failed_{type(exc).__name__}")
                sink.post_json(status=HTTPStatus.INTERNAL_SERVER_ERROR, body={"error": {"code": "gateway_agent_finalize_internal_error", "message": "Gateway could not construct bounded recovery/finalization"}}, request_id=request_id)
                return

        # Terminal Report is handled before semantic review. Any other state here is
        # an internal Agent Run Kernel invariant failure, not provider 502.
        _finalize_request("ABORTED", "agent_run_mode_invariant")
        sink.post_json(status=HTTPStatus.INTERNAL_SERVER_ERROR, body={"error": {"code": "gateway_agent_run_mode_invariant", "message": "Agent Run Kernel entered an invalid mode"}}, request_id=request_id)
        return

    _send_nonterminal_candidate_failure(
        "semantic_candidate_repair_exhausted",
        "Agent Run Kernel exhausted its bounded candidate-generation budget without a verified task-terminal predicate",
        metric="semantic_candidate_repair_exhausted_nonterminal_total",
    )


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 64

    def __init__(self, address: tuple[str, int], state: State):
        super().__init__(address, Handler)
        self.state = state


def main() -> int:
    admit_completion_template()
    try:
        cfg = Config.from_env()
        state = State(cfg)
    except Exception as exc:
        print(f"configuration error: {exc}", file=sys.stderr)
        return 2
    server = Server((cfg.listen_host, cfg.listen_port), state)

    def stop(_signum: int, _frame: Any) -> None:
        if state.stopping.is_set():
            return
        state.stopping.set()
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    print(compact_json({
        "event": "unified_gateway_primary_started",
        "component": BUILD_ID,
        "listen": f"{cfg.listen_host}:{cfg.listen_port}",
        "formal_upstream": state.logical_egress.target(PRIMARY_GENERATION_ROLE).endpoint,
        "transaction_core_enabled": True,
        "transaction_live_attached": True,
        "publication_mode": "STRICT_GATED",
        "primary_call_budget": "ACT + one recovery slot + optional FINALIZE; max=3; non-FINALIZE leaves 120s FINALIZE reserve",
        "model_adapter_live_attached": False,
        "outbound_live_publication_gate_attached": True,
        "outbound_review_policy": cfg.outbound_review_policy,
        "private_reasoning_mode": cfg.private_reasoning_mode,
        "standalone_runtime_disabled": True,
        "request_supervisor": True,
        "semantic_l1_enabled": cfg.semantic_l1_enabled,
    }).decode("utf-8"), flush=True)
    try:
        server.serve_forever(poll_interval=0.25)
    finally:
        state.stopping.set()
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
