from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
from typing import Any


def stable_hash(value: Any) -> str:
    payload = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def tool_signature(call: dict[str, Any]) -> str | None:
    function = call.get("function")
    if not isinstance(function, dict):
        return None
    name = function.get("name")
    arguments = function.get("arguments")
    if not isinstance(name, str):
        return None
    return stable_hash({"name": name, "arguments": arguments})


def historical_tool_signatures(messages: list[dict[str, Any]]) -> set[str]:
    signatures: set[str] = set()
    for message in messages:
        if message.get("role") != "assistant":
            continue
        calls = message.get("tool_calls")
        if not isinstance(calls, list):
            continue
        for call in calls:
            if isinstance(call, dict):
                signature = tool_signature(call)
                if signature:
                    signatures.add(signature)
    return signatures


@dataclass(slots=True)
class Metrics:
    requests_total: int = 0
    upstream_attempts_total: int = 0
    inbound_fast_bypass_total: int = 0
    inbound_deep_required_total: int = 0
    inbound_exact_recount_total: int = 0
    inbound_exact_recount_error_total: int = 0
    inbound_exact_recount_fallback_total: int = 0
    inbound_upper_bound_reject_total: int = 0
    inbound_safe_bound_total: int = 0
    inbound_reject_total: int = 0
    inbound_semantic_calls_total: int = 0
    inbound_semantic_dispatch_total: int = 0
    inbound_semantic_prompt_tokenized_total: int = 0
    inbound_semantic_input_over_limit_total: int = 0
    inbound_semantic_token_ceiling_adaptive_split_total: int = 0
    inbound_semantic_irreducible_input_over_limit_total: int = 0
    inbound_semantic_valid_total: int = 0
    inbound_semantic_invalid_total: int = 0
    inbound_semantic_error_total: int = 0
    inbound_semantic_dropped_total: int = 0
    inbound_semantic_protocol_error_total: int = 0
    inbound_semantic_retry_total: int = 0
    inbound_semantic_wall_timeout_total: int = 0
    inbound_semantic_timeout_adaptive_split_total: int = 0
    inbound_semantic_irreducible_wall_timeout_total: int = 0
    inbound_semantic_output_truncated_total: int = 0
    inbound_semantic_adaptive_split_total: int = 0
    inbound_semantic_irreducible_output_truncated_total: int = 0
    inbound_semantic_sse_compat_total: int = 0
    inbound_semantic_degraded_lossless_total: int = 0
    inbound_semantic_hard_fail_total: int = 0
    inbound_long_context_required_total: int = 0
    inbound_long_context_recent_working_set_relaxed_total: int = 0
    inbound_long_context_no_reducible_groups_total: int = 0
    inbound_long_context_success_total: int = 0
    inbound_long_context_fail_total: int = 0
    inbound_long_context_selected_groups_total: int = 0
    inbound_long_context_selected_messages_total: int = 0
    inbound_materialization_job_created_total: int = 0
    inbound_materialization_job_attached_total: int = 0
    inbound_materialization_job_deduped_compute_total: int = 0
    inbound_materialization_job_detached_total: int = 0
    inbound_materialization_job_completed_total: int = 0
    inbound_materialization_job_failed_total: int = 0
    inbound_materialization_job_expired_total: int = 0
    inbound_primary_contract_accepted_total: int = 0
    inbound_contract_signed_total: int = 0
    inbound_contract_signed_success_total: int = 0
    inbound_contract_signed_error_total: int = 0
    external_internal_field_rejected_total: int = 0
    reasoning_only_total: int = 0
    required_tool_miss_total: int = 0
    invalid_tool_arguments_total: int = 0
    invalid_upstream_sse_total: int = 0
    upstream_remote_protocol_error_total: int = 0
    upstream_read_error_total: int = 0
    internal_stream_control_total: int = 0
    repeated_tool_call_observations_total: int = 0
    stream_open_total: int = 0
    stream_close_total: int = 0
    stream_transport_heartbeat_total: int = 0
    stream_transport_heartbeat_streams_total: int = 0
    stream_deadline_exceeded_total: int = 0
    generation_stream_lease_opened_total: int = 0
    generation_stream_lease_closed_total: int = 0
    generation_stream_lease_preheader_cancel_total: int = 0
    generation_stream_lease_preheader_error_total: int = 0

    def as_dict(self) -> dict[str, int | bool]:
        data = {name: getattr(self, name) for name in self.__dataclass_fields__}
        data["stream_lifecycle_balanced"] = self.stream_open_total == self.stream_close_total
        return data
