from __future__ import annotations

import hashlib
import json
from typing import Any, Mapping

PROTOCOL = "typed-progress-evidence/1-kernel-normalized"
CRITIC_INFRA_RESULT_CLASSES = {
    "CRITIC_CAPACITY_UNAVAILABLE",
    "CRITIC_TIMEOUT",
    "CRITIC_PROTOCOL_FAILURE",
}

PROGRESS_CODES = {
    "REPEATED_ACTION",
    "FALSE_COMPLETION",
    "UNJUSTIFIED_REFUSAL",
    "EVIDENCE_CONTRADICTION",
    "ARTIFACT_INCOMPLETE",
    "INCOMPLETE_ARTIFACT",
    "NO_PROGRESS",
}


def _canonical(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")


def _sha(value: Any) -> str:
    return hashlib.sha256(_canonical(value)).hexdigest()


def _defect_codes(evaluation: Any) -> list[str]:
    verdict = getattr(evaluation, "verdict", None)
    values = verdict.get("defects", []) if isinstance(verdict, dict) else []
    return sorted({str(item.get("code")) for item in values if isinstance(item, dict) and item.get("code")})


def _action_refs(graph_signals: Mapping[str, Any]) -> list[str]:
    graph = graph_signals.get("graph") if isinstance(graph_signals.get("graph"), dict) else graph_signals
    refs: list[str] = []
    repeated = graph.get("repeated_action_evidence", []) if isinstance(graph, dict) else []
    if isinstance(repeated, list):
        for item in repeated:
            if not isinstance(item, dict):
                continue
            fp = item.get("fingerprint_sha256")
            if isinstance(fp, str) and len(fp) == 64:
                refs.append("action_sha256:" + fp.lower())
    return sorted(set(refs))[:16]


def _verified_refs(graph_signals: Mapping[str, Any]) -> list[str]:
    refs: list[str] = []
    for idx, item in enumerate(graph_signals.get("verified_tool_results", []) if isinstance(graph_signals, dict) else []):
        if not isinstance(item, dict):
            continue
        call_hash = item.get("tool_call_id_sha256")
        result_hash = item.get("result_sha256")
        if isinstance(call_hash, str) and isinstance(result_hash, str):
            refs.append(f"verified_tool_result:{idx}:{call_hash[:16]}:{result_hash[:16]}")
    return refs[:24]


def normalize(evaluation: Any, graph_signals: Mapping[str, Any]) -> dict[str, Any]:
    """Normalize review evidence without converting critic infrastructure failure
    into a semantic defect or Primary REPLAN.

    Only a validated semantic defect may consume the single REPLAN slot. Critic
    capacity, timeout and protocol failures are explicit infrastructure outcomes.
    """
    verdict = getattr(evaluation, "verdict", {})
    verdict_name = str(verdict.get("verdict")) if isinstance(verdict, dict) else ""
    codes = _defect_codes(evaluation)
    code_set = set(codes)
    critic_result = str(getattr(evaluation, "critic_result_class", "PASS") or "PASS")

    if critic_result in CRITIC_INFRA_RESULT_CLASSES:
        # Critic infrastructure state is not task-terminal
        # semantics and never consumes Primary REPLAN.  The controller decides
        # whether the locally admissible candidate may continue as an
        # action-bearing degraded publication or must return a typed transient
        # infrastructure failure.
        assessment = critic_result
        mode = "CRITIC_INFRA_DEGRADED"
        codes = [critic_result]
    elif verdict_name == "ACCEPT":
        repeated = bool(_action_refs(graph_signals))
        explicit_retry = bool(graph_signals.get("user_explicit_retry")) if isinstance(graph_signals, Mapping) else False
        assessment = "RETRY_JUSTIFIED" if repeated and explicit_retry else "PROGRESS_OK"
        mode = "PUBLISH"
    elif code_set and code_set.issubset(PROGRESS_CODES) and not bool(getattr(evaluation, "l0_defects", ())):
        # This branch is reached only after typed semantic evidence was validated
        # and converted to Kernel defect codes. It may consume the one REPLAN slot.
        if "EVIDENCE_CONTRADICTION" in code_set:
            assessment = "CONTRADICTION_REQUIRES_REPLAN"
        else:
            assessment = "REPLAN_REQUIRED"
        mode = "REPLAN"
    else:
        # Structural/protocol defects in the Primary candidate are not critic
        # infrastructure failures. Existing bounded protocol-repair semantics apply.
        assessment = "PROGRESS_OK"
        mode = "PROTOCOL_REPAIR" if verdict_name != "ACCEPT" else "PUBLISH"

    value = {
        "schema_version": PROTOCOL,
        "assessment": assessment,
        "recommended_mode": mode,
        "reason_codes": codes[:16],
        "verified_evidence_refs": _verified_refs(graph_signals),
        "candidate_action_refs": _action_refs(graph_signals),
        "evidence_generation": int(graph_signals.get("evidence_generation") or 0) if isinstance(graph_signals, Mapping) else 0,
        "critic_result_class": critic_result,
    }
    value["evidence_sha256"] = _sha(value)
    return value
