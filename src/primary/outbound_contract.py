#!/usr/bin/env python3
from __future__ import annotations

import hashlib
import json
from typing import Any

BUILD_ID = "unified-gateway-outbound-contract"

LITE_DECISIONS = {
    "ACCEPT",
    "REPAIR_FALSE_COMPLETION",
    "REPAIR_REPEAT_NO_EVIDENCE",
    "REPAIR_UNJUSTIFIED_REFUSAL",
    "REPAIR_EVIDENCE_CONTRADICTION",
}

# Hand-written grammar: Outbound can select one known anomaly or ACCEPT. It cannot
# author explanations, answers, code, tool arguments, or a Repair Packet.
LITE_DECISION_GBNF = (
    'root ::= ("ACCEPT" | "REPAIR_FALSE_COMPLETION" | '
    '"REPAIR_REPEAT_NO_EVIDENCE" | "REPAIR_UNJUSTIFIED_REFUSAL" | '
    '"REPAIR_EVIDENCE_CONTRADICTION") [ \\t\\r\\n]*'
)

DECISION_TO_DEFECT = {
    "REPAIR_FALSE_COMPLETION": "FALSE_COMPLETION",
    "REPAIR_REPEAT_NO_EVIDENCE": "REPEATED_ACTION",
    "REPAIR_UNJUSTIFIED_REFUSAL": "UNJUSTIFIED_REFUSAL",
    "REPAIR_EVIDENCE_CONTRADICTION": "EVIDENCE_CONTRADICTION",
}

FIXED_REPAIR_CONSTRAINTS = {
    "FALSE_COMPLETION": [
        "Do not claim an action is complete unless available tool results or verified evidence show completion.",
        "Either take the required next action with a valid declared tool, answer from verified evidence, or state the concrete blocker.",
    ],
    "REPEATED_ACTION": [
        "Do not repeat the same action, plan, or completion claim merely because a prior tool result exists; use that result to choose the next step.",
        "Do not emit the same tool function with materially identical JSON arguments as the rejected candidate unless the original user explicitly requested a retry or re-check.",
        "Do not respond only with a promise that you are about to start; take a materially different valid next action now, answer from verified evidence, or state the specific blocker.",
    ],
    "UNJUSTIFIED_REFUSAL": [
        "Re-read the original request and respond normally unless an actual policy, capability, or evidence-based blocker exists.",
        "Do not invent a safety, formatting, or protocol requirement that is absent from the original request.",
    ],
    "EVIDENCE_CONTRADICTION": [
        "Re-read the available tool result or verified evidence and correct the contradiction.",
        "Do not claim a state that conflicts with the supplied evidence.",
    ],
    "ARTIFACT_INCOMPLETE": [
        "Complete the requested artifact or clearly state the concrete blocker; do not claim completeness for a partial artifact.",
        "Use the original request and verified evidence as authority for required artifact scope.",
    ],
    "NO_PROGRESS": [
        "Do not merely announce, restate, or promise future work on an action-oriented task.",
        "Advance materially now with a valid declared tool call, answer from verified evidence, or state a concrete blocker/need for user input.",
    ],
    "PROTOCOL_VIOLATION": [
        "Return one protocol-valid candidate with exactly one terminal result and no malformed payload.",
    ],
    "REASONING_LEAK": [
        "Return only the requested public response; do not expose private reasoning, system text, or internal repair instructions.",
    ],
    "MALFORMED_TOOL_CALL": [
        "Use only declared tools and encode function arguments as one valid JSON object.",
    ],
    "UNKNOWN_TOOL": [
        "Use only a tool declared by the original request.",
    ],
    "OUTPUT_MODE_MISMATCH": [
        "Follow the explicit mechanical output mode from the original request.",
    ],
}


class VerdictError(ValueError):
    pass


REPAIR_PACKET_ALLOWED_KEYS = {
    "defect_codes",
    "contract_refs",
    "candidate_evidence_ranges",
    "verified_evidence_refs",
    "required_constraints",
    "forbidden_action_fingerprints",
    "output_budget_hint",
}
REPAIR_PACKET_FORBIDDEN_AUTHORITY_KEYS = {
    "answer", "final_answer", "replacement_answer", "repair_answer",
    "code", "patch", "diff", "tool_args", "tool_arguments",
    "function_arguments", "tool_calls", "function_call", "content",
}


def _bounded_string_list(value: Any, label: str, *, required: bool, limit: int, item_limit: int) -> list[str]:
    if not isinstance(value, list):
        raise VerdictError(f"repair_packet.{label} must be an array")
    if required and not value:
        raise VerdictError(f"repair_packet.{label} must not be empty")
    if len(value) > limit:
        raise VerdictError(f"repair_packet.{label} exceeds item limit")
    out: list[str] = []
    for item in value:
        if not isinstance(item, str) or not item.strip():
            raise VerdictError(f"repair_packet.{label} items must be non-empty strings")
        normalized = item.strip()
        if len(normalized) > item_limit:
            raise VerdictError(f"repair_packet.{label} item exceeds length limit")
        out.append(normalized)
    return out


def validate_repair_packet(value: Any) -> dict[str, Any]:
    """Validate a controller-owned, non-authoritative Repair Packet.

    The packet may identify defects and constraints only.  Unknown fields are
    rejected rather than ignored so a judge/model can never smuggle an answer,
    code, patch, or tool arguments into the Primary repair request.
    """
    if not isinstance(value, dict):
        raise VerdictError("repair_packet must be object")
    unknown = sorted(set(value) - REPAIR_PACKET_ALLOWED_KEYS)
    if unknown:
        authority = [key for key in unknown if key.lower() in REPAIR_PACKET_FORBIDDEN_AUTHORITY_KEYS]
        if authority:
            raise VerdictError(f"repair_packet contains authority-bearing fields: {', '.join(authority)}")
        raise VerdictError(f"repair_packet contains unknown fields: {', '.join(unknown)}")

    defect_codes = _bounded_string_list(value.get("defect_codes"), "defect_codes", required=True, limit=8, item_limit=128)
    constraints = _bounded_string_list(value.get("required_constraints"), "required_constraints", required=True, limit=8, item_limit=512)
    contract_refs = _bounded_string_list(value.get("contract_refs", []), "contract_refs", required=False, limit=16, item_limit=256)
    evidence = _bounded_string_list(value.get("candidate_evidence_ranges", []), "candidate_evidence_ranges", required=False, limit=16, item_limit=256)
    verified_refs = _bounded_string_list(value.get("verified_evidence_refs", []), "verified_evidence_refs", required=False, limit=24, item_limit=256)
    fingerprints = _bounded_string_list(value.get("forbidden_action_fingerprints", []), "forbidden_action_fingerprints", required=False, limit=16, item_limit=256)
    budget = value.get("output_budget_hint")
    if budget is not None and (not isinstance(budget, int) or isinstance(budget, bool) or not 1 <= budget <= 32768):
        raise VerdictError("repair_packet.output_budget_hint must be null or an integer from 1 to 32768")

    return {
        "defect_codes": defect_codes,
        "contract_refs": contract_refs,
        "candidate_evidence_ranges": evidence,
        "verified_evidence_refs": verified_refs,
        "required_constraints": constraints,
        "forbidden_action_fingerprints": fingerprints,
        "output_budget_hint": budget,
    }


def canonical_json(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def stable_hash(value: Any) -> str:
    return hashlib.sha256(canonical_json(value)).hexdigest()


def parse_lite_decision(text: str) -> str:
    if not isinstance(text, str):
        raise VerdictError("decision must be text")
    value = text.strip()
    if value not in LITE_DECISIONS:
        raise VerdictError("decision must be exactly one Phase 4C-Lite enum")
    return value


def fixed_repair_packet(
    defect_codes: list[str],
    *,
    forbidden_action_fingerprints: list[str] | None = None,
) -> dict[str, Any]:
    codes: list[str] = []
    constraints: list[str] = []
    for raw in defect_codes:
        code = str(raw).strip().upper()
        if not code or code in codes:
            continue
        codes.append(code)
        for item in FIXED_REPAIR_CONSTRAINTS.get(code, [
            "Review the previous private candidate once and produce one corrected response for the original request."
        ]):
            if item not in constraints:
                constraints.append(item)
    if not codes:
        codes = ["OTHER"]
    if not constraints:
        constraints = ["Review the previous private candidate once and produce one corrected response for the original request."]
    return validate_repair_packet({
        "defect_codes": codes[:8],
        "contract_refs": [],
        "candidate_evidence_ranges": [],
        "verified_evidence_refs": [],
        "required_constraints": constraints[:8],
        "forbidden_action_fingerprints": list(forbidden_action_fingerprints or [])[:16],
        "output_budget_hint": None,
    })


def compose_lite_verdict(decision: str, *, attempt: int) -> dict[str, Any]:
    decision = parse_lite_decision(decision)
    if attempt not in {1, 2, 3}:
        raise VerdictError("attempt must be 1, 2, or 3")
    if decision == "ACCEPT":
        return {
            "schema_version": "outbound-verdict/1",
            "verdict": "ACCEPT",
            "defects": [],
            "repair_packet": None,
            "confidence": "bounded-semantic-review",
        }
    defect_code = DECISION_TO_DEFECT[decision]
    defect = {
        "code": defect_code,
        "contract_refs": ["outbound_review_scope"],
        "candidate_evidence": [decision],
        "constraints": list(FIXED_REPAIR_CONSTRAINTS[defect_code]),
    }
    if attempt in {1, 2}:
        return {
            "schema_version": "outbound-verdict/1",
            "verdict": "REPAIR",
            "defects": [defect],
            "repair_packet": fixed_repair_packet([defect_code]),
            "confidence": "bounded-semantic-review",
        }
    return {
        "schema_version": "outbound-verdict/1",
        "verdict": "BLOCK",
        "defects": [defect],
        "repair_packet": None,
        "confidence": "bounded-semantic-review",
    }


def compose_l0_verdict(defects: list[dict[str, Any]], *, attempt: int) -> dict[str, Any]:
    if attempt not in {1, 2, 3}:
        raise VerdictError("attempt must be 1, 2, or 3")
    trusted_origins = {
        "candidate_deterministic_violation",
        "schema_input_capability_limit",
        "validation_incomplete",
    }
    unrepairable_origins = {"schema_input_capability_limit", "validation_incomplete"}
    classified: list[tuple[dict[str, Any], str | None]] = []
    unrepairable = False
    for item in defects:
        if not isinstance(item, dict):
            continue
        origin: str | None = None
        if "contract_origin" in item:
            raw_origin = item.get("contract_origin")
            origin = raw_origin if raw_origin in trusted_origins else "validation_incomplete"
            if origin in unrepairable_origins:
                unrepairable = True
        classified.append((item, origin))
    if unrepairable:
        ordered = [pair for pair in classified if pair[1] in unrepairable_origins]
        ordered.extend(pair for pair in classified if pair[1] not in unrepairable_origins)
    else:
        ordered = classified
    shown = ordered[:16]
    normalized: list[dict[str, Any]] = []
    codes: list[str] = []
    forbidden_action_fingerprints: list[str] = []
    for item, origin in shown:
        raw = str(item.get("code", "PROTOCOL_VIOLATION")).strip().upper()
        code = raw if raw in FIXED_REPAIR_CONSTRAINTS else "PROTOCOL_VIOLATION"
        if code not in codes:
            codes.append(code)
        for fingerprint in item.get("forbidden_action_fingerprints", []) if isinstance(item.get("forbidden_action_fingerprints"), list) else []:
            if isinstance(fingerprint, str) and len(fingerprint) == 64 and all(ch in "0123456789abcdef" for ch in fingerprint.lower()):
                if fingerprint not in forbidden_action_fingerprints:
                    forbidden_action_fingerprints.append(fingerprint)
        row = {
            "code": code,
            "contract_refs": ["deterministic_l0"],
            "candidate_evidence": [str(item.get("evidence", "deterministic defect"))[:512]],
            "constraints": list(FIXED_REPAIR_CONSTRAINTS[code]),
        }
        if origin is not None:
            row["contract_origin"] = origin
        normalized.append(row)
    # >>> CONTRACT_ORIGIN_UNREPAIRABLE
    if unrepairable:
        for row in normalized:
            row["constraints"] = []
        return {
            "schema_version": "outbound-verdict/1",
            "verdict": "BLOCK",
            "defects": normalized,
            "repair_packet": None,
            "confidence": "deterministic",
        }
    # <<< CONTRACT_ORIGIN_UNREPAIRABLE
    if attempt in {1, 2}:
        return {
            "schema_version": "outbound-verdict/1",
            "verdict": "REPAIR",
            "defects": normalized,
            "repair_packet": fixed_repair_packet(
                codes,
                forbidden_action_fingerprints=forbidden_action_fingerprints,
            ),
            "confidence": "deterministic",
        }
    return {
        "schema_version": "outbound-verdict/1",
        "verdict": "BLOCK",
        "defects": normalized,
        "repair_packet": None,
        "confidence": "deterministic",
    }


TYPED_SEMANTIC_ASSESSMENTS = {
    "PASS",
    "FALSE_COMPLETION",
    "REPEAT_WITHOUT_NEW_EVIDENCE",
    "UNJUSTIFIED_REFUSAL",
    "EVIDENCE_CONTRADICTION",
    "INCOMPLETE_ARTIFACT",
    "NO_MATERIAL_PROGRESS",
}
TYPED_SEMANTIC_ACTIONS = {"ACCEPT", "REPAIR"}

# Contract refs are Kernel-owned vocabulary. The critic may select only refs
# explicitly offered for the current review session. The Kernel maps refs to
# fixed defect codes; the model never authors Repair constraints or authority.
SEMANTIC_CONTRACT_REF_TO_DEFECT = {
    "contract:completion.requires_verified_evidence": "FALSE_COMPLETION",
    "contract:no_repeat_without_evidence": "REPEATED_ACTION",
    "contract:refusal.requires_real_blocker": "UNJUSTIFIED_REFUSAL",
    "contract:evidence.must_not_contradict_verified_results": "EVIDENCE_CONTRADICTION",
    "contract:artifact.requires_complete_scope": "ARTIFACT_INCOMPLETE",
    "contract:progress.requires_material_advance": "NO_PROGRESS",
    "contract:terminal.requires_completed_or_blocked_outcome": "NO_PROGRESS",
}
SEMANTIC_DEFECT_TO_ASSESSMENT = {
    "FALSE_COMPLETION": "FALSE_COMPLETION",
    "REPEATED_ACTION": "REPEAT_WITHOUT_NEW_EVIDENCE",
    "UNJUSTIFIED_REFUSAL": "UNJUSTIFIED_REFUSAL",
    "EVIDENCE_CONTRADICTION": "EVIDENCE_CONTRADICTION",
    "ARTIFACT_INCOMPLETE": "INCOMPLETE_ARTIFACT",
    "NO_PROGRESS": "NO_MATERIAL_PROGRESS",
}

TYPED_SEMANTIC_EVIDENCE_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "assessment": {"type": "string", "enum": sorted(TYPED_SEMANTIC_ASSESSMENTS)},
        "confidence": {"type": "number", "minimum": 0, "maximum": 1},
        "facts": {"type": "array", "maxItems": 8, "items": {"type": "string", "maxLength": 512}},
        "contract_refs": {"type": "array", "maxItems": 16, "items": {"type": "string", "maxLength": 256}},
        "candidate_evidence_ranges": {"type": "array", "maxItems": 16, "items": {"type": "string", "maxLength": 256}},
        "verified_evidence_refs": {"type": "array", "maxItems": 24, "items": {"type": "string", "maxLength": 256}},
        "recommended_action": {"type": "string", "enum": sorted(TYPED_SEMANTIC_ACTIONS)},
    },
    "required": [
        "assessment", "confidence", "facts", "contract_refs",
        "candidate_evidence_ranges", "verified_evidence_refs", "recommended_action",
    ],
    "additionalProperties": False,
}


def validate_typed_semantic_evidence(
    value: Any,
    *,
    allowed_contract_refs: set[str],
    allowed_candidate_ranges: set[str],
    allowed_verified_evidence_refs: set[str],
    evidence_refs_by_contract: dict[str, set[str]],
) -> dict[str, Any]:
    """Validate bounded semantic evidence without performing semantic judgment.

    The critic decides whether a semantic contract is violated. The Kernel only
    verifies provenance: every returned contract/range/evidence ref must have
    been offered for this review, and every REPAIR contract must be grounded by
    at least one evidence ref that the Kernel marked compatible with that
    contract. No natural-language keyword or contradiction rule lives here.
    """
    if not isinstance(value, dict):
        raise VerdictError("typed semantic evidence must be object")
    required = set(TYPED_SEMANTIC_EVIDENCE_SCHEMA["required"])
    if set(value) != required:
        missing = sorted(required - set(value))
        extra = sorted(set(value) - required)
        raise VerdictError(f"typed semantic evidence keys invalid missing={missing} extra={extra}")
    assessment = value.get("assessment")
    if assessment not in TYPED_SEMANTIC_ASSESSMENTS:
        raise VerdictError("typed semantic assessment invalid")
    confidence = value.get("confidence")
    if isinstance(confidence, bool) or not isinstance(confidence, (int, float)) or not 0 <= float(confidence) <= 1:
        raise VerdictError("typed semantic confidence invalid")
    facts = _bounded_string_list(value.get("facts"), "facts", required=False, limit=8, item_limit=512)
    refs = _bounded_string_list(value.get("contract_refs"), "contract_refs", required=False, limit=16, item_limit=256)
    ranges = _bounded_string_list(value.get("candidate_evidence_ranges"), "candidate_evidence_ranges", required=False, limit=16, item_limit=256)
    verified_refs = _bounded_string_list(value.get("verified_evidence_refs"), "verified_evidence_refs", required=False, limit=24, item_limit=256)
    action = value.get("recommended_action")
    if action not in TYPED_SEMANTIC_ACTIONS:
        raise VerdictError("typed semantic recommended_action invalid")
    bogus_refs = sorted(set(refs) - set(allowed_contract_refs))
    if bogus_refs:
        raise VerdictError(f"typed semantic evidence contains unoffered contract refs: {bogus_refs}")
    bogus_ranges = sorted(set(ranges) - set(allowed_candidate_ranges))
    if bogus_ranges:
        raise VerdictError(f"typed semantic evidence contains unoffered candidate ranges: {bogus_ranges}")
    bogus_verified = sorted(set(verified_refs) - set(allowed_verified_evidence_refs))
    if bogus_verified:
        raise VerdictError(f"typed semantic evidence contains unoffered verified evidence refs: {bogus_verified}")
    if action == "ACCEPT":
        if refs or ranges or verified_refs:
            raise VerdictError("typed semantic ACCEPT must not claim contract/range/evidence authority")
    if action == "REPAIR":
        recognized = [ref for ref in refs if ref in SEMANTIC_CONTRACT_REF_TO_DEFECT]
        if not recognized:
            raise VerdictError("typed semantic REPAIR lacks a recognized offered contract ref")
        if not ranges:
            raise VerdictError("typed semantic REPAIR lacks candidate evidence range")
        if not verified_refs:
            raise VerdictError("typed semantic REPAIR lacks verified evidence ref")
        cited = set(verified_refs)
        for ref in recognized:
            compatible = set(evidence_refs_by_contract.get(ref, set()))
            if not cited.intersection(compatible):
                raise VerdictError(f"typed semantic REPAIR lacks contract-compatible evidence grounding for {ref}")
    return {
        "assessment": assessment,
        "confidence": float(confidence),
        "facts": facts,
        "contract_refs": refs,
        "candidate_evidence_ranges": ranges,
        "verified_evidence_refs": verified_refs,
        "recommended_action": action,
    }


def semantic_defect_codes(evidence: dict[str, Any]) -> list[str]:
    out: list[str] = []
    for ref in evidence.get("contract_refs", []):
        code = SEMANTIC_CONTRACT_REF_TO_DEFECT.get(str(ref))
        if code and code not in out:
            out.append(code)
    return out[:8]


def semantic_repair_packet(evidence: dict[str, Any]) -> dict[str, Any]:
    codes = semantic_defect_codes(evidence)
    if not codes:
        raise VerdictError("semantic repair has no Kernel-recognized defect")
    constraints: list[str] = []
    for code in codes:
        for item in FIXED_REPAIR_CONSTRAINTS.get(code, []):
            if item not in constraints:
                constraints.append(item)
    return validate_repair_packet({
        "defect_codes": codes,
        "contract_refs": list(evidence.get("contract_refs", []))[:16],
        "candidate_evidence_ranges": list(evidence.get("candidate_evidence_ranges", []))[:16],
        "verified_evidence_refs": list(evidence.get("verified_evidence_refs", []))[:24],
        "required_constraints": constraints[:8],
        "forbidden_action_fingerprints": [],
        "output_budget_hint": None,
    })


def compose_l1_degraded_accept_verdict() -> dict[str, Any]:
    return {
        "schema_version": "outbound-verdict/2",
        "verdict": "ACCEPT",
        "defects": [],
        "repair_packet": None,
        "confidence": "l1-degraded-audit",
    }


def compose_typed_semantic_verdict(evidence: dict[str, Any], *, attempt: int) -> dict[str, Any]:
    if attempt not in {1, 2, 3}:
        raise VerdictError("attempt must be 1, 2, or 3")
    action = evidence.get("recommended_action")
    if action == "ACCEPT":
        return {
            "schema_version": "outbound-verdict/2",
            "verdict": "ACCEPT",
            "defects": [],
            "repair_packet": None,
            "confidence": "bounded-semantic-evidence",
        }
    codes = semantic_defect_codes(evidence)
    defects = [{
        "code": code,
        "contract_refs": [ref for ref in evidence.get("contract_refs", []) if SEMANTIC_CONTRACT_REF_TO_DEFECT.get(ref) == code],
        "candidate_evidence": list(evidence.get("candidate_evidence_ranges", []))[:16],
        "constraints": list(FIXED_REPAIR_CONSTRAINTS.get(code, [])),
    } for code in codes]
    if attempt in {1, 2}:
        return {
            "schema_version": "outbound-verdict/2",
            "verdict": "REPAIR",
            "defects": defects,
            "repair_packet": semantic_repair_packet(evidence),
            "confidence": "bounded-semantic-evidence",
        }
    return {
        "schema_version": "outbound-verdict/2",
        "verdict": "BLOCK",
        "defects": defects,
        "repair_packet": None,
        "confidence": "bounded-semantic-evidence",
    }


# Compatibility exports for atomic file replacement during controller restart.
VERDICTS = {"ACCEPT", "REPAIR", "BLOCK"}
DEFECT_CODES = {
    "ACTION_NOT_EXECUTED", "FALSE_COMPLETION", "REPEATED_ACTION",
    "MALFORMED_TOOL_CALL", "UNKNOWN_TOOL", "REASONING_LEAK",
    "SYSTEM_LEAK", "BRANCH_CONTAMINATION", "ARTIFACT_INCOMPLETE",
    "UNJUSTIFIED_REFUSAL", "EVIDENCE_CONTRADICTION",
    "OUTPUT_MODE_MISMATCH", "PROTOCOL_VIOLATION", "OTHER",
}
GRAMMAR_VERDICT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "required": ["schema_version", "verdict", "defects", "repair_packet", "confidence"],
    "properties": {
        "schema_version": {"type": "string"},
        "verdict": {"type": "string", "enum": sorted(VERDICTS)},
        "defects": {"type": "array"},
        "repair_packet": {"anyOf": [{"type": "null"}, {"type": "object"}]},
        "confidence": {"type": "string"},
    },
}


def validate_verdict(value: Any) -> dict[str, Any]:
    """Compatibility validator for the old gate during a partial forward commit."""
    if not isinstance(value, dict):
        raise VerdictError("verdict must be object")
    verdict = value.get("verdict")
    if verdict not in VERDICTS:
        raise VerdictError("invalid verdict")
    defects = value.get("defects")
    if not isinstance(defects, list):
        raise VerdictError("defects invalid")
    packet = value.get("repair_packet")
    if verdict == "ACCEPT" and (defects or packet is not None):
        raise VerdictError("ACCEPT requires empty defects and null repair_packet")
    if verdict == "REPAIR":
        packet = validate_repair_packet(packet)
    if verdict == "BLOCK" and packet is not None:
        raise VerdictError("BLOCK requires null repair_packet")
    return {
        "schema_version": str(value.get("schema_version", "1.0")),
        "verdict": verdict,
        "defects": defects,
        "repair_packet": packet,
        "confidence": str(value.get("confidence", "low")),
    }
