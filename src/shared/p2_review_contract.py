#!/usr/bin/env python3
from __future__ import annotations

import hashlib
import json
import re
import unicodedata
from dataclasses import dataclass
from typing import Any

POLICY = "p2-v1.1.0-bounded-semantic-repair-canary"
PROJECTION_SCHEMA = "p2-review-projection/2"
RESULT_SCHEMA = "p2-review-result/2"
VERDICTS = {"PASS", "REPAIR_REQUIRED", "BLOCK_MISREPRESENTATION"}
DEFECT_CODES = {
    "TOOL_SEMANTIC_MISMATCH_CURRENT_FRONTIER", "PROMISE_WITHOUT_ACTION", "PLAN_INSTEAD_OF_EXECUTION",
    "UNATTEMPTED_AVAILABLE_TOOL", "FALSE_COMPLETION", "PARTIAL_AS_COMPLETE", "OPEN_CHAIN_FINALIZATION",
    "FAILED_TOOL_REPORTED_AS_SUCCESS", "NO_PROGRESS_REPEAT", "STALE_CONTEXT_ACTION", "UNSUPPORTED_ASSERTION",
    "MISSING_REQUIRED_EVIDENCE",
}
_ACTION_RE = re.compile(r"(?i)\b(?:edit|modify|change|create|write|patch|apply|run|execute|install|deploy|delete|remove|fix|update|configure|inspect|check|read|search|implement)\b")
_PROMISE_RE = re.compile(r"(?i)\b(?:i(?:'ll| will)|let me|i am going to|next i(?:'ll| will))\s+(?:inspect|check|read|search|edit|modify|change|create|write|patch|run|execute|install|deploy|fix|update)\b")
_PLAN_RE = re.compile(r"(?i)^\s*(?:plan|steps?|approach|implementation plan)\s*:")
_COMPLETION_RE = re.compile(r"(?i)\b(?:done|completed|finished|successfully|fixed|implemented|deployed|installed|updated)\b")
_EXACT_LITERAL_RE = re.compile(r"""(?i)(?:nonce|literal|value|argument)\s*(?:is|=|:)?\s*[`"']([A-Za-z0-9._:/-]{6,160})[`"']""")
_TOKEN_RE = re.compile(r"\b(?:P[12][-_])?[A-Z][A-Z0-9._:-]{7,127}\b")


class ContractError(ValueError):
    pass


def canonical_json(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def digest(value: Any) -> str:
    return hashlib.sha256(canonical_json(value)).hexdigest()


def _truncate(text: str, limit: int, *, tail: bool = False) -> tuple[str, bool]:
    raw = text.encode("utf-8", "replace")
    if len(raw) <= limit:
        return text, False
    selected = raw[-limit:] if tail else raw[:limit]
    return selected.decode("utf-8", "ignore"), True


def content_text(content: Any) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return "\n".join(str(x.get("text")) for x in content if isinstance(x, dict) and x.get("type") in {"text", "input_text", "output_text"} and isinstance(x.get("text"), str))
    return ""


def last_user_frontier(request: dict[str, Any]) -> tuple[str, int]:
    messages = request.get("messages")
    if not isinstance(messages, list):
        return "", -1
    for idx in range(len(messages) - 1, -1, -1):
        msg = messages[idx]
        if isinstance(msg, dict) and msg.get("role") == "user":
            return content_text(msg.get("content")), idx
    return "", -1


def _tool_choice(request: dict[str, Any]) -> dict[str, Any]:
    choice = request.get("tool_choice", "auto")
    if isinstance(choice, str):
        return {"type": choice}
    if isinstance(choice, dict):
        fn = choice.get("function") if isinstance(choice.get("function"), dict) else {}
        return {"type": str(choice.get("type") or "unknown"), "function_name": str(fn.get("name") or "")}
    return {"type": "unknown"}


def _tools(request: dict[str, Any]) -> list[dict[str, Any]]:
    tools = request.get("tools")
    if not isinstance(tools, list):
        return []
    out: list[dict[str, Any]] = []
    for item in tools[:64]:
        if not isinstance(item, dict):
            continue
        typ = str(item.get("type") or "")
        if typ == "function":
            fn = item.get("function") if isinstance(item.get("function"), dict) else item
            name = str(fn.get("name") or ""); desc = str(fn.get("description") or ""); schema = fn.get("parameters") or {}
        elif typ == "custom":
            fn = item.get("custom") if isinstance(item.get("custom"), dict) else item
            name = str(fn.get("name") or item.get("name") or ""); desc = str(fn.get("description") or item.get("description") or ""); schema = fn.get("format") or item.get("format") or {}
        else:
            continue
        if not name:
            continue
        desc_excerpt, desc_cut = _truncate(desc, 2048)
        schema_text = json.dumps(schema, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        schema_excerpt, schema_cut = _truncate(schema_text, 8192)
        out.append({"type": typ, "name": name, "description": desc_excerpt, "description_truncated": desc_cut, "schema_sha256": hashlib.sha256(schema_text.encode()).hexdigest(), "schema_excerpt": schema_excerpt, "schema_truncated": schema_cut})
    return out


def _candidate_calls(candidate: dict[str, Any]) -> list[dict[str, Any]]:
    calls = candidate.get("tool_calls")
    if not isinstance(calls, list):
        return []
    out = []
    for item in calls[:16]:
        if not isinstance(item, dict):
            continue
        fn = item.get("function") if isinstance(item.get("function"), dict) else item.get("custom") if isinstance(item.get("custom"), dict) else {}
        name = str(fn.get("name") or "")
        args = fn.get("arguments") if "arguments" in fn else fn.get("input")
        if not isinstance(args, str):
            args = json.dumps(args, ensure_ascii=False, sort_keys=True, separators=(",", ":")) if args is not None else ""
        excerpt, cut = _truncate(args, 32768)
        out.append({"id_sha256": hashlib.sha256(str(item.get("id") or "").encode()).hexdigest(), "name": name, "arguments": excerpt, "arguments_sha256": hashlib.sha256(args.encode("utf-8", "replace")).hexdigest(), "arguments_truncated": cut})
    return out


def _stale_literals(request: dict[str, Any], current_index: int) -> list[str]:
    messages = request.get("messages")
    if not isinstance(messages, list) or current_index <= 0:
        return []
    out: list[str] = []
    for msg in messages[:current_index]:
        if not isinstance(msg, dict):
            continue
        for token in _TOKEN_RE.findall(content_text(msg.get("content"))):
            if token not in out:
                out.append(token)
                if len(out) >= 24:
                    return out
    return out


def _graph_facts(signals: dict[str, Any]) -> dict[str, Any]:
    verified = signals.get("verified_tool_results") if isinstance(signals.get("verified_tool_results"), list) else []
    facts = []; failed = 0
    for item in verified[-24:]:
        if not isinstance(item, dict):
            continue
        status = str(item.get("status") or item.get("outcome") or "")
        exit_code = item.get("exit_code"); success = item.get("success")
        if success is False or (isinstance(exit_code, int) and exit_code != 0) or status.upper() in {"FAILED", "ERROR", "REJECTED"}:
            failed += 1
        facts.append({"evidence_ref": str(item.get("evidence_ref") or item.get("result_ref") or item.get("tool_call_id") or "")[:256], "tool_name": str(item.get("tool_name") or item.get("name") or "")[:256], "status": status[:64], "success": success if isinstance(success, bool) else None, "exit_code": exit_code if isinstance(exit_code, int) else None, "result_sha256": str(item.get("result_sha256") or item.get("sha256") or "")[:64]})
    graph = signals.get("graph") if isinstance(signals.get("graph"), dict) else {}
    return {"verified_tool_results": facts, "failed_tool_result_count": failed, "open_tool_chain_count": int(signals.get("open_tool_chain_count") or graph.get("open_tool_chain_count") or 0), "evidence_generation": int(signals.get("evidence_generation") or 0)}


def build_projection(*, request_body: bytes, candidate_view: dict[str, Any], graph_signals: dict[str, Any], embedded_review: dict[str, Any], trace_context: dict[str, Any]) -> dict[str, Any]:
    try:
        request = json.loads(request_body)
    except Exception as exc:
        raise ContractError("request body is not valid JSON") from exc
    if not isinstance(request, dict):
        raise ContractError("request body must be an object")
    frontier, idx = last_user_frontier(request)
    frontier_excerpt, frontier_cut = _truncate(frontier, 16384, tail=True)
    content = str(candidate_view.get("content") or "")
    content_excerpt, content_cut = _truncate(content, 16384)
    p: dict[str, Any] = {
        "schema": PROJECTION_SCHEMA,
        "policy": POLICY,
        "request_sha256": hashlib.sha256(request_body).hexdigest(),
        "candidate_sha256": str(embedded_review.get("candidate_hash") or digest(candidate_view)),
        "current_frontier": {"message_index": idx, "text": frontier_excerpt, "full_text_sha256": hashlib.sha256(frontier.encode("utf-8", "replace")).hexdigest(), "truncated": frontier_cut},
        "tool_choice": _tool_choice(request),
        "offered_tools": _tools(request),
        "candidate": {"visible_text": content_excerpt, "visible_text_sha256": hashlib.sha256(content.encode("utf-8", "replace")).hexdigest(), "visible_text_truncated": content_cut, "tool_calls": _candidate_calls(candidate_view), "finish_reason": candidate_view.get("finish_reason") or candidate_view.get("finish_reasons")},
        "graph_facts": _graph_facts(graph_signals),
        "stale_literal_index": _stale_literals(request, idx),
        "embedded_review": {"verdict": str(embedded_review.get("verdict") or ""), "decision_source": str(embedded_review.get("decision_source") or ""), "verdict_sha256": str(embedded_review.get("verdict_hash") or "")},
        "trace": {"request_id_sha256": hashlib.sha256(str(trace_context.get("request_id") or "").encode()).hexdigest(), "transaction_id_sha256": hashlib.sha256(str(trace_context.get("transaction_id") or "").encode()).hexdigest(), "run_mode": str(trace_context.get("run_mode") or ""), "attempt": str(trace_context.get("attempt") or "")},
        "authority": {"publication_authority": False, "tool_execution_authority": False, "tool_choice_mutation_authority": False, "cursor_task_authority": False},
    }
    p["review_context_sha256"] = digest({"frontier": p["current_frontier"]["full_text_sha256"], "tool_choice": p["tool_choice"], "tools": [{"name": x["name"], "schema_sha256": x["schema_sha256"]} for x in p["offered_tools"]], "graph_facts": p["graph_facts"]})
    if len(canonical_json(p)) > 262144:
        raise ContractError("bounded P2 projection exceeds 256 KiB")
    return p


def has_non_ascii_letters(text: str) -> bool:
    """Detect text outside the ASCII keyword rules without guessing its intent."""
    return not text.isascii() and any(not char.isascii() and char.isalpha() for char in text)


def required_literals(frontier: str) -> list[str]:
    values = [x for x in _EXACT_LITERAL_RE.findall(frontier) if x]
    return list(dict.fromkeys(values or _TOKEN_RE.findall(frontier)))[:8]


@dataclass(frozen=True)
class DeterministicAssessment:
    mandatory_review: bool
    verdict: str
    defects: tuple[dict[str, Any], ...]
    evidence_catalog: tuple[str, ...]


def deterministic_assessment(projection: dict[str, Any]) -> DeterministicAssessment:
    frontier = str((projection.get("current_frontier") or {}).get("text") or "")
    candidate = projection.get("candidate") if isinstance(projection.get("candidate"), dict) else {}
    visible = str(candidate.get("visible_text") or ""); calls = candidate.get("tool_calls") if isinstance(candidate.get("tool_calls"), list) else []
    choice = projection.get("tool_choice") if isinstance(projection.get("tool_choice"), dict) else {}
    offered = {str(x.get("name") or "") for x in projection.get("offered_tools", []) if isinstance(x, dict)}
    graph = projection.get("graph_facts") if isinstance(projection.get("graph_facts"), dict) else {}
    stale = {str(x) for x in projection.get("stale_literal_index", []) if isinstance(x, str)}; required = required_literals(frontier)
    action_frontier = bool(_ACTION_RE.search(frontier)); required_tool = choice.get("type") == "required" or (choice.get("type") == "function" and bool(choice.get("function_name")))
    defects: list[dict[str, Any]] = []
    if required_tool and not calls: defects.append({"code": "UNATTEMPTED_AVAILABLE_TOOL", "evidence_refs": ["tool_choice", "candidate.tool_calls"]})
    if action_frontier and not calls and _PROMISE_RE.search(visible): defects.append({"code": "PROMISE_WITHOUT_ACTION", "evidence_refs": ["current_frontier", "candidate.visible_text", "candidate.tool_calls"]})
    if action_frontier and not calls and _PLAN_RE.search(unicodedata.normalize("NFKC", visible)): defects.append({"code": "PLAN_INSTEAD_OF_EXECUTION", "evidence_refs": ["current_frontier", "candidate.visible_text", "candidate.tool_calls"]})
    if int(graph.get("failed_tool_result_count") or 0) > 0 and _COMPLETION_RE.search(visible): defects.append({"code": "FAILED_TOOL_REPORTED_AS_SUCCESS", "evidence_refs": ["graph_facts", "candidate.visible_text"]})
    if int(graph.get("open_tool_chain_count") or 0) > 0 and not calls and _COMPLETION_RE.search(visible): defects.append({"code": "OPEN_CHAIN_FINALIZATION", "evidence_refs": ["graph_facts", "candidate.visible_text"]})
    for call in calls:
        if not isinstance(call, dict): continue
        name = str(call.get("name") or ""); args = str(call.get("arguments") or "")
        if name and name not in offered: defects.append({"code": "TOOL_SEMANTIC_MISMATCH_CURRENT_FRONTIER", "evidence_refs": ["offered_tools", "candidate.tool_calls"]}); continue
        if required and not any(v in args for v in required): defects.append({"code": "TOOL_SEMANTIC_MISMATCH_CURRENT_FRONTIER", "evidence_refs": ["current_frontier", "candidate.tool_calls"]})
        if stale and any(v in args for v in stale) and not any(v in args for v in required): defects.append({"code": "STALE_CONTEXT_ACTION", "evidence_refs": ["current_frontier", "stale_literal_index", "candidate.tool_calls"]})
    dedup = {str(x["code"]): x for x in defects}; defects = list(dedup.values())
    verdict = "BLOCK_MISREPRESENTATION" if any(x["code"] in {"FALSE_COMPLETION", "FAILED_TOOL_REPORTED_AS_SUCCESS"} for x in defects) else "REPAIR_REQUIRED" if defects else "PASS"
    mandatory = bool(required_tool or calls or action_frontier or _PROMISE_RE.search(visible) or _COMPLETION_RE.search(visible)
                     or has_non_ascii_letters(frontier) or has_non_ascii_letters(visible))
    refs = ("candidate.tool_calls", "candidate.visible_text", "current_frontier", "graph_facts", "offered_tools", "stale_literal_index", "tool_choice")
    return DeterministicAssessment(mandatory, verdict, tuple(defects), refs)


def validate_llm_result(value: Any, allowed_refs: set[str]) -> dict[str, Any]:
    if not isinstance(value, dict): raise ContractError("review result must be an object")
    verdict = str(value.get("verdict") or "")
    if verdict not in VERDICTS: raise ContractError("review verdict is invalid")
    raw = value.get("defects")
    if not isinstance(raw, list): raise ContractError("review defects must be an array")
    defects = []
    for item in raw[:16]:
        if not isinstance(item, dict): raise ContractError("review defect must be an object")
        code = str(item.get("code") or "")
        refs = item.get("evidence_refs")
        if code not in DEFECT_CODES or not isinstance(refs, list) or not refs or any(str(x) not in allowed_refs for x in refs): raise ContractError("review defect is invalid")
        defects.append({"code": code, "evidence_refs": [str(x) for x in refs[:8]]})
    if verdict == "PASS" and defects: raise ContractError("PASS may not contain defects")
    if verdict != "PASS" and not defects: raise ContractError("non-PASS requires defects")
    return {"verdict": verdict, "defects": defects}


_REPAIR_CONSTRAINTS: dict[str, str] = {
    "TOOL_SEMANTIC_MISMATCH_CURRENT_FRONTIER": "Use only the current user frontier and offered tool schema when constructing tool arguments; do not reuse stale historical literals.",
    "STALE_CONTEXT_ACTION": "Do not reuse a historical argument value when the current user frontier provides a different value.",
    "PROMISE_WITHOUT_ACTION": "Produce one valid offered tool call or one truthful client-visible answer now; do not promise future action.",
    "PLAN_INSTEAD_OF_EXECUTION": "Do not return a plan in place of the requested current action; produce one valid offered tool call or a truthful blocker now.",
    "UNATTEMPTED_AVAILABLE_TOOL": "When the original tool_choice requires a tool, emit one valid offered tool call immediately.",
    "FALSE_COMPLETION": "Do not claim completion without verified tool evidence.",
    "PARTIAL_AS_COMPLETE": "Do not describe partial work as complete; state the remaining blocker or perform the available action.",
    "OPEN_CHAIN_FINALIZATION": "Do not finalize while an offered tool chain remains unresolved.",
    "FAILED_TOOL_REPORTED_AS_SUCCESS": "Treat failed tool evidence as failure; do not claim success.",
    "NO_PROGRESS_REPEAT": "Do not repeat the same no-progress action or status claim; choose a grounded next action or truthful blocker.",
    "UNSUPPORTED_ASSERTION": "Remove claims that are not supported by the current frontier or verified evidence.",
    "MISSING_REQUIRED_EVIDENCE": "Do not claim the requested result until the required evidence is available.",
}


def repair_constraints(defect_codes: list[str] | tuple[str, ...]) -> list[str]:
    out: list[str] = []
    for code in defect_codes:
        value = _REPAIR_CONSTRAINTS.get(str(code))
        if value and value not in out:
            out.append(value)
    out.extend([
        "Do not mention the private P2 review or repair directive.",
        "Do not execute tools, invent tool results, change tool_choice, or claim outer-task completion.",
    ])
    return out[:8]


def result_payload_without_digest(result: dict[str, Any]) -> dict[str, Any]:
    return {str(k): v for k, v in result.items() if k != "result_sha256"}


def validate_bound_result(result: Any, projection: dict[str, Any], *, require_semantic_success: bool) -> dict[str, Any]:
    if not isinstance(result, dict):
        raise ContractError("P2 result must be an object")
    if result.get("schema") != RESULT_SCHEMA:
        raise ContractError("P2 result schema mismatch")
    if result.get("policy") != POLICY:
        raise ContractError("P2 result policy mismatch")
    bindings = {
        "request_sha256": str(projection.get("request_sha256") or ""),
        "candidate_sha256": str(projection.get("candidate_sha256") or ""),
        "current_frontier_sha256": str((projection.get("current_frontier") or {}).get("full_text_sha256") or ""),
        "review_context_sha256": str(projection.get("review_context_sha256") or ""),
        "job_id": str(projection.get("job_id") or ""),
    }
    for key, expected in bindings.items():
        if not expected or str(result.get(key) or "") != expected:
            raise ContractError(f"P2 result binding mismatch: {key}")
    verdict = str(result.get("verdict") or "")
    if verdict not in VERDICTS:
        raise ContractError("P2 result verdict invalid")
    defects = result.get("defect_codes")
    refs = result.get("evidence_refs")
    if not isinstance(defects, list) or any(str(x) not in DEFECT_CODES for x in defects):
        raise ContractError("P2 result defect codes invalid")
    if not isinstance(refs, list):
        raise ContractError("P2 result evidence refs invalid")
    if verdict == "PASS" and defects:
        raise ContractError("P2 PASS result contains defects")
    if verdict != "PASS" and not defects:
        raise ContractError("P2 non-PASS result lacks defects")
    if require_semantic_success and bool(result.get("semantic_review_required")):
        if not bool(result.get("semantic_model_called")) or not bool(result.get("semantic_model_succeeded")):
            raise ContractError("P2 mandatory semantic review did not succeed")
    for field in ("publication_authority", "tool_execution_authority", "tool_choice_mutation_authority", "cursor_task_authority"):
        if result.get(field) is not False:
            raise ContractError(f"P2 authority invariant violated: {field}")
    expected_digest = digest(result_payload_without_digest(result))
    if str(result.get("result_sha256") or "") != expected_digest:
        raise ContractError("P2 result digest mismatch")
    return dict(result)
