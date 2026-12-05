from __future__ import annotations

import asyncio
from collections import deque
from dataclasses import dataclass, replace
import hashlib
import json
import logging
from pathlib import Path
import time
from typing import Any, Awaitable, Callable

import httpx

from .config import Settings
from .inbound import InboundContract, InboundReject
from .long_context import (
    LongContextError, LongContextPlan, build_conversation_groups, exact_anchor_sources_for_indices, exact_anchors_for_indices,
    materialize_without_indices, selected_groups, selected_message_source_ids, validate_materialization,
)
from .observability import Metrics, stable_hash
from .semantic_transport import SemanticProtocolError, decode_openai_chat_response, response_metadata
from shared.execution_adapter import bind_obligation

from .context_contract import attach_envelope, create_envelope, key_id, load_hmac_key

logger = logging.getLogger("gateway.inbound-semantic")

MATERIALIZATION_JOB_PROTOCOL = "durable_run-inbound-materialization-job/1"

FORBIDDEN_KEYS = {
    "answer", "final_answer", "replacement_answer", "code", "tool_args",
    "tool_arguments", "tool_calls", "function_arguments", "repair_answer",
}
EVIDENCE_LEVELS = {"explicit", "deterministic", "inferred"}

FACT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "required": ["text", "source_ids"],
    "properties": {
        "text": {"type": "string", "minLength": 1, "maxLength": 4096},
        "source_ids": {
            "type": "array", "minItems": 1, "uniqueItems": True,
            "items": {"type": "string", "minLength": 1, "maxLength": 64},
        },
    },
}

CONTRACT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "required": [
        "schema_version", "objective", "hard_constraints", "output_mode",
        "tool_chains", "execution_graph", "verified_artifacts", "completed",
        "unfinished", "blockers", "context_budget_plan", "uncertainty",
    ],
    "properties": {
        "schema_version": {"const": "1.0"},
        "objective": FACT_SCHEMA,
        "hard_constraints": {"type": "array", "maxItems": 64, "items": FACT_SCHEMA},
        "output_mode": FACT_SCHEMA,
        "tool_chains": {
            "type": "object", "additionalProperties": False,
            "required": ["active", "closed"],
            "properties": {
                "active": {"type": "array", "maxItems": 64, "items": FACT_SCHEMA},
                "closed": {"type": "array", "maxItems": 64, "items": FACT_SCHEMA},
            },
        },
        "execution_graph": {
            "type": "object", "additionalProperties": False,
            "required": ["nodes"],
            "properties": {
                "nodes": {
                    "type": "array", "maxItems": 128,
                    "items": {
                        "type": "object", "additionalProperties": False,
                        "required": ["node_id", "parent_node_id", "branch_id", "evidence_level", "source_ids"],
                        "properties": {
                            "node_id": {"type": "string", "maxLength": 256},
                            "parent_node_id": {"type": "string", "maxLength": 256},
                            "branch_id": {"type": "string", "maxLength": 256},
                            "evidence_level": {"enum": ["explicit", "deterministic", "inferred"]},
                            "source_ids": {
                                "type": "array", "minItems": 1, "uniqueItems": True,
                                "items": {"type": "string", "maxLength": 64},
                            },
                        },
                    },
                },
            },
        },
        "verified_artifacts": {"type": "array", "maxItems": 64, "items": FACT_SCHEMA},
        "completed": {"type": "array", "maxItems": 64, "items": FACT_SCHEMA},
        "unfinished": {"type": "array", "maxItems": 64, "items": FACT_SCHEMA},
        "blockers": {"type": "array", "maxItems": 64, "items": FACT_SCHEMA},
        "context_budget_plan": {
            "type": "object", "additionalProperties": False,
            "required": ["preserve_source_ids", "summarize_source_ids", "defer_source_ids"],
            "properties": {
                "preserve_source_ids": {"type": "array", "uniqueItems": True, "items": {"type": "string"}},
                "summarize_source_ids": {"type": "array", "uniqueItems": True, "items": {"type": "string"}},
                "defer_source_ids": {"type": "array", "uniqueItems": True, "items": {"type": "string"}},
            },
        },
        "uncertainty": {
            "type": "array", "maxItems": 64,
            "items": {
                "type": "object", "additionalProperties": False,
                "required": ["text", "evidence_level", "source_ids"],
                "properties": {
                    "text": {"type": "string", "minLength": 1, "maxLength": 4096},
                    "evidence_level": {"enum": ["explicit", "deterministic", "inferred"]},
                    "source_ids": {
                        "type": "array", "minItems": 1, "uniqueItems": True,
                        "items": {"type": "string", "maxLength": 64},
                    },
                },
            },
        },
    },
}


def _grammar_safe_schema(value: Any) -> Any:
    """Return a llama.cpp grammar-safe structural schema.

    The authoritative validator remains CONTRACT_SCHEMA. Grammar conversion only
    enforces object shape, required fields, primitive types, const/enum values,
    and minimum cardinality. Upper-bound repetition keywords are intentionally
    omitted because llama.cpp's GBNF compiler rejects large expanded repetition
    counts. Post-validation enforces all original bounds and source accounting.
    """
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for key, item in value.items():
            if key in {"maxLength", "maxItems", "uniqueItems"}:
                continue
            out[key] = _grammar_safe_schema(item)
        return out
    if isinstance(value, list):
        return [_grammar_safe_schema(item) for item in value]
    return value


GRAMMAR_CONTRACT_SCHEMA: dict[str, Any] = _grammar_safe_schema(CONTRACT_SCHEMA)


class ContractValidationError(ValueError):
    pass


def _json_bytes(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")


def _source_record(source_id: str, kind: str, role: str | None, value: Any) -> dict[str, Any]:
    raw = _json_bytes(value)
    return {
        "source_id": source_id,
        "kind": kind,
        "role": role,
        "value": value,
        "content_sha256": hashlib.sha256(raw).hexdigest(),
        "byte_length": len(raw),
    }


def build_source_pack(body: dict[str, Any], max_bytes: int) -> dict[str, Any]:
    sources: list[dict[str, Any]] = []
    messages = body.get("messages")
    if isinstance(messages, list):
        for index, message in enumerate(messages):
            if isinstance(message, dict):
                sources.append(_source_record(f"m{index:05d}", "message", str(message.get("role") or "unknown"), message))
    tools = body.get("tools")
    if isinstance(tools, list):
        for index, tool in enumerate(tools):
            sources.append(_source_record(f"t{index:05d}", "tool_definition", None, tool))
    metadata = body.get("metadata")
    if metadata not in (None, {}, []):
        sources.append(_source_record("shadow0000", "request_metadata", None, metadata))

    mandatory: set[str] = set()
    last_user: str | None = None
    for source in sources:
        if source["kind"] == "message":
            role = source["role"]
            value = source["value"]
            if role in {"system", "developer"}:
                mandatory.add(source["source_id"])
            if role == "user":
                last_user = source["source_id"]
            if isinstance(value, dict) and (
                value.get("tool_calls") or role == "tool" or value.get("metadata") or
                any(key in value for key in ("reasoning", "reasoning_content", "thinking", "branch_id", "node_id", "execution_id"))
            ):
                mandatory.add(source["source_id"])
        else:
            mandatory.add(source["source_id"])
    if last_user:
        mandatory.add(last_user)

    included_ids: set[str] = set()
    used = 0

    def include(source: dict[str, Any]) -> None:
        nonlocal used
        source_id = source["source_id"]
        if source_id in included_ids:
            return
        cost = source["byte_length"] + 256
        if used + cost <= max_bytes or not included_ids:
            included_ids.add(source_id)
            used += cost

    for source in sources:
        if source["source_id"] in mandatory:
            include(source)
    for source in reversed(sources):
        include(source)

    included = [
        {"source_id": s["source_id"], "kind": s["kind"], "role": s["role"], "content": s["value"]}
        for s in sources if s["source_id"] in included_ids
    ]
    omitted = [
        {
            "source_id": s["source_id"], "kind": s["kind"], "role": s["role"],
            "content_sha256": s["content_sha256"], "byte_length": s["byte_length"],
        }
        for s in sources if s["source_id"] not in included_ids
    ]
    return {
        "included_sources": included,
        "omitted_sources": omitted,
        "included_source_ids": [s["source_id"] for s in included],
        "omitted_source_ids": [s["source_id"] for s in omitted],
        "all_source_ids": [s["source_id"] for s in sources],
        "source_pack_sha256": stable_hash({"included": included, "omitted": omitted}),
        "source_bytes": used,
    }



def build_long_context_source_pack(
    body: dict[str, Any],
    selected_source_ids: tuple[str, ...],
    max_bytes: int,
) -> dict[str, Any]:
    """Build a strict Semantic source pack for conversation-first restructuring.

    The selected historical messages plus the current user and leading
    system/developer directives are included verbatim.  Top-level tools and all
    other unselected request material remain raw in the request and are only
    represented by hashes in omitted_sources; they are not compression targets.
    """
    messages = body.get("messages")
    if not isinstance(messages, list):
        raise LongContextError("messages must be an array")
    selected = set(selected_source_ids)
    records: list[dict[str, Any]] = []
    for index, message in enumerate(messages):
        if isinstance(message, dict):
            records.append(_source_record(f"m{index:05d}", "message", str(message.get("role") or "unknown"), message))
    tools = body.get("tools")
    if isinstance(tools, list):
        for index, tool in enumerate(tools):
            records.append(_source_record(f"t{index:05d}", "tool_definition", None, tool))
    metadata = body.get("metadata")
    if metadata not in (None, {}, []):
        records.append(_source_record("shadow0000", "request_metadata", None, metadata))

    last_user_id = next(
        (f"m{index:05d}" for index in range(len(messages) - 1, -1, -1)
         if isinstance(messages[index], dict) and messages[index].get("role") == "user"),
        None,
    )
    mandatory: set[str] = set(selected)
    if last_user_id:
        mandatory.add(last_user_id)
    for index, message in enumerate(messages):
        if isinstance(message, dict) and message.get("role") in {"system", "developer"}:
            mandatory.add(f"m{index:05d}")

    # Active/unclosed tool-chain evidence is protected raw in the forwarded
    # request and must also be visible to the semantic Context Contract.  Closed
    # historical chains remain ordinary conversation candidates and are included
    # only when the deterministic selector chooses them for summarization.
    for group in build_conversation_groups(messages, recent_protected_groups=0):
        if group.reason in {"open_tool_chain", "noncontiguous_tool_chain", "unbound_or_external_tool_result"}:
            mandatory.update(group.source_ids)

    known = {record["source_id"] for record in records}
    if not selected or not selected <= known:
        raise LongContextError("selected long-context source IDs are invalid")

    included_records = [record for record in records if record["source_id"] in mandatory]
    source_bytes = sum(record["byte_length"] + 256 for record in included_records)
    if source_bytes > max_bytes:
        raise LongContextError(
            f"selected+mandatory long-context source pack is {source_bytes} bytes, exceeds Semantic source budget {max_bytes}"
        )
    included_ids = {record["source_id"] for record in included_records}
    included = [
        {"source_id": r["source_id"], "kind": r["kind"], "role": r["role"], "content": r["value"]}
        for r in records if r["source_id"] in included_ids
    ]
    omitted = [
        {
            "source_id": r["source_id"], "kind": r["kind"], "role": r["role"],
            "content_sha256": r["content_sha256"], "byte_length": r["byte_length"],
        }
        for r in records if r["source_id"] not in included_ids
    ]
    return {
        "included_sources": included,
        "omitted_sources": omitted,
        "included_source_ids": [r["source_id"] for r in records if r["source_id"] in included_ids],
        "omitted_source_ids": [r["source_id"] for r in records if r["source_id"] not in included_ids],
        "all_source_ids": [r["source_id"] for r in records],
        "source_pack_sha256": stable_hash({"included": included, "omitted": omitted}),
        "source_bytes": source_bytes,
    }



def _semantic_source_ids(contract: dict[str, Any]) -> set[str]:
    """Collect source IDs that carry actual semantic content.

    context_budget_plan is intentionally excluded: listing a source as
    "summarize" is routing/accounting metadata, not proof that its semantics were
    retained.
    """
    out: set[str] = set()

    def add_fact(value: Any) -> None:
        if isinstance(value, dict):
            ids = value.get("source_ids")
            if isinstance(ids, list):
                out.update(source_id for source_id in ids if isinstance(source_id, str))

    add_fact(contract.get("objective"))
    add_fact(contract.get("output_mode"))
    for field in ("hard_constraints", "verified_artifacts", "completed", "unfinished", "blockers", "uncertainty"):
        values = contract.get(field)
        if isinstance(values, list):
            for value in values:
                add_fact(value)
    chains = contract.get("tool_chains")
    if isinstance(chains, dict):
        for state in ("active", "closed"):
            values = chains.get(state)
            if isinstance(values, list):
                for value in values:
                    add_fact(value)
    graph = contract.get("execution_graph")
    if isinstance(graph, dict) and isinstance(graph.get("nodes"), list):
        for node in graph["nodes"]:
            add_fact(node)
    return out


def _dedupe_items(items: list[Any], limit: int) -> list[Any]:
    out: list[Any] = []
    seen: set[str] = set()
    for item in items:
        key = stable_hash(item)
        if key in seen:
            continue
        seen.add(key)
        out.append(item)
        if len(out) > limit:
            raise LongContextError(f"merged Context Contract exceeds item limit {limit}")
    return out


def _merge_long_context_contracts(
    contracts: list[dict[str, Any]],
    source_pack: dict[str, Any],
    required_summarize_source_ids: tuple[str, ...],
) -> dict[str, Any]:
    if not contracts:
        raise LongContextError("no long-context semantic contracts were produced")
    first = contracts[0]
    merged: dict[str, Any] = {
        "schema_version": "1.0",
        "objective": first["objective"],
        "hard_constraints": _dedupe_items(
            [item for contract in contracts for item in contract["hard_constraints"]], 64
        ),
        "output_mode": first["output_mode"],
        "tool_chains": {
            "active": _dedupe_items(
                [item for contract in contracts for item in contract["tool_chains"]["active"]], 64
            ),
            "closed": _dedupe_items(
                [item for contract in contracts for item in contract["tool_chains"]["closed"]], 64
            ),
        },
        "execution_graph": {
            "nodes": _dedupe_items(
                [item for contract in contracts for item in contract["execution_graph"]["nodes"]], 128
            )
        },
        "verified_artifacts": _dedupe_items(
            [item for contract in contracts for item in contract["verified_artifacts"]], 64
        ),
        "completed": _dedupe_items([item for contract in contracts for item in contract["completed"]], 64),
        "unfinished": _dedupe_items([item for contract in contracts for item in contract["unfinished"]], 64),
        "blockers": _dedupe_items([item for contract in contracts for item in contract["blockers"]], 64),
        "context_budget_plan": {
            "preserve_source_ids": [
                source_id for source_id in source_pack["included_source_ids"]
                if source_id not in set(required_summarize_source_ids)
            ],
            "summarize_source_ids": list(required_summarize_source_ids),
            "defer_source_ids": list(source_pack["omitted_source_ids"]),
        },
        "uncertainty": _dedupe_items(
            [item for contract in contracts for item in contract["uncertainty"]], 64
        ),
    }
    validated = validate_context_contract(merged, source_pack)
    cited = _semantic_source_ids(validated)
    missing = [source_id for source_id in required_summarize_source_ids if source_id not in cited]
    if missing:
        raise LongContextError(f"selected_sources_fully_accounted validation failed: {missing[:16]}")
    return validated


def _deterministic_anchor_facts(
    messages: list[dict[str, Any]], selected_indices: set[int]
) -> list[dict[str, Any]]:
    """Carry exact literals forward without depending on Semantic verbatim recall.

    Semantic remains responsible for semantic restructuring and source accounting.
    This deterministic layer only preserves literals (markers, paths, URLs and
    high-signal identifiers) extracted from conversation that will be removed.
    """
    pairs = exact_anchor_sources_for_indices(messages, selected_indices)
    if not pairs:
        return []

    prefix = "Deterministically preserved exact literals: "
    facts: list[dict[str, Any]] = []
    anchors: list[str] = []
    source_ids: list[str] = []

    def flush() -> None:
        nonlocal anchors, source_ids
        if not anchors:
            return
        facts.append({
            "text": prefix + " | ".join(anchors),
            "source_ids": list(source_ids),
        })
        anchors = []
        source_ids = []

    for source_id, anchor in pairs:
        trial_anchors = [*anchors, anchor]
        trial_sources = [*source_ids] if source_id in source_ids else [*source_ids, source_id]
        trial_text = prefix + " | ".join(trial_anchors)
        # FACT_SCHEMA permits 4096 text bytes/characters.  Keep headroom for
        # serialization and cap provenance fan-in so the signed contract stays
        # bounded.
        if anchors and (len(trial_text) > 3500 or len(trial_sources) > 64):
            flush()
            trial_anchors = [anchor]
            trial_sources = [source_id]
            trial_text = prefix + anchor
        if len(trial_text) > 3500:
            raise LongContextError("one exact anchor exceeds deterministic contract fact limit")
        anchors = trial_anchors
        source_ids = trial_sources
    flush()
    if len(facts) > 64:
        raise LongContextError("deterministic exact-anchor carry-forward exceeds verified_artifacts limit")
    return facts


def _partition_long_context_batches(
    body: dict[str, Any], selected_indices: set[int], max_bytes: int
) -> list[tuple[tuple[str, ...], tuple[str, ...]]]:
    """Partition Semantic ingestion without weakening ConversationGroup removal atomicity.

    Return ``(included_source_ids, required_summarize_source_ids)`` pairs.

    ConversationGroup remains the deterministic selection/removal unit. A
    complete multi-tool chain may be read by Semantic in bounded sub-batches: the
    assistant tool-call message is repeated as a read-only semantic anchor while
    disjoint tool-result members are summarized exactly once.
    """
    messages = body.get("messages")
    if not isinstance(messages, list) or not all(isinstance(message, dict) for message in messages):
        raise LongContextError("messages must be objects for long-context partitioning")

    groups = selected_groups(messages, selected_indices)
    batches: list[tuple[tuple[str, ...], tuple[str, ...]]] = []
    current: list[str] = []

    def flush_current() -> None:
        nonlocal current
        if current:
            ids = tuple(current)
            batches.append((ids, ids))
            current = []

    for group in groups:
        trial = tuple([*current, *group.source_ids])
        try:
            build_long_context_source_pack(body, trial, max_bytes)
            current = list(trial)
            continue
        except LongContextError:
            flush_current()

        if group.reason != "complete_tool_chain" or len(group.source_ids) < 2:
            try:
                build_long_context_source_pack(body, tuple(group.source_ids), max_bytes)
            except LongContextError as exc:
                raise LongContextError(
                    f"one selected conversation source cannot fit Semantic source budget {max_bytes}"
                ) from exc
            ids = tuple(group.source_ids)
            batches.append((ids, ids))
            continue

        anchor = group.source_ids[0]
        remaining = list(group.source_ids[1:])
        chunk_included: list[str] = [anchor]
        chunk_required: list[str] = [anchor]

        for source_id in remaining:
            candidate = tuple([*chunk_included, source_id])
            try:
                build_long_context_source_pack(body, candidate, max_bytes)
                chunk_included.append(source_id)
                chunk_required.append(source_id)
                continue
            except LongContextError:
                if len(chunk_included) == 1:
                    raise LongContextError(
                        f"one tool result with its call anchor cannot fit Semantic source budget {max_bytes}: {source_id}"
                    )

                batches.append((tuple(chunk_included), tuple(chunk_required)))
                chunk_included = [anchor, source_id]
                chunk_required = [source_id]
                try:
                    build_long_context_source_pack(body, tuple(chunk_included), max_bytes)
                except LongContextError as exc:
                    raise LongContextError(
                        f"one tool result with its call anchor cannot fit Semantic source budget {max_bytes}: {source_id}"
                    ) from exc

        if len(chunk_included) > 1:
            batches.append((tuple(chunk_included), tuple(chunk_required)))

    flush_current()

    if not batches:
        raise LongContextError("long-context selection produced no Semantic batches")

    expected = tuple(source_id for group in groups for source_id in group.source_ids)
    required = tuple(source_id for _included, req in batches for source_id in req)
    if required != expected:
        raise LongContextError(
            "Semantic ingestion partition changed selected-source semantic accounting"
        )
    return batches


def _split_long_context_batch(
    body: dict[str, Any],
    included_source_ids: tuple[str, ...],
    required_summarize_source_ids: tuple[str, ...],
) -> tuple[
    tuple[tuple[str, ...], tuple[str, ...]],
    tuple[tuple[str, ...], tuple[str, ...]],
]:
    """Bisect semantic work without changing deterministic source accounting.

    Required summarize source IDs are partitioned exactly once. Assistant
    tool-call messages required by a tool-result child are repeated only as
    read-only ingestion anchors, matching the existing complete-tool-chain
    member-batching contract.
    """
    required = tuple(required_summarize_source_ids)
    if len(required) <= 1:
        raise SemanticIrreducibleOutputTruncated(
            "one required semantic source still reaches Semantic output token limit"
        )

    messages = body.get("messages")
    if not isinstance(messages, list) or not all(isinstance(message, dict) for message in messages):
        raise LongContextError("messages must be objects for adaptive Semantic batch split")

    included_set = set(included_source_ids)
    if any(source_id not in included_set for source_id in required):
        raise LongContextError("adaptive Semantic split required source is not included")

    call_anchor: dict[str, str] = {}
    for index, message in enumerate(messages):
        source_id = f"m{index:05d}"
        if source_id not in included_set or message.get("role") != "assistant":
            continue
        tool_calls = message.get("tool_calls")
        if not isinstance(tool_calls, list):
            continue
        for call in tool_calls:
            if isinstance(call, dict) and isinstance(call.get("id"), str) and call["id"]:
                call_anchor[call["id"]] = source_id

    def child(req: tuple[str, ...]) -> tuple[tuple[str, ...], tuple[str, ...]]:
        needed = set(req)
        for source_id in req:
            if not source_id.startswith("m"):
                continue
            try:
                index = int(source_id[1:])
            except ValueError:
                continue
            if not 0 <= index < len(messages):
                continue
            message = messages[index]
            if message.get("role") != "tool":
                continue
            tool_call_id = message.get("tool_call_id")
            if isinstance(tool_call_id, str) and tool_call_id:
                anchor = call_anchor.get(tool_call_id)
                if anchor is None:
                    raise LongContextError(
                        f"adaptive Semantic split lost tool-call anchor for {source_id}"
                    )
                needed.add(anchor)

        child_included = tuple(
            source_id for source_id in included_source_ids if source_id in needed
        )
        if not child_included:
            raise LongContextError("adaptive Semantic split produced empty child source pack")
        return child_included, req

    midpoint = max(1, (len(required) + 1) // 2)
    left_required = required[:midpoint]
    right_required = required[midpoint:]
    left = child(left_required)
    right = child(right_required)

    flattened = left[1] + right[1]
    if flattened != required:
        raise LongContextError("adaptive Semantic split changed required source ordering/accounting")
    return left, right


def _walk_forbidden(value: Any) -> None:
    if isinstance(value, dict):
        for key, item in value.items():
            if str(key).lower() in FORBIDDEN_KEYS:
                raise ContractValidationError(f"forbidden contract key: {key}")
            _walk_forbidden(item)
    elif isinstance(value, list):
        for item in value:
            _walk_forbidden(item)


def _require_source_ids(value: Any, included_ids: set[str], label: str) -> None:
    if not isinstance(value, dict):
        raise ContractValidationError(f"{label} must be object")
    text = value.get("text")
    source_ids = value.get("source_ids")
    if not isinstance(text, str) or not text.strip():
        raise ContractValidationError(f"{label}.text required")
    if not isinstance(source_ids, list) or not source_ids:
        raise ContractValidationError(f"{label}.source_ids required")
    unknown = [source_id for source_id in source_ids if source_id not in included_ids]
    if unknown:
        raise ContractValidationError(f"{label} cites unavailable sources: {unknown}")


def validate_context_contract(value: Any, source_pack: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ContractValidationError("contract must be object")
    _walk_forbidden(value)
    required = set(CONTRACT_SCHEMA["required"])
    missing = sorted(required - set(value))
    extra = sorted(set(value) - set(CONTRACT_SCHEMA["properties"]))
    if missing:
        raise ContractValidationError(f"contract missing fields: {missing}")
    if extra:
        raise ContractValidationError(f"contract has unknown fields: {extra}")
    if value.get("schema_version") != "1.0":
        raise ContractValidationError("schema_version must be 1.0")

    included = set(source_pack["included_source_ids"])
    all_ids = set(source_pack["all_source_ids"])
    _require_source_ids(value["objective"], included, "objective")
    _require_source_ids(value["output_mode"], included, "output_mode")
    for field in ("hard_constraints", "verified_artifacts", "completed", "unfinished", "blockers"):
        items = value.get(field)
        if not isinstance(items, list):
            raise ContractValidationError(f"{field} must be array")
        for index, item in enumerate(items):
            _require_source_ids(item, included, f"{field}[{index}]")

    tool_chains = value.get("tool_chains")
    if not isinstance(tool_chains, dict) or set(tool_chains) != {"active", "closed"}:
        raise ContractValidationError("tool_chains must contain active and closed")
    for state in ("active", "closed"):
        if not isinstance(tool_chains[state], list):
            raise ContractValidationError(f"tool_chains.{state} must be array")
        for index, item in enumerate(tool_chains[state]):
            _require_source_ids(item, included, f"tool_chains.{state}[{index}]")

    graph = value.get("execution_graph")
    if not isinstance(graph, dict) or set(graph) != {"nodes"} or not isinstance(graph["nodes"], list):
        raise ContractValidationError("execution_graph.nodes required")
    for index, node in enumerate(graph["nodes"]):
        if not isinstance(node, dict):
            raise ContractValidationError(f"execution_graph.nodes[{index}] must be object")
        if node.get("evidence_level") not in EVIDENCE_LEVELS:
            raise ContractValidationError(f"execution_graph.nodes[{index}].evidence_level invalid")
        source_ids = node.get("source_ids")
        if not isinstance(source_ids, list) or not source_ids or any(source_id not in included for source_id in source_ids):
            raise ContractValidationError(f"execution_graph.nodes[{index}] source accounting invalid")

    uncertainty = value.get("uncertainty")
    if not isinstance(uncertainty, list):
        raise ContractValidationError("uncertainty must be array")
    for index, item in enumerate(uncertainty):
        _require_source_ids(item, included, f"uncertainty[{index}]")
        if item.get("evidence_level") not in EVIDENCE_LEVELS:
            raise ContractValidationError(f"uncertainty[{index}].evidence_level invalid")

    plan = value.get("context_budget_plan")
    if not isinstance(plan, dict) or set(plan) != {"preserve_source_ids", "summarize_source_ids", "defer_source_ids"}:
        raise ContractValidationError("context_budget_plan fields invalid")
    for field in ("preserve_source_ids", "summarize_source_ids"):
        ids = plan[field]
        if not isinstance(ids, list) or any(source_id not in included for source_id in ids):
            raise ContractValidationError(f"context_budget_plan.{field} invalid")
    defer = plan["defer_source_ids"]
    if not isinstance(defer, list) or any(source_id not in all_ids for source_id in defer):
        raise ContractValidationError("context_budget_plan.defer_source_ids invalid")
    return value


def _extract_json(content: Any) -> Any:
    if isinstance(content, dict):
        return content
    if not isinstance(content, str):
        raise ContractValidationError("model content is not JSON text")
    text = content.strip()
    if text.startswith("```"):
        lines = text.splitlines()
        if lines and lines[0].startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].strip() == "```":
            lines = lines[:-1]
        text = "\n".join(lines).strip()
    return json.loads(text)



def _content_text(value: Any) -> str:
    if isinstance(value, str):
        return value
    if isinstance(value, list):
        parts: list[str] = []
        for item in value:
            if isinstance(item, dict) and isinstance(item.get("text"), str):
                parts.append(item["text"])
        return "".join(parts)
    return ""


def build_passthrough_context_contract(body: dict[str, Any], inbound: InboundContract) -> tuple[dict[str, Any], dict[str, Any]]:
    source_pack = build_source_pack(body, max_bytes=1_048_576)
    included = set(source_pack["included_source_ids"])
    messages = body.get("messages") if isinstance(body.get("messages"), list) else []
    last_user_id = next(
        (f"m{idx:05d}" for idx in range(len(messages) - 1, -1, -1)
         if isinstance(messages[idx], dict) and messages[idx].get("role") == "user"),
        next(iter(included), "m00000"),
    )
    user_text = ""
    if last_user_id.startswith("m"):
        try:
            user_text = _content_text(messages[int(last_user_id[1:])].get("content"))
        except Exception:
            user_text = ""
    objective_text = user_text.strip()[:4096] or "Respond to the current user request using the original request messages."
    system_ids = [
        f"m{idx:05d}" for idx, message in enumerate(messages)
        if isinstance(message, dict) and message.get("role") in {"system", "developer"} and f"m{idx:05d}" in included
    ]
    output_mode = "OpenAI-compatible content or declared tool call"
    response_format = body.get("response_format")
    if isinstance(response_format, dict) and isinstance(response_format.get("type"), str):
        output_mode = f"OpenAI-compatible {response_format['type']} response"
    elif body.get("tool_choice") not in (None, "none") and isinstance(body.get("tools"), list):
        output_mode = "Use only tools declared in the original request when a tool action is required"
    source_ids = [last_user_id] if last_user_id in included else list(included)[:1]
    hard_constraints = []
    if system_ids:
        hard_constraints.append({
            "text": "Preserve and obey the original leading system/developer directives without inventing new authority.",
            "source_ids": system_ids,
        })
    active_chain = [
        {"text": f"Open tool call {call_id} remains active.", "source_ids": source_ids}
        for call_id in inbound.open_tool_call_ids
    ]
    graph_nodes: list[dict[str, Any]] = []
    metadata = body.get("metadata") if isinstance(body.get("metadata"), dict) else {}
    node_id = str(body.get("node_id") or metadata.get("node_id") or "root")[:256]
    branch_id = str(body.get("branch_id") or metadata.get("branch_id") or "main")[:256]
    parent = str(body.get("parent_node_id") or metadata.get("parent_node_id") or "")[:256]
    if inbound.graph_evidence_level == "explicit":
        graph_nodes.append({
            "node_id": node_id,
            "parent_node_id": parent,
            "branch_id": branch_id,
            "evidence_level": "explicit",
            "source_ids": source_ids,
        })
    contract = {
        "schema_version": "1.0",
        "contract_kind": "passthrough",
        "objective": {"text": objective_text, "source_ids": source_ids},
        "hard_constraints": hard_constraints,
        "output_mode": {"text": output_mode, "source_ids": source_ids},
        "tool_chains": {"active": active_chain, "closed": []},
        "execution_graph": {"nodes": graph_nodes},
        "verified_artifacts": [],
        "completed": [],
        "unfinished": [],
        "blockers": [],
        "context_budget_plan": {
            "preserve_source_ids": source_pack["included_source_ids"],
            "summarize_source_ids": [],
            "defer_source_ids": source_pack["omitted_source_ids"],
        },
        "uncertainty": [],
    }
    return contract, source_pack


HARD_Semantic_DEPENDENCY_REASONS = {
    "historical_branch_conflict",
    "primary_context_overflow",
}


class SemanticOutputTruncated(RuntimeError):
    """Structured Semantic output hit the model max-token boundary.

    This is not a schema defect and not a transport/protocol compatibility
    failure. Long-context materialization may respond by reducing semantic work
    per ingestion batch while preserving deterministic source accounting.
    """

    def __init__(
        self,
        *,
        included_source_ids: tuple[str, ...],
        required_summarize_source_ids: tuple[str, ...],
        record: dict[str, Any],
    ) -> None:
        super().__init__("semantic structured output truncated at max_tokens")
        self.included_source_ids = included_source_ids
        self.required_summarize_source_ids = required_summarize_source_ids
        self.record = record


class SemanticWallTimeout(RuntimeError):
    """A Semantic semantic batch exceeded the per-call wall budget before completion."""

    def __init__(
        self,
        *,
        included_source_ids: tuple[str, ...],
        required_summarize_source_ids: tuple[str, ...],
        record: dict[str, Any],
    ) -> None:
        super().__init__("semantic semantic batch exceeded wall timeout")
        self.included_source_ids = included_source_ids
        self.required_summarize_source_ids = required_summarize_source_ids
        self.record = record


class SemanticIrreducibleWallTimeout(LongContextError):
    """One required semantic source still cannot finish within Semantic wall budget."""


class SemanticIrreducibleOutputTruncated(LongContextError):
    """One required semantic source still cannot fit the current output budget."""


class SemanticInputOverLimit(RuntimeError):
    """The live tokenizer proved that a Semantic prompt cannot fit one slot safely."""

    def __init__(
        self,
        *,
        prompt_tokens: int,
        included_source_ids: tuple[str, ...],
        required_summarize_source_ids: tuple[str, ...],
        record: dict[str, Any],
    ) -> None:
        super().__init__("semantic exact prompt token ceiling exceeded")
        self.prompt_tokens = prompt_tokens
        self.included_source_ids = included_source_ids
        self.required_summarize_source_ids = required_summarize_source_ids
        self.record = record


class SemanticIrreducibleInputOverLimit(LongContextError):
    """One indivisible required semantic source still exceeds the Semantic input ceiling."""


class SemanticSidecarBusy(RuntimeError):
    """Bounded local admission rejection for the optional Context Enhancer."""


def semantic_lossless_fallback_allowed(contract: InboundContract) -> bool:
    """Return whether a lossless non-semantic Contract is safe.

    The original request remains byte-for-byte present in the signed body.  The
    fallback is allowed only when no deep reason requires semantic disambiguation
    or explicit restructuring.  Primary's durable graph remains authoritative for
    external tool-result ownership.
    """
    return not (set(contract.deep_reasons) & HARD_Semantic_DEPENDENCY_REASONS)


def semantic_output_truncation_may_degrade(
    contract: InboundContract,
    required_summarize_source_ids: tuple[str, ...],
) -> bool:
    """Allow truncation fallback only outside hard and long-context authority.

    Long-context batches need SemanticOutputTruncated to escape _extract so their
    caller can reduce semantic work with adaptive splitting. Hard dependency
    reasons must continue to fail closed. Ordinary deep requests retain the
    complete signed body and may therefore use the existing lossless contract.
    """
    return not required_summarize_source_ids and semantic_lossless_fallback_allowed(contract)


def build_degraded_lossless_context_contract(
    body: dict[str, Any],
    inbound: InboundContract,
    source_pack: dict[str, Any],
    failure_code: str,
) -> dict[str, Any]:
    included = list(source_pack.get("included_source_ids") or [])
    omitted = list(source_pack.get("omitted_source_ids") or [])
    all_ids = list(source_pack.get("all_source_ids") or included + omitted)
    messages = body.get("messages") if isinstance(body.get("messages"), list) else []
    last_user_id = next(
        (f"m{index:05d}" for index in range(len(messages) - 1, -1, -1)
         if isinstance(messages[index], dict) and messages[index].get("role") == "user"
         and f"m{index:05d}" in included),
        included[0] if included else (all_ids[0] if all_ids else "m00000"),
    )
    user_text = ""
    if last_user_id.startswith("m"):
        try:
            user_text = _content_text(messages[int(last_user_id[1:])].get("content"))
        except Exception:
            user_text = ""
    objective = user_text.strip()[:4096] or "Process the original request without semantic rewriting."
    source_ids = [last_user_id]
    system_ids = [
        f"m{index:05d}" for index, message in enumerate(messages)
        if isinstance(message, dict) and message.get("role") in {"system", "developer"}
        and f"m{index:05d}" in included
    ]
    hard_constraints: list[dict[str, Any]] = []
    if system_ids:
        hard_constraints.append({
            "text": "Preserve the original system and developer directives exactly; no new authority is inferred.",
            "source_ids": system_ids,
        })
    output_text = "OpenAI-compatible content or a tool call declared by the original request"
    if body.get("tool_choice") == "none":
        output_text = "OpenAI-compatible content without a tool call"
    active = [
        {"text": f"An open tool call remains pending: {call_id}", "source_ids": source_ids}
        for call_id in inbound.open_tool_call_ids[:64]
    ]
    return {
        "schema_version": "1.0",
        "contract_kind": "passthrough",
        "objective": {"text": objective, "source_ids": source_ids},
        "hard_constraints": hard_constraints,
        "output_mode": {"text": output_text, "source_ids": source_ids},
        "tool_chains": {"active": active, "closed": []},
        "execution_graph": {"nodes": []},
        "verified_artifacts": [],
        "completed": [],
        "unfinished": [],
        "blockers": [],
        "context_budget_plan": {
            "preserve_source_ids": included,
            "summarize_source_ids": [],
            "defer_source_ids": omitted,
        },
        "uncertainty": [{
            "text": (
                "Inbound semantic extraction was unavailable; the original request is preserved losslessly, "
                f"and no semantic relationship is asserted by the fallback ({failure_code})."
            ),
            "evidence_level": "deterministic",
            "source_ids": source_ids,
        }],
    }


@dataclass(frozen=True, slots=True)
class PreparedLongContext:
    request_hash: str
    contract_hash: str
    policy_fingerprint: str
    context_contract: dict[str, Any]
    source_pack_sha256: str
    signing_body: dict[str, Any]
    plan: LongContextPlan


@dataclass(frozen=True, slots=True)
class PreparedRequest:
    """Immutable, reusable pre-dispatch request/semantic contract preparation.

    This is the expensive-but-reusable portion of building a signed request
    (Context Contract, source pack, signing body). It is computed *before*
    admission-slot acquisition so it does not consume the short-lived Context
    Contract TTL. The one-shot envelope (issued_at/nonce/remaining_budget_ms/
    deadline_ms/HMAC) is produced separately by ``seal_dispatch`` *after* a
    real dispatch opportunity is obtained.
    """
    signing_body: dict[str, Any]
    context_contract: dict[str, Any]
    source_pack_sha256: str
    mode: str
    semantic_called: bool
    long_context_plan: LongContextPlan | None


@dataclass(frozen=True, slots=True)
class ScheduleResult:
    contract: InboundContract
    scheduled: bool


class SemanticContextEnhancer:
    def __init__(
        self,
        settings: Settings,
        metrics: Metrics,
        exact_counter: Callable[[dict[str, Any]], Awaitable[int]] | None = None,
    ) -> None:
        self.settings = settings
        self.metrics = metrics
        self._exact_counter = exact_counter
        self._client = httpx.AsyncClient(
            base_url=settings.inbound_model_base,
            timeout=httpx.Timeout(settings.inbound_semantic_timeout),
            limits=httpx.Limits(max_connections=settings.inbound_semantic_max_inflight, max_keepalive_connections=settings.inbound_semantic_max_inflight),
            trust_env=False,
        )
        self._semaphore = asyncio.Semaphore(settings.inbound_semantic_max_inflight)
        self._pending_lock = asyncio.Lock()
        # Queue semantics: max_inflight is active Semantic work; max_pending is
        # additional bounded waiters.  Keep explicit counters so health and
        # admission use the same meaning.
        self._active = 0
        self._pending = 0
        self._tasks: set[asyncio.Task[None]] = set()
        self._recent: deque[dict[str, Any]] = deque(maxlen=settings.inbound_semantic_recent_metadata)
        self.profile = self._load_profile(
            settings.inbound_endpoint_contracts_path,
            context_ceiling_tokens=settings.inbound_semantic_slot_context_tokens,
        )
        self._profile_model_id = str(self.profile.get("model", {}).get("model_id") or "")
        if not self._profile_model_id:
            raise RuntimeError("Inbound model profile has no model_id")
        profile_context = int(self.profile.get("model", {}).get("context_window") or 0)
        if profile_context != settings.inbound_semantic_slot_context_tokens:
            raise RuntimeError("Inbound model profile context_window does not match configured Semantic slot context")
        model = self.profile.get("model", {})
        self._model_digest = str(
            model.get("file_hash") or model.get("sha256") or
            model.get("model_sha256") or model.get("digest") or ""
        )
        if len(self._model_digest) != 64 or any(ch not in "0123456789abcdef" for ch in self._model_digest.lower()):
            raise RuntimeError("Inbound model profile has no valid model digest")
        self._runtime_model_id: str | None = None
        self.structured_output_mode = str(self.profile.get("capabilities", {}).get("structured_output_mode", "json_schema"))
        if self.structured_output_mode not in {"json_schema", "json_object"}:
            raise RuntimeError("Inbound profile has unsupported structured_output_mode")
        self._hmac_key = load_hmac_key(settings.inbound_contract_hmac_file)
        self.key_id = key_id(self._hmac_key)

    @staticmethod
    def _load_profile(path: Path, *, context_ceiling_tokens: int) -> dict[str, Any]:
        obj = json.loads(path.read_text(encoding="utf-8"))
        if obj.get("schema_version") == "1" and isinstance(obj.get("roles"), dict):
            inbound = obj["roles"].get("inbound")
            if not isinstance(inbound, dict):
                raise RuntimeError("endpoint contracts have no inbound role")
            model_id = str(inbound.get("model_id") or "")
            digest = str(inbound.get("endpoint_contract_sha256") or "")
            context = int(context_ceiling_tokens)
            if not model_id or len(digest) != 64 or context <= 0:
                raise RuntimeError("runtime inbound endpoint contract is incomplete")
            return {
                "role": "inbound",
                "profile_id": "inbound-runtime-discovery",
                "activation": {"status": "active", "model_generation_id": 1},
                "authority": {
                    "identity": "derived-audit-only",
                    "model_selection": "model-service-env-config+live-metadata",
                },
                "model": {
                    "model_id": model_id,
                    "context_window": context,
                    "digest": digest,
                },
                "capabilities": {"structured_output_mode": "json_schema"},
                "conformance": {"status": "pass"},
            }
        if obj.get("role") != "inbound" or obj.get("conformance", {}).get("status") != "pass":
            raise RuntimeError("Inbound model profile is not conformant")
        if obj.get("activation", {}).get("status") != "active":
            raise RuntimeError("Inbound model profile is not active")
        authority = obj.get("authority") or {}
        if authority.get("identity") != "derived-audit-only":
            raise RuntimeError("Inbound model profile identity authority is invalid")
        if authority.get("model_selection") != "model-service-env-config+live-metadata":
            raise RuntimeError("Inbound model profile model-selection authority is invalid")
        return obj

    def materialization_policy_fingerprint(
        self, *, target_prompt_tokens: int | None = None
    ) -> str:
        # P1_PROACTIVE_MATERIALIZATION/1: target is part of immutable identity.
        model = self.profile.get("model", {})
        activation = self.profile.get("activation", {})
        return stable_hash({
            "target_prompt_tokens": target_prompt_tokens,
            "protocol": MATERIALIZATION_JOB_PROTOCOL,
            "profile_id": self.profile.get("profile_id"),
            "model_generation_id": activation.get("model_generation_id"),
            "context_window": model.get("context_window"),
            "model_digest": self._model_digest,
            "structured_output_mode": self.structured_output_mode,
            "semantic_source_budget_bytes": self.settings.inbound_semantic_max_source_bytes,
            "semantic_max_input_tokens": self.settings.inbound_semantic_max_input_tokens,
            "semantic_slot_context_tokens": self.settings.inbound_semantic_slot_context_tokens,
            "semantic_context_reserve_tokens": self.settings.inbound_semantic_context_reserve_tokens,
            "semantic_expected_slots": self.settings.inbound_semantic_expected_slots,
            "semantic_max_output_tokens": self.settings.inbound_semantic_max_output_tokens,
            "semantic_protocol_retries": self.settings.inbound_semantic_protocol_retries,
            "contract_max_bytes": self.settings.inbound_contract_max_bytes,
        })

    def materialization_job_key(
        self,
        contract: InboundContract,
        *,
        target_prompt_tokens: int | None = None,
        purpose: str = "capacity-overflow",
    ) -> str:
        if (
            "primary_context_overflow" not in contract.deep_reasons
            and target_prompt_tokens is None
        ):
            raise ValueError("materialization_job_key_requires_overflow_or_explicit_target")
        if target_prompt_tokens is not None and target_prompt_tokens <= 0:
            raise ValueError("materialization_job_target_must_be_positive")
        return stable_hash({
            "protocol": MATERIALIZATION_JOB_PROTOCOL,
            "request_hash": contract.request_hash,
            "contract_hash": contract.contract_hash,
            "purpose": purpose,
            "policy_fingerprint": self.materialization_policy_fingerprint(
                target_prompt_tokens=target_prompt_tokens
            ),
        })

    async def prepare_long_context(
        self,
        body: dict[str, Any],
        contract: InboundContract,
        request_id: str,
        *,
        absolute_deadline_monotonic: float,
        target_prompt_tokens: int | None = None,
    ) -> PreparedLongContext:
        context_contract, source_pack, signing_body, plan = await self._materialize_long_context(
            body,
            contract,
            request_id,
            absolute_deadline_monotonic=absolute_deadline_monotonic,
            target_prompt_tokens=target_prompt_tokens,
        )
        return PreparedLongContext(
            request_hash=contract.request_hash,
            contract_hash=contract.contract_hash,
            policy_fingerprint=self.materialization_policy_fingerprint(
                target_prompt_tokens=plan.target_prompt_tokens
            ),
            context_contract=context_contract,
            source_pack_sha256=str(source_pack["source_pack_sha256"]),
            signing_body=signing_body,
            plan=plan,
        )

    def _validate_prepared_long_context(
        self, prepared: PreparedLongContext, contract: InboundContract
    ) -> None:
        if prepared.request_hash != contract.request_hash:
            raise LongContextError("materialization_job_request_hash_mismatch")
        if prepared.contract_hash != contract.contract_hash:
            raise LongContextError("materialization_job_contract_hash_mismatch")
        if prepared.policy_fingerprint != self.materialization_policy_fingerprint(
            target_prompt_tokens=prepared.plan.target_prompt_tokens
        ):
            raise LongContextError("materialization_job_policy_fingerprint_mismatch")

    async def probe_health(self) -> None:
        response = await self._client.get("/v1/models")
        response.raise_for_status()
        payload = response.json()
        if not (isinstance(payload, dict) and isinstance(payload.get("data"), list)):
            raise RuntimeError("Inbound model discovery response invalid")

    async def _resolve_runtime_model_id(self, timeout: httpx.Timeout) -> str:
        # Model selection authority is the effective raw model service + live
        # metadata. The derived profile may validate identity/capabilities but
        # never selects the request model.
        if self._runtime_model_id is not None:
            return self._runtime_model_id
        response = await self._client.get("/v1/models", timeout=timeout)
        response.raise_for_status()
        payload = response.json()
        ids: list[str] = []
        if isinstance(payload, dict) and isinstance(payload.get("data"), list):
            ids = [
                str(item.get("id"))
                for item in payload["data"]
                if isinstance(item, dict) and isinstance(item.get("id"), str) and item.get("id")
            ]
        if self._profile_model_id not in ids:
            raise RuntimeError("inbound_profile_runtime_identity_mismatch")
        self._runtime_model_id = self._profile_model_id
        return self._profile_model_id

    async def close(self) -> None:
        if self._tasks:
            _, pending = await asyncio.wait(self._tasks, timeout=5.0)
            for task in pending:
                task.cancel()
        await self._client.aclose()

    async def _enter_sidecar_slot(self) -> None:
        # Admission capacity is active + queued.  INBOUND_SEMANTIC_MAX_PENDING is
        # intentionally *queue depth*, not a total-outstanding cap.
        async with self._pending_lock:
            if self._active + self._pending >= (
                self.settings.inbound_semantic_max_inflight + self.settings.inbound_semantic_max_pending
            ):
                self.metrics.inbound_semantic_dropped_total += 1
                raise SemanticSidecarBusy("semantic_sidecar_queue_saturated")
            self._pending += 1
        try:
            await self._semaphore.acquire()
        except BaseException:
            async with self._pending_lock:
                self._pending -= 1
            raise
        try:
            async with self._pending_lock:
                self._pending -= 1
                self._active += 1
        except BaseException:
            self._semaphore.release()
            async with self._pending_lock:
                if self._pending > 0:
                    self._pending -= 1
            raise

    async def _leave_sidecar_slot(self) -> None:
        async with self._pending_lock:
            if self._active <= 0:
                raise RuntimeError("semantic_sidecar_active_counter_underflow")
            self._active -= 1
        self._semaphore.release()

    def _request_timeout(self, absolute_deadline_monotonic: float | None) -> httpx.Timeout:
        timeout_seconds = float(self.settings.inbound_semantic_timeout)
        if absolute_deadline_monotonic is not None:
            remaining = absolute_deadline_monotonic - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("request_budget_exhausted_before_semantic")
            timeout_seconds = min(timeout_seconds, remaining)
        timeout_seconds = max(0.05, timeout_seconds)
        return httpx.Timeout(timeout_seconds)

    def _request_payload(
        self,
        source_pack: dict[str, Any],
        contract: InboundContract,
        task: str,
        *,
        runtime_model_id: str,
        structured_output_mode: str | None = None,
        required_summarize_source_ids: tuple[str, ...] = (),
    ) -> dict[str, Any]:
        mode = structured_output_mode or self.structured_output_mode
        return {
            "model": runtime_model_id,
            "messages": [
                {
                    "role": "system",
                    "content": (
                        "/no_think\nYou are the Cursor BYOK Inbound Context Contract extractor. "
                        "Return exactly one JSON object matching the supplied schema. "
                        "Every semantic statement must cite one or more supplied included source_ids. "
                        "Never answer the user, never write code, never generate tool calls or tool arguments, "
                        "and never invent facts from omitted sources. Keep inferred relationships explicitly marked inferred."
                    ),
                },
                {
                    "role": "user",
                    "content": json.dumps(
                        {
                            "task": task,
                            "deep_reasons": list(contract.deep_reasons),
                            "contract_field_guide": {
                                "objective": "current requested outcome",
                                "hard_constraints": "non-negotiable instructions and limits",
                                "output_mode": "requested response or artifact form",
                                "tool_chains": "active and closed chains as text only; never emit arguments",
                                "execution_graph": "source-cited node/parent/branch identities and evidence level",
                                "verified_artifacts": "artifacts explicitly supported by sources",
                                "completed": "work explicitly completed",
                                "unfinished": "work still required",
                                "blockers": "current blockers",
                                "context_budget_plan": "sources to preserve, summarize, or defer",
                                "uncertainty": "uncertain relationships with explicit/deterministic/inferred level",
                            },
                            "contract_schema": GRAMMAR_CONTRACT_SCHEMA,
                            "required_summarize_source_ids": list(required_summarize_source_ids),
                            "long_context_rules": (
                                {
                                    "selected_sources_must_be_summarized": True,
                                    "selected_sources_must_not_be_preserved_or_deferred": True,
                                    "preserve_exact_paths_ids_quantities_status_and_negation": True,
                                    "do_not_invent_from_omitted_sources": True,
                                }
                                if required_summarize_source_ids else None
                            ),
                            "included_sources": source_pack["included_sources"],
                            "omitted_sources": source_pack["omitted_sources"],
                        },
                        ensure_ascii=False,
                        separators=(",", ":"),
                    ),
                },
            ],
            "temperature": 0,
            "max_tokens": self.settings.inbound_semantic_max_output_tokens,
            "stream": False,
            "chat_template_kwargs": {"enable_thinking": False},
            "response_format": (
                {"type": "json_schema", "json_schema": {"name": "cursor_inbound_context_contract", "schema": GRAMMAR_CONTRACT_SCHEMA}}
                if mode == "json_schema"
                else {"type": "json_object"}
            ),
        }

    async def _exact_semantic_prompt_tokens(
        self,
        payload: dict[str, Any],
        absolute_deadline_monotonic: float | None,
    ) -> int:
        template_payload: dict[str, Any] = {
            "messages": payload["messages"],
            "chat_template_kwargs": payload.get("chat_template_kwargs") or {},
            "add_generation_prompt": True,
        }
        template_response = await self._client.post(
            "/apply-template",
            json=template_payload,
            timeout=self._request_timeout(absolute_deadline_monotonic),
        )
        template_response.raise_for_status()
        prompt = template_response.json().get("prompt")
        if not isinstance(prompt, str):
            raise ContractValidationError("Semantic /apply-template did not return a prompt string")
        token_response = await self._client.post(
            "/tokenize",
            json={"content": prompt, "add_special": False, "parse_special": True},
            timeout=self._request_timeout(absolute_deadline_monotonic),
        )
        token_response.raise_for_status()
        data = token_response.json()
        tokens = data.get("tokens")
        count = len(tokens) if isinstance(tokens, list) else data.get("n_tokens")
        if not isinstance(count, int) or count < 1:
            raise ContractValidationError("Semantic /tokenize did not return a positive token count")
        self.metrics.inbound_semantic_prompt_tokenized_total += 1
        return count

    async def _extract(
        self,
        body: dict[str, Any],
        contract: InboundContract,
        request_id: str,
        task: str,
        *,
        absolute_deadline_monotonic: float | None = None,
        source_pack_override: dict[str, Any] | None = None,
        required_summarize_source_ids: tuple[str, ...] = (),
    ) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
        started = time.monotonic()
        self.metrics.inbound_semantic_calls_total += 1
        source_pack = source_pack_override or build_source_pack(body, self.settings.inbound_semantic_max_source_bytes)
        record: dict[str, Any] = {
            "request_id": request_id,
            "request_hash": contract.request_hash,
            "contract_hash": contract.contract_hash,
            "source_pack_sha256": source_pack["source_pack_sha256"],
            "included_source_count": len(source_pack["included_source_ids"]),
            "omitted_source_count": len(source_pack["omitted_source_ids"]),
            "attempts": [],
            "at": time.time(),
        }
        last_error: Exception | None = None
        retry_instruction = ""
        retry_keep_structured = False
        max_attempts = 1 + self.settings.inbound_semantic_protocol_retries
        try:
            runtime_model_id = await self._resolve_runtime_model_id(
                self._request_timeout(absolute_deadline_monotonic)
            )
            for attempt in range(1, max_attempts + 1):
                # Contract/schema/semantic validation failures mean llama.cpp already
                # accepted the structured-output wire.  Retrying them with the weaker
                # json_object mode can create a second, less constrained failure
                # (for example omitting schema_version).  Keep json_schema for those
                # bounded repairs; reserve json_object fallback for transport/protocol
                # compatibility failures only.
                mode = (
                    self.structured_output_mode
                    if attempt == 1 or retry_keep_structured
                    else "json_object"
                )
                attempt_record: dict[str, Any] = {"attempt": attempt, "response_format": mode}
                try:
                    await self._enter_sidecar_slot()
                    try:
                        request_payload = self._request_payload(
                            source_pack, contract, task + retry_instruction,
                            runtime_model_id=runtime_model_id,
                            structured_output_mode=mode,
                            required_summarize_source_ids=required_summarize_source_ids,
                        )
                        prompt_tokens = await self._exact_semantic_prompt_tokens(
                            request_payload, absolute_deadline_monotonic
                        )
                        attempt_record.update({
                            "prompt_tokens": prompt_tokens,
                            "max_input_tokens": self.settings.inbound_semantic_max_input_tokens,
                        })
                        if prompt_tokens > self.settings.inbound_semantic_max_input_tokens:
                            self.metrics.inbound_semantic_input_over_limit_total += 1
                            attempt_record["status"] = "input-over-limit"
                            record["attempts"].append(attempt_record)
                            record.update({
                                "status": "input-over-limit",
                                "prompt_tokens": prompt_tokens,
                                "max_input_tokens": self.settings.inbound_semantic_max_input_tokens,
                            })
                            raise SemanticInputOverLimit(
                                prompt_tokens=prompt_tokens,
                                included_source_ids=tuple(source_pack["included_source_ids"]),
                                required_summarize_source_ids=tuple(required_summarize_source_ids),
                                record=record,
                            )
                        self.metrics.inbound_semantic_dispatch_total += 1
                        response = await self._client.post(
                            "/v1/chat/completions",
                            json=request_payload,
                            timeout=self._request_timeout(absolute_deadline_monotonic),
                        )
                    finally:
                        await self._leave_sidecar_slot()
                    attempt_record.update(response_metadata(response))
                    response.raise_for_status()
                    payload, transport_mode = decode_openai_chat_response(response)
                    attempt_record["transport_mode"] = transport_mode
                    if transport_mode == "sse-compat":
                        self.metrics.inbound_semantic_sse_compat_total += 1
                    choices = payload.get("choices")
                    if not isinstance(choices, list) or not choices or not isinstance(choices[0], dict):
                        raise ContractValidationError("model response contains no choices")
                    finish_reason = choices[0].get("finish_reason")
                    if isinstance(finish_reason, str):
                        attempt_record["finish_reason"] = finish_reason
                    if finish_reason == "length":
                        # WALL_TIMEOUT proved this is a distinct failure class. Retrying
                        # the same semantic batch spends another full decode
                        # without changing the truncation condition.
                        self.metrics.inbound_semantic_output_truncated_total += 1
                        attempt_record["status"] = "output-truncated"
                        record["attempts"].append(attempt_record)
                        record.update({
                            "status": "output-truncated",
                            "finish_reason": "length",
                        })
                        raise SemanticOutputTruncated(
                            included_source_ids=tuple(source_pack["included_source_ids"]),
                            required_summarize_source_ids=tuple(required_summarize_source_ids),
                            record=record,
                        )
                    message = choices[0].get("message")
                    if not isinstance(message, dict):
                        raise ContractValidationError("model response contains no message")
                    value = _extract_json(message.get("content"))
                    valid = validate_context_contract(value, source_pack)
                    if required_summarize_source_ids:
                        # Source selection is deterministic authority, but semantic
                        # retention is Semantic authority.  Every selected source must be
                        # cited by an actual semantic field before this batch is
                        # allowed to count as valid.  Checking here lets the existing
                        # bounded retry repair one probabilistic omission instead of
                        # discovering it only after all batches have completed.
                        required = list(required_summarize_source_ids)
                        required_set = set(required)
                        semantic_cited = _semantic_source_ids(valid)
                        missing_semantic = [source_id for source_id in required if source_id not in semantic_cited]
                        if missing_semantic:
                            retry_instruction = (
                                " Previous response failed semantic source accounting. "
                                "Rebuild the Context Contract and cite each of these required source IDs "
                                "in at least one semantic field (not only context_budget_plan): "
                                + ",".join(missing_semantic[:32])
                                + "."
                            )
                            raise ContractValidationError(
                                "required semantic source IDs missing: " + ",".join(missing_semantic[:32])
                            )
                        preserve = [
                            source_id for source_id in source_pack["included_source_ids"]
                            if source_id not in required_set
                        ]
                        valid = {
                            **valid,
                            "context_budget_plan": {
                                "preserve_source_ids": preserve,
                                "summarize_source_ids": required,
                                "defer_source_ids": list(source_pack["omitted_source_ids"]),
                            },
                        }
                    valid = {**valid, "contract_kind": "structured"}
                    if len(_json_bytes(valid)) > self.settings.inbound_contract_max_bytes:
                        raise ContractValidationError("validated contract exceeds signed contract size limit")
                    self.metrics.inbound_semantic_valid_total += 1
                    attempt_record["status"] = "valid"
                    record["attempts"].append(attempt_record)
                    record.update({
                        "status": "valid",
                        "context_contract_sha256": stable_hash(valid),
                        "objective_source_count": len(valid["objective"]["source_ids"]),
                    })
                    return valid, source_pack, record
                except httpx.TimeoutException as exc:
                    # A wall timeout on a successfully admitted structured Semantic
                    # request is batch-pressure/performance evidence, not
                    # response-format incompatibility.  Do not spend the sole
                    # bounded protocol retry on the identical semantic batch and
                    # do not downgrade json_schema to json_object.
                    last_error = exc
                    self.metrics.inbound_semantic_wall_timeout_total += 1
                    attempt_record.update({
                        "error": type(exc).__name__,
                        "error_code": "semantic_wall_timeout",
                        "status": "wall-timeout",
                    })
                    record["attempts"].append(attempt_record)
                    record.update({
                        "status": "wall-timeout",
                        "failure_type": type(exc).__name__,
                    })
                    logger.warning(
                        "request_id=%s semantic_attempt_outcome=wall-timeout attempt=%d "
                        "response_format=%s source_pack_sha256=%s required_sources=%d "
                        "included_sources=%d",
                        request_id,
                        attempt,
                        mode,
                        source_pack["source_pack_sha256"],
                        len(required_summarize_source_ids),
                        len(source_pack["included_source_ids"]),
                    )
                    raise SemanticWallTimeout(
                        included_source_ids=tuple(source_pack["included_source_ids"]),
                        required_summarize_source_ids=tuple(required_summarize_source_ids),
                        record=record,
                    ) from exc
                except (SemanticProtocolError, json.JSONDecodeError, ContractValidationError, httpx.HTTPError) as exc:
                    last_error = exc
                    if isinstance(exc, ContractValidationError):
                        retry_keep_structured = True
                        if not retry_instruction:
                            retry_instruction = (
                                " Previous response failed Context Contract validation. "
                                "Return one complete object conforming exactly to the required schema, "
                                "including schema_version=1.0 and every required field. "
                                "Do not omit required fields or add unknown fields."
                            )
                    else:
                        retry_keep_structured = False
                    if isinstance(exc, SemanticProtocolError):
                        self.metrics.inbound_semantic_protocol_error_total += 1
                        attempt_record.update({
                            "protocol_error": exc.reason,
                            "content_type": exc.content_type,
                            "body_bytes": exc.body_bytes,
                            "body_sha256": exc.body_sha256,
                        })
                    else:
                        attempt_record["error"] = type(exc).__name__
                        attempt_record["error_code"] = str(exc)[:256]
                    attempt_record["status"] = "retry" if attempt < max_attempts else "exhausted"
                    record["attempts"].append(attempt_record)
                    if attempt < max_attempts:
                        self.metrics.inbound_semantic_retry_total += 1
                        await asyncio.sleep(0)
                        continue
                    break
                except SemanticOutputTruncated as exc:
                    if not semantic_output_truncation_may_degrade(contract, required_summarize_source_ids):
                        raise
                    last_error = exc
                    break
                except SemanticInputOverLimit as exc:
                    if required_summarize_source_ids or not semantic_lossless_fallback_allowed(contract):
                        raise
                    last_error = exc
                    break
                except Exception as exc:
                    # Sidecar implementation/runtime failures are availability
                    # failures, not transaction authority.  They are recorded
                    # without plaintext and degrade losslessly when the
                    # deterministic request contract says that is safe.
                    last_error = exc
                    if isinstance(exc, SemanticSidecarBusy):
                        safe_code = "semantic_sidecar_queue_saturated"
                    elif isinstance(exc, TimeoutError):
                        safe_code = "semantic_request_budget_exhausted"
                    else:
                        safe_code = "semantic_internal_exception"
                    attempt_record.update({
                        "error": type(exc).__name__,
                        "error_code": safe_code,
                        "status": "exhausted-internal",
                    })
                    record["attempts"].append(attempt_record)
                    break

            failure_code = type(last_error).__name__ if last_error is not None else "UnknownSemanticFailure"
            if semantic_lossless_fallback_allowed(contract):
                degraded = build_degraded_lossless_context_contract(
                    body, contract, source_pack, failure_code
                )
                if len(_json_bytes(degraded)) > self.settings.inbound_contract_max_bytes:
                    raise ContractValidationError("degraded lossless contract exceeds size limit")
                self.metrics.inbound_semantic_degraded_lossless_total += 1
                record.update({
                    "status": "degraded-lossless",
                    "degraded_reason": failure_code,
                    "context_contract_sha256": stable_hash(degraded),
                })
                return degraded, source_pack, record

            self.metrics.inbound_semantic_hard_fail_total += 1
            logger.warning(
                "request_id=%s semantic_hard_fail=true failure_type=%s attempts=%d "
                "source_pack_sha256=%s required_sources=%d included_sources=%d",
                request_id,
                type(last_error).__name__ if last_error is not None else "UnknownSemanticFailure",
                len(record.get("attempts") or []),
                source_pack["source_pack_sha256"],
                len(required_summarize_source_ids),
                len(source_pack["included_source_ids"]),
            )
            if last_error is not None:
                raise last_error
            raise ContractValidationError("Semantic extraction failed without diagnostic")
        finally:
            record["latency_ms"] = round((time.monotonic() - started) * 1000, 3)

    async def _plan_long_context(
        self,
        body: dict[str, Any],
        contract: InboundContract,
        *,
        target_prompt_tokens: int | None = None,
    ) -> LongContextPlan:
        if self._exact_counter is None:
            raise LongContextError("long-context exact counter is unavailable")
        if not isinstance(contract.prompt_tokens, int):
            raise LongContextError("long-context requires an exact original prompt token count")
        if contract.token_basis != "exact-primary-template-tokenize":
            raise LongContextError("long-context requires exact-primary-template-tokenize authority")
        if not isinstance(contract.primary_input_capacity, int) or contract.primary_input_capacity <= 0:
            raise LongContextError("long-context primary input capacity is unavailable")

        # The configured context threshold already carries the runtime margin
        # (Settings validates threshold + margin <= physical window).  The
        # per-request Primary capacity separately subtracts the requested output
        # budget.  Subtracting runtime_margin again would double-charge safety.
        configured_target = (
            target_prompt_tokens
            if isinstance(target_prompt_tokens, int)
            else self.settings.inbound_context_threshold_tokens
        )
        target = min(configured_target, contract.primary_input_capacity)
        if target <= 0:
            raise LongContextError("long-context target capacity is invalid")
        messages = body.get("messages")
        if not isinstance(messages, list) or not all(isinstance(message, dict) for message in messages):
            raise LongContextError("long-context messages must be objects")
        groups = build_conversation_groups(messages)
        candidates = [group for group in groups if not group.protected]
        recent_working_set_relaxed = False
        if not candidates:
            # RECENT_PROTECTED_GROUPS is a soft raw-preservation policy, not a
            # structural/authority protection. Under actual long-context
            # capacity pressure, relax only that recency layer. Stronger
            # protections are still applied by build_conversation_groups().
            relaxed_groups = build_conversation_groups(
                messages, recent_protected_groups=0
            )
            candidates = [group for group in relaxed_groups if not group.protected]
            if candidates:
                groups = relaxed_groups
                recent_working_set_relaxed = True
                self.metrics.inbound_long_context_recent_working_set_relaxed_total += 1
            else:
                self.metrics.inbound_long_context_no_reducible_groups_total += 1
                raise LongContextError("no eligible historical conversation groups can be reduced")

        original_tokens = contract.prompt_tokens
        required_reduction = max(1, original_tokens - target)
        total_message_bytes = max(1, sum(len(_json_bytes(message)) + 256 for message in messages))
        bytes_per_token = total_message_bytes / max(1, original_tokens)
        estimated_bytes = max(1, int(required_reduction * bytes_per_token * 1.10))

        selected: list[Any] = []
        accumulated = 0
        cursor = 0
        while cursor < len(candidates) and accumulated < estimated_bytes:
            group = candidates[cursor]
            selected.append(group)
            accumulated += group.byte_length
            cursor += 1

        async def recount(selection: list[Any]) -> tuple[int, set[int], dict[str, Any]]:
            selected_indices = {index for group in selection for index in group.indices}
            materialized = materialize_without_indices(body, selected_indices)
            validate_materialization(body, materialized, selected_indices)
            return await self._exact_counter(materialized), selected_indices, materialized

        proposed_tokens, selected_indices, _ = await recount(selected)
        while proposed_tokens > target and cursor < len(candidates):
            group = candidates[cursor]
            selected.append(group)
            cursor += 1
            proposed_tokens, selected_indices, _ = await recount(selected)

        if proposed_tokens > target and not recent_working_set_relaxed:
            # Default candidates can exist yet still be insufficient solely
            # because the newest otherwise-safe groups are held raw. Escalate
            # once to the same recency-only fallback, then exact-recount again.
            relaxed_groups = build_conversation_groups(
                messages, recent_protected_groups=0
            )
            relaxed_candidates = [
                group for group in relaxed_groups if not group.protected
            ]
            if len(relaxed_candidates) > len(candidates):
                groups = relaxed_groups
                candidates = relaxed_candidates
                recent_working_set_relaxed = True
                self.metrics.inbound_long_context_recent_working_set_relaxed_total += 1

                selected = []
                accumulated = 0
                cursor = 0
                while cursor < len(candidates) and accumulated < estimated_bytes:
                    group = candidates[cursor]
                    selected.append(group)
                    accumulated += group.byte_length
                    cursor += 1

                proposed_tokens, selected_indices, _ = await recount(selected)
                while proposed_tokens > target and cursor < len(candidates):
                    group = candidates[cursor]
                    selected.append(group)
                    cursor += 1
                    proposed_tokens, selected_indices, _ = await recount(selected)

        if proposed_tokens > target:
            raise LongContextError(
                f"eligible conversation reduction cannot reach target {target}; removed-only recount is {proposed_tokens}"
            )

        # Minimal-selection guard: restore newest selected groups while the
        # target still holds.  This preserves as much recent history as possible.
        while len(selected) > 1:
            trial = selected[:-1]
            trial_tokens, trial_indices, _ = await recount(trial)
            if trial_tokens <= target:
                selected = trial
                proposed_tokens = trial_tokens
                selected_indices = trial_indices
            else:
                break

        selected_sources = selected_message_source_ids(selected_indices)
        if not selected_sources:
            raise LongContextError("long-context planner selected no source IDs")

        return LongContextPlan(
            selected_indices=tuple(sorted(selected_indices)),
            selected_source_ids=selected_sources,
            selected_groups=len(selected),
            selected_messages=len(selected_indices),
            candidate_groups=len(candidates),
            target_prompt_tokens=target,
            original_prompt_tokens=original_tokens,
            removed_only_prompt_tokens=proposed_tokens,
        )

    async def _materialize_long_context(
        self,
        body: dict[str, Any],
        contract: InboundContract,
        request_id: str,
        *,
        absolute_deadline_monotonic: float | None = None,
        target_prompt_tokens: int | None = None,
    ) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any], LongContextPlan]:
        plan = await self._plan_long_context(
            body, contract, target_prompt_tokens=target_prompt_tokens
        )
        selected_indices = set(plan.selected_indices)
        batches = _partition_long_context_batches(
            body, selected_indices, self.settings.inbound_semantic_max_source_bytes
        )
        batch_contracts: list[dict[str, Any]] = []
        batch_records: list[dict[str, Any]] = []
        pending_batches = list(batches)
        successful_batches = 0
        adaptive_splits = 0
        batch_attempt = 0
        while pending_batches:
            batch_source_ids, batch_required_source_ids = pending_batches.pop(0)
            batch_attempt += 1
            batch_pack = build_long_context_source_pack(
                body, batch_source_ids, self.settings.inbound_semantic_max_source_bytes
            )
            try:
                batch_contract, _batch_pack, batch_record = await self._extract(
                    body,
                    contract,
                    f"{request_id}:lc{batch_attempt}",
                    (
                        "Perform one bounded batch of conversation-first long-context restructuring. The deterministic "
                        "selector has chosen only older historical conversation source IDs. Preserve current objective, "
                        "authority, exact constraints, paths, identifiers, quantities, status/negation, active tool-chain "
                        "state, and chronology. Every required summarize source ID must be semantically accounted for in "
                        "a source-cited field. Included sources that are not required summarize IDs are read-only semantic "
                        "anchors for this ingestion batch and must not create duplicate removal/accounting authority. "
                        "Do not answer the user. Return only Context Contract evidence."
                    ),
                    absolute_deadline_monotonic=absolute_deadline_monotonic,
                    source_pack_override=batch_pack,
                    required_summarize_source_ids=batch_required_source_ids,
                )
            except SemanticWallTimeout as exc:
                batch_records.append(exc.record)
                if len(batch_required_source_ids) <= 1:
                    self.metrics.inbound_semantic_irreducible_wall_timeout_total += 1
                    raise SemanticIrreducibleWallTimeout(
                        "one required semantic source still exceeds the Semantic wall budget"
                    ) from exc
                left, right = _split_long_context_batch(
                    body, batch_source_ids, batch_required_source_ids
                )
                pending_batches[0:0] = [left, right]
                self.metrics.inbound_semantic_timeout_adaptive_split_total += 1
                continue
            except SemanticOutputTruncated as exc:
                batch_records.append(exc.record)
                if len(batch_required_source_ids) <= 1:
                    self.metrics.inbound_semantic_irreducible_output_truncated_total += 1
                    raise SemanticIrreducibleOutputTruncated(
                        "one required semantic source still reaches Semantic output token limit "
                        f"{self.settings.inbound_semantic_max_output_tokens}"
                    ) from exc
                left, right = _split_long_context_batch(
                    body, batch_source_ids, batch_required_source_ids
                )
                pending_batches[0:0] = [left, right]
                adaptive_splits += 1
                self.metrics.inbound_semantic_adaptive_split_total += 1
                continue
            except SemanticInputOverLimit as exc:
                batch_records.append(exc.record)
                if len(batch_required_source_ids) <= 1:
                    self.metrics.inbound_semantic_irreducible_input_over_limit_total += 1
                    raise SemanticIrreducibleInputOverLimit(
                        "one required semantic source exceeds the exact Semantic input token ceiling "
                        f"{self.settings.inbound_semantic_max_input_tokens}"
                    ) from exc
                left, right = _split_long_context_batch(
                    body, batch_source_ids, batch_required_source_ids
                )
                pending_batches[0:0] = [left, right]
                adaptive_splits += 1
                self.metrics.inbound_semantic_token_ceiling_adaptive_split_total += 1
                continue

            batch_contracts.append(batch_contract)
            batch_records.append(batch_record)
            successful_batches += 1

        # Validation/merge authority may see the union of selected sources even
        # when Semantic had to read them in bounded batches.  This union is not sent to
        # the model, so it is not constrained by the per-call source byte budget.
        source_pack = build_long_context_source_pack(body, plan.selected_source_ids, 1_000_000_000)
        context_contract = _merge_long_context_contracts(
            batch_contracts, source_pack, plan.selected_source_ids
        )

        # Exact literals are deterministic data, not a probabilistic Semantic task.
        # Carry them forward from only the selected historical conversation
        # after Semantic has independently satisfied semantic source accounting.
        anchor_facts = _deterministic_anchor_facts(body["messages"], selected_indices)
        if anchor_facts:
            context_contract = {
                **context_contract,
                "verified_artifacts": _dedupe_items(
                    [*context_contract["verified_artifacts"], *anchor_facts], 64
                ),
            }
            context_contract = validate_context_contract(context_contract, source_pack)

        # CONTRACT_SCHEMA is the Semantic semantic payload schema and intentionally
        # excludes the transport-level discriminator.  _extract() restores
        # contract_kind after semantic validation; the multi-batch long-context
        # merge must do the same before the signed envelope is created.
        context_contract = {**context_contract, "contract_kind": "structured"}

        # The current user remains raw in the materialized request and is also
        # the semantic authority for the objective/output-mode fields carried by
        # the signed Context Contract.  Historical conversation may inform state,
        # but it cannot silently replace the current request objective.
        messages = body.get("messages")
        if not isinstance(messages, list):
            raise LongContextError("messages disappeared during long-context validation")
        current_user_source_id = next(
            (f"m{index:05d}" for index in range(len(messages) - 1, -1, -1)
             if isinstance(messages[index], dict) and messages[index].get("role") == "user"),
            None,
        )
        if current_user_source_id is None:
            raise LongContextError("current user source is unavailable for long-context authority")
        for field in ("objective", "output_mode"):
            source_ids = context_contract.get(field, {}).get("source_ids")
            if not isinstance(source_ids, list) or current_user_source_id not in source_ids:
                raise LongContextError(f"{field}_current_user_authority validation failed")

        if len(_json_bytes(context_contract)) > self.settings.inbound_contract_max_bytes:
            raise LongContextError(
                f"merged Context Contract exceeds signed contract limit {self.settings.inbound_contract_max_bytes}"
            )

        anchors = exact_anchors_for_indices(body["messages"], selected_indices)
        contract_text = json.dumps(context_contract, ensure_ascii=False, separators=(",", ":"))
        missing_anchors = [anchor for anchor in anchors if anchor not in contract_text]
        if missing_anchors:
            raise LongContextError(f"anchor_literal_missing: {missing_anchors[:16]}")
        record = {
            "status": "long-context-batches-complete",
            "semantic_batches_initial": len(batches),
            "semantic_batches_successful": successful_batches,
            "semantic_adaptive_splits": adaptive_splits,
            "semantic_ingestion_partition": (
                "conversation-group-removal-atomic; complete-tool-chain-member-batched; "
                "length-truncation-adaptive-bisect"
            ),
            "batch_source_pack_sha256": [item.get("source_pack_sha256") for item in batch_records],
        }
        materialized = materialize_without_indices(body, selected_indices)
        validate_materialization(body, materialized, selected_indices)
        if self._exact_counter is None:
            raise LongContextError("long-context exact counter disappeared")
        proposed_tokens = await self._exact_counter(materialized)
        if proposed_tokens > plan.target_prompt_tokens:
            raise InboundReject(
                "context_window_exceeded",
                f"conversation-first restructuring produced {proposed_tokens} prompt tokens; "
                f"target is {plan.target_prompt_tokens}",
            )
        if contract.primary_input_capacity is not None and proposed_tokens >= contract.primary_input_capacity:
            raise InboundReject(
                "context_window_exceeded",
                f"conversation-first restructuring still exceeds Primary input capacity {contract.primary_input_capacity}",
            )
        plan = LongContextPlan(
            selected_indices=plan.selected_indices,
            selected_source_ids=plan.selected_source_ids,
            selected_groups=plan.selected_groups,
            selected_messages=plan.selected_messages,
            candidate_groups=plan.candidate_groups,
            target_prompt_tokens=plan.target_prompt_tokens,
            original_prompt_tokens=plan.original_prompt_tokens,
            removed_only_prompt_tokens=proposed_tokens,
        )
        record.update({
            "long_context": True,
            "original_prompt_tokens": plan.original_prompt_tokens,
            "target_prompt_tokens": plan.target_prompt_tokens,
            "proposed_prompt_tokens": proposed_tokens,
            "selected_groups": plan.selected_groups,
            "selected_messages": plan.selected_messages,
            "candidate_groups": plan.candidate_groups,
            "selected_source_ids_sha256": stable_hash(list(plan.selected_source_ids)),
        })
        return context_contract, source_pack, materialized, plan

    async def prepare_request(
        self,
        body: dict[str, Any],
        contract: InboundContract,
        request_id: str,
        *,
        absolute_deadline_monotonic: float | None = None,
        prepared_long_context: PreparedLongContext | None = None,
    ) -> PreparedRequest:
        """Expensive-but-reusable pre-dispatch request/semantic contract preparation.

        Produces an immutable, hashable, reusable ``PreparedRequest`` (signing
        body, Context Contract, source pack, mode). This is the expensive
        portion (semantic Context Enhancer / long-context materialization) and
        is intentionally computed *before* admission-slot acquisition so it does
        not consume the short-lived Context Contract TTL and can be reused if a
        dispatch opportunity is later denied. It performs **no signing**: no
        ``issued_at``/``nonce``/HMAC are produced here.
        """
        record: dict[str, Any] = {
            "request_id": request_id,
            "request_hash": contract.request_hash,
            "status": "prepared",
            "at": time.time(),
        }
        signing_body = body
        long_context_plan: LongContextPlan | None = None
        if contract.deep_required:
            if self.settings.semantic_context_enabled:
                if (
                    prepared_long_context is not None
                    or "primary_context_overflow" in contract.deep_reasons
                ):
                    if prepared_long_context is None:
                        self.metrics.inbound_long_context_required_total += 1
                    try:
                        if prepared_long_context is None:
                            if absolute_deadline_monotonic is None:
                                raise LongContextError("materialization_job_deadline_required")
                            prepared_long_context = await self.prepare_long_context(
                                body, contract, request_id,
                                absolute_deadline_monotonic=absolute_deadline_monotonic,
                                target_prompt_tokens=None,
                            )
                        self._validate_prepared_long_context(prepared_long_context, contract)
                        context_contract = prepared_long_context.context_contract
                        source_pack_sha256 = prepared_long_context.source_pack_sha256
                        signing_body = prepared_long_context.signing_body
                        long_context_plan = prepared_long_context.plan
                    except Exception:
                        self.metrics.inbound_long_context_fail_total += 1
                        raise
                    self.metrics.inbound_long_context_success_total += 1
                    self.metrics.inbound_long_context_selected_groups_total += long_context_plan.selected_groups
                    self.metrics.inbound_long_context_selected_messages_total += long_context_plan.selected_messages
                    mode = (
                        "deep-long-context-contract"
                        if "primary_context_overflow" in contract.deep_reasons
                        else "p1-enforced-long-context-contract"
                    )
                    semantic_called = True
                else:
                    context_contract, source_pack, record = await self._extract(
                        body, contract, request_id,
                        "Extract the enforced source-cited Context Contract for the Primary and Outbound agents.",
                        absolute_deadline_monotonic=absolute_deadline_monotonic,
                    )
                    source_pack_sha256 = str(source_pack["source_pack_sha256"])
                    mode = (
                        "deep-degraded-contract"
                        if context_contract.get("contract_kind") == "passthrough"
                        else "deep-contract"
                    )
                    semantic_called = True
            else:
                source_pack = build_source_pack(body, self.settings.inbound_semantic_max_source_bytes)
                if not semantic_lossless_fallback_allowed(contract):
                    raise ContractValidationError("semantic Context Enhancer disabled for hard deep dependency")
                context_contract = build_degraded_lossless_context_contract(
                    body, contract, source_pack, "semantic_context_disabled"
                )
                source_pack_sha256 = str(source_pack["source_pack_sha256"])
                self.metrics.inbound_semantic_degraded_lossless_total += 1
                record.update({
                    "status": "semantic-sidecar-disabled-lossless",
                    "source_pack_sha256": source_pack_sha256,
                    "context_contract_sha256": stable_hash(context_contract),
                })
                mode = "deep-degraded-contract"
                semantic_called = False
        else:
            context_contract, source_pack = build_passthrough_context_contract(body, contract)
            source_pack_sha256 = str(source_pack["source_pack_sha256"])
            mode = "fast-contract"
            semantic_called = False
            record.update({
                "status": "deterministic-passthrough",
                "source_pack_sha256": source_pack_sha256,
                "context_contract_sha256": stable_hash(context_contract),
            })
        self._recent.append(record)
        return PreparedRequest(
            signing_body=signing_body,
            context_contract=context_contract,
            source_pack_sha256=source_pack_sha256,
            mode=mode,
            semantic_called=semantic_called,
            long_context_plan=long_context_plan,
        )

    def seal_dispatch(
        self,
        contract: InboundContract,
        request_id: str,
        prepared: PreparedRequest,
        *,
        absolute_deadline_monotonic: float | None = None,
        execution_identity: dict[str, str] | None = None,
        edge_transaction_id: str | None = None,
    ) -> tuple[InboundContract, dict[str, Any]]:
        """One-shot seal at dispatch time (fresh nonce within the existing deadline).

        Called *after* a real dispatch opportunity (admission slot) is obtained
        and the original request deadline / cancel have been checked. Generates
        the one-shot HMAC signature, nonce, ``issued_at``/``expires_at``, a
        freshly recomputed ``remaining_budget_ms``, and the absolute original
        request deadline ``deadline_ms``.

        ``deadline_ms`` is the **absolute** (wall-clock, ms) moment of the
        *original* request's authorized deadline -- invariant to seal time. It
        lets Primary provably cap a new Step's persistent deadline at the
        original deadline so queuing/transport time is never re-granted.
        ``remaining_budget_ms`` is the relative remainder *at seal time* and is
        retained for backward compatibility.
        """
        self.metrics.inbound_contract_signed_total += 1
        record: dict[str, Any] = {
            "request_id": request_id,
            "request_hash": contract.request_hash,
            "status": "error",
            "at": time.time(),
        }
        try:
            remaining_budget_ms = None
            deadline_ms = None
            if absolute_deadline_monotonic is not None:
                remaining_budget_ms = max(1, int((absolute_deadline_monotonic - time.monotonic()) * 1000))
                deadline_ms = int((time.time() + (absolute_deadline_monotonic - time.monotonic())) * 1000)
            obligation = bind_obligation(prepared.signing_body) if isinstance(prepared.signing_body, dict) else None
            envelope = create_envelope(
                original_request=prepared.signing_body,
                inbound_contract_hash=contract.contract_hash,
                context_contract=prepared.context_contract,
                source_pack_sha256=prepared.source_pack_sha256,
                profile_id=str(self.profile["profile_id"]),
                model_generation_id=int(self.profile["activation"]["model_generation_id"]),
                key=self._hmac_key,
                ttl_seconds=self.settings.inbound_contract_ttl_seconds,
                remaining_budget_ms=remaining_budget_ms,
                deadline_ms=deadline_ms,
                execution_identity=execution_identity,
                transport_trace={"edge_transaction_id": edge_transaction_id} if edge_transaction_id else None,
                tool_plan_binding=contract.tool_plan_binding,
                execution_obligation=obligation,
            )
            forward = attach_envelope(prepared.signing_body, envelope)
            signed = replace(
                contract,
                mode=prepared.mode,
                contract_hash=stable_hash({
                    "base": contract.contract_hash,
                    "context": envelope["context_contract_hash"],
                    "protocol": envelope["protocol"],
                }),
                semantic_called=prepared.semantic_called,
                messages_mutated=prepared.long_context_plan is not None,
                materialized_prompt_tokens=(
                    prepared.long_context_plan.removed_only_prompt_tokens if prepared.long_context_plan is not None else None
                ),
                long_context_selected_groups=(prepared.long_context_plan.selected_groups if prepared.long_context_plan is not None else 0),
                long_context_selected_messages=(prepared.long_context_plan.selected_messages if prepared.long_context_plan is not None else 0),
            )
            record.update({
                "status": "sealed",
                "mode": prepared.mode,
                "context_contract_sha256": envelope["context_contract_hash"],
            })
            self.metrics.inbound_contract_signed_success_total += 1
            return signed, forward
        except Exception as exc:
            self.metrics.inbound_contract_signed_error_total += 1
            if isinstance(exc, ContractValidationError):
                self.metrics.inbound_semantic_invalid_total += 1
            else:
                self.metrics.inbound_semantic_error_total += int(contract.deep_required)
            record.update({"status": "error", "error": type(exc).__name__, "error_code": str(exc)[:256]})
            raise
        finally:
            self._recent.append(record)

    async def build_signed_request(
        self,
        body: dict[str, Any],
        contract: InboundContract,
        request_id: str,
        *,
        absolute_deadline_monotonic: float | None = None,
        execution_identity: dict[str, str] | None = None,
        edge_transaction_id: str | None = None,
        prepared_long_context: PreparedLongContext | None = None,
    ) -> tuple[InboundContract, dict[str, Any]]:
        """Backward-compatible entrypoint: prepare then seal (seal NOT deferred).

        Callers that need the fresh-TTL guarantee must call :meth:`prepare_request`
        before the admission slot and :meth:`seal_dispatch` after it.
        """
        prepared = await self.prepare_request(
            body, contract, request_id,
            absolute_deadline_monotonic=absolute_deadline_monotonic,
            prepared_long_context=prepared_long_context,
        )
        return self.seal_dispatch(
            contract, request_id, prepared,
            absolute_deadline_monotonic=absolute_deadline_monotonic,
            execution_identity=execution_identity,
            edge_transaction_id=edge_transaction_id,
        )

    def safe_status(self) -> dict[str, Any]:
        active = self.profile.get("activation", {})
        model = self.profile.get("model", {})
        return {
            "mode": "enforced",
            "default_deep_mode": "synchronous-structured-contract",
            "structured_output_mode": self.structured_output_mode,
            "profile_id": self.profile.get("profile_id"),
            "model_generation_id": active.get("model_generation_id"),
            "model_id": model.get("model_id"),
            "runtime_model_id": self._runtime_model_id,
            "profile_runtime_match": (
                None if self._runtime_model_id is None
                else self._runtime_model_id == self._profile_model_id
            ),
            "model_selection_authority": "live-/v1/models",
            "profile_identity_authority": "derived-audit-only",
            "context_window": model.get("context_window"),
            "slot_context_tokens": self.settings.inbound_semantic_slot_context_tokens,
            "context_reserve_tokens": self.settings.inbound_semantic_context_reserve_tokens,
            "expected_slots": self.settings.inbound_semantic_expected_slots,
            "max_input_tokens": self.settings.inbound_semantic_max_input_tokens,
            "max_output_tokens": self.settings.inbound_semantic_max_output_tokens,
            "cache_compatibility_key": self.profile.get("cache", {}).get("compatibility_key"),
            "contract_transport": "context-contract/1-body-envelope",
            "materialization_job_protocol": MATERIALIZATION_JOB_PROTOCOL,
            "materialization_policy_fingerprint": self.materialization_policy_fingerprint(),
            "semantic_transport_decoder": "strict-json-or-bounded-sse-compat",
            "semantic_protocol_retries": self.settings.inbound_semantic_protocol_retries,
            "semantic_degraded_fallback": "classified-lossless-only",
            "key_id": self.key_id,
            "pending_tasks": len(self._tasks),
            "active_requests": self._active,
            "max_active_requests": self.settings.inbound_semantic_max_inflight,
            "pending_requests": self._pending,
            "max_pending_requests": self.settings.inbound_semantic_max_pending,
            "max_admitted_requests": (
                self.settings.inbound_semantic_max_inflight + self.settings.inbound_semantic_max_pending
            ),
            "queue_semantics": "max_pending_excludes_inflight",
            "recent_contracts": list(self._recent),
        }
