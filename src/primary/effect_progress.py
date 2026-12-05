#!/usr/bin/env python3
"""Verified-effect projections for progress review.

Authority boundary:
- ExecutionGraph owns whether a tool result is verified.
- Control evidence is Primary-owned encrypted excerpts committed with Graph results.
- ProgressLedger persists identities, hashes, and evidence object references only.
- Observation archives are never a source of control evidence.
- Different tools/arguments/result hashes are execution novelty, never task-progress authority.
"""
from __future__ import annotations

import hashlib
import json
import math
from typing import Any, Iterable, Mapping

BUILD_ID = "unified-gateway-effect-progress"
FORMAT_VERSION = "effect-progress-projection/2"
REVIEW_VIEW_VERSION = "effect-progress-review-view/20261026-1"
REVIEW_VIEW_CAPACITY_RULE = "atomic-original-projection/20261026-1"
MAX_EFFECT_WINDOW = 6
MAX_ARGS_EXCERPT_BYTES = 1536
MAX_RESULT_EXCERPT_BYTES = 3072
MAX_PROJECTION_BYTES = 32768
GOAL_EXTRACT_VERSION = "ordered-user-text/same-char-budget"
GOAL_SNAPSHOT_VERSION = "goal-snapshot/2"
GOAL_IDENTITY_VERSION = "goal-snapshot-id/1"
GOAL_REVIEW_SEPARATOR = "\n"
_TEXT_PART_TYPES = frozenset({"text", "input_text", "output_text"})


class EffectProjectionError(RuntimeError):
    def __init__(self, code: str, message: str, details: Mapping[str, Any] | None = None) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.details: dict[str, Any] = dict(details or {})


def _canonical(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _sha(value: bytes | str) -> str:
    if isinstance(value, str):
        value = value.encode("utf-8")
    return hashlib.sha256(value).hexdigest()


def _bounded_utf8(value: str, limit: int) -> tuple[str, bool]:
    data = value.encode("utf-8")
    if len(data) <= limit:
        return value, False
    data = data[:limit]
    while True:
        try:
            return data.decode("utf-8"), True
        except UnicodeDecodeError:
            data = data[:-1]
            if not data:
                return "", True


def progress_branch_key(*, execution_id: str, node_id: str, branch_id: str) -> str:
    return _sha(_canonical({"execution_id": execution_id, "node_id": node_id, "branch_id": branch_id}))


def effect_sample_id(*, branch_key: str, tool_call_id_sha256: str, result_sha256: str) -> str:
    if not branch_key or len(tool_call_id_sha256) != 64 or len(result_sha256) != 64:
        raise EffectProjectionError("effect_sample_identity_invalid", "effect sample identity is invalid")
    return _sha(_canonical({
        "branch_key": branch_key,
        "tool_call_id_sha256": tool_call_id_sha256.lower(),
        "result_sha256": result_sha256.lower(),
    }))


def _request_obj(request_body: bytes | bytearray | memoryview | Mapping[str, Any]) -> dict[str, Any]:
    if isinstance(request_body, Mapping):
        return dict(request_body)
    try:
        value = json.loads(bytes(request_body))
    except Exception as exc:
        raise EffectProjectionError("effect_projection_request_invalid", "formal request is not JSON") from exc
    if not isinstance(value, dict):
        raise EffectProjectionError("effect_projection_request_invalid", "formal request must be an object")
    return value


def _tool_call_parts(call: Mapping[str, Any]) -> tuple[str, str, str, str]:
    raw_id = call.get("id")
    fn = call.get("function") if isinstance(call.get("function"), Mapping) else None
    if not isinstance(raw_id, str) or not raw_id or fn is None:
        raise EffectProjectionError("effect_projection_tool_call_invalid", "tool call is missing identity/function")
    name = fn.get("name")
    if not isinstance(name, str) or not name.strip():
        raise EffectProjectionError("effect_projection_tool_call_invalid", "tool name is missing")
    arguments = fn.get("arguments")
    if isinstance(arguments, str):
        try:
            args_value: Any = json.loads(arguments)
        except Exception:
            args_value = arguments
    else:
        args_value = arguments
    call_key = _sha(raw_id.encode("utf-8"))
    args_bytes = _canonical(args_value)
    fp = _sha(_canonical({"name": name.strip(), "arguments": args_value}))
    return call_key, name.strip(), args_bytes.decode("utf-8", errors="replace"), fp


def _transcript_effect_maps(request: Mapping[str, Any]) -> tuple[dict[str, dict[str, str]], dict[str, dict[str, Any]]]:
    messages = request.get("messages") if isinstance(request.get("messages"), list) else []
    calls: dict[str, dict[str, str]] = {}
    results: dict[str, dict[str, Any]] = {}
    for message in messages:
        if not isinstance(message, Mapping):
            continue
        if message.get("role") == "assistant" and isinstance(message.get("tool_calls"), list):
            for call in message.get("tool_calls", [])[:128]:
                if not isinstance(call, Mapping):
                    continue
                try:
                    call_key, name, args_canonical, fp = _tool_call_parts(call)
                except EffectProjectionError:
                    continue
                calls[call_key] = {
                    "tool_name": name,
                    "args_canonical": args_canonical,
                    "args_sha256": _sha(args_canonical.encode("utf-8")),
                    "fingerprint_sha256": fp,
                    "name_sha256": _sha(name.encode("utf-8")),
                }
            continue
        if message.get("role") == "tool":
            raw_id = message.get("tool_call_id")
            if not isinstance(raw_id, str) or not raw_id:
                continue
            call_key = _sha(raw_id.encode("utf-8"))
            content = message.get("content")
            canonical_result = _canonical(content)
            results[call_key] = {
                "result_sha256": _sha(canonical_result),
                "result_canonical": canonical_result.decode("utf-8", errors="replace"),
            }
    return calls, results


def _span(kind: str, message_index: int, part_index: int | None, **extra: Any) -> dict[str, Any]:
    row: dict[str, Any] = {"kind": kind, "message_index": message_index, "part_index": part_index}
    row.update(extra)
    return row


def _user_spans(content: Any, message_index: int) -> list[dict[str, Any]]:
    """One ordered walk of a user content value. Text types match the inbound adapter."""
    if isinstance(content, str):
        text = content.strip()
        if not text:
            return []
        return [_span("text", message_index, None, text=text, chars=len(text), sha256=_sha(text))]
    if not isinstance(content, list):
        if content is None:
            return []
        return [_span(
            "unknown", message_index, None,
            part_type=type(content).__name__,
            payload_sha256=_payload_sha(content),
        )]
    spans: list[dict[str, Any]] = []
    for part_index, part in enumerate(content):
        if isinstance(part, str):
            text = part.strip()
            if text:
                spans.append(_span("text", message_index, part_index, text=text, chars=len(text), sha256=_sha(text)))
            continue
        if not isinstance(part, dict):
            spans.append(_span(
                "unknown", message_index, part_index,
                part_type=type(part).__name__,
                payload_sha256=_payload_sha(part),
            ))
            continue
        part_type = part.get("type")
        if part_type in _TEXT_PART_TYPES and isinstance(part.get("text"), str):
            text = part["text"].strip()
            if text:
                spans.append(_span(
                    "text", message_index, part_index, text=text, chars=len(text), sha256=_sha(text), part_type=str(part_type),
                ))
            continue
        spans.append(_span(
            "unknown",
            message_index,
            part_index,
            part_type=str(part_type or type(part).__name__),
            payload_sha256=_payload_sha(part),
        ))
    return spans


def _payload_sha(value: Any) -> str:
    """Bounded identity of an unseen part. The preimage is not retained."""
    if isinstance(value, (bytes, bytearray, memoryview)):
        raw = bytes(value)
    else:
        raw = _canonical(value)
    return hashlib.sha256(raw).hexdigest()


def _bound_review(texts: list[str], max_chars: int) -> tuple[list[str], str, bool]:
    """Serialize review text once. Separators count toward the same budget.

    A source that does not fit is an incomplete projection. The marker is part
    of that projection; it is not a reason to call the source complete.
    """
    if max_chars <= 0:
        return [], "", True
    if not texts:
        return [], "", False
    full = GOAL_REVIEW_SEPARATOR.join(texts)
    if len(full) <= max_chars:
        return list(texts), full, False
    marker = "…"
    count = len(texts)
    overhead = (len(GOAL_REVIEW_SEPARATOR) * count) + len(marker)
    content_budget = max_chars - overhead
    if content_budget < 0:
        clipped = marker[:max_chars]
        return ([clipped] if clipped else []), clipped, True
    shares = [content_budget // count] * count
    for offset in range(content_budget % count):
        shares[count - 1 - offset] += 1
    parts: list[str] = []
    for index, (text, share) in enumerate(zip(texts, shares)):
        if share <= 0:
            continue
        if len(text) <= share:
            parts.append(text)
        elif index == count - 1:
            parts.append(text[-share:])
        else:
            parts.append(text[:share])
    parts.append(marker)
    serialized = GOAL_REVIEW_SEPARATOR.join(parts)
    while len(serialized) > max_chars and parts:
        head = parts[0]
        if head and head != marker:
            parts[0] = head[:-1]
            if not parts[0]:
                parts.pop(0)
        else:
            parts.pop(0)
        serialized = GOAL_REVIEW_SEPARATOR.join(parts)
    if len(serialized) > max_chars:
        serialized = serialized[:max_chars]
        parts = [serialized] if serialized else []
    return parts, serialized, True


def project_goal(request_body: bytes | bytearray | memoryview | Mapping[str, Any], *, max_chars: int) -> dict[str, Any]:
    """One goal snapshot for checkpoint, receiver, eligibility, and FINALIZE.

    String user content and ordered text parts are both source spans. An unknown
    or non-text part is an integrity fact, not an empty contribution. Truncation
    is the budget fact, independent of whether a source span contains an ellipsis.
    The review texts are a bounded projection. Their hash is not a proof that the
    full source was covered.
    """
    request = _request_obj(request_body)
    spans: list[dict[str, Any]] = []
    messages = request.get("messages")
    if isinstance(messages, list):
        for message_index, message in enumerate(messages):
            if not isinstance(message, dict) or message.get("role") != "user":
                continue
            spans.extend(_user_spans(message.get("content"), message_index))
    texts = [str(span["text"]) for span in spans if span.get("kind") == "text"]
    unknown = sum(1 for span in spans if span.get("kind") == "unknown")
    full_chars = sum(len(text) for text in texts)
    review, review_serialized, truncated = _bound_review(texts, int(max_chars))
    if unknown:
        integrity = "unknown_part"
    elif not texts:
        integrity = "empty"
    elif truncated:
        integrity = "truncated"
    else:
        integrity = "complete"
    source_identity = [
        {
            "kind": span["kind"],
            "message_index": span["message_index"],
            "part_index": span["part_index"],
            "content_sha256": span.get("sha256") or span.get("payload_sha256"),
            "chars": span.get("chars"),
            "part_type": span.get("part_type"),
        }
        for span in spans
    ]
    identity = {
        "identity_version": GOAL_IDENTITY_VERSION,
        "snapshot_version": GOAL_SNAPSHOT_VERSION,
        "max_chars": int(max_chars),
        "spans": source_identity,
        "integrity": integrity,
        "truncated": bool(truncated),
        "unknown_part": bool(unknown),
    }
    return {
        "version": GOAL_SNAPSHOT_VERSION,
        "identity_version": GOAL_IDENTITY_VERSION,
        "max_chars": int(max_chars),
        "spans": spans,
        "review_texts": review,
        "review_serialized": review_serialized,
        "integrity": integrity,
        "truncated": bool(truncated),
        "unknown_part": bool(unknown),
        "unknown_part_count": unknown,
        "full_chars": full_chars,
        "serialized_chars": len(GOAL_REVIEW_SEPARATOR.join(texts)) if texts else 0,
        "review_chars": len(review_serialized),
        "source_sha256": _sha(_canonical(source_identity)),
        "snapshot_id": _sha(_canonical(identity)),
        "review_sha256": _sha(_canonical(review_serialized)),
        "coverage_proven": integrity == "complete" and not truncated and not unknown,
    }


def extract_goal_context(request_body: bytes | bytearray | memoryview | Mapping[str, Any], *, max_chars: int) -> list[str]:
    """Review texts from the one goal snapshot. Tool-role text stays out."""
    return list(project_goal(request_body, max_chars=max_chars)["review_texts"])


def cite_committed_effects(
    *,
    plan: Mapping[str, Any] | None,
    current_execution_id: str,
    bindings: Mapping[str, Mapping[str, Any]],
) -> dict[str, Any]:
    """Read-only citation of the closed tool group this request already names.

    A citation does not merge executions, move debt, or authorize completion.
    Calls outside the peeked plan are ignored even if the caller supplied them.
    """
    refused: list[dict[str, str]] = []
    cited: list[dict[str, Any]] = []
    if not isinstance(plan, Mapping) or plan.get("admissible") is not True:
        return {
            "cited": [],
            "refused": [{"reason": str((plan or {}).get("reason") or "plan_not_admissible")}],
            "owner_execution_id": None,
            "current_execution_id": current_execution_id,
            "same_execution": False,
            "execution_merged": False,
            "debt_moved": False,
            "completion_authority": False,
        }
    owner = str(plan.get("execution_id") or "")
    allowed = {str(item.get("tool_call_key")) for item in (plan.get("calls") or []) if isinstance(item, Mapping)}
    for key, supplied in bindings.items():
        if key not in allowed:
            refused.append({"tool_call_id_sha256": str(key), "reason": "outside_request_causal_scope"})
    for item in plan.get("calls") or []:
        if not isinstance(item, Mapping):
            refused.append({"reason": "malformed_call"})
            continue
        key = str(item.get("tool_call_key") or "")
        binding = bindings.get(key) or {}
        publication = str(item.get("publication_id") or "")
        fingerprint = str(item.get("fingerprint_sha256") or "")
        result = str(item.get("result_sha256") or "")
        evidence = str(binding.get("evidence_object_id") or "")
        missing = [
            name for name, present in (
                ("publication", publication),
                ("fingerprint", fingerprint),
                ("result", result),
                ("evidence_object", evidence),
            ) if not present
        ]
        if binding.get("delivery_confirmed") is not True:
            missing.append("delivery")
        if binding.get("lifecycle_ok") is not True:
            missing.append("lifecycle")
        if str(binding.get("graph_status") or "") != "RESULT_OBSERVED":
            missing.append("graph_result")
        if str(binding.get("publication_id") or publication) != publication:
            missing.append("publication_mismatch")
        if str(binding.get("fingerprint_sha256") or fingerprint) != fingerprint:
            missing.append("fingerprint_mismatch")
        if str(binding.get("result_sha256") or result) != result:
            missing.append("result_mismatch")
        if missing:
            refused.append({"tool_call_id_sha256": key, "reason": "binding_incomplete:" + ",".join(missing)})
            continue
        cited.append({
            "tool_call_id_sha256": key,
            "publication_id": publication,
            "fingerprint_sha256": fingerprint,
            "result_sha256": result,
            "evidence_object_id": evidence,
            "owner_execution_id": owner,
            "read_only": True,
        })
    return {
        "cited": cited,
        "refused": refused,
        "owner_execution_id": owner,
        "current_execution_id": current_execution_id,
        "same_execution": owner == current_execution_id,
        "execution_merged": False,
        "debt_moved": False,
        "completion_authority": False,
    }


def _incomplete_goal(texts: list[str], max_chars: int) -> list[str]:
    content_budget = max_chars - 1
    if content_budget <= 0:
        return ["…"[:max_chars]]
    count = len(texts)
    shares = [content_budget // count] * count
    for offset in range(content_budget % count):
        shares[count - 1 - offset] += 1
    parts: list[str] = []
    for index, (text, share) in enumerate(zip(texts, shares)):
        if share <= 0:
            continue
        if len(text) <= share:
            parts.append(text)
        elif count == 1:
            parts.append(text[-share:])
        else:
            parts.append(text[:share])
    parts.append("…")
    return parts


def excerpt_bundle_from_transcript(
    *,
    call: Mapping[str, str],
    result: Mapping[str, Any],
) -> dict[str, Any]:
    args_excerpt, args_truncated = _bounded_utf8(str(call["args_canonical"]), MAX_ARGS_EXCERPT_BYTES)
    result_excerpt, result_truncated = _bounded_utf8(str(result["result_canonical"]), MAX_RESULT_EXCERPT_BYTES)
    excerpt = {
        "tool_name": str(call["tool_name"])[:256],
        "arguments_excerpt": args_excerpt,
        "result_excerpt": result_excerpt,
    }
    excerpt_canonical = _canonical(excerpt)
    return {
        "excerpt": excerpt,
        "excerpt_sha256": _sha(excerpt_canonical),
        "source_sha256": str(result["result_sha256"]),
        "arguments_sha256": str(call["args_sha256"]),
        "name_sha256": str(call.get("name_sha256") or _sha(str(call["tool_name"]).encode("utf-8"))),
        "fingerprint_sha256": str(call["fingerprint_sha256"]),
        "truncated": bool(args_truncated or result_truncated),
        "arguments_truncated": bool(args_truncated),
        "result_truncated": bool(result_truncated),
        "arguments_excerpt_bytes": len(args_excerpt.encode("utf-8")),
        "result_excerpt_bytes": len(result_excerpt.encode("utf-8")),
    }


def transcript_excerpt_for_call(
    request_body: bytes | bytearray | memoryview | Mapping[str, Any],
    *,
    tool_call_id_sha256: str,
) -> dict[str, Any] | None:
    request = _request_obj(request_body)
    calls, results = _transcript_effect_maps(request)
    call = calls.get(tool_call_id_sha256)
    result = results.get(tool_call_id_sha256)
    if call is None or result is None:
        return None
    bundle = excerpt_bundle_from_transcript(call=call, result=result)
    bundle["tool_call_id_sha256"] = tool_call_id_sha256
    bundle["result_sha256"] = str(result["result_sha256"])
    return bundle


def _item_from_excerpt(
    *,
    record: Mapping[str, Any],
    excerpt: Mapping[str, Any],
    source: str,
) -> dict[str, Any]:
    sample_id = str(record.get("sample_id") or "").lower()
    call_key = str(record.get("tool_call_id_sha256") or "").lower()
    result_hash = str(record.get("result_sha256") or "").lower()
    fp = str(record.get("fingerprint_sha256") or "").lower()
    return {
        "effect_ref": f"effect:{sample_id}",
        "effect_sample_id": sample_id,
        "evidence_generation": int(record.get("evidence_generation") or 0),
        "tool_call_id_sha256": call_key,
        "action_fingerprint_sha256": fp,
        "tool_name": str(excerpt.get("tool_name") or "")[:256],
        "arguments_excerpt": str(excerpt.get("arguments_excerpt") or ""),
        "arguments_sha256": str(record.get("arguments_sha256") or excerpt.get("arguments_sha256") or ""),
        "verified_result_ref": f"verified-tool-result:{call_key[:24]}:{result_hash[:24]}",
        "result_excerpt": str(excerpt.get("result_excerpt") or ""),
        "result_sha256": result_hash,
        "effect_receipt": None,
        "evidence_object_id": record.get("evidence_object_id"),
        "evidence_truncated": bool(record.get("truncated") or excerpt.get("truncated")),
        "evidence_source": source,
        "excerpt_sha256": str(record.get("excerpt_sha256") or ""),
        "source_sha256": str(record.get("source_sha256") or result_hash),
    }


def build_verified_effect_projection(
    *,
    request_body: bytes | bytearray | memoryview | Mapping[str, Any],
    branch_key: str,
    sample_records: Iterable[Mapping[str, Any]],
    max_entries: int = MAX_EFFECT_WINDOW,
    evidence_store: Any | None = None,
    allow_legacy_transcript_backfill: bool = False,
) -> list[dict[str, Any]]:
    """Build the bounded private projection from control evidence, then current request.

    Control evidence is authoritative when present. A live original is a consistency
    check: mismatch is rejected, never ignored. Hash-only legacy samples may backfill
    only when the current request still carries matching originals.
    """
    request = _request_obj(request_body)
    calls, results = _transcript_effect_maps(request)
    records = [dict(x) for x in sample_records if isinstance(x, Mapping)][:max(0, min(MAX_EFFECT_WINDOW, int(max_entries)))]
    out: list[dict[str, Any]] = []
    for record in records:
        call_key = str(record.get("tool_call_id_sha256") or "").lower()
        result_hash = str(record.get("result_sha256") or "").lower()
        sample_id = str(record.get("sample_id") or "").lower()
        fp = str(record.get("fingerprint_sha256") or "").lower()
        if len(call_key) != 64 or len(result_hash) != 64 or len(sample_id) != 64 or len(fp) != 64:
            raise EffectProjectionError("effect_projection_sample_invalid", "durable effect sample is malformed")
        expected_id = effect_sample_id(branch_key=branch_key, tool_call_id_sha256=call_key, result_sha256=result_hash)
        if sample_id != expected_id:
            raise EffectProjectionError("effect_projection_sample_identity_mismatch", "effect sample identity mismatch")
        call = calls.get(call_key)
        result = results.get(call_key)
        object_id = record.get("evidence_object_id")
        loaded = None
        if object_id:
            if evidence_store is None:
                raise EffectProjectionError("effect_evidence_store_missing", "verified effect references control evidence but no store is bound")
            try:
                loaded = evidence_store.load(
                    branch_key=branch_key,
                    object_id=str(object_id),
                    expected={
                        "branch_key": branch_key,
                        "sample_id": sample_id,
                        "tool_call_id_sha256": call_key,
                        "source_sha256": str(record.get("source_sha256") or result_hash),
                        "excerpt_sha256": str(record.get("excerpt_sha256") or ""),
                    },
                )
            except EffectProjectionError:
                raise
            except Exception as exc:
                code = str(getattr(exc, "code", "") or "effect_evidence_unavailable")
                raise EffectProjectionError(code, str(getattr(exc, "message", exc))) from exc
            if str(loaded.get("result_sha256") or "") != result_hash:
                raise EffectProjectionError("effect_projection_evidence_result_mismatch", "control evidence result hash does not match Graph")
            if str(loaded.get("fingerprint_sha256") or "") != fp:
                raise EffectProjectionError("effect_projection_evidence_action_mismatch", "control evidence action fingerprint does not match Graph")
            if call is not None and result is not None:
                live = excerpt_bundle_from_transcript(call=call, result=result)
                if live["source_sha256"] != result_hash:
                    raise EffectProjectionError(
                        "effect_projection_result_hash_mismatch",
                        "verified result hash does not match transcript",
                        details={"tool_call_id_sha256": call_key, "sample_id": sample_id},
                    )
                if live["fingerprint_sha256"] != fp:
                    raise EffectProjectionError(
                        "effect_projection_action_hash_mismatch",
                        "authorized action fingerprint does not match transcript",
                        details={"tool_call_id_sha256": call_key, "sample_id": sample_id},
                    )
                if live["excerpt_sha256"] != loaded.get("excerpt_sha256"):
                    raise EffectProjectionError(
                        "effect_projection_live_evidence_conflict",
                        "current request original conflicts with stored control evidence",
                        details={"tool_call_id_sha256": call_key, "sample_id": sample_id},
                    )
            out.append(_item_from_excerpt(record=record, excerpt=loaded.get("excerpt") or {}, source="control_evidence"))
            continue
        if call is None or result is None:
            raise EffectProjectionError(
                "effect_projection_evidence_unavailable",
                "verified effect history has no control evidence and is not reconstructible from the current request",
                details={
                    "tool_call_id_sha256": call_key,
                    "sample_id": sample_id,
                    "transcript_call_present": call is not None,
                    "transcript_result_present": result is not None,
                    "legacy_hash_only": not object_id,
                },
            )
        if result["result_sha256"] != result_hash:
            raise EffectProjectionError(
                "effect_projection_result_hash_mismatch",
                "verified result hash does not match transcript",
                details={
                    "tool_call_id_sha256": call_key,
                    "sample_id": sample_id,
                    "stored_result_sha256": result_hash,
                    "transcript_result_sha256": result["result_sha256"],
                },
            )
        if call["fingerprint_sha256"] != fp:
            raise EffectProjectionError(
                "effect_projection_action_hash_mismatch",
                "authorized action fingerprint does not match transcript",
                details={
                    "tool_call_id_sha256": call_key,
                    "sample_id": sample_id,
                    "stored_action_fingerprint_sha256": fp,
                    "transcript_action_fingerprint_sha256": call["fingerprint_sha256"],
                },
            )
        bundle = excerpt_bundle_from_transcript(call=call, result=result)
        item = _item_from_excerpt(record=record, excerpt=bundle["excerpt"], source="live_transcript")
        item["excerpt_sha256"] = bundle["excerpt_sha256"]
        item["source_sha256"] = bundle["source_sha256"]
        item["evidence_truncated"] = bundle["truncated"]
        item["legacy_backfill_eligible"] = True
        out.append(item)
    if len(_canonical(out)) > MAX_PROJECTION_BYTES:
        raise EffectProjectionError("effect_projection_too_large", "verified effect projection exceeds Governance EFFECT_PROGRESS bound")
    return out


def _review_unavailable(reason: str) -> dict[str, Any]:
    return {"ok": False, "reason": reason}


def _review_kind(value: Any) -> str | None:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "bool"
    if isinstance(value, int):
        return "int"
    if isinstance(value, float):
        return "number" if math.isfinite(value) else None
    if isinstance(value, str):
        return "str"
    if isinstance(value, list):
        return "list"
    if isinstance(value, dict):
        return "dict"
    return None


def review_view(excerpt: Any, result_sha256: Any, truncated: Any) -> dict[str, Any]:
    """Decode one already-verified canonical excerpt. This issues no effect or proof."""
    if excerpt is None or not isinstance(excerpt, str):
        return _review_unavailable("read-failed")
    if truncated is not False:
        return _review_unavailable("truncated")
    if not isinstance(result_sha256, str):
        return _review_unavailable("hash")
    try:
        digest = hashlib.sha256(excerpt.encode("utf-8")).hexdigest()
    except Exception:
        return _review_unavailable("read-failed")
    if digest != result_sha256:
        return _review_unavailable("hash")

    def reject_constant(_name: str) -> None:
        raise ValueError("nonfinite")

    try:
        value = json.loads(excerpt, parse_constant=reject_constant)
    except ValueError as exc:
        if str(exc) == "nonfinite":
            return _review_unavailable("nonfinite")
        return _review_unavailable("malformed")
    except Exception:
        return _review_unavailable("unavailable")
    kind = _review_kind(value)
    if kind is None:
        return _review_unavailable("unavailable")
    try:
        again = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)
    except Exception:
        return _review_unavailable("unavailable")
    if again != excerpt:
        return _review_unavailable("not-canonical")
    return {"ok": True, "reason": "verified", "type": kind, "value": value}


def render_review_effects(projection: Iterable[Mapping[str, Any]]) -> tuple[list[Any], str]:
    """Copy a critic evidence view. The caller's projection is not mutated.

    A full derived copy above MAX_PROJECTION_BYTES drops every derived field.
    The top-level review version stays with the caller. The persisted fingerprint
    remains the original projection plus REVIEW_VIEW_VERSION.
    """
    rendered: list[Any] = []
    bases: list[Any] = []
    for item in projection:
        if not isinstance(item, Mapping):
            rendered.append(item)
            bases.append(item)
            continue
        base = {key: item[key] for key in item if key not in {"result_review", "result_review_type"}}
        bases.append(dict(base))
        view = review_view(item.get("result_excerpt"), item.get("result_sha256"), item.get("evidence_truncated"))
        copy = dict(base)
        if view.get("ok") is True and "value" in view:
            copy["result_review"] = view["value"]
            copy["result_review_type"] = view["type"]
        rendered.append(copy)
    encoded = _canonical([dict(item) for item in rendered if isinstance(item, Mapping)])
    if len(encoded) > MAX_PROJECTION_BYTES:
        return bases, REVIEW_VIEW_CAPACITY_RULE
    return rendered, "attached"


def review_input_fingerprint(
    *,
    goal_context: list[str],
    projection: Iterable[Mapping[str, Any]],
    related_effect_refs: Iterable[str] | None = None,
    critic_schema_version: str = "effect-progress-review/1",
    policy_version: str = FORMAT_VERSION,
    goal_extract_version: str = GOAL_EXTRACT_VERSION,
    critic_identity: Mapping[str, Any] | None = None,
    goal_snapshot_id: str = "",
) -> str:
    identity = dict(critic_identity or {})
    body = {
        "goal_context": list(goal_context),
        "projection": [dict(x) for x in projection if isinstance(x, Mapping)],
        "related_effect_refs": sorted({str(x) for x in (related_effect_refs or []) if x}),
        "critic_schema_version": critic_schema_version,
        "policy_version": policy_version,
        "review_view_version": REVIEW_VIEW_VERSION,
        "goal_extract_version": goal_extract_version,
        "window_bound": MAX_EFFECT_WINDOW,
        "critic_model_id": str(identity.get("model_id") or ""),
        "critic_model_generation_id": int(identity.get("model_generation_id") or 0),
        "critic_profile_id": str(identity.get("profile_id") or ""),
        "critic_review_policy": str(identity.get("review_policy") or ""),
        "critic_slot_context_tokens": int(identity.get("critic_slot_context_tokens") or 0),
    }
    if goal_snapshot_id:
        body["goal_snapshot_id"] = str(goal_snapshot_id)
    return _sha(_canonical(body))


def store_critic_missing_notes(
    store: Any,
    *,
    branch_key: str,
    input_sha256: str,
    execution_id: str,
    node_id: str,
    branch_id: str,
    notes: Iterable[Mapping[str, Any]],
    critic_fingerprint: str,
) -> dict[str, Any]:
    """Encrypt typed missing_evidence notes. Notes have no execution or publication authority."""
    payload = [
        {
            "kind": item.get("kind"),
            "note": item.get("note"),
            "related_effect_ref": item.get("related_effect_ref"),
        }
        for item in notes if isinstance(item, Mapping)
    ]
    source_sha = _sha(_canonical({"missing_evidence": payload}))
    encoded = json.dumps({"missing_evidence": payload}, ensure_ascii=False, separators=(",", ":"))
    excerpt_text, truncated_text = _bounded_utf8(encoded, MAX_RESULT_EXCERPT_BYTES)
    excerpt = {
        "tool_name": "effect-progress-critic",
        "arguments_excerpt": "",
        "result_excerpt": excerpt_text,
    }
    excerpt_sha = _sha(_canonical(excerpt))
    truncated = bool(truncated_text) or excerpt_sha != source_sha
    if truncated and excerpt_sha == source_sha:
        excerpt_sha = _sha(_canonical({"excerpt": excerpt, "truncated": True}))
        truncated = True
    fp = critic_fingerprint.lower() if len(critic_fingerprint) == 64 else _sha(critic_fingerprint)
    return store.prepare(
        kind="critic_missing_note",
        branch_key=branch_key,
        sample_id=input_sha256,
        tool_call_id_sha256=_sha(b"unified-gateway/critic-missing-note"),
        execution_id=execution_id,
        node_id=node_id,
        branch_id=branch_id,
        fingerprint_sha256=fp,
        name_sha256=_sha(b"missing_evidence"),
        arguments_sha256=_sha(_canonical([item.get("kind") for item in payload])),
        result_sha256=source_sha,
        source_sha256=source_sha,
        excerpt_sha256=excerpt_sha,
        excerpt=excerpt,
        truncated=truncated,
    )


def store_critic_protocol_failure(
    store: Any,
    *,
    branch_key: str,
    input_sha256: str,
    execution_id: str,
    node_id: str,
    branch_id: str,
    correction: Mapping[str, Any],
) -> dict[str, Any]:
    """Encrypt the bounded failed critic answer + structured validation errors.

    Reuses the Primary-owned encrypted evidence store; the record has no
    execution or publication authority.  Quota/lifecycle: the referencing
    ledger list is bounded (see attach_critic_failure_object) and eviction
    plus the existing live-reference GC reclaim the objects.
    """
    payload = {
        "schema_version": "critic-protocol-failure/1",
        "failure_code": str(correction.get("failure_code") or ""),
        "validation_errors": [
            dict(x) for x in (correction.get("validation_errors") or []) if isinstance(x, Mapping)
        ][:8],
        "failed_output_chars": int(correction.get("failed_output_chars") or 0),
        "failed_output_excerpt": str(correction.get("failed_output_excerpt") or ""),
    }
    source_sha = _sha(_canonical(payload))
    encoded = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
    excerpt_text, truncated_text = _bounded_utf8(encoded, MAX_RESULT_EXCERPT_BYTES)
    excerpt = {
        "tool_name": "effect-progress-critic-protocol-failure",
        "arguments_excerpt": "",
        "result_excerpt": excerpt_text,
    }
    excerpt_sha = _sha(_canonical(excerpt))
    truncated = bool(truncated_text) or excerpt_sha != source_sha
    if truncated and excerpt_sha == source_sha:
        excerpt_sha = _sha(_canonical({"excerpt": excerpt, "truncated": True}))
        truncated = True
    return store.prepare(
        kind="critic_protocol_failure",
        branch_key=branch_key,
        sample_id=input_sha256,
        tool_call_id_sha256=_sha(b"unified-gateway/critic-protocol-failure"),
        execution_id=execution_id,
        node_id=node_id,
        branch_id=branch_id,
        fingerprint_sha256=input_sha256.lower() if len(input_sha256) == 64 else _sha(input_sha256),
        name_sha256=_sha(b"critic_protocol_failure"),
        arguments_sha256=_sha(_canonical([x.get("code") for x in payload["validation_errors"]])),
        result_sha256=source_sha,
        source_sha256=source_sha,
        excerpt_sha256=excerpt_sha,
        excerpt=excerpt,
        truncated=truncated,
    )


def projection_digest(projection: Iterable[Mapping[str, Any]]) -> str:
    return _sha(_canonical([dict(x) for x in projection if isinstance(x, Mapping)]))
