from __future__ import annotations

import hashlib
import json
import re
from typing import Any, Mapping

from outbound_gate import Candidate, candidate_snapshot, _candidate_review_content

BUILD_ID = "unified-gateway-grounded-repair"
SCHEMA_VERSION = "grounded-repair-projection/1"
MAX_EXCERPTS = 16
MAX_EXCERPT_CHARS = 2048
MAX_TOOL_ARGUMENT_CHARS = 4096
MAX_TOTAL_CHARS = 16384

_CONTENT_RE = re.compile(r"^candidate\.content:(\d+)-(\d+)$")
_TOOL_RE = re.compile(r"^candidate\.tool_calls:(\d+)$")


class GroundedRepairError(ValueError):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


def _canonical(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")


def _sha(value: Any) -> str:
    return hashlib.sha256(_canonical(value)).hexdigest()


def _kernel_evidence_ref(kind: str, payload: Any) -> str:
    digest = hashlib.sha256(_canonical(payload)).hexdigest()
    safe_kind = re.sub(r"[^a-z0-9_.-]+", "-", kind.lower()).strip("-") or "fact"
    return f"evidence:{safe_kind}:sha256:{digest[:24]}"


def repair_signature(evaluation: Any, defect_codes: list[str]) -> str:
    value = {
        "defect_codes": sorted({str(x) for x in defect_codes if str(x)}),
        "contract_refs": sorted({str(x) for x in getattr(evaluation, "semantic_contract_refs", ()) if str(x)}),
        "candidate_evidence_ranges": sorted({str(x) for x in getattr(evaluation, "semantic_candidate_evidence_ranges", ()) if str(x)}),
        "verified_evidence_refs": sorted({str(x) for x in getattr(evaluation, "semantic_verified_evidence_refs", ()) if str(x)}),
    }
    return _sha(value)


def _content_text(content: Any) -> str:
    if isinstance(content, str):
        return content
    if content is None:
        return ""
    return json.dumps(content, ensure_ascii=False, separators=(",", ":"), default=str)


def _kernel_catalog_by_ref(evaluation: Any) -> dict[str, dict[str, Any]]:
    """Use the exact Kernel catalog snapshot offered to Outbound for this evaluation.

    Never reconstruct the catalog from graph_signals here. The gate derives its
    evidence vocabulary from candidate-aware `_runtime_signals(...)`; replaying
    `_build_kernel_evidence_catalog()` with raw controller graph signals can produce
    different runtime-fact refs even inside the same transaction.
    """
    snapshot = getattr(evaluation, "kernel_verified_evidence_catalog", ())
    if getattr(evaluation, "semantic_verified_evidence_refs", ()) and not snapshot:
        raise GroundedRepairError(
            "EVIDENCE_CATALOG_SNAPSHOT_MISSING",
            "semantic repair requires the exact Kernel evidence catalog snapshot",
        )
    out: dict[str, dict[str, Any]] = {}
    for item in snapshot if isinstance(snapshot, (tuple, list)) else ():
        if not isinstance(item, Mapping):
            continue
        ref = item.get("ref")
        if isinstance(ref, str) and ref:
            out[ref] = dict(item)
    return out


def build_projection(
    *,
    original_request_body: bytes,
    candidate: Candidate,
    evaluation: Any,
    defect_codes: list[str],
    graph_signals: Mapping[str, Any],
) -> dict[str, Any]:
    request = json.loads(original_request_body)
    if not isinstance(request, dict):
        raise GroundedRepairError("REQUEST_NOT_OBJECT", "grounded repair request must be an object")
    view = candidate_snapshot(candidate)
    content = _candidate_review_content(view)
    calls = view.get("tool_calls") if isinstance(view.get("tool_calls"), list) else []

    candidate_excerpts: list[dict[str, Any]] = []
    total = 0
    for raw in getattr(evaluation, "semantic_candidate_evidence_ranges", ()):
        ref = str(raw)
        if len(candidate_excerpts) >= MAX_EXCERPTS or total >= MAX_TOTAL_CHARS:
            break
        m = _CONTENT_RE.fullmatch(ref)
        if m:
            start, end = int(m.group(1)), int(m.group(2))
            if start < 0 or end < start or end > len(content):
                raise GroundedRepairError("CANDIDATE_CONTENT_RANGE_INVALID", f"candidate content range is not grounded: {ref}")
            excerpt = content[start:end][:MAX_EXCERPT_CHARS]
            total += len(excerpt)
            candidate_excerpts.append({
                "ref": ref,
                "kind": "candidate.content",
                "text": excerpt,
                "sha256": hashlib.sha256(excerpt.encode("utf-8")).hexdigest(),
            })
            continue
        m = _TOOL_RE.fullmatch(ref)
        if m:
            index = int(m.group(1))
            if index < 0 or index >= len(calls) or not isinstance(calls[index], dict):
                raise GroundedRepairError("CANDIDATE_TOOL_RANGE_INVALID", f"candidate tool range is not grounded: {ref}")
            call = calls[index]
            fn = call.get("function") if isinstance(call.get("function"), dict) else {}
            args = fn.get("arguments") if isinstance(fn.get("arguments"), str) else ""
            excerpt_obj = {
                "id": str(call.get("id") or "")[:512],
                "type": str(call.get("type") or "function")[:64],
                "function": {
                    "name": str(fn.get("name") or "")[:512],
                    "arguments": args[:MAX_TOOL_ARGUMENT_CHARS],
                    "arguments_truncated": len(args) > MAX_TOOL_ARGUMENT_CHARS,
                },
            }
            encoded = _canonical(excerpt_obj).decode("utf-8")
            total += len(encoded)
            candidate_excerpts.append({
                "ref": ref,
                "kind": "candidate.tool_call",
                "value": excerpt_obj,
                "sha256": _sha(excerpt_obj),
            })
            continue
        raise GroundedRepairError("CANDIDATE_RANGE_UNSUPPORTED", f"unsupported candidate evidence range: {ref}")

    catalog = _kernel_catalog_by_ref(evaluation)
    verified_excerpts: list[dict[str, Any]] = []
    for raw in getattr(evaluation, "semantic_verified_evidence_refs", ()):
        ref = str(raw)
        if len(verified_excerpts) >= MAX_EXCERPTS or total >= MAX_TOTAL_CHARS:
            break
        item = catalog.get(ref)
        if item is None:
            raise GroundedRepairError("VERIFIED_EVIDENCE_REF_NOT_ISSUED", f"verified evidence ref is not grounded: {ref}")
        kind = str(item.get("kind") or "")
        if kind == "tool_result":
            # Use the exact bounded bytes already offered to Outbound, not a second
            # independently reconstructed tool-result representation.
            full = _content_text(item.get("content"))
            text = full[:MAX_EXCERPT_CHARS]
            total += len(text)
            verified_excerpts.append({
                "ref": ref,
                "kind": "verified_tool_result",
                "message_index": item.get("message_index"),
                "tool_call_id_sha256": item.get("tool_call_id_sha256"),
                "result_sha256": item.get("result_sha256"),
                "text": text,
                "text_sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
                "text_truncated": bool(item.get("content_truncated")) or len(text) < len(full),
            })
            continue
        if kind in {"runtime_fact", "repeat_evidence"}:
            value = item.get("fact")
            encoded = _canonical(value).decode("utf-8")[:MAX_EXCERPT_CHARS]
            total += len(encoded)
            verified_excerpts.append({
                "ref": ref,
                "kind": kind,
                "value": value,
                "sha256": _sha(value),
            })
            continue
        raise GroundedRepairError("EVIDENCE_KIND_UNSUPPORTED", f"unsupported deterministic evidence kind for repair grounding: {kind or 'missing'}")

    if getattr(evaluation, "semantic_candidate_evidence_ranges", ()) and not candidate_excerpts:
        raise GroundedRepairError("CANDIDATE_EXCERPT_EMPTY", "grounded repair projection has no candidate excerpt")
    if getattr(evaluation, "semantic_verified_evidence_refs", ()) and not verified_excerpts:
        raise GroundedRepairError("VERIFIED_EXCERPT_EMPTY", "grounded repair projection has no verified excerpt")

    value = {
        "schema_version": SCHEMA_VERSION,
        "defect_codes": sorted({str(x) for x in defect_codes if str(x)})[:16],
        "contract_refs": sorted({str(x) for x in getattr(evaluation, "semantic_contract_refs", ()) if str(x)})[:16],
        "candidate_evidence_ranges": [str(x) for x in getattr(evaluation, "semantic_candidate_evidence_ranges", ())][:16],
        "verified_evidence_refs": [str(x) for x in getattr(evaluation, "semantic_verified_evidence_refs", ())][:24],
        "candidate_excerpts": candidate_excerpts,
        "verified_excerpts": verified_excerpts,
    }
    value["projection_sha256"] = _sha(value)
    return value
