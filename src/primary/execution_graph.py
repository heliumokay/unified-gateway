#!/usr/bin/env python3
"""Durable, client-neutral execution graph for Unified Gateway.

Security boundary:
- Cursor remains the only tool executor.
- Only tool calls emitted by the Controller after Outbound ACCEPT become authority.
- External ``tool_call_id`` values are opaque protocol identifiers, not Gateway IDs.
- Persistent state contains hashes and bounded metadata only; no prompts, tool args,
  tool result plaintext, or raw external tool-call identifiers are retained.
"""
from __future__ import annotations

import copy
import hashlib
import json
import os
import re
import sys
import tempfile
import threading
import time
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Mapping

from durable_run_shadow_core import actor_identity_digest, branch_identity_digest
from shared.execution_adapter import (
    normalize_tool_path,
    object_digest,
    trusted_object_binding,
)
import running_observation as running
from effect_evidence_store import EffectEvidenceError
from effect_progress import effect_sample_id, progress_branch_key, transcript_excerpt_for_call

BUILD_ID = "unified-gateway-execution-graph"
SCHEMA_VERSION = "execution-graph/3"
GRAPH_READER_SCHEMAS = {"phase5a-1.0", "phase5b-1.0", "execution-graph/1", "execution-graph/2", SCHEMA_VERSION}
INTERNAL_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,256}$")
MAX_EXTERNAL_TOOL_ID_BYTES = 4096
RETRY_RE = re.compile(r"\b(?:retry|try again|run again|re-run|redo)\b", re.I)
COMPLETION_RE = re.compile(r"\b(?:done|completed|finished|fixed|updated|created|deleted|deployed|installed|executed|resolved)\b", re.I)


class GraphPersistUncertain(RuntimeError):
    """os.replace succeeded; directory fsync failed. Disk Graph may already reference evidence."""


class GraphError(RuntimeError):
    def __init__(self, code: str, message: str, details: Mapping[str, Any] | None = None) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        # Hash-only forensic detail (fingerprints, digests, counts). Never
        # plaintext tool names, arguments, results, or transcript content.
        self.details: dict[str, Any] = dict(details or {})


def _internal_id(value: str, label: str) -> str:
    if not INTERNAL_ID_RE.fullmatch(value):
        raise GraphError("execution_graph_invalid_identifier", f"invalid {label}")
    return value


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _canonical(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _opaque_tool_id(value: Any, label: str = "tool_call_id") -> tuple[str, int]:
    if not isinstance(value, str) or value == "":
        raise GraphError("execution_graph_unknown_tool_result", f"{label} must be a non-empty string")
    encoded = value.encode("utf-8")
    if len(encoded) > MAX_EXTERNAL_TOOL_ID_BYTES:
        raise GraphError("execution_graph_tool_call_id_too_large", f"{label} exceeds {MAX_EXTERNAL_TOOL_ID_BYTES} UTF-8 bytes")
    return _sha(encoded), len(encoded)


def _tool_parts(call: Any) -> tuple[str, int, str, str, str]:
    if not isinstance(call, dict):
        raise GraphError("execution_graph_invalid_tool_call", "tool call must be an object")
    call_key, call_id_bytes = _opaque_tool_id(call.get("id"))
    fn = call.get("function")
    if not isinstance(fn, dict) or not isinstance(fn.get("name"), str) or not fn["name"].strip():
        raise GraphError("execution_graph_invalid_tool_call", "tool call function.name must be a non-empty string")
    name = fn["name"].strip()
    arguments = fn.get("arguments")
    if isinstance(arguments, str):
        try:
            args_value: Any = json.loads(arguments)
        except Exception:
            args_value = arguments
    else:
        args_value = arguments
    name_hash = _sha(name.encode("utf-8"))
    args_hash = _sha(_canonical(args_value))
    fingerprint = _sha(_canonical({"name": name, "arguments": args_value}))
    return call_key, call_id_bytes, name_hash, args_hash, fingerprint



def _request_object(value: Any) -> dict[str, Any]:
    """Return one JSON request object without retaining another plaintext copy."""
    if isinstance(value, Mapping):
        return dict(value)
    if isinstance(value, (bytes, bytearray, memoryview)):
        try:
            parsed = json.loads(bytes(value))
        except (UnicodeDecodeError, json.JSONDecodeError, TypeError) as exc:
            raise GraphError("execution_graph_invalid_request_body", "request body must be a JSON object") from exc
        if not isinstance(parsed, dict):
            raise GraphError("execution_graph_invalid_request_body", "request body must be a JSON object")
        return parsed
    raise GraphError("execution_graph_invalid_request_body", "request body must be a JSON object")

def _transcript_action_fingerprints(request: dict[str, Any]) -> dict[str, dict[str, str]]:
    """Map tool_call_id digest -> hash-only action components from the transcript.

    Recomputes the fingerprint of every assistant tool call currently present in
    the formal request so tool-result admission can compare it against the
    fingerprint bound at publication authorization. Malformed calls are skipped
    (they can never have been published, because stage_published_candidate
    validates before staging). Duplicate ids inside the transcript keep the LAST
    occurrence, matching the checkpoint reconstruction in
    effect_progress._transcript_effect_maps.

    Each entry also carries the transcript-side name and canonicalized-arguments
    digests so a rejection event can state WHICH component was rewritten. All
    values are SHA-256 digests; no plaintext is retained.
    """
    messages = request.get("messages")
    if not isinstance(messages, list):
        return {}
    fingerprints: dict[str, dict[str, str]] = {}
    for message in messages:
        if not isinstance(message, dict) or message.get("role") != "assistant":
            continue
        tool_calls = message.get("tool_calls")
        if not isinstance(tool_calls, list):
            continue
        for call in tool_calls[:128]:
            try:
                call_key, _size, name_hash, args_hash, fingerprint = _tool_parts(call)
            except GraphError:
                continue
            fingerprints[call_key] = {
                "name_sha256": name_hash,
                "arguments_sha256": args_hash,
                "fingerprint_sha256": fingerprint,
            }
    return fingerprints


MAX_SIBLING_FIDELITY_ENTRIES = 16


def _admission_mismatch_details(
    call_key: str,
    call: "ToolCallState",
    entry: dict[str, str],
    transcript_actions: dict[str, dict[str, str]],
    branch: "BranchState",
) -> dict[str, Any]:
    """Hash-only forensics for one admission fingerprint mismatch.

    Emitted only inside the rejection event. Adds the name/arguments component
    digests on both sides plus a bounded per-branch sibling fidelity map so a
    single interception distinguishes (a) tool-name vs argument rewrites and
    (b) single-call vs whole-history transcript rewrites.
    """
    details: dict[str, Any] = {
        "tool_call_id_sha256": call_key,
        "authorized_fingerprint_sha256": call.fingerprint_sha256,
        "transcript_fingerprint_sha256": entry["fingerprint_sha256"],
        "authorized_name_sha256": call.name_sha256,
        "authorized_arguments_sha256": call.arguments_sha256,
        "transcript_name_sha256": entry["name_sha256"],
        "transcript_arguments_sha256": entry["arguments_sha256"],
        "name_rewritten": entry["name_sha256"] != call.name_sha256,
        "arguments_rewritten": entry["arguments_sha256"] != call.arguments_sha256,
    }
    sibling_fidelity: dict[str, str] = {}
    for other_key, other in branch.tool_calls.items():
        if other_key == call_key:
            continue
        if len(sibling_fidelity) >= MAX_SIBLING_FIDELITY_ENTRIES:
            details["sibling_fidelity_truncated"] = True
            break
        other_entry = transcript_actions.get(other_key)
        if other_entry is None:
            sibling_fidelity[other_key] = "missing"
        elif other_entry["fingerprint_sha256"] == other.fingerprint_sha256:
            sibling_fidelity[other_key] = "match"
        else:
            sibling_fidelity[other_key] = "mismatch"
    # Scalar-only projection: the controller's forensic log filter forwards
    # str/int/float/bool/None values, so the per-sibling map is serialized as
    # one compact JSON string (digest keys and status words only).
    details["sibling_total"] = len(sibling_fidelity)
    details["sibling_mismatch_count"] = sum(1 for v in sibling_fidelity.values() if v == "mismatch")
    details["sibling_missing_count"] = sum(1 for v in sibling_fidelity.values() if v == "missing")
    details["sibling_fidelity_json"] = json.dumps(
        sibling_fidelity, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
    )
    return details


def _last_user_text(request: dict[str, Any]) -> str:
    messages = request.get("messages")
    if not isinstance(messages, list):
        return ""
    for message in reversed(messages):
        if not isinstance(message, dict) or message.get("role") != "user":
            continue
        content = message.get("content")
        return content if isinstance(content, str) else json.dumps(content, ensure_ascii=False, separators=(",", ":"))
    return ""


def _current_turn_target_reread(request: dict[str, Any]) -> bool:
    """True only when the newest user message, after a tool result, asks to retry.

    A receipt-only continuation leaves the original instruction as the last
    user message. A retry word in that older instruction does not authorize a
    new read. The single-target limit is applied by the caller.
    """
    messages = request.get("messages")
    if not isinstance(messages, list):
        return False
    last_index = None
    for index in range(len(messages) - 1, -1, -1):
        message = messages[index]
        if isinstance(message, dict) and message.get("role") not in {"system", "developer"}:
            last_index = index
            break
    if last_index is None:
        return False
    last = messages[last_index]
    if last.get("role") != "user":
        return False
    content = last.get("content")
    text = content if isinstance(content, str) else ""
    if not text or RETRY_RE.search(text) is None:
        return False
    return any(isinstance(message, dict) and message.get("role") == "tool" for message in messages[:last_index])


def _read_function_name(call: Any) -> str:
    if not isinstance(call, dict):
        return ""
    function = call.get("function")
    if not isinstance(function, dict) or not isinstance(function.get("name"), str):
        return ""
    return function["name"].strip()


def _held_read_call(call: Any) -> bool:
    """The existing exact Read hold, plus the adapter's declared read tool.

    Any other name, including a name that merely contains "read", is not held
    here and is not granted an object exemption.
    """
    name = _read_function_name(call)
    if name == "Read":
        return True
    binding = _trusted_binding(call)
    return binding is not None and binding[0] == "read"


def _trusted_binding(call: Any) -> tuple[str, str] | None:
    if not isinstance(call, dict):
        return None
    function = call.get("function")
    if not isinstance(function, dict) or not isinstance(function.get("name"), str):
        return None
    raw = function.get("arguments")
    if isinstance(raw, str):
        try:
            parsed = json.loads(raw)
        except (TypeError, ValueError, json.JSONDecodeError):
            return None
    elif isinstance(raw, dict):
        parsed = raw
    else:
        return None
    return trusted_object_binding(function["name"].strip(), parsed)


# The whole sentence must be one accepted single-target reread.
# A quoted path may contain spaces. A simple filename is one token.
_EXPLICIT_REREAD = re.compile(
    r'Please retry the read of (?:'
    r'"([^"\n]{1,512})"'
    r"|'([^'\n]{1,512})'"
    r"|([A-Za-z0-9_./-]+)"
    r")\."
)


def _path_digest(raw: str, *, exact: bool) -> str | None:
    named = normalize_tool_path(raw)
    if named is None or "/" not in named and "." not in named:
        return None
    if exact and named != raw:
        return None
    return object_digest(named)


def _requested_object_digests(text: str) -> list[str]:
    """One object digest when the whole sentence names exactly one target."""
    if not isinstance(text, str) or not text:
        return []
    match = _EXPLICIT_REREAD.fullmatch(text)
    if match is None:
        return []
    quoted, single, simple = match.group(1), match.group(2), match.group(3)
    if simple is not None:
        digest = _path_digest(simple, exact=True)
    else:
        raw = quoted if quoted is not None else single
        digest = _path_digest(raw, exact=False)
    if digest is None:
        return []
    return [digest]


def _natural_language_repeat_review(request: dict[str, Any]) -> bool:
    """A current user message after a tool result, without a structured target or a retry word.

    This is not a sentence catalog. The one-target English sentence stays on
    the direct object check. A retry word does not lift the object hold. Any
    other current user message is left for semantic review.
    """
    if _current_turn_target_reread(request):
        return False
    text = _last_user_text(request)
    if not text or RETRY_RE.search(text) is not None:
        return False
    messages = request.get("messages")
    if not isinstance(messages, list):
        return False
    last_index = None
    for index in range(len(messages) - 1, -1, -1):
        message = messages[index]
        if isinstance(message, dict) and message.get("role") not in {"system", "developer"}:
            last_index = index
            break
    if last_index is None or messages[last_index].get("role") != "user":
        return False
    return any(isinstance(message, dict) and message.get("role") == "tool" for message in messages[:last_index])


def _current_turn_requested_objects(request: dict[str, Any]) -> list[str]:
    if not _current_turn_target_reread(request):
        return []
    messages = request.get("messages")
    if not isinstance(messages, list):
        return []
    for message in reversed(messages):
        if not isinstance(message, dict) or message.get("role") in {"system", "developer"}:
            continue
        if message.get("role") != "user":
            return []
        content = message.get("content")
        return _requested_object_digests(content if isinstance(content, str) else "")
    return []


def _tool_result_content(request: Mapping[str, Any], call_key: str) -> Any:
    messages = request.get("messages")
    if not isinstance(messages, list):
        return None
    found = None
    for message in messages:
        if not isinstance(message, dict) or message.get("role") != "tool":
            continue
        try:
            key, _size = _opaque_tool_id(message.get("tool_call_id"))
        except GraphError:
            continue
        if key == call_key:
            found = message.get("content")
    return found


def _classify_new_object_receipt(call: "ToolCallState", request: Mapping[str, Any], result_hash: str) -> None:
    """First admission only. A replay leaves an existing effect untouched.

    The gateway tool message carries tool_call_id and content. Content is the
    file body or whatever the producer put in the body; it is not an execution
    status. JSON shape, ok, error, and text keywords are not read. Without a
    marker bound to this call and independent of the body, the status is
    UNKNOWN and no write credit opens.
    """
    if call.object_role not in {"read", "write"} or not call.object_sha256 or call.object_effect is not None:
        return
    content = _tool_result_content(request, call.tool_call_key)
    call.execution_status_source = "tool_call_id+content"
    call.object_credit_open = False
    if content is None or _sha(_canonical(content)) != result_hash:
        call.object_effect = "unknown"
        return
    call.object_effect = "unknown"


def _stale_read_fingerprints(candidate_tool_calls: list[Any], repeated: list[dict[str, Any]]) -> list[str]:
    """Read fingerprints whose last two confirmed results are identical."""
    unchanged = {
        item.get("fingerprint_sha256")
        for item in repeated
        if isinstance(item, dict)
        and item.get("evidence_basis") == "same_action_result_unchanged"
        and isinstance(item.get("fingerprint_sha256"), str)
    }
    found: list[str] = []
    for call in candidate_tool_calls:
        if not _held_read_call(call):
            continue
        try:
            fingerprint = _tool_parts(call)[4]
        except GraphError:
            continue
        if fingerprint in unchanged and fingerprint not in found:
            found.append(fingerprint)
    return found


def action_fingerprint(call: Any) -> str | None:
    try:
        return _tool_parts(call)[4]
    except GraphError:
        return None


def _confirmed_reads_of(branch: Any, target: str) -> list[Any]:
    return [
        call for call in branch.tool_calls.values()
        if call.object_role == "read"
        and call.object_sha256 == target
        and call.object_effect == "succeeded"
        and call.status == "RESULT_OBSERVED"
        and isinstance(call.result_observed_at, (int, float))
    ]


_ACTUALLY_PUBLISHED = frozenset({"PUBLISHED", "RESULT_OBSERVED"})


def _candidate_fingerprints(candidate_calls: list[Any]) -> list[str] | None:
    """Fingerprint every candidate call. One unreadable call makes the batch incomparable."""
    found: list[str] = []
    for call in candidate_calls:
        fingerprint = action_fingerprint(call)
        if not isinstance(fingerprint, str):
            return None
        found.append(fingerprint)
    return found


def _published_batches(branch: Any) -> list[list[Any]]:
    """Publications whose calls were all actually published.

    Calls from another publication are not borrowed. A publication that still
    has an unpublished call is not included.
    """
    groups: dict[str, list[Any]] = {}
    for call in branch.tool_calls.values():
        groups.setdefault(call.publication_id, []).append(call)
    return [
        calls for calls in groups.values()
        if calls and all(call.status in _ACTUALLY_PUBLISHED for call in calls)
    ]


def _time_stamp(value: Any) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return float(value)


def _shared_stamp(calls: list[Any], name: str) -> float | None:
    """One timestamp shared by every call. Disagreement is not an order."""
    stamps: list[float] = []
    for call in calls:
        stamp = _time_stamp(getattr(call, name, None))
        if stamp is None:
            return None
        stamps.append(stamp)
    if len(set(stamps)) != 1:
        return None
    return stamps[0]


def _proof_stamp(calls: list[Any]) -> float | None:
    """Earliest published_at. Missing proof is missing evidence, not zero."""
    stamps: list[float] = []
    for call in calls:
        stamp = _time_stamp(call.published_at)
        if stamp is None:
            return None
        stamps.append(stamp)
    return min(stamps)


def _delivery_booked_at(calls: list[Any]) -> float | None:
    """When delivery was booked onto the ledger, not when the client received it.

    published_at is written by _record_publication_proof_locked, called from
    mark_delivered_to_inbound and the client-delivery confirmations.
    unsettled_at is written by mark_publication_unsettled. Both run after the
    response bytes, and either call can be delayed, so the two stamps do not
    order each other. A missing stamp is missing evidence. The value is
    persisted on the call and is still there after a restart.
    """
    proof = _proof_stamp(calls)
    if proof is not None:
        return proof
    return _shared_stamp(calls, "unsettled_at")


def _publication_started_at(calls: list[Any]) -> float | None:
    """When stage_published_candidate created this publication's rows.

    That entry runs before any response bytes are written. The stamp shows
    that this publication had not started earlier. It does not show delivery.
    Calls in one publication share one clock read; disagreement is not a start.
    """
    return _shared_stamp(calls, "staged_at")


def _booked_before_start(earlier: list[Any], later: list[Any]) -> bool:
    """True only when earlier was booked delivered before later could start.

    later's rows did not exist yet, and its response cannot be written before
    they do. Comparing the two booking stamps, flipping that comparison, or
    allowing a gap does not prove this. Equal stamps prove nothing.
    """
    booked = _delivery_booked_at(earlier)
    started = _publication_started_at(later)
    if booked is None or started is None or booked >= started:
        return False
    return True


def _possible_latest_batches(published: list[list[Any]]) -> list[list[Any]]:
    """Batches that existing evidence still allows to be the newest.

    A batch is removed only when its delivery was already booked before
    another batch's publication rows were created. published_at, unsettled_at,
    and publication_ordinal record when bookkeeping ran; none of them removes
    a batch by being earlier or later than the other batch's booking.
    staged_at alone does not prove delivery. A missing ordinal does not make
    an old proof newer or older. Equal ordinals do not fall through to
    publication id. Anything not removed stays possible.
    """
    if not published:
        return []
    if len(published) == 1:
        return published
    possible: list[list[Any]] = []
    for batch in published:
        if any(other is not batch and _booked_before_start(batch, other) for other in published):
            continue
        possible.append(batch)
    return possible


def _batch_repeat_rows(batch: list[Any], candidate_fps: list[str]) -> list[dict[str, Any]] | None:
    """Rows for one publication. None when this publication is not the candidate."""
    if len(batch) < 2:
        return None
    if any(call.status != "RESULT_OBSERVED" or not isinstance(call.result_sha256, str) for call in batch):
        return None
    if Counter(candidate_fps) != Counter(call.fingerprint_sha256 for call in batch):
        return None
    ordered = sorted(batch, key=lambda call: (call.staged_at, call.tool_call_key))
    queues: dict[str, list[Any]] = {}
    for call in ordered:
        queues.setdefault(call.fingerprint_sha256, []).append(call)
    rows: list[dict[str, Any]] = []
    for index, fingerprint in enumerate(candidate_fps):
        prior = queues[fingerprint].pop(0)
        rows.append({
            "position": index,
            "fingerprint_sha256": fingerprint,
            "object_sha256": prior.object_sha256 if isinstance(prior.object_sha256, str) else None,
            "execution_status": "UNKNOWN",
            "execution_status_source": "tool_call_id+content",
            "result_sha256": prior.result_sha256,
            "tool_call_id_sha256": [prior.tool_call_key],
        })
    return rows


def _whole_batch_repeat_rows(branch: Any, candidate_calls: list[Any]) -> list[dict[str, Any]]:
    """Manifest rows when the candidate repeats one possible latest batch.

    When one publication is still a possible latest batch, an exact resubmit
    of that complete multi-call publication enters the same per-position
    approval. A batch that was booked delivered before another publication
    started cannot match.
    The match stays inside that publication: fingerprint counts are not taken
    from the rest of the branch. A receipt proves the result arrived. It does
    not prove the tool succeeded. One fingerprint twice keeps two positions.
    """
    candidate_fps = _candidate_fingerprints(candidate_calls)
    if not candidate_fps:
        return []
    for batch in _possible_latest_batches(_published_batches(branch)):
        rows = _batch_repeat_rows(batch, candidate_fps)
        if rows is not None:
            return rows
    return []


def _repeat_read_review(branch: Any, fingerprint: str) -> dict[str, Any] | None:
    """One identical bound read pair, with the status this admission can prove.

    Two confirmed successes are the only pair that can take the object hold.
    Anything else, including a body that looks like an error, stays UNKNOWN
    and can be reviewed. The status is never inferred from the body.
    """
    rows = sorted(
        (
            call for call in branch.tool_calls.values()
            if call.fingerprint_sha256 == fingerprint
            and call.object_role == "read"
            and call.object_sha256
            and call.status == "RESULT_OBSERVED"
            and isinstance(call.result_sha256, str)
        ),
        key=lambda call: call.staged_at,
    )
    if len(rows) < 2:
        return None
    earlier, latest = rows[-2], rows[-1]
    if earlier.result_sha256 != latest.result_sha256 or earlier.object_sha256 != latest.object_sha256:
        return None
    confirmed = earlier.object_effect == "succeeded" and latest.object_effect == "succeeded"
    return {
        "fingerprint_sha256": fingerprint,
        "object_sha256": latest.object_sha256,
        "execution_status": "succeeded" if confirmed else "UNKNOWN",
        "execution_status_source": "call-bound-marker" if confirmed else "tool_call_id+content",
        "result_sha256": latest.result_sha256,
        "tool_call_id_sha256": [earlier.tool_call_key, latest.tool_call_key],
    }


def _bound_successful_identical_reads(branch: Any, fingerprint: str) -> bool:
    """Same bound read, two confirmed successes, identical results."""
    rows = sorted(
        (
            call for call in branch.tool_calls.values()
            if call.fingerprint_sha256 == fingerprint
            and call.object_role == "read"
            and call.status == "RESULT_OBSERVED"
            and isinstance(call.result_sha256, str)
        ),
        key=lambda call: call.staged_at,
    )
    if len(rows) < 2:
        return False
    earlier, latest = rows[-2], rows[-1]
    return (
        earlier.result_sha256 == latest.result_sha256
        and earlier.object_effect == "succeeded"
        and latest.object_effect == "succeeded"
    )


def _open_write_credits(branch: Any, target: str) -> list[Any]:
    """Successful writes of this target observed after its latest confirmed read."""
    reads = _confirmed_reads_of(branch, target)
    if not reads:
        return []
    latest_read = max(call.result_observed_at for call in reads)
    credits = [
        call for call in branch.tool_calls.values()
        if call.object_role == "write"
        and call.object_sha256 == target
        and call.object_effect == "succeeded"
        and call.object_credit_open is True
        and call.status == "RESULT_OBSERVED"
        and isinstance(call.result_observed_at, (int, float))
        and call.result_observed_at > latest_read
    ]
    credits.sort(key=lambda call: call.result_observed_at)
    return credits


def _no_progress_fingerprint(branch: Any, fingerprint: str) -> bool:
    rows = sorted(
        (
            call for call in branch.tool_calls.values()
            if call.fingerprint_sha256 == fingerprint
            and call.status == "RESULT_OBSERVED"
            and isinstance(call.result_sha256, str)
        ),
        key=lambda call: call.staged_at,
    )
    return len(rows) >= 2 and rows[-1].result_sha256 == rows[-2].result_sha256


def _consume_one_write_credit(branch: Any, target: str, fingerprint: str) -> None:
    if not _bound_successful_identical_reads(branch, fingerprint):
        return
    credits = _open_write_credits(branch, target)
    if not credits:
        return
    credits[0].object_credit_open = False


@dataclass
class ToolCallState:
    tool_call_key: str
    tool_call_id_bytes: int
    name_sha256: str
    arguments_sha256: str
    fingerprint_sha256: str
    status: str
    source_authority: str
    staged_at: float
    publication_id: str
    evidence_generation_at_publish: int
    published_at: float | None = None
    # Assigned once, at the first proof that this publication left staging.
    # Later delivery confirmation must not change it. Absent on older state.
    publication_ordinal: int | None = None
    unsettled_at: float | None = None
    result_sha256: str | None = None
    result_observed_at: float | None = None
    result_authority: str | None = None
    candidate_sha256: str | None = None
    edge_transaction_id: str | None = None
    request_hash: str | None = None
    # Three-point action-fingerprint record. `fingerprint_sha256` above is the
    # immutable AUTHORIZATION-point value. These two fields record the
    # ADMISSION-point observation (transcript fingerprint recomputed when the
    # tool result was admitted). The CHECKPOINT point remains the live
    # comparison in effect_progress.build_verified_effect_projection.
    admission_fingerprint_sha256: str | None = None
    admission_fingerprint_observed_at: float | None = None
    running_observation: dict[str, Any] | None = None
    # Control-evidence reference committed with RESULT_OBSERVED. Hash-only; plaintext
    # lives in the encrypted effect-evidence store, never in graph state or logs.
    evidence_object_id: str | None = None
    evidence_excerpt_sha256: str | None = None
    evidence_source_sha256: str | None = None
    evidence_truncated: bool | None = None
    # Tool-namespace object bound at stage from the adapter's declared field.
    # The path itself is not stored. A write credit opens only on a new success
    # receipt for this same call, and one published read consumes it.
    object_sha256: str | None = None
    object_role: str | None = None
    object_effect: str | None = None
    object_credit_open: bool = False
    # How object_effect was obtained. tool_call_id+content means the body was
    # not used as a success or failure marker.
    execution_status_source: str | None = None

    def safe_view(self) -> dict[str, Any]:
        return {
            "tool_call_id_sha256": self.tool_call_key,
            "tool_call_id_bytes": self.tool_call_id_bytes,
            "name_sha256": self.name_sha256,
            "arguments_sha256": self.arguments_sha256,
            "fingerprint_sha256": self.fingerprint_sha256,
            "status": self.status,
            "source_authority": self.source_authority,
            "staged_at": self.staged_at,
            "publication_id_sha256": _sha(self.publication_id.encode("utf-8")),
            "evidence_generation_at_publish": self.evidence_generation_at_publish,
            "published_at": self.published_at,
            "unsettled_at": self.unsettled_at,
            "result_sha256": self.result_sha256,
            "result_observed_at": self.result_observed_at,
            "result_authority": self.result_authority,
            "candidate_sha256": self.candidate_sha256,
            "edge_transaction_id_sha256": _sha(self.edge_transaction_id.encode("utf-8")) if self.edge_transaction_id else None,
            "request_hash": self.request_hash,
            "admission_fingerprint_sha256": self.admission_fingerprint_sha256,
            "admission_fingerprint_observed_at": self.admission_fingerprint_observed_at,
            "running_observation": copy.deepcopy(self.running_observation),
            "evidence_object_id": self.evidence_object_id,
            "evidence_excerpt_sha256": self.evidence_excerpt_sha256,
            "evidence_source_sha256": self.evidence_source_sha256,
            "evidence_truncated": self.evidence_truncated,
            "object_sha256": self.object_sha256,
            "object_role": self.object_role,
            "object_effect": self.object_effect,
            "object_credit_open": self.object_credit_open,
            "execution_status_source": self.execution_status_source,
        }

    def persistent_view(self) -> dict[str, Any]:
        out = self.safe_view()
        out["tool_call_id_sha256"] = self.tool_call_key
        out["publication_id"] = self.publication_id
        out["publication_ordinal"] = self.publication_ordinal
        out["edge_transaction_id"] = self.edge_transaction_id
        out.pop("publication_id_sha256", None)
        out.pop("edge_transaction_id_sha256", None)
        return out

    @classmethod
    def from_view(cls, value: Mapping[str, Any]) -> "ToolCallState":
        # v2 stores only a digest. Older schemas stored the raw external ID.
        if value.get("tool_call_key") or value.get("tool_call_id_sha256"):
            call_key = str(value.get("tool_call_key") or value.get("tool_call_id_sha256"))
            call_id_bytes = int(value.get("tool_call_id_bytes", 0))
        elif value.get("tool_call_id") is not None:
            raw = str(value["tool_call_id"])
            call_key, call_id_bytes = _opaque_tool_id(raw)
        else:
            raise ValueError("tool call key missing")
        status = str(value.get("status", "PUBLISHED"))
        if status == "PUBLISHING":
            status = "PUBLICATION_UNSETTLED"
        staged_at = float(value.get("staged_at", value.get("published_at", time.time())))
        published_at = value.get("published_at")
        return cls(
            tool_call_key=call_key,
            tool_call_id_bytes=call_id_bytes,
            running_observation=(dict(value["running_observation"]) if running.valid_record(value.get("running_observation")) else None),
            name_sha256=str(value["name_sha256"]),
            arguments_sha256=str(value["arguments_sha256"]),
            fingerprint_sha256=str(value["fingerprint_sha256"]),
            status=status,
            source_authority=str(value.get("source_authority", "explicit-published")),
            staged_at=staged_at,
            publication_id=str(value.get("publication_id", f"migrated-{call_key[:24]}")),
            evidence_generation_at_publish=int(value.get("evidence_generation_at_publish", 0)),
            published_at=float(published_at) if published_at is not None else None,
            publication_ordinal=(
                int(value["publication_ordinal"])
                if isinstance(value.get("publication_ordinal"), int) and not isinstance(value.get("publication_ordinal"), bool)
                else None
            ),
            unsettled_at=float(value["unsettled_at"]) if value.get("unsettled_at") is not None else None,
            result_sha256=str(value["result_sha256"]) if value.get("result_sha256") else None,
            result_observed_at=float(value["result_observed_at"]) if value.get("result_observed_at") is not None else None,
            result_authority=str(value["result_authority"]) if value.get("result_authority") else None,
            candidate_sha256=str(value["candidate_sha256"]) if value.get("candidate_sha256") else None,
            edge_transaction_id=str(value["edge_transaction_id"]) if value.get("edge_transaction_id") else None,
            request_hash=str(value["request_hash"]) if value.get("request_hash") else None,
            # Older persisted state lacks this observation; restore it as unobserved.
            admission_fingerprint_sha256=(
                str(value["admission_fingerprint_sha256"]) if value.get("admission_fingerprint_sha256") else None
            ),
            admission_fingerprint_observed_at=(
                float(value["admission_fingerprint_observed_at"])
                if value.get("admission_fingerprint_observed_at") is not None else None
            ),
            evidence_object_id=str(value["evidence_object_id"]) if value.get("evidence_object_id") else None,
            evidence_excerpt_sha256=str(value["evidence_excerpt_sha256"]) if value.get("evidence_excerpt_sha256") else None,
            evidence_source_sha256=str(value["evidence_source_sha256"]) if value.get("evidence_source_sha256") else None,
            evidence_truncated=bool(value["evidence_truncated"]) if value.get("evidence_truncated") is not None else None,
            object_sha256=str(value["object_sha256"]) if isinstance(value.get("object_sha256"), str) and value.get("object_sha256") else None,
            object_role=str(value["object_role"]) if value.get("object_role") in {"read", "write"} else None,
            object_effect=str(value["object_effect"]) if value.get("object_effect") in {"succeeded", "failed", "unknown", "not_success"} else None,
            object_credit_open=value.get("object_credit_open") is True,
            execution_status_source=(
                str(value["execution_status_source"])
                if value.get("execution_status_source") in {"tool_call_id+content", "call-bound-marker"}
                else None
            ),
        )


@dataclass
class BranchState:
    execution_id: str
    node_id: str
    parent_node_id: str | None
    branch_id: str
    identity_authority: str
    created_at: float
    updated_at: float
    evidence_generation: int = 0
    request_generation: int = 0
    last_request_at: float | None = None
    last_evidence_at: float | None = None
    tool_calls: dict[str, ToolCallState] = field(default_factory=dict)

    @property
    def key(self) -> str:
        return f"{self.execution_id}\x1f{self.node_id}\x1f{self.branch_id}"

    def view(self, include_calls: bool = False, *, persistent: bool = False) -> dict[str, Any]:
        out: dict[str, Any] = {
            "execution_id": self.execution_id,
            "node_id": self.node_id,
            "parent_node_id": self.parent_node_id,
            "branch_id": self.branch_id,
            "identity_authority": self.identity_authority,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "evidence_generation": self.evidence_generation,
            "request_generation": self.request_generation,
            "last_request_at": self.last_request_at,
            "last_evidence_at": self.last_evidence_at,
            "tool_call_count": len(self.tool_calls),
            "tool_result_count": sum(1 for item in self.tool_calls.values() if item.result_sha256),
        }
        if include_calls:
            out["tool_calls"] = [
                (self.tool_calls[key].persistent_view() if persistent else self.tool_calls[key].safe_view())
                for key in sorted(self.tool_calls)
            ]
        return out


class ExecutionGraphStore:
    def __init__(
        self,
        state_dir: Path,
        *,
        ttl_seconds: int = 604800,
        max_branches: int = 2048,
        max_tool_calls_per_branch: int = 256,
        publishing_result_wait_seconds: float = 2.0,
        clock=time.time,
        effect_evidence_store: Any | None = None,
    ) -> None:
        if not state_dir.is_absolute():
            raise ValueError("execution graph state_dir must be absolute")
        if not 3600 <= ttl_seconds <= 2592000:
            raise ValueError("execution graph ttl out of range")
        if not 16 <= max_branches <= 100000:
            raise ValueError("execution graph max_branches out of range")
        if not 16 <= max_tool_calls_per_branch <= 4096:
            raise ValueError("execution graph max_tool_calls_per_branch out of range")
        if not 0.0 <= float(publishing_result_wait_seconds) <= 10.0:
            raise ValueError("execution graph publishing_result_wait_seconds out of range")
        self.state_dir = state_dir
        self.state_file = state_dir / "state.json"
        self.ttl_seconds = ttl_seconds
        self.max_branches = max_branches
        self.max_tool_calls_per_branch = max_tool_calls_per_branch
        self.publishing_result_wait_seconds = float(publishing_result_wait_seconds)
        self.clock = clock
        self.lock = threading.RLock()
        self.condition = threading.Condition(self.lock)
        self.branches: dict[str, BranchState] = {}
        self.call_index: dict[str, set[str]] = {}
        self.expiry_reconciliation_markers: dict[str, dict[str, Any]] = {}
        self.metrics: dict[str, int] = {}
        self.persistence_available = True
        self.persistence_init_error: str | None = None
        self.state_load_degraded = False
        self.state_load_error: str | None = None
        self.quarantined_state_sha256: str | None = None
        self.effect_evidence_store = effect_evidence_store
        try:
            state_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
            os.chmod(state_dir, 0o700)
        except Exception as exc:
            # Persistence isolation: graph failure must not stop the request path
            # Spine from serving graph-neutral requests.  Any operation that
            # needs durable tool authority will still fail closed on persist.
            self.persistence_available = False
            self.persistence_init_error = type(exc).__name__
            self._inc("persistence_init_degraded_total")
        if self.persistence_available:
            self._load()

    def _inc(self, key: str, amount: int = 1) -> None:
        self.metrics[key] = self.metrics.get(key, 0) + amount

    def bind_effect_evidence_store(self, store: Any) -> None:
        self.effect_evidence_store = store

    def committed_effect_records(self) -> list[dict[str, Any]]:
        """Graph-authoritative control-evidence refs for progress backfill after restart."""
        out: list[dict[str, Any]] = []
        with self.lock:
            for branch in self.branches.values():
                branch_digest = progress_branch_key(
                    execution_id=branch.execution_id, node_id=branch.node_id, branch_id=branch.branch_id,
                )
                for call in branch.tool_calls.values():
                    if call.status != "RESULT_OBSERVED" or call.running_observation or not call.evidence_object_id:
                        continue
                    if call.result_sha256 is None:
                        continue
                    out.append({
                        "branch_key": branch_digest,
                        "tool_call_id_sha256": call.tool_call_key,
                        "result_sha256": call.result_sha256,
                        "fingerprint_sha256": call.fingerprint_sha256,
                        "evidence_object_id": call.evidence_object_id,
                        "excerpt_sha256": call.evidence_excerpt_sha256,
                        "source_sha256": call.evidence_source_sha256,
                        "truncated": call.evidence_truncated,
                        "evidence_generation": int(branch.evidence_generation),
                    })
        return out

    @staticmethod
    def _branch_key(execution_id: str, node_id: str, branch_id: str) -> str:
        return f"{execution_id}\x1f{node_id}\x1f{branch_id}"

    def _load(self) -> None:
        if not self.state_file.exists():
            return
        try:
            raw = json.loads(self.state_file.read_text(encoding="utf-8"))
            schema = raw.get("schema_version")
            if schema not in GRAPH_READER_SCHEMAS:
                raise ValueError("unsupported execution graph schema")
            recovered_unsettled = 0
            markers = raw.get("expiry_reconciliation_markers", {}) if isinstance(raw, dict) else {}
            if isinstance(markers, dict):
                for key, value in markers.items():
                    if not isinstance(key, str) or not isinstance(value, dict):
                        continue
                    try:
                        generation = int(value.get("expiry_generation"))
                    except Exception:
                        continue
                    intent_id = value.get("reconciliation_intent_id")
                    if generation < 0 or not isinstance(intent_id, str) or not intent_id:
                        continue
                    self.expiry_reconciliation_markers[key] = {
                        "reconciliation_intent_id": intent_id[:256],
                        "expiry_generation": generation,
                    }
            for item in raw.get("branches", []):
                branch = BranchState(
                    execution_id=_internal_id(str(item["execution_id"]), "execution_id"),
                    node_id=_internal_id(str(item["node_id"]), "node_id"),
                    parent_node_id=_internal_id(str(item["parent_node_id"]), "parent_node_id") if item.get("parent_node_id") else None,
                    branch_id=_internal_id(str(item["branch_id"]), "branch_id"),
                    identity_authority=str(item.get("identity_authority", "deterministic")),
                    created_at=float(item["created_at"]),
                    updated_at=float(item["updated_at"]),
                    evidence_generation=int(item.get("evidence_generation", 0)),
                    request_generation=int(item.get("request_generation", 0)),
                    last_request_at=float(item["last_request_at"]) if item.get("last_request_at") is not None else None,
                    last_evidence_at=float(item["last_evidence_at"]) if item.get("last_evidence_at") is not None else None,
                )
                for call_view in item.get("tool_calls", []):
                    prior_status = str(call_view.get("status", "PUBLISHED"))
                    call = ToolCallState.from_view(call_view)
                    if prior_status == "PUBLISHING" and call.status == "PUBLICATION_UNSETTLED":
                        recovered_unsettled += 1
                    branch.tool_calls[call.tool_call_key] = call
                self.branches[branch.key] = branch
            self._reindex_locked()
            self.janitor()
            if schema != SCHEMA_VERSION:
                self._inc("state_migrations_total")
            if recovered_unsettled:
                self._inc("publishing_recovered_unsettled_total", recovered_unsettled)
            if schema != SCHEMA_VERSION or recovered_unsettled:
                self._persist_locked()
        except Exception as exc:
            # Discard an unreadable authority graph. Requests with unknown tool results
            # must fail closed.
            self.branches = {}
            self.call_index = {}
            self.state_load_degraded = True
            self.state_load_error = type(exc).__name__
            self._inc("state_load_degraded_total")
            try:
                raw = self.state_file.read_bytes()
                self.quarantined_state_sha256 = _sha(raw)
                quarantine = self.state_dir / f"state.invalid.{int(self.clock())}.{self.quarantined_state_sha256[:12]}.json"
                os.replace(self.state_file, quarantine)
                self._inc("state_quarantined_total")
            except Exception:
                # The persistence boundary rejects subsequent authority writes if
                # quarantine fails.
                pass

    def _persist_locked(self) -> None:
        if not self.persistence_available:
            raise OSError(f"execution graph persistence unavailable: {self.persistence_init_error or 'unknown'}")
        payload = {
            "schema_version": SCHEMA_VERSION,
            "build_id": BUILD_ID,
            "branches": [self.branches[key].view(True, persistent=True) for key in sorted(self.branches)],
            "expiry_reconciliation_markers": dict(sorted(self.expiry_reconciliation_markers.items())),
        }
        fd, tmp = tempfile.mkstemp(prefix=".graph-", dir=str(self.state_dir))
        replaced = False
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(payload, handle, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
                handle.flush(); os.fsync(handle.fileno())
            os.chmod(tmp, 0o600)
            os.replace(tmp, self.state_file)
            replaced = True
            # fsync the parent directory so the rename itself survives a host crash.
            directory_fd = os.open(self.state_dir, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
        except Exception:
            if os.path.exists(tmp):
                try:
                    os.unlink(tmp)
                except FileNotFoundError:
                    pass
            if replaced:
                raise GraphPersistUncertain("graph state replace completed; directory durability unconfirmed")
            raise
        finally:
            if os.path.exists(tmp):
                try:
                    os.unlink(tmp)
                except FileNotFoundError:
                    pass

    def _reindex_locked(self) -> None:
        self.call_index = {}
        for branch_key, branch in self.branches.items():
            for call_key, call in branch.tool_calls.items():
                if call.status == "ABANDONED_EXPIRED":
                    continue
                self.call_index.setdefault(call_key, set()).add(branch_key)

    def apply_expiry_reconciliation(
        self,
        *,
        reconciliation_intent_id: str,
        agent_run_id: str,
        expiry_generation: int,
        publication_ids: Iterable[str],
    ) -> dict[str, Any]:
        """Idempotently abandon open tool owners for one expired AgentRun.

        RunLedger remains the authority.  This method only converges the JSON
        persistence domain and records a monotonic generation marker so an
        at-least-once janitor retry has exactly-once physical effect.
        """
        intent_id = str(reconciliation_intent_id)[:256]
        run_id = str(agent_run_id)[:256]
        generation = int(expiry_generation)
        publications = {str(x)[:256] for x in publication_ids if isinstance(x, str) and x}
        if generation < 0 or not intent_id or not run_id:
            raise GraphError("execution_graph_invalid_expiry_intent", "invalid expiry reconciliation intent")
        with self.lock:
            marker = self.expiry_reconciliation_markers.get(run_id)
            if marker is not None and int(marker.get("expiry_generation", -1)) >= generation:
                self._inc("expiry_reconciliation_duplicate_total")
                return {"changed_tool_owners": 0, "duplicate": True, "expiry_generation": generation}

            changed = 0
            now = self.clock()
            for branch in self.branches.values():
                branch_changed = False
                for call in branch.tool_calls.values():
                    if call.publication_id not in publications:
                        continue
                    if call.status in {"PUBLISHING", "DELIVERED_TO_INBOUND", "PUBLICATION_UNSETTLED", "PUBLISHED"}:
                        call.status = "ABANDONED_EXPIRED"
                        call.unsettled_at = call.unsettled_at or now
                        changed += 1
                        branch_changed = True
                if branch_changed:
                    branch.updated_at = max(branch.updated_at, now)

            self.expiry_reconciliation_markers[run_id] = {
                "reconciliation_intent_id": intent_id,
                "expiry_generation": generation,
            }
            self._reindex_locked()
            self._persist_locked()
            self.condition.notify_all()
            self._inc("expiry_reconciliation_applied_total")
            if changed:
                self._inc("tool_owners_abandoned_expired_total", changed)
            return {"changed_tool_owners": changed, "duplicate": False, "expiry_generation": generation}

    def expiry_pressure_status(self) -> dict[str, Any]:
        """Return bounded memory-pressure evidence for budget evaluation."""
        now = self.clock()
        with self.lock:
            open_calls: list[tuple[BranchState, ToolCallState]] = [
                (branch, call)
                for branch in self.branches.values()
                for call in branch.tool_calls.values()
                if call.status in {"PUBLISHING", "DELIVERED_TO_INBOUND", "PUBLICATION_UNSETTLED", "PUBLISHED"}
            ]
            oldest_age_ms = 0
            if open_calls:
                oldest = min(call.staged_at for _branch, call in open_calls)
                oldest_age_ms = max(0, int(round((now - oldest) * 1000.0)))
            per_actor: dict[str, int] = {}
            for branch, _call in open_calls:
                actor = actor_identity_digest(branch.execution_id, branch.node_id, branch.parent_node_id)
                per_actor[actor] = per_actor.get(actor, 0) + 1

            # Python container size is an operational estimate, explicitly not a
            # serialized-state byte count.  It is stable enough to surface hot
            # index growth without retaining any plaintext payloads.
            hot_bytes = sys.getsizeof(self.call_index)
            for call_key, owners in self.call_index.items():
                hot_bytes += sys.getsizeof(call_key) + sys.getsizeof(owners)
                hot_bytes += sum(sys.getsizeof(owner) for owner in owners)
            store_bytes = self.state_file.stat().st_size if self.state_file.exists() else 0
            return {
                "open_tool_owners": len(open_calls),
                "oldest_open_owner_age_ms": oldest_age_ms,
                "hot_index_entries": len(self.call_index),
                "hot_index_bytes": int(hot_bytes),
                "hot_index_bytes_measurement": "python-getsizeof-estimate",
                "execution_graph_store_bytes": int(store_bytes),
                "per_actor_open_owner_count": dict(sorted(per_actor.items())),
                "expiry_reconciliation_marker_count": len(self.expiry_reconciliation_markers),
            }

    @staticmethod
    def _safe_to_evict(branch: BranchState) -> bool:
        # Never discard unconsumed or transport-uncertain tool authority merely
        # to make room for a new ordinary request. Closed/no-tool branches are
        # reconstructible; published/publishing calls are not.
        return all(call.status in {"RESULT_OBSERVED", "ABANDONED_EXPIRED"} for call in branch.tool_calls.values())

    def _evict_oldest_locked(self, count: int) -> list[BranchState]:
        candidates = [branch for branch in self.branches.values() if self._safe_to_evict(branch)]
        selected = sorted(candidates, key=lambda item: item.updated_at)[:count]
        for branch in selected:
            self.branches.pop(branch.key, None)
        if selected:
            self._reindex_locked()
            self._inc("branches_evicted_total", len(selected))
        return selected

    def _create_or_get_branch_locked(
        self,
        execution_id: str,
        node_id: str,
        branch_id: str,
        parent_node_id: str | None,
        identity_authority: str,
        *,
        evicted_out: list[BranchState] | None = None,
    ) -> BranchState:
        execution_id = _internal_id(execution_id, "execution_id")
        node_id = _internal_id(node_id, "node_id")
        branch_id = _internal_id(branch_id, "branch_id")
        if parent_node_id is not None:
            parent_node_id = _internal_id(parent_node_id, "parent_node_id")
        key = self._branch_key(execution_id, node_id, branch_id)
        now = self.clock()
        branch = self.branches.get(key)
        if branch is None:
            if len(self.branches) >= self.max_branches:
                evicted = self._evict_oldest_locked(1)
                if not evicted:
                    self._inc("branch_capacity_fail_closed_total")
                    raise GraphError(
                        "execution_graph_capacity_exhausted",
                        "execution graph capacity is occupied by unresolved tool authority",
                    )
                if evicted_out is not None:
                    evicted_out.extend(evicted)
            branch = BranchState(execution_id, node_id, parent_node_id, branch_id, identity_authority, now, now)
            self.branches[key] = branch
            self._inc("branches_created_total")
        else:
            if parent_node_id and branch.parent_node_id and parent_node_id != branch.parent_node_id:
                raise GraphError("execution_graph_parent_conflict", "parent node conflicts with existing branch")
            if parent_node_id and not branch.parent_node_id:
                branch.parent_node_id = parent_node_id
            if identity_authority == "explicit":
                branch.identity_authority = "explicit"
            branch.updated_at = now
        return branch

    @staticmethod
    def _tool_results(request_body: dict[str, Any]) -> list[tuple[str, int, str]]:
        """Return only the current tool-result frontier, not the full transcript.

        OpenAI/Cursor requests replay historical ``role=tool`` messages on every
        turn.  Those closed transcript entries are context, not newly arriving
        deterministic evidence.  Requiring durable graph ownership for every
        historical tool message creates a correctness cliff once an old closed
        branch ages out of the bounded Execution Graph.

        The current result frontier is the trailing tool-result group.  A bounded
        number of trailing system/developer messages may follow it because clients
        can append non-conversational policy/context envelopes.  Any user/assistant
        message closes the prior tool-result frontier.

        Unknown IDs in the *current* frontier still fail closed in observe_request;
        historical tool transcript is never promoted to verified evidence merely
        because it remains in the prompt.
        """
        messages = request_body.get("messages")
        if not isinstance(messages, list):
            return []

        frontier: list[dict[str, Any]] = []
        idx = len(messages) - 1
        # Skip only non-conversational trailing policy/context roles.  They do not
        # reopen a completed user/assistant turn and carry no tool-result identity.
        while idx >= 0:
            message = messages[idx]
            if not isinstance(message, dict):
                break
            role = message.get("role")
            if role in {"system", "developer"}:
                idx -= 1
                continue
            if role != "tool":
                break
            frontier.append(message)
            idx -= 1

        if not frontier:
            return []
        frontier.reverse()

        out: list[tuple[str, int, str]] = []
        seen: dict[str, str] = {}
        for message in frontier:
            call_key, call_id_bytes = _opaque_tool_id(message.get("tool_call_id"))
            result_hash = _sha(_canonical(message.get("content")))
            if call_key in seen:
                if seen[call_key] != result_hash:
                    raise GraphError("execution_graph_conflicting_tool_result", "same tool_call_id has conflicting results in current result frontier")
                continue
            seen[call_key] = result_hash
            out.append((call_key, call_id_bytes, result_hash))
        return out

    def running_observation_bindings(self, request_body, explicit_identity_fields=None):
        request = _request_object(request_body)
        candidates = running.candidate_observations(request)
        if candidates:
            self._tool_results(request)  # validate raw duplicate IDs before any projection
        fingerprints = _transcript_action_fingerprints(request) if candidates else {}
        bindings = {}
        with self.lock:
            for key, entry in candidates.items():
                owners = self.call_index.get(key, set())
                if len(owners) != 1:
                    continue
                branch = self.branches[next(iter(owners))]
                if self._explicit_conflict(branch, explicit_identity_fields or {}):
                    continue
                call = branch.tool_calls[key]
                fp = fingerprints.get(key)
                baseline = call.running_observation
                if (call.status != "RESULT_OBSERVED" or fp is None
                        or fp["fingerprint_sha256"] != call.fingerprint_sha256
                        or not running.valid_record(baseline)
                        or call.result_sha256 != baseline["result_sha256"]):
                    continue
                if running.restore(entry["content"], baseline) is not None:
                    bindings[key] = dict(baseline)
        return bindings

    @staticmethod
    def _explicit_conflict(branch: BranchState, explicit_fields: Mapping[str, str]) -> bool:
        comparisons = {
            "execution_id": branch.execution_id,
            "node_id": branch.node_id,
            "branch_id": branch.branch_id,
            "parent_node_id": branch.parent_node_id or "",
        }
        return any(value and comparisons.get(name, "") != value for name, value in explicit_fields.items())

    @staticmethod
    def _receipt_identity_constraint(identity_constraint: Mapping[str, str] | None) -> dict[str, str]:
        """Keep only the signed identity fields the existing conflict rule compares.

        The caller supplies the verified execution_identity. Missing fields stay
        absent, so parent and partial identities keep the current comparison
        instead of gaining a default such as root or main.
        """
        raw = identity_constraint or {}
        constraint: dict[str, str] = {}
        for name in ("execution_id", "node_id", "branch_id", "parent_node_id"):
            value = raw.get(name)
            if isinstance(value, str) and value:
                constraint[name] = value
        return constraint

    def observe_request(
        self,
        *,
        execution_id: str,
        node_id: str,
        branch_id: str,
        parent_node_id: str | None,
        identity_authority: str,
        request_body: Mapping[str, Any] | bytes | bytearray | memoryview,
        explicit_identity_fields: Mapping[str, str] | None = None,
    ) -> dict[str, Any]:
        """Bind one request and atomically consume deterministic tool evidence."""
        request = _request_object(request_body)
        explicit = {str(k): str(v) for k, v in (explicit_identity_fields or {}).items() if v}
        if identity_authority == "explicit" and not explicit:
            explicit = {"execution_id": execution_id, "node_id": node_id, "branch_id": branch_id}
            if parent_node_id:
                explicit["parent_node_id"] = parent_node_id
        for name, value in explicit.items():
            _internal_id(value, name)
        _raw_observations = running.candidate_observations(request)
        _running_bindings = self.running_observation_bindings(request, explicit)
        request = running.project(request, _running_bindings)
        results = self._tool_results(request)
        _observations = running.candidate_observations(request)
        # Recompute transcript action fingerprints once per request so every
        # admitted result is compared against its authorized publication
        # fingerprint at ADMISSION time, not only at the effect checkpoint.
        transcript_fingerprints = _transcript_action_fingerprints(request) if results else {}
        now = self.clock()

        # Requests without a signed graph identity or tool results do not create a
        # branch.
        if not results and not explicit and identity_authority == "deterministic-request":
            return {
                "execution_id": _internal_id(execution_id, "execution_id"),
                "node_id": _internal_id(node_id, "node_id"),
                "branch_id": _internal_id(branch_id, "branch_id"),
                "parent_node_id": _internal_id(parent_node_id, "parent_node_id") if parent_node_id else None,
                "identity_authority": "deterministic-request",
                "identity_recovered": False,
                "identity_recovered_from_tool_call": False,
                "new_tool_results": 0,
                "idempotent_tool_results": 0,
                "tool_evidence_present": False,
                "user_explicit_retry": bool(RETRY_RE.search(_last_user_text(request))),
                "current_turn_target_reread": _current_turn_target_reread(request),
                "current_turn_requested_objects": _current_turn_requested_objects(request),
                "natural_language_repeat_review": _natural_language_repeat_review(request),
                "request_generation": 0,
                "evidence_generation": 0,
                "verified_tool_results": [],
                "new_verified_tool_results": [],
                "graph_persisted": False,
                "graph_neutral_bypass": True,
            }

        with self.lock:
            recovered = False
            evicted: list[BranchState] = []
            previous: BranchState | None = None
            created_key: str | None = None
            metrics_before = dict(self.metrics)
            waited_for_commit = False
            publish_wait_timed_out = False

            if results:
                # A fast client can submit the tool result immediately after it
                # receives the terminal tool-call event while the publishing thread
                # is still flushing the final transport frame and committing graph
                # authority. Wait briefly for that already-staged owner to become
                # PUBLISHED; never wait for unknown IDs or an UNSETTLED publication.
                deadline = time.monotonic() + self.publishing_result_wait_seconds
                while True:
                    owner_sets: list[set[str]] = []
                    for call_key, _size, _result_hash in results:
                        owners = set(self.call_index.get(call_key, set()))
                        if not owners:
                            self._inc("unknown_tool_results_total")
                            raise GraphError("execution_graph_unknown_tool_result", "tool result has no published tool-call owner")
                        if explicit:
                            matching = {key for key in owners if not self._explicit_conflict(self.branches[key], explicit)}
                            if not matching:
                                self._inc("cross_branch_tool_results_total")
                                raise GraphError("execution_graph_cross_branch_tool_result", "explicit request identity conflicts with tool-call owner")
                            owners = matching
                        owner_sets.append(owners)
                    common = set.intersection(*owner_sets) if owner_sets else set()
                    if not common:
                        self._inc("ambiguous_tool_results_total")
                        raise GraphError("execution_graph_ambiguous_tool_result", "tool results resolve to different branches")
                    if len(common) != 1:
                        self._inc("ambiguous_tool_results_total")
                        raise GraphError("execution_graph_ambiguous_tool_result", "tool_call_id is not uniquely owned")
                    owner_key = next(iter(common))
                    branch = self.branches[owner_key]
                    publishing = [
                        branch.tool_calls.get(call_key)
                        for call_key, _size, _result_hash in results
                        if branch.tool_calls.get(call_key) is not None
                        and branch.tool_calls[call_key].status == "PUBLISHING"
                    ]
                    if publishing:
                        remaining = deadline - time.monotonic()
                        if remaining > 0:
                            if not waited_for_commit:
                                self._inc("tool_result_publish_wait_total")
                                waited_for_commit = True
                            self.condition.wait(timeout=remaining)
                            continue
                        if waited_for_commit:
                            publish_wait_timed_out = True
                            self._inc("tool_result_publish_wait_timeout_total")
                    break
                previous = copy.deepcopy(branch)
                recovered = any((execution_id != branch.execution_id, node_id != branch.node_id, branch_id != branch.branch_id))
                execution_id, node_id, branch_id = branch.execution_id, branch.node_id, branch.branch_id
                parent_node_id = branch.parent_node_id
                identity_authority = "deterministic-tool-owner" if not explicit else "explicit+deterministic-tool-owner"
            else:
                created_key = self._branch_key(
                    _internal_id(execution_id, "execution_id"),
                    _internal_id(node_id, "node_id"),
                    _internal_id(branch_id, "branch_id"),
                )
                existing = self.branches.get(created_key)
                previous = copy.deepcopy(existing) if existing is not None else None
                try:
                    branch = self._create_or_get_branch_locked(
                        execution_id, node_id, branch_id, parent_node_id, identity_authority,
                        evicted_out=evicted,
                    )
                except Exception:
                    self.metrics = metrics_before
                    raise

            # Validate every result before mutating any call. This prevents one
            # valid result in a multi-result request from being consumed when a
            # later result is unknown, unsettled, or conflicting.
            actions: list[tuple[ToolCallState, str]] = []
            new_results = 0
            idempotent_results = 0
            try:
                for call_key, _size, result_hash in results:
                    call = branch.tool_calls.get(call_key)
                    if call is None:
                        self._inc("cross_branch_tool_results_total")
                        raise GraphError("execution_graph_cross_branch_tool_result", "tool result does not belong to resolved branch")
                    if call.status == "PUBLISHING":
                        self._inc("unsettled_tool_results_total")
                        raise GraphError("execution_graph_unsettled_tool_result", "tool call has not reached Inbound yet")
                    if call.status in {"DELIVERED_TO_INBOUND", "PUBLICATION_UNSETTLED"}:
                        # A verified result carrying this opaque tool_call_id is
                        # deterministic proof that the call reached Cursor/tool executor.
                        self._inc("tool_result_promoted_delivery_total")
                    # Admission-point action-fidelity gate. Applies to BOTH new
                    # and idempotent results: an idempotent result replay whose
                    # transcript action was rewritten must fail closed too.
                    transcript_entry = transcript_fingerprints.get(call_key)
                    if transcript_entry is None:
                        # No assistant tool_call for this id in the transcript.
                        # Not admissible as a mismatch (nothing to compare); the
                        # mandatory effect checkpoint remains the backstop and
                        # fails closed on transcript_binding_missing.
                        self._inc("admission_action_binding_missing_total")
                    elif transcript_entry["fingerprint_sha256"] != call.fingerprint_sha256:
                        self._inc("action_fingerprint_mismatch_total")
                        raise GraphError(
                            "execution_graph_action_fingerprint_mismatch",
                            "tool result admission rejected: transcript action fingerprint does not match the authorized publication",
                            details=_admission_mismatch_details(
                                call_key, call, transcript_entry, transcript_fingerprints, branch,
                            ),
                        )
                    else:
                        self._inc("admission_fingerprint_checked_total")
                    if call.result_sha256 is not None:
                        if call.result_sha256 != result_hash:
                            observed = _raw_observations.get(call_key)
                            restored = (running.restore(observed["content"], call.running_observation)
                                        if observed is not None else None)
                            if (restored is not None and transcript_entry is not None
                                    and call.result_sha256 == running.digest(restored)):
                                _running_bindings[call_key] = dict(call.running_observation)
                                result_hash = call.result_sha256
                            elif (observed is not None and transcript_entry is not None
                                    and running.valid_record(call.running_observation)
                                    and call.result_sha256 == call.running_observation["result_sha256"]):
                                # A changed resource/status/payload is new input to the
                                # next model turn, never a RunStep finalize/cancel signal.
                                incoming = observed.get("record")
                                retired = call.running_observation.get("retired_stable_sha256", [])
                                if incoming and incoming["stable_sha256"] in retired:
                                    raise GraphError("execution_graph_stale_running_observation", "superseded running resource cannot reopen an earlier observation")
                                if incoming and len(retired) >= 8:
                                    raise GraphError("execution_graph_running_observation_revision_limit", "running resource revision bound reached")
                                actions.append((call, result_hash))
                                continue
                            else:
                                self._inc("conflicting_tool_results_total")
                                raise GraphError("execution_graph_conflicting_tool_result", "tool result conflicts with previously observed result")
                        idempotent_results += 1
                    else:
                        actions.append((call, result_hash))

                request = running.project(request, _running_bindings)
                results = self._tool_results(request)
                _observations = running.candidate_observations(request)
                branch.request_generation += 1
                branch.last_request_at = now
                branch.updated_at = now
                planned: list[tuple[Any, str, dict[str, Any] | None, dict[str, Any] | None]] = []
                for call, result_hash in actions:
                    observation = _observations.get(call.tool_call_key)
                    previous_running = call.running_observation
                    running_rec = (dict(observation["record"])
                        if observation is not None and observation["record"] is not None
                        and transcript_fingerprints.get(call.tool_call_key) is not None else None)
                    planned.append((call, result_hash, running_rec, previous_running if isinstance(previous_running, dict) else None))
                prepared_ids: list[str] = []
                persist_outcome = "uncommitted"
                branch_digest = progress_branch_key(
                    execution_id=branch.execution_id, node_id=branch.node_id, branch_id=branch.branch_id,
                )
                try:
                    for call, result_hash, running_rec, _previous_running in planned:
                        if running_rec is not None:
                            continue
                        if self.effect_evidence_store is None:
                            raise GraphError(
                                "execution_graph_effect_evidence_store_missing",
                                "verified driving results require a bound effect evidence store",
                            )
                        bundle = transcript_excerpt_for_call(request, tool_call_id_sha256=call.tool_call_key)
                        if bundle is None:
                            raise GraphError(
                                "execution_graph_effect_excerpt_missing",
                                "verified result has no reconstructible excerpt at Graph commit",
                            )
                        if bundle["result_sha256"] != result_hash:
                            raise GraphError(
                                "execution_graph_effect_excerpt_hash_mismatch",
                                "excerpt source hash does not match the verified result hash",
                            )
                        sample_id = effect_sample_id(
                            branch_key=branch_digest,
                            tool_call_id_sha256=call.tool_call_key,
                            result_sha256=result_hash,
                        )
                        rec = self.effect_evidence_store.prepare(
                            branch_key=branch_digest,
                            sample_id=sample_id,
                            tool_call_id_sha256=call.tool_call_key,
                            execution_id=branch.execution_id,
                            node_id=branch.node_id,
                            branch_id=branch.branch_id,
                            fingerprint_sha256=call.fingerprint_sha256,
                            name_sha256=call.name_sha256,
                            arguments_sha256=call.arguments_sha256,
                            result_sha256=result_hash,
                            source_sha256=bundle["source_sha256"],
                            excerpt_sha256=bundle["excerpt_sha256"],
                            excerpt=bundle["excerpt"],
                            truncated=bool(bundle["truncated"]),
                        )
                        prepared_ids.append(str(rec["object_id"]))
                        call.evidence_object_id = str(rec["object_id"])
                        call.evidence_excerpt_sha256 = str(rec["excerpt_sha256"])
                        call.evidence_source_sha256 = str(rec["source_sha256"])
                        call.evidence_truncated = bool(rec["truncated"])
                    persist_outcome = "prepared"
                    for call, result_hash, running_rec, previous_running in planned:
                        call.running_observation = running_rec
                        if call.running_observation and previous_running:
                            call.running_observation["retired_stable_sha256"] = [
                                *previous_running.get("retired_stable_sha256", []), previous_running["stable_sha256"]]
                        call.result_sha256 = result_hash
                        call.result_observed_at = now
                        call.result_authority = "deterministic"
                        _classify_new_object_receipt(call, request, result_hash)
                        call.status = "RESULT_OBSERVED"
                        admitted_entry = transcript_fingerprints.get(call.tool_call_key)
                        call.admission_fingerprint_sha256 = (
                            admitted_entry["fingerprint_sha256"] if admitted_entry is not None else None
                        )
                        call.admission_fingerprint_observed_at = now
                        if call.running_observation is None:
                            branch.evidence_generation += 1
                            branch.last_evidence_at = now
                            new_results += 1
                        else:
                            self._inc("running_observation_first_or_structural_total")
                    try:
                        self._persist_locked()
                    except GraphPersistUncertain as exc:
                        persist_outcome = "uncertain"
                        if self.effect_evidence_store is not None and prepared_ids:
                            self.effect_evidence_store.mark_committed(prepared_ids)
                        self._inc("persistence_uncertain_total")
                        raise GraphError(
                            "execution_graph_commit_uncertain",
                            "graph state replace completed but directory durability is unconfirmed",
                        ) from exc
                    persist_outcome = "committed"
                    if self.effect_evidence_store is not None:
                        self.effect_evidence_store.mark_committed(prepared_ids)
                except GraphError:
                    if persist_outcome == "prepared" and self.effect_evidence_store is not None and prepared_ids:
                        self.effect_evidence_store.abort_prepared(prepared_ids)
                    raise
                except Exception:
                    if persist_outcome in {"uncommitted", "prepared"} and self.effect_evidence_store is not None and prepared_ids:
                        self.effect_evidence_store.abort_prepared(prepared_ids)
                    raise
            except Exception as exc:
                keep_memory = isinstance(exc, GraphError) and exc.code == "execution_graph_commit_uncertain"
                if not keep_memory:
                    self.metrics = metrics_before
                    if previous is not None:
                        self.branches[previous.key] = previous
                    elif created_key is not None:
                        self.branches.pop(created_key, None)
                    for item in evicted:
                        self.branches[item.key] = item
                    self._reindex_locked()
                if isinstance(exc, GraphError):
                    # Reapply only the safe diagnostic counter for the rejected request.
                    counter = {
                        "execution_graph_cross_branch_tool_result": "cross_branch_tool_results_total",
                        "execution_graph_unsettled_tool_result": "unsettled_tool_results_total",
                        "execution_graph_conflicting_tool_result": "conflicting_tool_results_total",
                        "execution_graph_action_fingerprint_mismatch": "action_fingerprint_mismatch_total",
                    }.get(exc.code)
                    if counter:
                        self._inc(counter)
                    if waited_for_commit:
                        self._inc("tool_result_publish_wait_total")
                    if publish_wait_timed_out:
                        self._inc("tool_result_publish_wait_timeout_total")
                    raise
                if isinstance(exc, EffectEvidenceError):
                    raise GraphError(exc.code, exc.message) from exc
                self._inc("persistence_failures_total")
                raise GraphError("execution_graph_persistence_failed", f"cannot persist request evidence: {type(exc).__name__}") from exc

            if new_results:
                self._inc("tool_results_observed_total", new_results)
            if idempotent_results:
                self._inc("idempotent_tool_results_total", idempotent_results)
            if recovered:
                self._inc("identity_recovered_total")
            return {
                "execution_id": branch.execution_id,
                "node_id": branch.node_id,
                "branch_id": branch.branch_id,
                "parent_node_id": branch.parent_node_id,
                "identity_authority": identity_authority,
                "identity_recovered": recovered,
                "identity_recovered_from_tool_call": recovered,
                "new_tool_results": new_results,
                "idempotent_tool_results": idempotent_results,
                "tool_evidence_present": branch.evidence_generation > 0,
                "user_explicit_retry": bool(RETRY_RE.search(_last_user_text(request))),
                "current_turn_target_reread": _current_turn_target_reread(request),
                "current_turn_requested_objects": _current_turn_requested_objects(request),
                "natural_language_repeat_review": _natural_language_repeat_review(request),
                "request_generation": branch.request_generation,
                "evidence_generation": branch.evidence_generation,
                # Per-request provenance closure: every listed identity has been
                # individually matched to a published tool owner and an observed
                # result hash above. Branch-global evidence_generation is not a
                # substitute for this list.
                "running_observation_bindings": _running_bindings,
                "verified_tool_results": [
                    {
                        "observation_kind": "running" if branch.tool_calls[call_key].running_observation else "result",
                        "tool_call_id_sha256": call_key,
                        "result_sha256": result_hash,
                        "fingerprint_sha256": branch.tool_calls[call_key].fingerprint_sha256,
                        "authority": "deterministic-tool-owner",
                        "evidence_object_id": branch.tool_calls[call_key].evidence_object_id,
                        "excerpt_sha256": branch.tool_calls[call_key].evidence_excerpt_sha256,
                        "source_sha256": branch.tool_calls[call_key].evidence_source_sha256,
                        "truncated": branch.tool_calls[call_key].evidence_truncated,
                    }
                    for call_key, _size, result_hash in results
                ],
                "new_verified_tool_results": [
                    {
                        "tool_call_id_sha256": call.tool_call_key,
                        "result_sha256": result_hash,
                        "fingerprint_sha256": call.fingerprint_sha256,
                        "authority": "deterministic-tool-owner",
                        "evidence_object_id": call.evidence_object_id,
                        "excerpt_sha256": call.evidence_excerpt_sha256,
                        "source_sha256": call.evidence_source_sha256,
                        "truncated": call.evidence_truncated,
                    }
                    for call, result_hash in actions if call.running_observation is None
                ],
                "graph_persisted": True,
                "graph_neutral_bypass": False,
            }

    def resolve_tool_result_identity(
        self,
        *,
        request_body: Mapping[str, Any] | bytes | bytearray | memoryview,
        explicit_identity_fields: Mapping[str, str] | None = None,
    ) -> dict[str, Any] | None:
        """Read-only owner resolution used before RunLedger expiry preflight.

        This method never consumes a tool result or changes graph state.  It may
        scan bounded retained audit state for ABANDONED_EXPIRED calls after their
        hot-index entry was released, allowing a headerless late result to still
        resolve the logical AgentRun and receive the authoritative RunLedger 410.
        """
        request = _request_object(request_body)
        request = running.project(request, self.running_observation_bindings(request, explicit_identity_fields))
        results = self._tool_results(request)
        if not results:
            return None
        _pending = running.candidate_observations(request)
        explicit = {str(k): str(v) for k, v in (explicit_identity_fields or {}).items() if v}
        with self.lock:
            owner_sets: list[set[str]] = []
            for call_key, _size, _result_hash in results:
                owners = set(self.call_index.get(call_key, set()))
                if not owners:
                    # Reconciliation releases the hot owner index. Retained
                    # bounded audit rows remain searchable only on this rare
                    # late-result preflight path.
                    owners = {
                        branch_key
                        for branch_key, branch in self.branches.items()
                        if call_key in branch.tool_calls
                        and branch.tool_calls[call_key].status == "ABANDONED_EXPIRED"
                    }
                if explicit:
                    owners = {key for key in owners if not self._explicit_conflict(self.branches[key], explicit)}
                if not owners:
                    return None
                owner_sets.append(owners)
            common = set.intersection(*owner_sets) if owner_sets else set()
            if len(common) != 1:
                return None
            branch = self.branches[next(iter(common))]
            unobserved_results = 0
            observed_matching_results = 0
            conflicting_results = 0
            for call_key, _size, result_hash in results:
                call = branch.tool_calls.get(call_key)
                if call is None or call.result_sha256 is None:
                    if not (_pending.get(call_key) or {}).get("record"):
                        unobserved_results += 1
                elif call.result_sha256 == result_hash:
                    observed_matching_results += 1
                else:
                    conflicting_results += 1
            return {
                "execution_id": branch.execution_id,
                "node_id": branch.node_id,
                "branch_id": branch.branch_id,
                "parent_node_id": branch.parent_node_id,
                "identity_authority": "deterministic-tool-owner-preflight",
                # Publication identity is the cross-store provenance handle.  The
                # Execution Graph proves opaque tool-call ownership; RunLedger
                # remains authoritative for the RunStep/AgentRun lifecycle that
                # authorized each publication.
                "publication_ids": sorted({
                    branch.tool_calls[call_key].publication_id
                    for call_key, _size, _result_hash in results
                }),
                # Read-only novelty is needed by RunLedger before graph
                # mutation. Only a genuinely new verified frontier may retire a
                # budget-exhausted AgentRun. Exact retries and re-attachments
                # must stay in their existing authority epoch.
                "unobserved_tool_result_count": unobserved_results,
                "observed_matching_tool_result_count": observed_matching_results,
                "conflicting_tool_result_count": conflicting_results,
                "has_unobserved_tool_results": unobserved_results > 0,
            }

    def observe_expired_tool_context(
        self,
        *,
        request_body: Mapping[str, Any] | bytes | bytearray | memoryview,
        explicit_identity_fields: Mapping[str, str] | None = None,
    ) -> dict[str, Any]:
        """Validate an expired tool frontier as context without restoring authority.

        The call IDs must still resolve to one retained branch. Only calls already
        abandoned by AgentRun expiry or results previously observed with the same
        hash are eligible. No graph generation, result authority, or progress
        evidence is created on this path.
        """
        request = _request_object(request_body)
        request = running.project(request, self.running_observation_bindings(request, explicit_identity_fields))
        results = self._tool_results(request)
        if not results:
            raise GraphError(
                "execution_graph_expired_context_missing",
                "expired tool context requires a trailing tool-result frontier",
            )
        transcript_fingerprints = _transcript_action_fingerprints(request)
        resolved = self.resolve_tool_result_identity(
            request_body=request,
            explicit_identity_fields=explicit_identity_fields,
        )
        if resolved is None:
            raise GraphError(
                "execution_graph_unknown_expired_tool_context",
                "expired tool context has no retained published owner",
            )
        key = self._branch_key(
            str(resolved["execution_id"]),
            str(resolved["node_id"]),
            str(resolved["branch_id"]),
        )
        with self.lock:
            branch = self.branches.get(key)
            if branch is None:
                raise GraphError(
                    "execution_graph_unknown_expired_tool_context",
                    "expired tool context branch is no longer retained",
                )
            for call_key, _size, result_hash in results:
                call = branch.tool_calls.get(call_key)
                if call is None:
                    raise GraphError(
                        "execution_graph_unknown_expired_tool_context",
                        "expired tool context call is no longer retained",
                    )
                # A historical/context-only frontier whose transcript action was
                # rewritten is rejected identically to the live path.
                transcript_entry = transcript_fingerprints.get(call_key)
                if transcript_entry is None:
                    self._inc("admission_action_binding_missing_total")
                elif transcript_entry["fingerprint_sha256"] != call.fingerprint_sha256:
                    self._inc("action_fingerprint_mismatch_total")
                    raise GraphError(
                        "execution_graph_action_fingerprint_mismatch",
                        "expired tool context rejected: transcript action fingerprint does not match the authorized publication",
                        details=_admission_mismatch_details(
                            call_key, call, transcript_entry, transcript_fingerprints, branch,
                        ),
                    )
                else:
                    self._inc("admission_fingerprint_checked_total")
                if call.status == "RESULT_OBSERVED":
                    if call.result_sha256 != result_hash:
                        raise GraphError(
                            "execution_graph_conflicting_tool_result",
                            "historical tool context conflicts with the observed result",
                        )
                    continue
                if call.status != "ABANDONED_EXPIRED":
                    raise GraphError(
                        "execution_graph_active_tool_context_requires_live_run",
                        "active tool authority cannot cross an AgentRun lifecycle boundary",
                    )
            self._inc("expired_tool_context_resume_total")
            return {
                "execution_id": branch.execution_id,
                "node_id": branch.node_id,
                "branch_id": branch.branch_id,
                "parent_node_id": branch.parent_node_id,
                "identity_authority": "expired-tool-audit-context",
                "identity_recovered": True,
                "identity_recovered_from_tool_call": True,
                "new_tool_results": 0,
                "idempotent_tool_results": 0,
                "historical_tool_context_count": len(results),
                "tool_evidence_present": branch.evidence_generation > 0,
                "user_explicit_retry": bool(RETRY_RE.search(_last_user_text(request))),
                "current_turn_target_reread": _current_turn_target_reread(request),
                "current_turn_requested_objects": _current_turn_requested_objects(request),
                "natural_language_repeat_review": _natural_language_repeat_review(request),
                "request_generation": branch.request_generation,
                "evidence_generation": branch.evidence_generation,
                "verified_tool_results": [],
                "new_verified_tool_results": [],
                "graph_persisted": False,
                "graph_neutral_bypass": False,
                "expired_tool_context_only": True,
            }

    @staticmethod
    def _normalize_closed_calls(calls: Iterable[Any]) -> list[tuple[str, str, str, str]] | None:
        """One fact per opaque call. Identical repeats collapse; conflicts reject the group."""
        seen: dict[str, tuple[str, str, str]] = {}
        order: list[str] = []
        for item in calls:
            if not isinstance(item, Mapping):
                return None
            key = str(item.get("tool_call_key") or "")
            result_hash = str(item.get("result_sha256") or "")
            publication_id = str(item.get("publication_id") or "")
            fingerprint = str(item.get("fingerprint_sha256") or "")
            if not key or not result_hash or not publication_id or not fingerprint:
                return None
            previous = seen.get(key)
            if previous is None:
                seen[key] = (result_hash, publication_id, fingerprint)
                order.append(key)
            elif previous != (result_hash, publication_id, fingerprint):
                return None
        return [(key, *seen[key]) for key in order]

    @staticmethod
    def _closed_plan_matches(fresh: Mapping[str, Any], plan: Mapping[str, Any]) -> bool:
        if fresh.get("admissible") is not True or plan.get("admissible") is not True:
            return False
        if (
            str(fresh.get("execution_id")),
            str(fresh.get("node_id")),
            str(fresh.get("branch_id")),
        ) != (
            str(plan.get("execution_id") or ""),
            str(plan.get("node_id") or ""),
            str(plan.get("branch_id") or ""),
        ):
            return False
        fresh_ids = list(fresh.get("publication_ids") or [])
        plan_ids = sorted({str(item) for item in (plan.get("publication_ids") or []) if isinstance(item, str) and item})
        if fresh_ids != plan_ids:
            return False
        left = ExecutionGraphStore._normalize_closed_calls(fresh.get("calls") or [])
        right = ExecutionGraphStore._normalize_closed_calls(plan.get("calls") or [])
        return left is not None and left == right

    def _assess_closed_tool_receipt_locked(
        self,
        request: Mapping[str, Any],
        identity_constraint: Mapping[str, str] | None = None,
    ) -> dict[str, Any] | None:
        """Bounded closed-group assessment. Caller holds the Graph lock.

        The same rules serve discovery and the commit-time recheck. A duplicate
        opaque id with the same result is one call. A conflicting result, mixed
        owner, or non-unique owner rejects the whole group.
        """
        try:
            if self._tool_results(request):
                return None
        except GraphError:
            return None
        messages = request.get("messages")
        if not isinstance(messages, list):
            return None
        idx = len(messages) - 1
        while idx >= 0:
            message = messages[idx]
            if not isinstance(message, dict):
                return None
            if message.get("role") in {"system", "developer"}:
                idx -= 1
                continue
            break
        if idx < 0 or messages[idx].get("role") != "user":
            return None
        grouped: list[tuple[int, dict[str, Any]]] = []
        cursor = idx - 1
        while cursor >= 0:
            message = messages[cursor]
            if not isinstance(message, dict) or message.get("role") != "tool":
                break
            grouped.append((cursor, message))
            cursor -= 1
        if not grouped:
            return None
        if len(grouped) > 64:
            return {"admissible": False, "reason": "closed_receipt_group_unbounded"}
        grouped.reverse()
        parsed: list[dict[str, Any]] = []
        seen: dict[str, str] = {}
        for index, message in grouped:
            try:
                call_key, _call_bytes = _opaque_tool_id(message.get("tool_call_id"))
            except GraphError:
                return {"admissible": False, "reason": "closed_receipt_unknown"}
            result_hash = _sha(_canonical(message.get("content")))
            previous = seen.get(call_key)
            if previous is not None:
                if previous != result_hash:
                    return {"admissible": False, "reason": "closed_receipt_conflict"}
                continue
            seen[call_key] = result_hash
            parsed.append({
                "message_index": index,
                "tool_call_key": call_key,
                "result_sha256": result_hash,
            })
        fingerprints = _transcript_action_fingerprints(request)
        owner_keys: list[str] = []
        for item in parsed:
            hot = set(self.call_index.get(item["tool_call_key"], set()))
            if not hot:
                abandoned = False
                for branch in self.branches.values():
                    call = branch.tool_calls.get(item["tool_call_key"])
                    if call is not None and call.status == "ABANDONED_EXPIRED":
                        abandoned = True
                        break
                if abandoned:
                    return {"admissible": False, "reason": "closed_receipt_expired"}
                return {"admissible": False, "reason": "closed_receipt_unknown"}
            if len(hot) != 1:
                return {"admissible": False, "reason": "closed_receipt_ambiguous"}
            owner_keys.append(next(iter(hot)))
        if len(set(owner_keys)) != 1:
            return {"admissible": False, "reason": "closed_receipt_mixed_owner"}
        branch = self.branches[owner_keys[0]]
        # The request constraint is the signed execution_identity, not the plan
        # and not this branch's stored owner. A mismatch rejects the whole
        # closed group before any call is treated as admissible.
        constraint = self._receipt_identity_constraint(identity_constraint)
        if constraint and self._explicit_conflict(branch, constraint):
            return {"admissible": False, "reason": "closed_receipt_identity_conflict"}
        publication_ids: list[str] = []
        calls: list[dict[str, Any]] = []
        new_count = 0
        for item in parsed:
            call = branch.tool_calls.get(item["tool_call_key"])
            if call is None:
                return {"admissible": False, "reason": "closed_receipt_cross_branch"}
            fingerprint = fingerprints.get(item["tool_call_key"])
            if fingerprint is None or fingerprint["fingerprint_sha256"] != call.fingerprint_sha256:
                return {"admissible": False, "reason": "closed_receipt_fingerprint"}
            if call.status == "ABANDONED_EXPIRED":
                return {"admissible": False, "reason": "closed_receipt_expired"}
            if call.status == "RESULT_OBSERVED":
                if call.result_sha256 != item["result_sha256"]:
                    return {"admissible": False, "reason": "closed_receipt_conflict"}
            elif call.status != "PUBLISHED":
                return {"admissible": False, "reason": "closed_receipt_unconfirmed"}
            else:
                new_count += 1
            if not call.publication_id:
                return {"admissible": False, "reason": "closed_receipt_unconfirmed"}
            publication_ids.append(str(call.publication_id))
            calls.append({
                "message_index": item["message_index"],
                "tool_call_key": item["tool_call_key"],
                "result_sha256": item["result_sha256"],
                "publication_id": str(call.publication_id),
                "fingerprint_sha256": call.fingerprint_sha256,
            })
        return {
            "admissible": True,
            "reason": None,
            "execution_id": branch.execution_id,
            "node_id": branch.node_id,
            "branch_id": branch.branch_id,
            "branch_key": progress_branch_key(
                execution_id=branch.execution_id,
                node_id=branch.node_id,
                branch_id=branch.branch_id,
            ),
            "publication_ids": sorted(set(publication_ids)),
            "calls": calls,
            "new_count": new_count,
        }

    def peek_closed_tool_receipt(
        self,
        request_body: Mapping[str, Any] | bytes | bytearray | memoryview,
        *,
        identity_constraint: Mapping[str, str] | None = None,
    ) -> dict[str, Any] | None:
        """Read-only plan for the tool group immediately before the last user.

        This runs only when the current frontier is empty. It does not scan
        older history, delete the user, or write Graph, ledger, or identity.
        A non-admissible plan rejects receipt authority and must not become a
        failure of the new user request.
        """
        request = _request_object(request_body)
        with self.lock:
            return self._assess_closed_tool_receipt_locked(request, identity_constraint)

    def bind_closed_tool_receipt(
        self,
        request_body: Mapping[str, Any] | bytes | bytearray | memoryview,
        plan: Mapping[str, Any],
        *,
        identity_constraint: Mapping[str, str] | None = None,
    ) -> dict[str, Any]:
        """Re-read the closed group under the Graph lock without committing it.

        A candidate plan is not authority. If the live group is no longer the
        same unique owner and publication set, the old plan is rejected and is
        not replaced by the new owner.
        """
        request = _request_object(request_body)
        with self.lock:
            fresh = self._assess_closed_tool_receipt_locked(request, identity_constraint)
            if not isinstance(fresh, dict) or fresh.get("admissible") is not True:
                if isinstance(fresh, dict):
                    return fresh
                return {"admissible": False, "reason": "closed_receipt_unknown"}
            if not self._closed_plan_matches(fresh, plan):
                return {"admissible": False, "reason": "closed_receipt_stale_plan"}
            return fresh

    def commit_closed_tool_receipt(
        self,
        *,
        plan: Mapping[str, Any],
        request_body: Mapping[str, Any] | bytes | bytearray | memoryview,
        lifecycle_assert: Any,
        identity_constraint: Mapping[str, str] | None = None,
    ) -> dict[str, Any]:
        """Commit a peeked receipt onto its published branch.

        Does not advance request generation or request activity. The caller
        holds the RunLedger barrier and passes lifecycle_assert, which this
        method calls immediately before the irreversible Graph replace.
        """
        request = _request_object(request_body)
        fingerprints = _transcript_action_fingerprints(request)
        with self.lock:
            fresh = self._assess_closed_tool_receipt_locked(request, identity_constraint)
            if not isinstance(fresh, dict) or fresh.get("admissible") is not True:
                reason = str((fresh or {}).get("reason") or "closed_receipt_unknown")
                return {"admitted": False, "reason": reason, "graph_persisted": False}
            if not self._closed_plan_matches(fresh, plan):
                return {"admitted": False, "reason": "closed_receipt_stale_plan", "graph_persisted": False}
            if self._normalize_closed_calls(fresh.get("calls") or []) is None:
                return {"admitted": False, "reason": "closed_receipt_conflict", "graph_persisted": False}
            branch_key = self._branch_key(
                str(fresh["execution_id"]), str(fresh["node_id"]), str(fresh["branch_id"]),
            )
            branch = self.branches.get(branch_key)
            if branch is None:
                return {"admitted": False, "reason": "closed_receipt_unknown", "graph_persisted": False}
            previous = copy.deepcopy(branch)
            metrics_before = dict(self.metrics)
            prepared_ids: list[str] = []
            persist_outcome = "uncommitted"
            now = self.clock()
            try:
                actions: list[tuple[ToolCallState, str]] = []
                seen_actions: dict[str, str] = {}
                for item in fresh.get("calls") or []:
                    if not isinstance(item, Mapping):
                        return self._closed_receipt_reject(branch_key, previous, metrics_before, prepared_ids, "closed_receipt_unknown")
                    call = branch.tool_calls.get(str(item.get("tool_call_key")))
                    result_hash = str(item.get("result_sha256") or "")
                    if call is None:
                        return self._closed_receipt_reject(branch_key, previous, metrics_before, prepared_ids, "closed_receipt_cross_branch")
                    transcript_entry = fingerprints.get(call.tool_call_key)
                    if transcript_entry is None or transcript_entry["fingerprint_sha256"] != call.fingerprint_sha256:
                        self._inc("action_fingerprint_mismatch_total")
                        return self._closed_receipt_reject(branch_key, previous, metrics_before, prepared_ids, "closed_receipt_fingerprint")
                    self._inc("admission_fingerprint_checked_total")
                    prior_result = seen_actions.get(call.tool_call_key)
                    if prior_result is not None:
                        if prior_result != result_hash:
                            self._inc("conflicting_tool_results_total")
                            return self._closed_receipt_reject(branch_key, previous, metrics_before, prepared_ids, "closed_receipt_conflict")
                        continue
                    seen_actions[call.tool_call_key] = result_hash
                    if call.status == "RESULT_OBSERVED":
                        if call.result_sha256 != result_hash:
                            self._inc("conflicting_tool_results_total")
                            return self._closed_receipt_reject(branch_key, previous, metrics_before, prepared_ids, "closed_receipt_conflict")
                        continue
                    if call.status != "PUBLISHED":
                        return self._closed_receipt_reject(branch_key, previous, metrics_before, prepared_ids, "closed_receipt_unconfirmed")
                    actions.append((call, result_hash))
                branch_digest = progress_branch_key(
                    execution_id=branch.execution_id, node_id=branch.node_id, branch_id=branch.branch_id,
                )
                if not actions:
                    return {
                        "admitted": True,
                        "idempotent": True,
                        "reason": None,
                        "graph_persisted": False,
                        "new_results": 0,
                        "branch_key": branch_digest,
                        "execution_id": branch.execution_id,
                        "node_id": branch.node_id,
                        "branch_id": branch.branch_id,
                        "evidence_generation": int(branch.evidence_generation),
                        "request_generation": int(branch.request_generation),
                        "verified_tool_results": self._closed_receipt_records(branch, fresh),
                    }
                for call, result_hash in actions:
                    if self.effect_evidence_store is None:
                        raise GraphError("execution_graph_effect_evidence_store_missing", "verified driving results require a bound effect evidence store")
                    bundle = transcript_excerpt_for_call(request, tool_call_id_sha256=call.tool_call_key)
                    if bundle is None:
                        raise GraphError("execution_graph_effect_excerpt_missing", "verified result has no reconstructible excerpt at Graph commit")
                    if bundle["result_sha256"] != result_hash:
                        raise GraphError("execution_graph_effect_excerpt_hash_mismatch", "excerpt source hash does not match the verified result hash")
                    sample_id = effect_sample_id(
                        branch_key=branch_digest, tool_call_id_sha256=call.tool_call_key, result_sha256=result_hash,
                    )
                    rec = self.effect_evidence_store.prepare(
                        branch_key=branch_digest,
                        sample_id=sample_id,
                        tool_call_id_sha256=call.tool_call_key,
                        execution_id=branch.execution_id,
                        node_id=branch.node_id,
                        branch_id=branch.branch_id,
                        fingerprint_sha256=call.fingerprint_sha256,
                        name_sha256=call.name_sha256,
                        arguments_sha256=call.arguments_sha256,
                        result_sha256=result_hash,
                        source_sha256=bundle["source_sha256"],
                        excerpt_sha256=bundle["excerpt_sha256"],
                        excerpt=bundle["excerpt"],
                        truncated=bool(bundle["truncated"]),
                    )
                    prepared_ids.append(str(rec["object_id"]))
                    call.evidence_object_id = str(rec["object_id"])
                    call.evidence_excerpt_sha256 = str(rec["excerpt_sha256"])
                    call.evidence_source_sha256 = str(rec["source_sha256"])
                    call.evidence_truncated = bool(rec["truncated"])
                persist_outcome = "prepared"
                for call, result_hash in actions:
                    admitted_entry = fingerprints.get(call.tool_call_key)
                    call.result_sha256 = result_hash
                    call.result_observed_at = now
                    call.result_authority = "deterministic"
                    _classify_new_object_receipt(call, request, result_hash)
                    call.status = "RESULT_OBSERVED"
                    call.admission_fingerprint_sha256 = admitted_entry["fingerprint_sha256"] if admitted_entry is not None else None
                    call.admission_fingerprint_observed_at = now
                    branch.evidence_generation += 1
                    branch.last_evidence_at = now
                try:
                    again = self._assess_closed_tool_receipt_locked(request, identity_constraint)
                    if not isinstance(again, dict) or again.get("admissible") is not True:
                        return self._closed_receipt_reject(
                            branch_key, previous, metrics_before, prepared_ids,
                            str((again or {}).get("reason") or "closed_receipt_unknown"),
                        )
                    if not self._closed_plan_matches(again, plan) or list(again.get("publication_ids") or []) != list(fresh.get("publication_ids") or []):
                        return self._closed_receipt_reject(branch_key, previous, metrics_before, prepared_ids, "closed_receipt_stale_plan")
                    lifecycle_assert()
                    self._persist_locked()
                except GraphPersistUncertain as exc:
                    persist_outcome = "uncertain"
                    if self.effect_evidence_store is not None and prepared_ids:
                        self.effect_evidence_store.mark_committed(prepared_ids)
                    self._inc("persistence_uncertain_total")
                    raise GraphError(
                        "execution_graph_commit_uncertain",
                        "graph state replace completed but directory durability is unconfirmed",
                    ) from exc
                persist_outcome = "committed"
                if self.effect_evidence_store is not None:
                    self.effect_evidence_store.mark_committed(prepared_ids)
                self._inc("closed_tool_receipt_admitted_total", len(actions))
                return {
                    "admitted": True,
                    "idempotent": False,
                    "reason": None,
                    "graph_persisted": True,
                    "new_results": len(actions),
                    "branch_key": branch_digest,
                    "execution_id": branch.execution_id,
                    "node_id": branch.node_id,
                    "branch_id": branch.branch_id,
                    "evidence_generation": int(branch.evidence_generation),
                    "request_generation": int(branch.request_generation),
                    "verified_tool_results": self._closed_receipt_records(branch, fresh),
                }
            except Exception as exc:
                reason = getattr(exc, "closed_receipt_reason", None)
                if persist_outcome == "uncertain":
                    raise
                if persist_outcome == "committed":
                    raise
                if prepared_ids and self.effect_evidence_store is not None:
                    self.effect_evidence_store.abort_prepared(prepared_ids)
                self.branches[branch_key] = previous
                self.metrics = metrics_before
                self._reindex_locked()
                if reason is not None:
                    return {"admitted": False, "reason": str(reason), "graph_persisted": False}
                if isinstance(exc, EffectEvidenceError):
                    raise GraphError(exc.code, exc.message) from exc
                raise

    def _closed_receipt_reject(self, branch_key, previous, metrics_before, prepared_ids, reason: str) -> dict[str, Any]:
        if prepared_ids and self.effect_evidence_store is not None:
            self.effect_evidence_store.abort_prepared(prepared_ids)
        self.branches[branch_key] = previous
        self.metrics = metrics_before
        self._reindex_locked()
        return {"admitted": False, "reason": reason, "graph_persisted": False}

    @staticmethod
    def _closed_receipt_records(branch: BranchState, plan: Mapping[str, Any]) -> list[dict[str, Any]]:
        records = []
        for item in plan.get("calls") or []:
            if not isinstance(item, Mapping):
                continue
            call = branch.tool_calls.get(str(item.get("tool_call_key")))
            if call is None or call.status != "RESULT_OBSERVED" or not call.evidence_object_id or call.result_sha256 is None:
                continue
            records.append({
                "tool_call_id_sha256": call.tool_call_key,
                "result_sha256": call.result_sha256,
                "fingerprint_sha256": call.fingerprint_sha256,
                "evidence_object_id": call.evidence_object_id,
                "excerpt_sha256": call.evidence_excerpt_sha256,
                "source_sha256": call.evidence_source_sha256,
                "truncated": call.evidence_truncated,
            })
        return records

    def candidate_signals(
        self,
        *,
        execution_id: str,
        node_id: str,
        branch_id: str,
        candidate_tool_calls: Iterable[Any],
        candidate_text: str,
        request_new_tool_results: int,
        user_explicit_retry: bool,
        current_turn_target_reread: bool = False,
        current_turn_requested_objects: Iterable[str] | None = None,
        natural_language_repeat_review: bool = False,
    ) -> dict[str, Any]:
        candidate_calls = list(candidate_tool_calls)
        key = self._branch_key(_internal_id(execution_id, "execution_id"), _internal_id(node_id, "node_id"), _internal_id(branch_id, "branch_id"))
        completion_claim = bool(COMPLETION_RE.search(candidate_text or ""))
        with self.lock:
            branch = self.branches.get(key)
            if branch is None:
                return {
                    "graph_branch_known": False, "repeat_candidate_present": False,
                    "repeat_without_new_evidence": False, "exact_no_progress_repeat": False,
                    "exact_no_progress_fingerprints": [],
                    "no_progress_repeat_reads": [],
                    "repeat_read_reviews": [],
                    "restricted_repeat_manifest": [],
                    "admitted_writes": [],
                    "new_evidence_since_same_action": False, "repeated_action_evidence": [],
                    "evidence_generation": 0, "request_generation": 0, "tool_evidence_present": False,
                    "pending_tool_call_count": 0, "tool_chain_closed": True, "graph_closure_state": "EMPTY",
                    "completion_claim": completion_claim, "completion_claim_without_evidence": completion_claim,
                    "completion_claim_with_open_tool_chain": False,
                    "current_request_new_tool_results": max(0, int(request_new_tool_results)),
                    "completion_evidence_authority": "none",
                }
            repeated: list[dict[str, Any]] = []
            for candidate_call in candidate_calls:
                try:
                    _call_key, _size, _name_hash, _args_hash, fingerprint = _tool_parts(candidate_call)
                except GraphError:
                    continue
                matches = sorted(
                    (item for item in branch.tool_calls.values() if item.fingerprint_sha256 == fingerprint),
                    key=lambda item: item.staged_at,
                )
                if not matches:
                    continue

                # Repeat authority is publication-scoped. A staged/unsettled call
                # may be a transport replay and therefore cannot prove the client
                # actually consumed the prior action. Only PUBLISHED or
                # RESULT_OBSERVED actions participate in repeat history.
                latest_any = matches[-1]
                if latest_any.status in {"PUBLISHING", "DELIVERED_TO_INBOUND", "PUBLICATION_UNSETTLED"}:
                    self._inc("repeat_transport_unsettled_ignored_total")
                    continue
                authoritative = [item for item in matches if item.status in {"PUBLISHED", "RESULT_OBSERVED"}]
                if not authoritative:
                    continue
                previous = authoritative[-1]

                # Branch-global evidence_generation is intentionally not enough
                # to justify replaying the same action: an unrelated subagent/tool
                # result can advance the branch while this exact action is still
                # returning the same result. Material repeat evidence is therefore
                # scoped to the same action fingerprint.
                same_action_results = [
                    item for item in authoritative
                    if item.status == "RESULT_OBSERVED" and item.result_sha256 is not None
                ]
                material_new_evidence = False
                evidence_basis = "awaiting_same_action_result"
                prior_same_action_result_sha256: str | None = None
                current_same_action_result_sha256: str | None = None
                if previous.status == "RESULT_OBSERVED" and previous.result_sha256 is not None:
                    current_same_action_result_sha256 = previous.result_sha256
                    earlier_results = [item for item in same_action_results if item.staged_at < previous.staged_at]
                    if not earlier_results:
                        # The first completed observation for this action is new
                        # deterministic evidence. One subsequent identical action
                        # is allowed; if it produces the same result again, the
                        # next repetition is caught below.
                        material_new_evidence = True
                        evidence_basis = "first_same_action_result"
                        self._inc("repeat_first_same_action_result_total")
                    else:
                        prior_result = earlier_results[-1]
                        prior_same_action_result_sha256 = prior_result.result_sha256
                        material_new_evidence = previous.result_sha256 != prior_result.result_sha256
                        evidence_basis = (
                            "same_action_result_changed" if material_new_evidence
                            else "same_action_result_unchanged"
                        )
                        self._inc(
                            "repeat_same_action_result_changed_total" if material_new_evidence
                            else "repeat_same_action_result_unchanged_total"
                        )
                else:
                    self._inc("repeat_same_action_result_pending_total")

                branch_evidence_advanced = branch.evidence_generation > previous.evidence_generation_at_publish
                repeated.append({
                    "fingerprint_sha256": fingerprint,
                    "prior_tool_call_id_sha256": previous.tool_call_key,
                    "prior_status": previous.status,
                    "new_evidence_since_prior_action": material_new_evidence,
                    "evidence_basis": evidence_basis,
                    "branch_evidence_advanced_since_prior_action": branch_evidence_advanced,
                    "prior_same_action_result_sha256": prior_same_action_result_sha256,
                    "current_same_action_result_sha256": current_same_action_result_sha256,
                    "source_authority": previous.source_authority,
                })
            repeat_candidate_present = bool(repeated) and not user_explicit_retry
            exact_no_progress_items = [
                item for item in repeated
                if item.get("evidence_basis") in {"awaiting_same_action_result", "same_action_result_unchanged"}
                and not item.get("new_evidence_since_prior_action")
            ]
            repeat_without_new = bool(exact_no_progress_items) and not user_explicit_retry
            # A request-level retry word does not clear this list. A current-turn
            # retry authorizes one stale read only when that read's adapter target
            # is named by this user message. A write credit authorizes one read of
            # the same target and is counted here, then consumed at stage.
            no_progress_repeat_reads = [
                fingerprint for fingerprint in _stale_read_fingerprints(candidate_calls, repeated)
                if _bound_successful_identical_reads(branch, fingerprint)
            ]
            requested = {
                item for item in (current_turn_requested_objects or [])
                if isinstance(item, str)
            } if current_turn_target_reread else set()
            credits_left: dict[str, int] = {}
            kept_reads: list[str] = []
            for fingerprint in no_progress_repeat_reads:
                matched_call = next(
                    (
                        call for call in candidate_calls
                        if _held_read_call(call) and action_fingerprint(call) == fingerprint
                    ),
                    None,
                )
                binding = _trusted_binding(matched_call) if matched_call is not None else None
                if binding is not None and binding[0] == "read" and binding[1] in requested:
                    continue
                if binding is not None and binding[0] == "read":
                    target = binding[1]
                    if target not in credits_left:
                        credits_left[target] = len(_open_write_credits(branch, target))
                    if credits_left[target] > 0:
                        credits_left[target] -= 1
                        continue
                kept_reads.append(fingerprint)
            # A natural-language request does not clear every restricted action.
            # Each fingerprint stays with its target. The critic releases one
            # action only when its verdict maps to that action.
            no_progress_repeat_reads = kept_reads
            repeat_read_reviews: list[dict[str, Any]] = []
            seen_fingerprints: list[str] = []
            for call in candidate_calls:
                if not _held_read_call(call):
                    continue
                fingerprint = action_fingerprint(call)
                if not isinstance(fingerprint, str) or fingerprint in seen_fingerprints:
                    continue
                seen_fingerprints.append(fingerprint)
                review = _repeat_read_review(branch, fingerprint)
                if review is not None:
                    repeat_read_reviews.append(review)
            # One entry per restricted call in this candidate, including a
            # fingerprint that occurs more than once. This list is the publication
            # inventory. The bounded review rows below stay a critic evidence view.
            review_by_fingerprint = {
                item["fingerprint_sha256"]: item for item in repeat_read_reviews
            }
            restricted_repeat_manifest: list[dict[str, Any]] = []
            for index, call in enumerate(candidate_calls):
                if not _held_read_call(call):
                    continue
                fingerprint = action_fingerprint(call)
                review = review_by_fingerprint.get(fingerprint) if isinstance(fingerprint, str) else None
                if review is None:
                    continue
                restricted_repeat_manifest.append({
                    "position": index,
                    "fingerprint_sha256": fingerprint,
                    "object_sha256": review.get("object_sha256"),
                    "execution_status": review.get("execution_status"),
                    "execution_status_source": review.get("execution_status_source"),
                    "result_sha256": review.get("result_sha256"),
                    "tool_call_id_sha256": list(review.get("tool_call_id_sha256") or [])[:4],
                })
            occupied = {item["position"] for item in restricted_repeat_manifest}
            for row in _whole_batch_repeat_rows(branch, candidate_calls):
                if row["position"] in occupied:
                    continue
                restricted_repeat_manifest.append(row)
                occupied.add(row["position"])
            restricted_repeat_manifest.sort(key=lambda item: item["position"])
            admitted_writes: list[dict[str, Any]] = []
            for call in sorted(branch.tool_calls.values(), key=lambda item: item.staged_at):
                if call.object_role != "write" or call.status != "RESULT_OBSERVED" or not call.object_sha256:
                    continue
                admitted_writes.append({
                    "object_sha256": call.object_sha256,
                    "tool_call_id_sha256": call.tool_call_key,
                    "execution_status": "succeeded" if call.object_effect == "succeeded" else "UNKNOWN",
                    "execution_status_source": call.execution_status_source or "tool_call_id+content",
                })
                if len(admitted_writes) >= 8:
                    break
            if repeat_candidate_present:
                self._inc("repeat_candidate_present_total")
            if repeat_without_new:
                self._inc("repeat_without_new_evidence_total")
                self._inc("repeat_exact_no_progress_total")
            pending = [item for item in branch.tool_calls.values() if item.status in {"PUBLISHING", "DELIVERED_TO_INBOUND", "PUBLISHED", "PUBLICATION_UNSETTLED"}]
            deterministic_evidence = branch.evidence_generation > 0
            current_request_evidence = max(0, int(request_new_tool_results)) > 0
            closure_state = "OPEN_TOOL_CHAIN" if pending else ("CLOSED_WITH_DETERMINISTIC_EVIDENCE" if deterministic_evidence else ("CLOSED_WITHOUT_RESULT_EVIDENCE" if branch.tool_calls else "EMPTY"))
            completion_without_evidence = completion_claim and not current_request_evidence
            completion_with_open_chain = completion_claim and bool(pending)
            return {
                "graph_branch_known": True,
                "repeat_candidate_present": repeat_candidate_present,
                "repeat_without_new_evidence": repeat_without_new,
                "exact_no_progress_repeat": repeat_without_new,
                "exact_no_progress_fingerprints": [
                    str(item.get("fingerprint_sha256")) for item in exact_no_progress_items
                    if isinstance(item.get("fingerprint_sha256"), str)
                ][:16],
                "no_progress_repeat_reads": list(no_progress_repeat_reads[:16]),
                "repeat_read_reviews": repeat_read_reviews[:8],
                "restricted_repeat_manifest": restricted_repeat_manifest,
                "admitted_writes": admitted_writes[:8],
                "new_evidence_since_same_action": any(item["new_evidence_since_prior_action"] for item in repeated),
                "repeated_action_evidence": repeated[:16],
                "evidence_generation": branch.evidence_generation,
                "request_generation": branch.request_generation,
                "tool_evidence_present": deterministic_evidence,
                "pending_tool_call_count": len(pending),
                "pending_tool_call_id_sha256": [item.tool_call_key for item in sorted(pending, key=lambda value: value.staged_at)[:16]],
                "tool_chain_closed": not pending,
                "graph_closure_state": closure_state,
                "completion_claim": completion_claim,
                "completion_claim_without_evidence": completion_without_evidence,
                "completion_claim_with_open_tool_chain": completion_with_open_chain,
                "current_request_new_tool_results": max(0, int(request_new_tool_results)),
                "completion_evidence_authority": "deterministic" if current_request_evidence and not pending else "none",
                "identity_authority": branch.identity_authority,
            }

    def stage_published_candidate(
        self,
        *,
        publication_id: str,
        execution_id: str,
        node_id: str,
        branch_id: str,
        parent_node_id: str | None,
        identity_authority: str,
        candidate_tool_calls: Iterable[Any],
        candidate_sha256: str | None = None,
        edge_transaction_id: str | None = None,
        request_hash: str | None = None,
    ) -> dict[str, Any]:
        publication_id = _internal_id(publication_id, "publication_id")
        calls = list(candidate_tool_calls)
        if not calls:
            return {"staged_tool_calls": 0}

        # Parse and validate the full candidate before creating any authority.
        prepared: list[tuple[str, int, str, str, str]] = []
        bindings: dict[str, tuple[str, str]] = {}
        seen: set[str] = set()
        for raw_call in calls:
            parts = _tool_parts(raw_call)
            call_key = parts[0]
            if call_key in seen:
                raise GraphError("execution_graph_duplicate_tool_call_id", "candidate contains duplicate tool_call_id")
            seen.add(call_key)
            prepared.append(parts)
            binding = _trusted_binding(raw_call)
            if binding is not None:
                bindings[call_key] = binding

        now = self.clock()
        with self.lock:
            key = self._branch_key(
                _internal_id(execution_id, "execution_id"),
                _internal_id(node_id, "node_id"),
                _internal_id(branch_id, "branch_id"),
            )
            previous = copy.deepcopy(self.branches.get(key)) if key in self.branches else None
            evicted: list[BranchState] = []
            metrics_before = dict(self.metrics)
            try:
                branch = self._create_or_get_branch_locked(
                    execution_id, node_id, branch_id, parent_node_id, identity_authority,
                    evicted_out=evicted,
                )
                if len(branch.tool_calls) + len(prepared) > self.max_tool_calls_per_branch:
                    raise GraphError("execution_graph_tool_call_limit", "branch tool-call limit exceeded")
                for call_key, _size, _name_hash, _args_hash, fingerprint in prepared:
                    existing = branch.tool_calls.get(call_key)
                    if existing is not None:
                        raise GraphError("execution_graph_duplicate_tool_call_id", "tool_call_id was already published")
                # A new tool-call id is not a new authorization. Reject the
                # whole prepared set before any PUBLISHING row is inserted:
                # duplicates inside this batch are the same unknown action as
                # a fingerprint already open on the branch.
                open_unknown = {"PUBLISHING", "DELIVERED_TO_INBOUND", "PUBLICATION_UNSETTLED", "PUBLISHED"}
                prepared_fingerprints: dict[str, str] = {}
                for call_key, _size, _name_hash, _args_hash, fingerprint in prepared:
                    prior_in_batch = prepared_fingerprints.get(fingerprint)
                    if prior_in_batch is not None and prior_in_batch != call_key:
                        raise GraphError(
                            "execution_graph_unconfirmed_action_open",
                            "same action fingerprint appears twice in one publication and neither result is known",
                            {
                                "fingerprint_sha256": fingerprint,
                                "prior_tool_call_id_sha256": prior_in_batch,
                            },
                        )
                    prepared_fingerprints[fingerprint] = call_key
                    for existing in branch.tool_calls.values():
                        if existing.tool_call_key == call_key or existing.fingerprint_sha256 != fingerprint:
                            continue
                        if existing.status not in open_unknown or existing.result_sha256:
                            continue
                        raise GraphError(
                            "execution_graph_unconfirmed_action_open",
                            "same action fingerprint is already authorized on this branch and its result is unknown",
                            {
                                "fingerprint_sha256": fingerprint,
                                "prior_tool_call_id_sha256": existing.tool_call_key,
                                "prior_status": existing.status,
                            },
                        )
                for call_key, call_id_bytes, name_hash, args_hash, fingerprint in prepared:
                    binding = bindings.get(call_key)
                    if binding is not None and binding[0] == "read":
                        _consume_one_write_credit(branch, binding[1], fingerprint)
                    branch.tool_calls[call_key] = ToolCallState(
                        tool_call_key=call_key, tool_call_id_bytes=call_id_bytes,
                        name_sha256=name_hash, arguments_sha256=args_hash, fingerprint_sha256=fingerprint,
                        status="PUBLISHING", source_authority="explicit-published", staged_at=now,
                        publication_id=publication_id, evidence_generation_at_publish=branch.evidence_generation,
                        candidate_sha256=candidate_sha256,
                        edge_transaction_id=edge_transaction_id,
                        request_hash=request_hash,
                        object_sha256=binding[1] if binding is not None else None,
                        object_role=binding[0] if binding is not None else None,
                    )
                branch.updated_at = now
                self._reindex_locked()
                self._persist_locked()
            except Exception as exc:
                self.metrics = metrics_before
                if previous is not None:
                    self.branches[previous.key] = previous
                else:
                    self.branches.pop(key, None)
                for item in evicted:
                    self.branches[item.key] = item
                self._reindex_locked()
                if isinstance(exc, GraphError):
                    raise
                self._inc("persistence_failures_total")
                raise GraphError("execution_graph_persistence_failed", f"cannot stage tool authority: {type(exc).__name__}") from exc
            self._inc("tool_calls_staged_total", len(prepared))
            return {"staged_tool_calls": len(prepared), "branch": branch.view(False)}


    def discard_staged_candidate(
        self,
        *,
        publication_id: str,
        expected_count: int | None = None,
        candidate_sha256: str | None = None,
    ) -> dict[str, Any]:
        # Roll back an exact PUBLISHING reservation before downstream delivery.
        publication_id = _internal_id(publication_id, "publication_id")
        with self.lock:
            all_matches = [
                (branch, call)
                for branch in self.branches.values()
                for call in branch.tool_calls.values()
                if call.publication_id == publication_id
            ]
            if any(call.status != "PUBLISHING" for _branch, call in all_matches):
                self._inc("publication_stage_discard_rejected_total")
                raise GraphError(
                    "execution_graph_publication_stage_discard_forbidden",
                    "cannot discard tool authority after downstream publication state advanced",
                )
            matches = [(branch, call) for branch, call in all_matches if call.status == "PUBLISHING"]
            if expected_count is not None and len(matches) != int(expected_count):
                self._inc("publication_stage_discard_mismatch_total")
                raise GraphError(
                    "execution_graph_publication_stage_discard_mismatch",
                    f"expected {expected_count} staged tool calls, found {len(matches)}",
                )
            if candidate_sha256 is not None:
                for _branch, call in matches:
                    if call.candidate_sha256 and call.candidate_sha256 != candidate_sha256:
                        self._inc("publication_stage_discard_mismatch_total")
                        raise GraphError(
                            "execution_graph_candidate_hash_mismatch",
                            "candidate hash mismatch on staged publication rollback",
                        )
            if not matches:
                return {"discarded_staged_tool_calls": 0}
            snapshots = [(branch, branch.updated_at, call) for branch, call in matches]
            metrics_before = dict(self.metrics)
            try:
                now = self.clock()
                for branch, call in matches:
                    branch.tool_calls.pop(call.tool_call_key, None)
                    branch.updated_at = now
                self._reindex_locked()
                self._persist_locked()
                self.condition.notify_all()
            except Exception as exc:
                self.metrics = metrics_before
                for branch, updated_at, call in snapshots:
                    branch.tool_calls[call.tool_call_key] = call
                    branch.updated_at = updated_at
                self._reindex_locked()
                self._inc("persistence_failures_total")
                raise GraphError(
                    "execution_graph_persistence_failed",
                    f"cannot discard staged tool authority: {type(exc).__name__}",
                ) from exc
            self._inc("tool_calls_stage_discarded_total", len(matches))
            return {"discarded_staged_tool_calls": len(matches)}

    @staticmethod
    def _baseline_publication_id(values: Mapping[str, Any]) -> str:
        material = {
            "execution_id": values.get("execution_id"),
            "node_id": values.get("node_id"),
            "branch_id": values.get("branch_id"),
            "candidate_tool_calls": values.get("candidate_tool_calls", []),
        }
        return "baseline-" + _sha(_canonical(material))[:32]

    def reserve_published_candidate(self, **kwargs: Any) -> dict[str, Any]:
        publication_id = str(kwargs.pop("publication_id", self._baseline_publication_id(kwargs)))
        return self.stage_published_candidate(publication_id=publication_id, **kwargs)

    def _record_publication_proof_locked(self, branch: BranchState, call: ToolCallState, now: float) -> None:
        """Remember the first proof that this call left staging.

        Delivery confirmation may later change status. It must not move a
        publication time that was already recorded, and it must not give an
        already published call a sequence number newer than publications
        proved after it. A call that already has published_at was proved by
        an older ledger that had no sequence; leaving it unnumbered keeps it
        before every numbered publication.
        """
        already_proved = isinstance(call.published_at, (int, float))
        if not already_proved:
            call.published_at = now
        if isinstance(call.publication_ordinal, int) and not isinstance(call.publication_ordinal, bool):
            return
        for other in branch.tool_calls.values():
            if other.publication_id != call.publication_id:
                continue
            ordinal = other.publication_ordinal
            if isinstance(ordinal, int) and not isinstance(ordinal, bool):
                call.publication_ordinal = ordinal
                return
        if already_proved:
            return
        for other in branch.tool_calls.values():
            if other is call or other.publication_id != call.publication_id:
                continue
            if isinstance(other.published_at, (int, float)) and not (
                isinstance(other.publication_ordinal, int) and not isinstance(other.publication_ordinal, bool)
            ):
                return
        highest = 0
        for item in self.branches.values():
            for other in item.tool_calls.values():
                ordinal = other.publication_ordinal
                if isinstance(ordinal, int) and not isinstance(ordinal, bool) and ordinal > highest:
                    highest = ordinal
        call.publication_ordinal = highest + 1

    def mark_delivered_to_inbound(
        self,
        *,
        publication_id: str,
        expected_count: int | None = None,
        candidate_sha256: str | None = None,
    ) -> dict[str, Any]:
        """Confirm only the Primary-to-Inbound hop; Cursor delivery is still unconfirmed."""
        publication_id = _internal_id(publication_id, "publication_id")
        now = self.clock()
        with self.lock:
            matches = [
                (branch, call)
                for branch in self.branches.values()
                for call in branch.tool_calls.values()
                if call.publication_id == publication_id and call.status in {"PUBLISHING", "DELIVERED_TO_INBOUND", "PUBLICATION_UNSETTLED", "PUBLISHED", "RESULT_OBSERVED"}
            ]
            if expected_count is not None and len(matches) != int(expected_count):
                self._inc("publication_commit_mismatch_total")
                raise GraphError("execution_graph_publication_commit_mismatch", f"expected {expected_count} staged tool calls, found {len(matches)}")
            if candidate_sha256 is not None:
                for _branch, call in matches:
                    if call.candidate_sha256 and call.candidate_sha256 != candidate_sha256:
                        raise GraphError("execution_graph_candidate_hash_mismatch", "candidate hash mismatch on inbound delivery")
            if not matches:
                return {"delivered_to_inbound_tool_calls": 0}
            mutable = [(branch, call) for branch, call in matches if call.status in {"PUBLISHING", "DELIVERED_TO_INBOUND", "PUBLICATION_UNSETTLED"}]
            if not mutable:
                self._inc("inbound_delivery_after_client_confirmation_idempotent_total", len(matches))
                return {"delivered_to_inbound_tool_calls": 0, "idempotent_after_stronger_delivery_proof": len(matches)}
            snapshots = [(branch, branch.updated_at, call, call.status, call.published_at, call.publication_ordinal) for branch, call in mutable]
            metrics_before = dict(self.metrics)
            try:
                for branch, call in mutable:
                    call.status = "DELIVERED_TO_INBOUND"
                    self._record_publication_proof_locked(branch, call, now)
                    call.unsettled_at = None
                    branch.updated_at = now
                self._persist_locked(); self.condition.notify_all()
            except Exception as exc:
                self.metrics = metrics_before
                for branch, updated_at, call, status, published_at, publication_ordinal in snapshots:
                    branch.updated_at = updated_at; call.status = status; call.published_at = published_at; call.publication_ordinal = publication_ordinal
                self._inc("persistence_failures_total")
                raise GraphError("execution_graph_persistence_failed", f"cannot record inbound delivery: {type(exc).__name__}") from exc
            self._inc("tool_calls_delivered_to_inbound_total", len(mutable))
            stronger = len(matches)-len(mutable)
            if stronger: self._inc("inbound_delivery_after_client_confirmation_idempotent_total", stronger)
            return {"delivered_to_inbound_tool_calls": len(mutable), "idempotent_after_stronger_delivery_proof": stronger}

    def confirm_client_delivery(
        self,
        *,
        publication_id: str,
        candidate_sha256: str,
        edge_transaction_id: str | None = None,
        request_hash: str | None = None,
    ) -> dict[str, Any]:
        """Promote tool authority only after a signed Inbound DeliveryReceipt."""
        publication_id = _internal_id(publication_id, "publication_id")
        now = self.clock()
        with self.lock:
            matches = [
                (branch, call)
                for branch in self.branches.values()
                for call in branch.tool_calls.values()
                if call.publication_id == publication_id and call.status in {"DELIVERED_TO_INBOUND", "PUBLICATION_UNSETTLED"}
            ]
            if not matches:
                return {"client_delivery_confirmed_tool_calls": 0}
            for _branch, call in matches:
                if call.candidate_sha256 and call.candidate_sha256 != candidate_sha256:
                    self._inc("delivery_receipt_candidate_hash_mismatch_total")
                    raise GraphError("execution_graph_delivery_receipt_mismatch", "delivery receipt candidate hash mismatch")
                if edge_transaction_id is not None and call.edge_transaction_id and call.edge_transaction_id != edge_transaction_id:
                    self._inc("delivery_receipt_edge_mismatch_total")
                    raise GraphError("execution_graph_delivery_receipt_mismatch", "delivery receipt edge transaction mismatch")
                if request_hash is not None and call.request_hash and call.request_hash != request_hash:
                    self._inc("delivery_receipt_request_hash_mismatch_total")
                    raise GraphError("execution_graph_delivery_receipt_mismatch", "delivery receipt request hash mismatch")
            snapshots = [(branch, branch.updated_at, call, call.status, call.published_at, call.publication_ordinal, call.unsettled_at) for branch, call in matches]
            try:
                for branch, call in matches:
                    call.status = "PUBLISHED"
                    self._record_publication_proof_locked(branch, call, now)
                    call.unsettled_at = None
                    branch.updated_at = now
                self._persist_locked(); self.condition.notify_all()
            except Exception as exc:
                for branch, updated_at, call, status, published_at, publication_ordinal, unsettled_at in snapshots:
                    branch.updated_at = updated_at; call.status = status; call.published_at = published_at; call.publication_ordinal = publication_ordinal; call.unsettled_at = unsettled_at
                self._inc("persistence_failures_total")
                raise GraphError("execution_graph_persistence_failed", f"cannot confirm client delivery: {type(exc).__name__}") from exc
            self._inc("tool_calls_client_delivery_confirmed_total", len(matches))
            return {"client_delivery_confirmed_tool_calls": len(matches)}

    def confirm_client_delivery_from_durable_run(
        self, *, publication_id: str, candidate_sha256: str,
        run_step_id: str, attachment_epoch: int,
    ) -> dict[str, Any]:
        """Promote client delivery after RunLedger validates current attachment.

        A valid signed Inbound receipt proves the client-facing delivery and therefore
        subsumes the weaker Primary-to-Inbound hop fact. It may race the response coroutine
        while a staged tool call is still PUBLISHING. Under this *durable receipt
        only* path, PUBLISHING may therefore converge directly to PUBLISHED after
        candidate identity validation. Generic/baseline receipt paths keep their
        older stricter transition rules. Tool owner/provenance authority is not
        relaxed: only already-staged calls for this publication are eligible.
        """
        publication_id = _internal_id(publication_id, "publication_id")
        now = self.clock()
        with self.lock:
            matches = [
                (branch, call)
                for branch in self.branches.values()
                for call in branch.tool_calls.values()
                if call.publication_id == publication_id and call.status in {"PUBLISHING", "DELIVERED_TO_INBOUND", "PUBLICATION_UNSETTLED"}
            ]
            if not matches:
                self._inc("durable_run_delivery_receipt_total")
                return {"client_delivery_confirmed_tool_calls": 0, "run_step_id": str(run_step_id), "attachment_epoch": int(attachment_epoch)}
            for _branch, call in matches:
                if call.candidate_sha256 and call.candidate_sha256 != candidate_sha256:
                    self._inc("delivery_receipt_candidate_hash_mismatch_total")
                    raise GraphError("execution_graph_delivery_receipt_mismatch", "durable delivery receipt candidate hash mismatch")
            snapshots = [(branch, branch.updated_at, call, call.status, call.published_at, call.publication_ordinal, call.unsettled_at) for branch, call in matches]
            publishing = sum(1 for _branch, call in matches if call.status == "PUBLISHING")
            try:
                for branch, call in matches:
                    call.status = "PUBLISHED"
                    self._record_publication_proof_locked(branch, call, now)
                    call.unsettled_at = None
                    branch.updated_at = now
                self._persist_locked(); self.condition.notify_all()
            except Exception as exc:
                for branch, updated_at, call, status, published_at, publication_ordinal, unsettled_at in snapshots:
                    branch.updated_at = updated_at; call.status = status; call.published_at = published_at; call.publication_ordinal = publication_ordinal; call.unsettled_at = unsettled_at
                self._inc("persistence_failures_total")
                raise GraphError("execution_graph_persistence_failed", f"cannot confirm durable client delivery: {type(exc).__name__}") from exc
            if publishing:
                # The stronger receipt proves the weaker inbound hop. Keep the
                # historical metric semantically complete without emitting a
                # second publication transition.
                self._inc("tool_calls_delivered_to_inbound_total", publishing)
                self._inc("durable_receipt_closed_publishing_race_total", publishing)
            self._inc("tool_calls_client_delivery_confirmed_total", len(matches))
            self._inc("durable_run_delivery_receipt_total")
            return {"client_delivery_confirmed_tool_calls": len(matches), "run_step_id": str(run_step_id), "attachment_epoch": int(attachment_epoch)}

    def commit_published_candidate(self, *, publication_id: str | None = None, expected_count: int | None = None, **baseline: Any) -> dict[str, Any]:
        """Commit an immediately client-confirmed publication."""
        if publication_id is None:
            publication_id = self._baseline_publication_id(baseline)
        staged = self.mark_delivered_to_inbound(publication_id=publication_id, expected_count=expected_count)
        confirmed = self.confirm_client_delivery(publication_id=publication_id, candidate_sha256=str(baseline.get("candidate_sha256") or "")) if baseline.get("candidate_sha256") else {"client_delivery_confirmed_tool_calls": 0}
        if confirmed["client_delivery_confirmed_tool_calls"] == 0:
            # A missing candidate hash cannot establish delivery identity.
            with self.lock:
                now = self.clock(); count = 0
                for branch in self.branches.values():
                    for call in branch.tool_calls.values():
                        if call.publication_id == publication_id and call.status == "DELIVERED_TO_INBOUND":
                            call.status = "PUBLISHED"; self._record_publication_proof_locked(branch, call, now); branch.updated_at = now; count += 1
                if count: self._persist_locked(); self.condition.notify_all(); self._inc("tool_calls_published_total", count)
            confirmed = {"client_delivery_confirmed_tool_calls": count}
        committed = int(confirmed.get("client_delivery_confirmed_tool_calls", 0))
        return {**staged, **confirmed, "committed_tool_calls": committed}

    def mark_publication_unsettled(self, *, publication_id: str) -> dict[str, Any]:
        publication_id = _internal_id(publication_id, "publication_id")
        now = self.clock()
        with self.lock:
            matches: list[tuple[BranchState, ToolCallState]] = [
                (branch, call)
                for branch in self.branches.values()
                for call in branch.tool_calls.values()
                if call.publication_id == publication_id and call.status in {"PUBLISHING", "DELIVERED_TO_INBOUND"}
            ]
            if not matches:
                return {"unsettled_tool_calls": 0}
            snapshots = [(branch, branch.updated_at, call, call.status, call.unsettled_at) for branch, call in matches]
            metrics_before = dict(self.metrics)
            try:
                for branch, call in matches:
                    call.status = "PUBLICATION_UNSETTLED"
                    call.unsettled_at = now
                    branch.updated_at = now
                self._persist_locked()
                self.condition.notify_all()
            except Exception as exc:
                self.metrics = metrics_before
                for branch, updated_at, call, status, unsettled_at in snapshots:
                    branch.updated_at = updated_at
                    call.status = status
                    call.unsettled_at = unsettled_at
                self._inc("persistence_failures_total")
                raise GraphError("execution_graph_persistence_failed", f"cannot mark publication unsettled: {type(exc).__name__}") from exc
            self._inc("tool_calls_publication_unsettled_total", len(matches))
            return {"unsettled_tool_calls": len(matches)}

    def record_published_candidate(self, **kwargs: Any) -> dict[str, Any]:
        """Compatibility wrapper for callers that already completed transport."""
        publication_id = str(kwargs.pop("publication_id", self._baseline_publication_id(kwargs)))
        staged = self.stage_published_candidate(publication_id=publication_id, **kwargs)
        committed = self.commit_published_candidate(publication_id=publication_id)
        return {**staged, **committed}

    def janitor(self) -> dict[str, int]:
        now = self.clock()
        with self.lock:
            # TTL is only a retention bound for *closed* history.  Unresolved
            # PUBLISHING/PUBLISHED/UNSETTLED authority must not disappear merely
            # because wall-clock retention elapsed; otherwise a legitimate later
            # tool result would become indistinguishable from an injected unknown
            # result.  Capacity eviction already follows the same invariant.
            expired = [
                key for key, branch in self.branches.items()
                if branch.updated_at + self.ttl_seconds <= now and self._safe_to_evict(branch)
            ]
            unresolved_past_ttl = sum(
                1 for branch in self.branches.values()
                if branch.updated_at + self.ttl_seconds <= now and not self._safe_to_evict(branch)
            )
            for key in expired:
                self.branches.pop(key, None)
            capacity_evicted = 0
            if len(self.branches) > self.max_branches:
                capacity_evicted = len(self._evict_oldest_locked(len(self.branches) - self.max_branches))
            if expired:
                self._reindex_locked(); self._persist_locked(); self._inc("branches_expired_total", len(expired))
            if unresolved_past_ttl:
                self._inc("unresolved_past_ttl_retained_total", unresolved_past_ttl)
            return {
                "expired_branches": len(expired),
                "unresolved_past_ttl_retained": unresolved_past_ttl,
                "capacity_evicted": capacity_evicted,
                "active_branches": len(self.branches),
            }

    def safe_status(self) -> dict[str, Any]:
        with self.lock:
            tool_calls = sum(len(branch.tool_calls) for branch in self.branches.values())
            tool_results = sum(1 for branch in self.branches.values() for call in branch.tool_calls.values() if call.result_sha256)
            latest = max(self.branches.values(), key=lambda item: item.updated_at).view(False) if self.branches else None
            statuses: dict[str, int] = {}
            for branch in self.branches.values():
                for call in branch.tool_calls.values():
                    statuses[call.status] = statuses.get(call.status, 0) + 1
            return {
                "ok": True,
                "build_id": BUILD_ID,
                "schema_version": SCHEMA_VERSION,
                "mode": "client-neutral-durable-tool-authority",
                "orchestration_authority": "cursor-only",
                "tool_call_id_policy": "opaque-utf8-hash-indexed",
                "headerless_tool_result_binding": "unique-published-owner-current-frontier",
                "tool_result_frontier_policy": "current-trailing-results-only; historical-transcript-is-unverified-context",
                "publication_protocol": "stage-before-bytes -> delivered-to-inbound -> signed-edge-receipt-or-tool-result-promotion",
                "repeat_evidence_policy": "repeat-facts-only; ordinary repeat enters semantic progress review; unsettled publication is not repeat authority",
                "capacity_policy": "never-evict-unresolved-tool-authority",
                "ttl_policy": "expire-closed-history-only; retain-unresolved-tool-authority",
                "hard_block_authority": ["explicit", "deterministic"],
                "explicit_identity_transport": "signed-ingress-envelope-only",
                "external_header_direct_authority": False,
                "inferred_hard_block_enabled": False,
                "plaintext_retained": False,
                "raw_tool_call_id_retained": False,
                "graph_neutral_b0_persistence": False,
                "persistence_available": self.persistence_available,
                "persistence_init_error": self.persistence_init_error,
                "state_load_degraded": self.state_load_degraded,
                "state_load_error": self.state_load_error,
                "quarantined_state_sha256": self.quarantined_state_sha256,
                "graph_authority_degraded": (not self.persistence_available) or self.state_load_degraded,
                "state_file": str(self.state_file),
                "ttl_seconds": self.ttl_seconds,
                "max_branches": self.max_branches,
                "max_tool_calls_per_branch": self.max_tool_calls_per_branch,
                "publishing_result_wait_seconds": self.publishing_result_wait_seconds,
                "branch_count": len(self.branches),
                "tool_call_count": tool_calls,
                "tool_result_count": tool_results,
                "tool_call_statuses": dict(sorted(statuses.items())),
                "metrics": dict(sorted(self.metrics.items())),
                "last_branch": latest,
            }
