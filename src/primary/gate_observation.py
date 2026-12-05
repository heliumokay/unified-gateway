"""Best-effort gate observation with serialized writers and lock-free readers.

CPython 3.12 with the GIL only. Callers must serialize publish() calls using
their existing producer lock. Readers never acquire that lock. No publisher
JSON serialization, content hashing, I/O, callbacks, or persistence.
"""
from __future__ import annotations

import hashlib
import json
import re
import sys
import threading
import time
from typing import NamedTuple
from uuid import uuid4


PROTOCOL = "gate-observation-export/1"
SCHEMA = "gate-observation/1"
DEFAULT_CAPACITY = 1024
MAX_CAPACITY = 4096
MAX_ROWS = 64
MAX_RECORD_BYTES = 4096
MAX_BODY = 512 * 1024
READ_SECONDS = 0.1
MAX_INT = 2**63 - 1
HASH = re.compile(r"[a-f0-9]{64}")
EPOCH = re.compile(r"[a-f0-9]{32}")
TOKEN = re.compile(r"[A-Za-z0-9._:/-]{1,256}")

VERDICTS = frozenset(("ACCEPT", "REPAIR", "BLOCK"))
SOURCES = frozenset((
    "deterministic-l0", "deterministic-exact-output", "qa-hard-bypass",
    "minimal-admission-only", "scope-bypass", "l1-degraded-accept",
    "outbound-live-typed", "outbound-live-fast-pass",
))
CRITIC_CLASSES = frozenset((
    "PASS", "SEMANTIC_NO_PROGRESS", "CRITIC_CAPACITY_UNAVAILABLE",
    "CRITIC_TIMEOUT", "CRITIC_PROTOCOL_FAILURE",
))
# This is a deliberately narrow diagnostic vocabulary, not a control policy.
ERROR_CODES = frozenset((
    "outbound_request_invalid", "outbound_invalid_response",
    "critic_pool_saturated", "critic_capacity_unavailable", "critic_timeout",
    "critic_http_error", "critic_typed_json_invalid",
    "critic_evidence_schema_invalid", "critic_evidence_refs_invalid",
    "critic_evidence_grounding_invalid", "critic_fast_pass_json_invalid",
    "critic_fast_pass_schema_invalid",
))
HASH_FIELDS = (
    "gate_request_sha256", "candidate_sha256", "verdict_sha256",
    "semantic_facts_sha256", "review_plan_sha256",
)
BOOL_FIELDS = ("l0_override", "semantic_degraded", "review_plan_used")
CONTEXT_FIELDS = (
    "agent_run_id", "run_step_id", "edge_transaction_id", "attachment_id",
    "attachment_epoch", "primary_transaction_id", "execution_id", "node_id",
    "branch_id",
)
INPUT_FIELDS = frozenset(HASH_FIELDS + BOOL_FIELDS + (
    "observation_kind", "verdict", "decision_source", "gate_attempt",
    "latency_ms", "semantic_review_required", "critic_result_class",
    "critic_protocol_attempts", "error", "semantic_error",
))
VALUE_FIELDS = HASH_FIELDS + (
    "observation_kind", "verdict", "decision_source", "gate_attempt",
    "latency_ms", "l0_override", "semantic_review_required",
    "semantic_degraded", "critic_result_class", "critic_protocol_attempts",
    "review_plan_used", "error_present", "error_code",
    "semantic_error_present", "semantic_error_code",
) + CONTEXT_FIELDS + (
    "correlation_incomplete", "correlation_invalid_mask",
    "correlation_shape_invalid",
)


class _Record(NamedTuple):
    seq: int
    captured_at_ms: int
    values: tuple


class _Head(NamedTuple):
    high_seq: int
    lowest_retained_seq: int


class _ContextFrame:
    __slots__ = ("_owner", "_values")

    def __setattr__(self, name, value):
        raise AttributeError("immutable_frame")

    def __delattr__(self, name):
        raise AttributeError("immutable_frame")


class _PreparedFrame:
    __slots__ = ("_owner", "_values", "_captured_at_ms")

    def __setattr__(self, name, value):
        raise AttributeError("immutable_frame")

    def __delattr__(self, name):
        raise AttributeError("immutable_frame")


def _context_frame(owner, values):
    frame = object.__new__(_ContextFrame)
    object.__setattr__(frame, "_owner", owner)
    object.__setattr__(frame, "_values", values)
    return frame


def _prepared_frame(owner, values, stamp):
    frame = object.__new__(_PreparedFrame)
    object.__setattr__(frame, "_owner", owner)
    object.__setattr__(frame, "_values", values)
    object.__setattr__(frame, "_captured_at_ms", stamp)
    return frame


class _ReadFailure(Exception):
    pass


def _integer(value, minimum=0):
    return type(value) is int and minimum <= value <= MAX_INT


def _enum(value, allowed, nullable=False):
    return (nullable and value is None) or (type(value) is str and len(value) <= 64 and value in allowed)


def _error(value):
    if value is None:
        return False, None
    return True, value if type(value) is str and len(value) <= 64 and value in ERROR_CODES else "unknown_source_error"


def _freeze_context(context):
    context_shape_invalid = context is not None and (
        type(context) is not dict or len(context) > len(CONTEXT_FIELDS) or
        any(type(k) is not str or len(k) > 64 or k not in CONTEXT_FIELDS for k in context)
    )
    context = {} if context is None or context_shape_invalid else context
    context_values = []
    invalid_mask = 0
    for index, name in enumerate(CONTEXT_FIELDS):
        value = context.get(name)
        valid = value is None or (_integer(value, 1) if name == "attachment_epoch" else
            type(value) is str and len(value) <= 256 and TOKEN.fullmatch(value) is not None)
        if not valid:
            value = None
            invalid_mask |= 1 << index
        context_values.append(value)
    return tuple(context_values) + (
        any(value is None for value in context_values), invalid_mask, context_shape_invalid,
    )


def _prepare(fields, context_values):
    # Exact builtins prevent arbitrary Mapping/str hooks on the producer path.
    if type(fields) is not dict or len(fields) != len(INPUT_FIELDS):
        raise ValueError("capture_fields")
    if any(type(k) is not str or len(k) > 64 or k not in INPUT_FIELDS for k in fields):
        raise ValueError("capture_fields")
    kind = fields["observation_kind"]
    if not _enum(kind, ("result", "gate_error")):
        raise ValueError("capture_kind")
    for name in HASH_FIELDS:
        value = fields[name]
        if value is None and name not in HASH_FIELDS[:2]:
            continue
        if type(value) is not str or len(value) != 64 or not HASH.fullmatch(value):
            raise ValueError("capture_hash")
    if not _enum(fields["verdict"], VERDICTS, nullable=True):
        raise ValueError("capture_verdict")
    if not _enum(fields["decision_source"], SOURCES, nullable=True):
        raise ValueError("capture_source")
    if not _enum(fields["critic_result_class"], CRITIC_CLASSES):
        raise ValueError("capture_critic_class")
    if type(fields["gate_attempt"]) is not int or fields["gate_attempt"] not in (1, 2):
        raise ValueError("capture_attempt")
    if not all(_integer(fields[k]) for k in ("latency_ms", "critic_protocol_attempts")):
        raise ValueError("capture_number")
    if not all(type(fields[k]) is bool for k in BOOL_FIELDS):
        raise ValueError("capture_boolean")
    if fields["semantic_review_required"] is not None and type(fields["semantic_review_required"]) is not bool:
        raise ValueError("capture_boolean")
    error_present, error_code = _error(fields["error"])
    semantic_present, semantic_code = _error(fields["semantic_error"])
    if kind == "result":
        if fields["verdict"] is None or fields["verdict_sha256"] is None or fields["decision_source"] is None or error_present:
            raise ValueError("capture_result")
    elif fields["verdict"] is not None or fields["verdict_sha256"] is not None or not error_present:
        raise ValueError("capture_error")

    return tuple(fields[k] for k in HASH_FIELDS) + (
        kind, fields["verdict"], fields["decision_source"], fields["gate_attempt"],
        fields["latency_ms"], fields["l0_override"], fields["semantic_review_required"],
        fields["semantic_degraded"], fields["critic_result_class"],
        fields["critic_protocol_attempts"], fields["review_plan_used"],
        error_present, error_code, semantic_present, semantic_code,
    ) + context_values


def _canonical(value):
    # Export path only; inputs are already strictly bounded ASCII scalars.
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


class ObservationRing:
    """One memory epoch. Serialized publishers; independent, nonblocking reader.

    Constructor errors are fixed. Optional initialization should use create_ring.
    publish returns only whether an observation was published; it must never be
    used to determine the result of the surrounding business operation.
    """

    __slots__ = ("_source_epoch", "_source_id", "_capacity", "_slots", "_head", "_frame_owner",
                 "_capture_incomplete", "_instance_invalid", "_read_slot")

    def __init__(self, capacity=DEFAULT_CAPACITY):
        if sys.implementation.name != "cpython" or sys.version_info[:2] != (3, 12):
            raise ValueError("unsupported_runtime")
        if type(capacity) is not int or not 1 <= capacity <= MAX_CAPACITY:
            raise ValueError("capacity_range")
        epoch = uuid4().hex
        self._source_epoch = epoch
        self._source_id = hashlib.sha256(b"gate-observation-source/1:" + epoch.encode("ascii")).hexdigest()
        self._capacity = capacity
        self._slots = [None] * capacity
        self._head = _Head(0, 1)
        self._frame_owner = object()
        self._capture_incomplete = False
        self._instance_invalid = False
        self._read_slot = threading.BoundedSemaphore(1)

    @property
    def source_epoch(self):
        return self._source_epoch

    @property
    def source_id(self):
        return self._source_id

    @property
    def capacity(self):
        return self._capacity

    def prepare_context(self, observation_context=None):
        """Freeze only bounded identities outside the producer lock."""
        try:
            if self._instance_invalid:
                return None
            if type(observation_context) is _ContextFrame and observation_context._owner is self._frame_owner:
                return observation_context
            return _context_frame(self._frame_owner, _freeze_context(observation_context))
        except Exception:
            self._capture_incomplete = True
            return None

    def prepare(self, fields, observation_context=None, *, captured_at_ms=None):
        """Validate/copy/time the observation outside the caller's producer lock."""
        try:
            if self._instance_invalid:
                return None
            context = self.prepare_context(observation_context)
            if context is None:
                return None
            values = _prepare(fields, context._values)
            stamp = time.time_ns() // 1_000_000 if captured_at_ms is None else captured_at_ms
            if not _integer(stamp):
                raise ValueError("capture_time")
            return _prepared_frame(self._frame_owner, values, stamp)
        except Exception:
            self._capture_incomplete = True
            return None

    def publish_prepared(self, frame):
        """Only source seq/slot/head mutation, serialized by the existing lock.

        Frames are trusted private factory products, immutable and epoch-bound.
        Reusing one is allowed: every explicit append gets its own source seq.
        """
        if self._instance_invalid:
            return False
        try:
            if type(frame) is not _PreparedFrame or frame._owner is not self._frame_owner:
                self._capture_incomplete = True
                return False
            if self._head.high_seq >= MAX_INT:
                self._capture_incomplete = self._instance_invalid = True
                return False
            seq = self._head.high_seq + 1
            record = _Record(seq, frame._captured_at_ms, frame._values)
            head = _Head(seq, max(1, seq - self.capacity + 1))
        except Exception:
            self._capture_incomplete = True
            return False
        try:
            # Once mutation is attempted, an exception invalidates this epoch.
            # In particular, never reuse a seq after a possibly partial write.
            self._put_slot((seq - 1) % self.capacity, record)
            self._publish_head(head)
        except Exception:
            self._capture_incomplete = self._instance_invalid = True
            return False
        return True

    def publish(self, fields, observation_context=None, *, captured_at_ms=None):
        """Compatibility wrapper; split prepare/publish_prepared for Gate use."""
        return self.publish_prepared(self.prepare(
            fields, observation_context, captured_at_ms=captured_at_ms))

    def _put_slot(self, index, record):
        self._slots[index] = record

    def _publish_head(self, head):
        self._head = head

    def _copy_slot(self, seq):
        value = self._slots[(seq - 1) % self.capacity]
        if type(value) is not _Record or type(value.seq) is not int or value.seq != seq:
            raise _ReadFailure("window_changed")
        if (not _integer(value.captured_at_ms) or type(value.values) is not tuple or
                len(value.values) != len(VALUE_FIELDS) or
                any(v is not None and type(v) not in (str, int, bool) for v in value.values) or
                any(type(v) is str and len(v) > 256 for v in value.values)):
            raise _ReadFailure("source_unavailable")
        return value

    def _header(self):
        head = self._head
        if (type(head) is not _Head or not _integer(head.high_seq) or
                head.lowest_retained_seq != max(1, head.high_seq - self.capacity + 1)):
            raise _ReadFailure("source_unavailable")
        return {
            "source_id": self.source_id, "source_epoch": self.source_epoch,
            "capacity": self.capacity, "high_seq": head.high_seq,
            "lowest_retained_seq": head.lowest_retained_seq,
            "capture_incomplete": self._capture_incomplete,
            "instance_invalid": self._instance_invalid,
        }

    def _error_page(self, code, header=None):
        return {"protocol": PROTOCOL, "error": code, "diagnostic": header}

    def _row(self, record):
        value = dict(zip(VALUE_FIELDS, record.values))
        value.update(schema=SCHEMA, source_epoch=self.source_epoch, seq=record.seq,
                     captured_at_ms=record.captured_at_ms, operation="candidate_evaluate")
        raw = _canonical(value)
        if len(raw) > MAX_RECORD_BYTES:
            raise _ReadFailure("source_unavailable")
        value["source_sha256"] = hashlib.sha256(raw).hexdigest()
        return value

    def read_page(self, *, source_epoch=None, after_seq=0, through_seq=None, limit=MAX_ROWS, anchor=None):
        """Return a detached success page or fixed error; no HTTP or persistence."""
        if (not _integer(after_seq) or type(limit) is not int or not 1 <= limit <= MAX_ROWS or
                (through_seq is not None and not _integer(through_seq)) or
                (source_epoch is not None and (type(source_epoch) is not str or not EPOCH.fullmatch(source_epoch))) or
                (anchor is not None and (type(anchor) is not str or not HASH.fullmatch(anchor))) or
                (source_epoch is None and (after_seq != 0 or through_seq is not None or anchor is not None)) or
                (after_seq == 0 and anchor is not None)):
            return self._error_page("invalid_query")
        if not self._read_slot.acquire(blocking=False):
            return self._error_page("reader_busy")
        try:
            deadline = time.monotonic() + READ_SECONDS
            fixed_through = through_seq
            for retry in range(2):
                if time.monotonic() >= deadline:
                    return self._error_page("read_budget")
                header = self._header()
                if source_epoch is not None and source_epoch != self.source_epoch:
                    return self._error_page("epoch_changed", header)
                if header["instance_invalid"]:
                    return self._error_page("source_unavailable", header)
                if fixed_through is None:
                    fixed_through = header["high_seq"]
                if not after_seq <= fixed_through <= header["high_seq"]:
                    return self._error_page("cursor_invalid", header)
                if after_seq < fixed_through and after_seq + 1 < header["lowest_retained_seq"]:
                    return self._error_page("window_expired", header)
                anchor_retained = after_seq > 0 and after_seq >= header["lowest_retained_seq"]
                if anchor_retained and anchor is None:
                    return self._error_page("anchor_required", header)
                try:
                    previous = self._copy_slot(after_seq) if anchor_retained else None
                    records = tuple(self._copy_slot(seq) for seq in range(
                        after_seq + 1, min(fixed_through, after_seq + limit) + 1))
                except _ReadFailure as exc:
                    if str(exc) != "window_changed":
                        return self._error_page("source_unavailable")
                    if retry == 0:
                        continue
                    if self._instance_invalid:
                        return self._error_page("source_unavailable", self._header())
                    return self._error_page("window_changed", self._header())
                if self._instance_invalid:
                    return self._error_page("source_unavailable", self._header())
                if previous is not None and self._row(previous)["source_sha256"] != anchor:
                    return self._error_page("anchor_mismatch", header)
                rows = [self._row(record) for record in records]
                page = {
                    "protocol": PROTOCOL, **header,
                    "source_component": "primary_gate", "source_authority": "semantic_evidence",
                    "after_seq": after_seq, "through_seq": fixed_through,
                    "rows": rows, "next_seq": rows[-1]["seq"] if rows else after_seq,
                    "next_anchor": rows[-1]["source_sha256"] if rows else anchor,
                    "anchor_retained": anchor_retained, "anchor_verified": anchor_retained,
                }
                if len(_canonical(page)) > MAX_BODY:
                    return self._error_page("source_unavailable")
                if self._instance_invalid:
                    return self._error_page("source_unavailable", self._header())
                if time.monotonic() >= deadline:
                    return self._error_page("read_budget")
                return page
            return self._error_page("window_changed")
        except Exception:
            return self._error_page("source_unavailable")
        finally:
            self._read_slot.release()


def create_ring(capacity=DEFAULT_CAPACITY):
    """Optional helper initialization: an unavailable diagnostic cannot stop work."""
    try:
        return ObservationRing(capacity)
    except Exception:
        return None


def observe(ring, fields, observation_context=None, *, captured_at_ms=None):
    """Disabled/helper-failure boundary; not proof of integrated Gate isolation."""
    try:
        return type(ring) is ObservationRing and ring.publish(
            fields, observation_context, captured_at_ms=captured_at_ms)
    except Exception:
        return False
