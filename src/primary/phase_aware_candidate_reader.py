from __future__ import annotations

from dataclasses import dataclass
import json
import threading
import time
from typing import Any, Callable

POLICY = "p1-v1.1.3-phase-aware-candidate-reader"


@dataclass(frozen=True, slots=True)
class PhaseSnapshot:
    phase: str
    elapsed_seconds: float
    headers_received_seconds: float | None
    first_event_seconds: float | None
    first_frame_seconds: float | None
    first_generated_token_seconds: float | None
    first_generated_token_kind: str | None
    first_reasoning_seconds: float | None
    last_reasoning_seconds: float | None
    reasoning_delta_count: int
    reasoning_stalled: bool | None
    first_visible_seconds: float | None
    first_tool_seconds: float | None
    first_terminal_seconds: float | None
    reasoning_chars: int
    visible_chars: int
    tool_fragments: int
    parsed_events: int
    body_bytes: int
    abort_reason: str | None
    parsed_json_events: int
    unframed_tail_bytes: int
    tool_argument_delta_seen: bool
    tool_argument_closed: bool | None
    unreadable_data_seen: bool

    def safe_dict(self) -> dict[str, Any]:
        return {
            "policy": POLICY,
            "phase": self.phase,
            "elapsed_seconds": round(self.elapsed_seconds, 3),
            # headers_received is the open_upstream() head-return moment. It is a
            # transport milestone, NOT a generated token and NOT proof of prefill.
            "headers_received_seconds": _round(self.headers_received_seconds),
            "first_event_seconds": _round(self.first_event_seconds),
            # first_frame is the first parseable SSE *wire* frame (== first_event).
            # It is NOT a generated token and NOT proof of prefill completion.
            "first_frame_seconds": _round(self.first_frame_seconds),
            # first_generated_token is the first protocol-defined non-empty generated
            # content (reasoning/visible/tool). This is the honest TTFT and must not
            # be conflated with first_frame / headers / heartbeat / role-only / DONE.
            "first_generated_token_seconds": _round(self.first_generated_token_seconds),
            "first_generated_token_kind": self.first_generated_token_kind,
            "first_reasoning_seconds": _round(self.first_reasoning_seconds),
            # last_reasoning + reasoning_delta_count distinguish "sustained reasoning
            # with no usable output" (output-latency problem) from "reasoning then
            # stopped producing deltas" (observation stall; possibly network/scheduling).
            "last_reasoning_seconds": _round(self.last_reasoning_seconds),
            "reasoning_delta_count": self.reasoning_delta_count,
            # None = stall window not configured (unknown, do not infer); else bool.
            "reasoning_stalled": self.reasoning_stalled,
            "first_visible_seconds": _round(self.first_visible_seconds),
            "first_tool_seconds": _round(self.first_tool_seconds),
            "first_terminal_seconds": _round(self.first_terminal_seconds),
            "reasoning_chars": self.reasoning_chars,
            "visible_chars": self.visible_chars,
            "tool_fragments": self.tool_fragments,
            "parsed_events": self.parsed_events,
            "body_bytes": self.body_bytes,
            "abort_reason": self.abort_reason,
            "parsed_json_events": self.parsed_json_events,
            "unframed_tail_bytes": self.unframed_tail_bytes,
            "tool_argument_delta_seen": self.tool_argument_delta_seen,
            "tool_argument_closed": self.tool_argument_closed,
            "unreadable_data_seen": self.unreadable_data_seen,
            "plaintext_retained": False,
        }


def _round(value: float | None) -> float | None:
    return None if value is None else round(float(value), 3)


class PhaseObserver:
    """Incremental, content-free SSE progress observer.

    The observer retains only counters and timestamps.  It never persists or
    exposes reasoning, visible text, tool arguments, or prompt bytes.
    """

    def __init__(self, *, started_monotonic: float | None = None,
                 reasoning_stall_window_seconds: float | None = None) -> None:
        self.started = time.monotonic() if started_monotonic is None else float(started_monotonic)
        self.lock = threading.Lock()
        self.pending = bytearray()
        self.first_event: float | None = None
        self.first_reasoning: float | None = None
        self.last_reasoning: float | None = None
        self.reasoning_delta_count = 0
        self.first_frame: float | None = None
        self.first_generated_token: float | None = None
        self.first_generated_token_kind: str | None = None
        self.headers_received: float | None = None
        self.reasoning_stall_window = (
            None if reasoning_stall_window_seconds is None
            else max(0.0, float(reasoning_stall_window_seconds))
        )
        self.first_visible: float | None = None
        self.first_tool: float | None = None
        self.first_terminal: float | None = None
        self.reasoning_chars = 0
        self.visible_chars = 0
        self.tool_fragments = 0
        self.parsed_events = 0
        self.parsed_json_events = 0
        self.body_bytes = 0
        self.tool_argument_delta_seen = False
        self.tool_argument_closed: bool | None = False
        self.argument_scope: tuple[str, int] | None = None
        self.multiple_argument_scopes = False
        self.discarded_tail_bytes = 0
        self.unreadable_data_seen = False
        self.abort_reason: str | None = None

    def _elapsed(self, now: float | None = None) -> float:
        return max(0.0, (time.monotonic() if now is None else now) - self.started)

    def note_headers_received(self, now: float | None = None) -> None:
        """Record open_upstream() head-return. NOT a generated token; NOT proof of prefill."""
        with self.lock:
            if self.headers_received is None:
                self.headers_received = self._elapsed(now)

    def feed(self, chunk: bytes) -> None:
        if not chunk:
            return
        with self.lock:
            self.body_bytes += len(chunk)
            self.pending.extend(chunk)
            while True:
                raw = bytes(self.pending)
                i1 = raw.find(b"\n\n")
                i2 = raw.find(b"\r\n\r\n")
                candidates = [(i1, 2), (i2, 4)]
                candidates = [x for x in candidates if x[0] >= 0]
                if not candidates:
                    if len(self.pending) > 2_000_000:
                        self.discarded_tail_bytes += len(self.pending) - 1_000_000
                        self.unreadable_data_seen = True
                        del self.pending[:-1_000_000]
                    break
                index, sep_len = min(candidates, key=lambda x: x[0])
                frame = bytes(self.pending[:index])
                del self.pending[: index + sep_len]
                self.discarded_tail_bytes = 0
                self._frame(frame)

    def _mark(self, name: str, now: float) -> None:
        if getattr(self, name) is None:
            setattr(self, name, self._elapsed(now))
        # first_frame mirrors first_event (first parseable SSE wire frame).
        if name == "first_event" and self.first_frame is None:
            self.first_frame = self._elapsed(now)
        # Only a recognized nonempty content delta starts the generated-token clock.
        # Phase signals also include metadata and unrecognized event types.

    def _note_generated(self, kind: str, now: float) -> None:
        """Record the first *real generated content* (honest TTFT).

        Called ONLY from _inspect after verifying an EXACT supported protocol
        type with non-empty content at a defined position. Conservative phase
        classification (first_reasoning/first_visible/first_tool) is separate
        and unchanged.
        """
        if self.first_generated_token is None:
            self.first_generated_token = self._elapsed(now)
            self.first_generated_token_kind = kind

    def _note_reasoning(self, now: float) -> None:
        """Track the *latest* real reasoning delta for stall detection.

        A real, non-empty, protocol-defined reasoning delta is the only thing
        that can establish PRIVATE_REASONING_ONLY and update the stall window.
        Zero payload or elapsed time must NOT be treated as reasoning.
        """
        self.last_reasoning = self._elapsed(now)
        self.reasoning_delta_count += 1

    def _note_generated_tool(self, content: bool, now: float) -> None:
        """Record the first generated tool token for nonempty tool names or arguments."""
        if content:
            self._note_generated("first_tool", now)

    def _chat_tool_has_content(self, tools: Any) -> bool:
        """True only when a chat tool_call carries a non-empty function name or
        non-empty arguments. id/index/type and empty arguments do NOT count."""
        if not isinstance(tools, list):
            return False
        for tc in tools:
            if not isinstance(tc, dict):
                continue
            fn = tc.get("function")
            if isinstance(fn, dict):
                if isinstance(fn.get("name"), str) and fn["name"]:
                    return True
                if isinstance(fn.get("arguments"), str) and fn["arguments"]:
                    return True
            if isinstance(tc.get("name"), str) and tc["name"]:
                return True
            if isinstance(tc.get("arguments"), str) and tc["arguments"]:
                return True
        return False

    def _chat_argument_delta(self, tools: Any) -> bool:
        """True only for a non-empty argument string. A name or empty arguments is not a start."""
        if not isinstance(tools, list):
            return False
        for tc in tools:
            if not isinstance(tc, dict):
                continue
            fn = tc.get("function")
            if isinstance(fn, dict) and isinstance(fn.get("arguments"), str) and fn["arguments"]:
                return True
            if isinstance(tc.get("arguments"), str) and tc["arguments"]:
                return True
        return False

    def _argument_delta(self, protocol: str, index: Any) -> None:
        scope = (protocol, index) if type(index) is int and index >= 0 else None
        if self.tool_argument_delta_seen and scope != self.argument_scope:
            self.multiple_argument_scopes = True
        self.tool_argument_delta_seen = True
        self.argument_scope = scope
        self.tool_argument_closed = False

    def _argument_end(self, protocol: str, index: Any, completed: bool) -> None:
        if not self.tool_argument_delta_seen:
            return
        if self.multiple_argument_scopes or self.argument_scope is None or type(index) is not int:
            self.tool_argument_closed = None
        elif self.argument_scope == (protocol, index):
            self.tool_argument_closed = True if completed else None

    def _frame(self, frame: bytes) -> None:
        data_parts: list[bytes] = []
        for line in frame.splitlines():
            if line.startswith(b"data:"):
                data_parts.append(line[5:].lstrip())
        if not data_parts:
            return
        payload = b"\n".join(data_parts).strip()
        now = time.monotonic()
        self._mark("first_event", now)
        self.parsed_events += 1
        if payload == b"[DONE]":
            self._mark("first_terminal", now)
            return
        try:
            obj = json.loads(payload)
        except Exception:
            self.unreadable_data_seen = True
            return
        self.parsed_json_events += 1
        self._inspect(obj, now)

    # --- Strict supported protocol event types for first_generated_token ---
    # These are the ONLY event types that may establish the honest TTFT.
    # Unknown event types (e.g. "unknown.reasoning.delta") do NOT count.
    _STRICT_REASONING_TYPES = frozenset({"response.reasoning.delta"})
    _STRICT_VISIBLE_TYPES = frozenset({"response.output_text.delta", "response.refusal.delta"})
    _STRICT_TOOL_DELTA_TYPES = frozenset({
        "response.function_call_arguments.delta",
        "response.custom_tool_call_input.delta",
    })
    _STRICT_TOOL_DONE_TYPES = frozenset({
        "response.function_call_arguments.done",
        "response.custom_tool_call_input.done",
    })

    def _inspect(self, obj: Any, now: float) -> None:
        if not isinstance(obj, dict):
            return
        event_type = str(obj.get("type") or "")
        if event_type in {"response.completed", "response.failed", "response.incomplete"}:
            self._mark("first_terminal", now)

        # The watchdog uses broader phase signals than the first-token measurement.
        if "reasoning" in event_type and "delta" in event_type:
            value = obj.get("delta")
            if isinstance(value, str) and value:
                self.reasoning_chars += len(value)
                self._mark("first_reasoning", now)
                self._note_reasoning(now)
        if event_type in {"response.output_text.delta", "response.refusal.delta"}:
            value = obj.get("delta")
            if isinstance(value, str) and value:
                self.visible_chars += len(value)
                self._mark("first_visible", now)
        if "function_call" in event_type or "custom_tool_call" in event_type:
            self.tool_fragments += 1
            self._mark("first_tool", now)

        # === STRICT generated-content gate (exact protocol type + non-empty) ===
        # Only EXPLICITLY supported protocol types with non-empty content may
        # establish first_generated_token. Unknown types, empty arrays,
        # metadata-only frames, [DONE], heartbeats do NOT count.

        # Responses reasoning: exact type, non-empty delta string.
        if event_type in self._STRICT_REASONING_TYPES:
            val = obj.get("delta")
            if isinstance(val, str) and val:
                self._note_generated("first_reasoning", now)

        # Responses visible text: exact type, non-empty delta string.
        if event_type in self._STRICT_VISIBLE_TYPES:
            val = obj.get("delta")
            if isinstance(val, str) and val:
                self._note_generated("first_visible", now)

        # Responses tool delta: exact type, non-empty delta string.
        if event_type in self._STRICT_TOOL_DELTA_TYPES:
            val = obj.get("delta")
            if isinstance(val, str) and val:
                self._argument_delta("responses", obj.get("output_index"))
                self._note_generated_tool(True, now)

        # Responses tool done: exact type, non-empty arguments.
        if event_type in self._STRICT_TOOL_DONE_TYPES:
            self._argument_end("responses", obj.get("output_index"), True)
            args = obj.get("arguments")
            if isinstance(args, str) and args:
                self._note_generated_tool(True, now)

        # === Chat protocol: choices array ===
        choices = obj.get("choices")
        if not isinstance(choices, list):
            return
        for choice in choices:
            if not isinstance(choice, dict):
                continue
            delta = choice.get("delta")
            if isinstance(delta, dict):
                # Conservative classification (UNCHANGED):
                for key in ("reasoning_content", "reasoning", "analysis"):
                    value = delta.get(key)
                    if isinstance(value, str) and value:
                        self.reasoning_chars += len(value)
                        self._mark("first_reasoning", now)
                        self._note_reasoning(now)
                content = delta.get("content")
                if isinstance(content, str) and content:
                    self.visible_chars += len(content)
                    self._mark("first_visible", now)
                elif isinstance(content, list) and content:
                    self.visible_chars += sum(
                        len(str(x.get("text") or "")) for x in content if isinstance(x, dict)
                    )
                    self._mark("first_visible", now)
                tools = delta.get("tool_calls")
                if isinstance(tools, list) and tools:
                    self.tool_fragments += len(tools)
                    self._mark("first_tool", now)

                # STRICT generated-content gates (chat):
                # Reasoning: non-empty string.
                for key in ("reasoning_content", "reasoning", "analysis"):
                    val = delta.get(key)
                    if isinstance(val, str) and val:
                        self._note_generated("first_reasoning", now)
                        break
                # Visible text: non-empty string, or list with ≥1 non-empty text.
                content = delta.get("content")
                if isinstance(content, str) and content:
                    self._note_generated("first_visible", now)
                elif isinstance(content, list):
                    if any(isinstance(x, dict) and isinstance(x.get("text"), str) and x["text"] for x in content):
                        self._note_generated("first_visible", now)
                # Tool: non-empty function name or arguments.
                if self._chat_tool_has_content(delta.get("tool_calls")):
                    self._note_generated_tool(True, now)
                if self._chat_argument_delta(delta.get("tool_calls")):
                    self._argument_delta("chat", choice.get("index"))
            if choice.get("finish_reason") is not None:
                self._mark("first_terminal", now)
                self._argument_end("chat", choice.get("index"), choice["finish_reason"] == "tool_calls")

    def set_abort_reason(self, reason: str) -> None:
        with self.lock:
            if self.abort_reason is None:
                self.abort_reason = str(reason)

    def snapshot(self) -> PhaseSnapshot:
        with self.lock:
            phase = "NO_UPSTREAM_PROGRESS"
            if self.first_terminal is not None:
                phase = "TERMINAL"
            elif self.first_tool is not None:
                phase = "TOOL_CALL_PROGRESS"
            elif self.first_visible is not None:
                phase = "VISIBLE_TEXT_PROGRESS"
            elif self.first_reasoning is not None:
                phase = "PRIVATE_REASONING_ONLY"
            elif self.first_event is not None:
                phase = "UPSTREAM_EVENT_NO_CANDIDATE"
            # reasoning_stalled: only meaningful when a real reasoning delta was
            # seen AND a stall window was configured. None = unknown (do not infer
            # from zero payload / elapsed time). Distinguishes sustained-but-quiet
            # generation from observation stall.
            reasoning_stalled: bool | None = None
            if (
                self.first_reasoning is not None
                and self.last_reasoning is not None
                and self.reasoning_stall_window is not None
            ):
                reasoning_stalled = (self._elapsed() - self.last_reasoning) >= self.reasoning_stall_window
            return PhaseSnapshot(
                phase=phase,
                elapsed_seconds=self._elapsed(),
                headers_received_seconds=self.headers_received,
                first_event_seconds=self.first_event,
                first_frame_seconds=self.first_frame,
                first_generated_token_seconds=self.first_generated_token,
                first_generated_token_kind=self.first_generated_token_kind,
                first_reasoning_seconds=self.first_reasoning,
                last_reasoning_seconds=self.last_reasoning,
                reasoning_delta_count=self.reasoning_delta_count,
                reasoning_stalled=reasoning_stalled,
                first_visible_seconds=self.first_visible,
                first_tool_seconds=self.first_tool,
                first_terminal_seconds=self.first_terminal,
                reasoning_chars=self.reasoning_chars,
                visible_chars=self.visible_chars,
                tool_fragments=self.tool_fragments,
                parsed_events=self.parsed_events,
                body_bytes=self.body_bytes,
                abort_reason=self.abort_reason,
                parsed_json_events=self.parsed_json_events,
                unframed_tail_bytes=self.discarded_tail_bytes + len(self.pending),
                tool_argument_delta_seen=self.tool_argument_delta_seen,
                tool_argument_closed=self.tool_argument_closed,
                unreadable_data_seen=self.unreadable_data_seen,
            )


class PhaseAwareWatchdog:
    def __init__(
        self,
        *,
        observer: PhaseObserver,
        abort: Callable[[], None],
        hard_budget_seconds: float,
        reasoning_decision_after_seconds: float | None,
        recovery_reserve_seconds: float = 0.0,
        action_surface: bool,
        enforcement: str,
        poll_seconds: float = 0.25,
        repair_window_end_seconds: float | None = None,
        repair_required_horizon_seconds: float | None = None,
    ) -> None:
        self.observer = observer
        self.abort = abort
        self.hard_budget = max(0.0, float(hard_budget_seconds))
        self.reasoning_decision = (
            None if reasoning_decision_after_seconds is None else max(0.0, float(reasoning_decision_after_seconds))
        )
        self.recovery_reserve_seconds = max(0.0, float(recovery_reserve_seconds))
        self.repair_window_end = (
            None if repair_window_end_seconds is None else max(0.0, float(repair_window_end_seconds))
        )
        self.repair_required_horizon_seconds = (
            None
            if repair_required_horizon_seconds is None
            else max(0.0, float(repair_required_horizon_seconds))
        )
        self.action_surface = bool(action_surface)
        self.enforcement = str(enforcement).lower()
        self.poll_seconds = max(0.05, min(2.0, float(poll_seconds)))
        self.finished = threading.Event()
        self.reason: str | None = None
        self.would_recover = False
        self.recovery_viable = False
        self.recovery_skipped_late = False
        self.thread = threading.Thread(target=self._run, daemon=True, name="primary-phase-aware-watchdog")

    def start(self) -> None:
        self.thread.start()

    def finish(self) -> None:
        self.finished.set()
        if self.thread.is_alive() and threading.current_thread() is not self.thread:
            self.thread.join(timeout=max(0.1, self.poll_seconds * 4.0))

    def safe_status(self) -> dict[str, Any]:
        return {
            "would_recover": bool(self.would_recover),
            "recovery_viable": bool(self.recovery_viable),
            "recovery_skipped_late": bool(self.recovery_skipped_late),
            "recovery_reserve_seconds": round(self.recovery_reserve_seconds, 3),
            "repair_window_end_seconds": self.repair_window_end,
            "repair_required_horizon_seconds": self.repair_required_horizon_seconds,
        }

    def _abort(self, reason: str) -> None:
        if self.reason is not None:
            return
        self.reason = reason
        self.observer.set_abort_reason(reason)
        self.abort()

    def _run(self) -> None:
        while not self.finished.wait(self.poll_seconds):
            snap = self.observer.snapshot()
            if snap.elapsed_seconds >= self.hard_budget:
                self._abort("HARD_SOFT_BUDGET")
                return
            if (
                self.action_surface
                and self.reasoning_decision is not None
                and self.repair_window_end is not None
                and self.repair_required_horizon_seconds is not None
                and snap.phase == "PRIVATE_REASONING_ONLY"
                and snap.elapsed_seconds >= self.reasoning_decision
            ):
                remaining = max(0.0, self.hard_budget - snap.elapsed_seconds)
                inside = snap.elapsed_seconds < self.repair_window_end
                # The required remainder is the admission sum after reserves
                # already removed from this horizon. The decode estimate is not
                # a second gate. Outside the interval, or once the remainder
                # no longer meets that sum, do not start a recovery.
                if inside and remaining >= self.repair_required_horizon_seconds:
                    self.would_recover = True
                    self.recovery_viable = True
                    if self.enforcement == "enforce":
                        self._abort("PRIVATE_REASONING_ONLY_ACTION_RECOVERY")
                        return
                else:
                    self.recovery_skipped_late = True
