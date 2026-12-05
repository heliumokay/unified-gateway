from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
from typing import Any


POLICY_ID = "p3-v1.0.4-lossless-tool-argument-stream"


def _json_object(text: str) -> tuple[dict[str, Any] | None, str | None]:
    try:
        value = json.loads(text)
    except json.JSONDecodeError as exc:
        return None, f"invalid JSON at line {exc.lineno} column {exc.colno}"
    if not isinstance(value, dict):
        return None, "decoded value is not an object"
    return value, None


@dataclass(slots=True)
class ToolCallState:
    """Accumulate streamed tool-call arguments without dropping repeated bytes.

    OpenAI-compatible providers normally emit non-overlapping argument deltas,
    while a small number of providers emit cumulative snapshots.  The previous
    implementation tried to support both by suppressing a fragment when it was
    equal to the immediately preceding fragment.  That is unsafe: adjacent
    deltas may legitimately be identical (for example the two ``8`` and two
    ``2`` characters in ``488227`` or repeated zeroes in ``30000``).

    This implementation preserves two hypotheses until the terminal frame:

    * ``delta_arguments`` concatenates every non-empty fragment byte-for-byte;
    * ``cumulative_arguments`` follows only strict monotonic prefix snapshots.

    Resolution is deterministic and fail-closed.  A valid JSON object from one
    hypothesis is selected.  If both hypotheses are valid but differ, the
    stream is rejected as ambiguous rather than silently mutating arguments.
    """

    index: int
    call_id: str = ""
    call_type: str = "function"
    name: str = ""
    arguments: str = ""
    delta_arguments: str = ""
    cumulative_arguments: str = ""
    cumulative_possible: bool = True
    fragment_count: int = 0
    resolution_mode: str = "unresolved"
    resolution_error: str | None = None
    _resolved: bool = False

    def add_arguments(self, fragment: str) -> None:
        if not fragment:
            return
        if self._resolved:
            self.resolution_error = "argument fragment arrived after stream resolution"
            self.resolution_mode = "invalid"
            return

        # The standards-compliant delta hypothesis is always lossless.  In
        # particular, an identical adjacent fragment is appended rather than
        # deduplicated.
        self.delta_arguments += fragment

        # Maintain a cumulative-snapshot hypothesis only while every new
        # snapshot is either identical to the current snapshot or a strict
        # prefix extension of it.
        if self.fragment_count == 0:
            self.cumulative_arguments = fragment
        elif self.cumulative_possible:
            if fragment == self.cumulative_arguments:
                # A provider may repeat a cumulative snapshot.  Keep the
                # existing snapshot, but do not affect the delta hypothesis.
                pass
            elif len(fragment) > len(self.cumulative_arguments) and fragment.startswith(
                self.cumulative_arguments
            ):
                self.cumulative_arguments = fragment
            else:
                self.cumulative_possible = False

        self.fragment_count += 1

    def resolve_arguments(self) -> str:
        if self._resolved:
            return self.arguments
        self._resolved = True

        delta_value, delta_error = _json_object(self.delta_arguments)
        cumulative_value: dict[str, Any] | None = None
        cumulative_error: str | None = "cumulative hypothesis unavailable"
        if self.cumulative_possible and self.cumulative_arguments:
            cumulative_value, cumulative_error = _json_object(self.cumulative_arguments)

        delta_valid = delta_value is not None
        cumulative_valid = cumulative_value is not None

        if delta_valid and cumulative_valid:
            if delta_value == cumulative_value:
                # Whitespace or equivalent JSON serialization may make the two
                # byte strings differ while preserving the exact argument
                # object.  Prefer the standards-compliant delta bytes without
                # treating an equivalent cumulative snapshot as ambiguous.
                self.arguments = self.delta_arguments
                self.resolution_mode = (
                    "identical"
                    if self.delta_arguments == self.cumulative_arguments
                    else "equivalent"
                )
                return self.arguments
            self.arguments = self.delta_arguments
            self.resolution_mode = "ambiguous"
            self.resolution_error = (
                "tool argument stream is ambiguous: delta and cumulative hypotheses "
                "both decode to different JSON objects"
            )
            return self.arguments

        if delta_valid:
            self.arguments = self.delta_arguments
            self.resolution_mode = "delta"
            return self.arguments

        if cumulative_valid:
            self.arguments = self.cumulative_arguments
            self.resolution_mode = "cumulative"
            return self.arguments

        self.arguments = self.delta_arguments
        self.resolution_mode = "invalid"
        self.resolution_error = (
            "tool argument stream could not be resolved: "
            f"delta={delta_error or 'invalid'}; cumulative={cumulative_error or 'invalid'}"
        )
        return self.arguments

    def safe_diagnostics(self) -> dict[str, Any]:
        resolved = self.resolve_arguments()
        return {
            "policy": POLICY_ID,
            "index": self.index,
            "fragment_count": self.fragment_count,
            "resolution_mode": self.resolution_mode,
            "resolution_error": self.resolution_error,
            "resolved_bytes": len(resolved.encode("utf-8")),
            "resolved_sha256": hashlib.sha256(resolved.encode("utf-8")).hexdigest(),
            "plaintext_persisted": False,
        }

    def final(self) -> dict[str, Any]:
        return {
            "index": self.index,
            "id": self.call_id,
            "type": self.call_type or "function",
            "function": {"name": self.name, "arguments": self.resolve_arguments()},
        }


class ToolCallAccumulator:
    def __init__(self) -> None:
        self._calls: dict[int, ToolCallState] = {}

    @property
    def has_calls(self) -> bool:
        return bool(self._calls)

    def ingest(self, fragments: Any) -> None:
        if not isinstance(fragments, list):
            return
        for position, item in enumerate(fragments):
            if not isinstance(item, dict):
                continue
            index = item.get("index")
            if not isinstance(index, int):
                index = position
            state = self._calls.setdefault(index, ToolCallState(index=index))
            if isinstance(item.get("id"), str) and item["id"]:
                state.call_id = item["id"]
            if isinstance(item.get("type"), str) and item["type"]:
                state.call_type = item["type"]
            function = item.get("function")
            if isinstance(function, dict):
                if isinstance(function.get("name"), str) and function["name"]:
                    state.name = function["name"]
                if isinstance(function.get("arguments"), str):
                    state.add_arguments(function["arguments"])

    def final_calls(self) -> list[dict[str, Any]]:
        return [self._calls[index].final() for index in sorted(self._calls)]

    def safe_diagnostics(self) -> list[dict[str, Any]]:
        return [self._calls[index].safe_diagnostics() for index in sorted(self._calls)]

    def validation_error(self) -> str | None:
        for index in sorted(self._calls):
            state = self._calls[index]
            arguments = state.resolve_arguments()
            if state.resolution_error:
                return f"tool call {state.name or index} arguments: {state.resolution_error}"
            if not state.name:
                return f"tool call index {state.index} has no function name"
            try:
                parsed = json.loads(arguments)
            except json.JSONDecodeError as exc:
                return (
                    f"tool call {state.name} arguments are invalid JSON at "
                    f"line {exc.lineno} column {exc.colno}"
                )
            if not isinstance(parsed, dict):
                return f"tool call {state.name} arguments must decode to an object"
        return None
