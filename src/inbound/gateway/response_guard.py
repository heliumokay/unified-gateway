from __future__ import annotations

import json
from typing import Any

from .errors import provider_error
from .observability import Metrics, tool_signature

_REASONING_KEYS = {"reasoning", "reasoning_content", "thinking", "thinking_content"}


def strip_reasoning(value: Any) -> tuple[Any, bool]:
    seen = False
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for key, item in value.items():
            if key in _REASONING_KEYS:
                if item not in (None, "", [], {}):
                    seen = True
                continue
            cleaned, child_seen = strip_reasoning(item)
            seen = seen or child_seen
            out[key] = cleaned
        return out, seen
    if isinstance(value, list):
        out_list = []
        for item in value:
            cleaned, child_seen = strip_reasoning(item)
            seen = seen or child_seen
            out_list.append(cleaned)
        return out_list, seen
    return value, False


def validate_nonstream_response(
    payload: Any,
    required_tool: bool,
    historical_signatures: set[str],
    metrics: Metrics,
) -> dict[str, Any]:
    if not isinstance(payload, dict):
        raise provider_error("Upstream returned a non-object chat completion.", "invalid_upstream_response")
    cleaned, reasoning_seen = strip_reasoning(payload)
    assert isinstance(cleaned, dict)
    choices = cleaned.get("choices")
    if not isinstance(choices, list) or not choices:
        raise provider_error("Upstream response contains no choices.", "invalid_upstream_response")
    message = choices[0].get("message") if isinstance(choices[0], dict) else None
    if not isinstance(message, dict):
        raise provider_error("Upstream response contains no assistant message.", "invalid_upstream_response")
    content = message.get("content")
    visible = isinstance(content, str) and bool(content.strip())
    calls = message.get("tool_calls")
    valid_calls: list[dict[str, Any]] = []
    if isinstance(calls, list):
        for call in calls:
            if not isinstance(call, dict):
                raise provider_error("Upstream returned an invalid tool call object.", "invalid_tool_call")
            function = call.get("function")
            if not isinstance(function, dict) or not isinstance(function.get("name"), str):
                raise provider_error("Upstream tool call is missing a function name.", "invalid_tool_call")
            arguments = function.get("arguments")
            if not isinstance(arguments, str):
                raise provider_error("Upstream tool arguments are not a JSON string.", "invalid_tool_arguments")
            try:
                decoded = json.loads(arguments)
            except json.JSONDecodeError as exc:
                metrics.invalid_tool_arguments_total += 1
                raise provider_error(f"Upstream tool arguments are invalid JSON: {exc}", "invalid_tool_arguments") from exc
            if not isinstance(decoded, dict):
                metrics.invalid_tool_arguments_total += 1
                raise provider_error("Upstream tool arguments must decode to an object.", "invalid_tool_arguments")
            valid_calls.append(call)
            signature = tool_signature(call)
            if signature and signature in historical_signatures:
                metrics.repeated_tool_call_observations_total += 1
    if required_tool and not valid_calls:
        metrics.required_tool_miss_total += 1
        raise provider_error(
            "The client required a tool call, but the upstream returned no valid tool call. No retry was attempted.",
            "required_tool_miss",
        )
    if not visible and not valid_calls and reasoning_seen:
        metrics.reasoning_only_total += 1
        raise provider_error(
            "The upstream returned reasoning but no visible answer or tool call.",
            "reasoning_only_completion",
        )
    return cleaned
