from __future__ import annotations

import copy
import json
import re
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Iterable

CHAT_PATH = "/v1/chat/completions"
RESPONSES_PATH = "/v1/responses"


class CompatError(Exception):
    def __init__(
        self,
        message: str,
        *,
        status: int = 400,
        code: str = "invalid_request_error",
        param: str | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.status = status
        self.code = code
        self.param = param

    def as_openai_error(self) -> dict[str, Any]:
        return {
            "error": {
                "message": self.message,
                "type": self.code,
                "param": self.param,
                "code": self.code,
            }
        }


@dataclass(frozen=True)
class CustomToolSpec:
    public_name: str
    internal_name: str
    wrapper_argument: str
    description: str = ""
    format_payload: dict[str, Any] | None = None


@dataclass
class RequestContext:
    original_path: str
    response_dialect: str = "chat"  # chat | responses
    request_was_responses_shaped: bool = False
    custom_tools_by_internal_name: dict[str, CustomToolSpec] = field(default_factory=dict)
    stream: bool = False
    has_vision: bool = False
    dropped_reasoning_items: int = 0
    warnings: list[str] = field(default_factory=list)


_RESPONSES_ONLY_KEYS = {
    "input",
    "instructions",
    "include",
    "text",
    "reasoning",
    "max_output_tokens",
    "previous_response_id",
    "background",
    "truncation",
    "max_tool_calls",
    "store",
}


def compact_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def detect_responses_shape(body: dict[str, Any], path: str) -> bool:
    if path == RESPONSES_PATH:
        return True
    if "input" in body and not body.get("messages"):
        return True
    if isinstance(body.get("text"), dict):
        return True
    if isinstance(body.get("reasoning"), dict) and not body.get("messages"):
        return True
    if body.get("include") is not None:
        return True
    return False


def _ensure_dict(value: Any, param: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise CompatError(f"{param} must be an object", param=param)
    return value


def _tool_name(tool: dict[str, Any]) -> str:
    if isinstance(tool.get("function"), dict):
        return str(tool["function"].get("name") or "")
    if isinstance(tool.get("custom"), dict):
        return str(tool["custom"].get("name") or "")
    return str(tool.get("name") or "")


def _normalize_custom_payload(tool: dict[str, Any]) -> dict[str, Any]:
    if isinstance(tool.get("custom"), dict):
        payload = copy.deepcopy(tool["custom"])
        for key in ("name", "description", "format"):
            if key not in payload and key in tool:
                payload[key] = copy.deepcopy(tool[key])
        return payload
    return {
        k: copy.deepcopy(v)
        for k, v in tool.items()
        if k not in {"type"}
    }


def _grammar_text(format_payload: Any) -> str:
    if not isinstance(format_payload, dict):
        return ""
    grammar = format_payload.get("grammar")
    if isinstance(grammar, dict):
        syntax = grammar.get("syntax")
        definition = grammar.get("definition")
    else:
        syntax = format_payload.get("syntax")
        definition = format_payload.get("definition")
    out: list[str] = []
    if syntax:
        out.append(f"syntax={syntax}")
    if definition:
        definition_text = str(definition)
        if len(definition_text) > 16384:
            definition_text = definition_text[:16384] + "\n<TRUNCATED_BY_P0_COMPAT>"
        out.append("grammar:\n" + definition_text)
    return "\n".join(out)


def _unique_internal_name(public_name: str, occupied: set[str]) -> str:
    if public_name and public_name not in occupied:
        return public_name
    stem = re.sub(r"[^A-Za-z0-9_-]+", "_", public_name or "custom_tool")
    candidate = f"__cursor_custom__{stem}"
    i = 2
    while candidate in occupied:
        candidate = f"__cursor_custom__{stem}_{i}"
        i += 1
    return candidate


def _lower_tools(
    tools: Any,
    *,
    allowlist: set[str] | None,
    wrapper_argument: str,
) -> tuple[list[dict[str, Any]], dict[str, CustomToolSpec]]:
    if tools is None:
        return [], {}
    if not isinstance(tools, list):
        raise CompatError("tools must be an array", param="tools")
    lowered: list[dict[str, Any]] = []
    custom_map: dict[str, CustomToolSpec] = {}
    occupied = {
        _tool_name(t)
        for t in tools
        if isinstance(t, dict) and str(t.get("type") or "") == "function"
    }

    for index, raw in enumerate(tools):
        tool = _ensure_dict(raw, f"tools[{index}]")
        typ = str(tool.get("type") or "function")
        if typ == "function":
            if isinstance(tool.get("function"), dict):
                lowered.append(copy.deepcopy(tool))
            else:
                name = str(tool.get("name") or "")
                if not name:
                    raise CompatError(
                        f"tools[{index}] function tool has no name",
                        param=f"tools[{index}].name",
                    )
                lowered.append(
                    {
                        "type": "function",
                        "function": {
                            "name": name,
                            "description": str(tool.get("description") or ""),
                            "parameters": copy.deepcopy(
                                tool.get("parameters")
                                or {"type": "object", "properties": {}}
                            ),
                            **(
                                {"strict": bool(tool.get("strict"))}
                                if "strict" in tool
                                else {}
                            ),
                        },
                    }
                )
            continue

        if typ != "custom":
            raise CompatError(
                f"Unsupported tool type {typ!r} at tools[{index}]",
                status=409,
                code="unsupported_tool_type",
                param=f"tools[{index}].type",
            )

        payload = _normalize_custom_payload(tool)
        public_name = str(payload.get("name") or "")
        if not public_name:
            raise CompatError(
                f"tools[{index}] custom tool has no name",
                param=f"tools[{index}].name",
            )
        if allowlist is not None and public_name not in allowlist:
            raise CompatError(
                f"Custom tool {public_name!r} is not enabled by the P0 compatibility allowlist",
                status=409,
                code="unsupported_custom_tool",
                param=f"tools[{index}]",
            )
        internal_name = _unique_internal_name(public_name, occupied)
        occupied.add(internal_name)
        description = str(payload.get("description") or "")
        grammar = _grammar_text(payload.get("format"))
        compat_note = (
            "Cursor custom/free-form tool lowered deterministically by the BYOK gateway. "
            f"Return one JSON object with exactly one required string property "
            f"{wrapper_argument!r}. Put the complete custom tool input in that string. "
            "Do not add commentary outside the function call."
        )
        full_description = "\n\n".join(x for x in (description, compat_note, grammar) if x)
        lowered.append(
            {
                "type": "function",
                "function": {
                    "name": internal_name,
                    "description": full_description,
                    "parameters": {
                        "type": "object",
                        "properties": {
                            wrapper_argument: {
                                "type": "string",
                                "description": "Complete free-form custom tool input.",
                            }
                        },
                        "required": [wrapper_argument],
                        "additionalProperties": False,
                    },
                    "strict": True,
                },
            }
        )
        custom_map[internal_name] = CustomToolSpec(
            public_name=public_name,
            internal_name=internal_name,
            wrapper_argument=wrapper_argument,
            description=description,
            format_payload=copy.deepcopy(payload.get("format"))
            if isinstance(payload.get("format"), dict)
            else None,
        )
    return lowered, custom_map


def _content_part_to_chat(part: Any, ctx: RequestContext) -> Any:
    if isinstance(part, str):
        return {"type": "text", "text": part}
    if not isinstance(part, dict):
        return {"type": "text", "text": compact_json(part)}
    typ = str(part.get("type") or "")
    if typ in {"text", "input_text", "output_text"}:
        return {"type": "text", "text": str(part.get("text") or "")}
    if typ in {"image_url", "input_image"}:
        ctx.has_vision = True
        image_url = part.get("image_url")
        if isinstance(image_url, dict):
            payload = copy.deepcopy(image_url)
        elif isinstance(image_url, str):
            payload = {"url": image_url}
        elif isinstance(part.get("url"), str):
            payload = {"url": part["url"]}
        else:
            raise CompatError(
                "An image content part is missing image_url/url",
                status=409,
                code="unsupported_image_input",
                param="input",
            )
        if part.get("detail") and "detail" not in payload:
            payload["detail"] = part["detail"]
        return {"type": "image_url", "image_url": payload}
    if typ in {"input_file", "file"} or part.get("file_id"):
        raise CompatError(
            "File-ID inputs cannot be losslessly lowered to Chat Completions",
            status=409,
            code="unsupported_file_input",
            param="input",
        )
    if typ in {"refusal"}:
        return {"type": "text", "text": str(part.get("refusal") or "")}
    # Preserve already valid OpenAI-compatible multimodal parts when possible.
    if typ:
        return copy.deepcopy(part)
    return {"type": "text", "text": compact_json(part)}


def _content_to_chat(content: Any, ctx: RequestContext) -> Any:
    if content is None:
        return None
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return [_content_part_to_chat(p, ctx) for p in content]
    return str(content)


def _history_tool_id(call: dict[str, Any], *, responses: bool = False) -> str:
    # Responses item.id identifies presentation; call_id identifies the action.
    # Never invent or substitute an execution identity for incomplete history.
    value = call.get("call_id" if responses else "id")
    if not isinstance(value, str) or not value:
        raise CompatError("Tool history requires its original call identity", code="missing_tool_call_id", param="input" if responses else "messages")
    return value


def _custom_history_to_function(
    call: dict[str, Any],
    custom_map: dict[str, CustomToolSpec],
    wrapper_argument: str,
) -> dict[str, Any]:
    payload = call.get("custom") if isinstance(call.get("custom"), dict) else call
    public_name = str(payload.get("name") or call.get("name") or "")
    spec = next(
        (v for v in custom_map.values() if v.public_name == public_name),
        None,
    )
    internal_name = spec.internal_name if spec else public_name
    arg_name = spec.wrapper_argument if spec else wrapper_argument
    raw_input = payload.get("input")
    if raw_input is None:
        raw_input = call.get("input")
    if raw_input is None:
        raw_input = ""
    if not isinstance(raw_input, str):
        raw_input = compact_json(raw_input)
    return {
        "id": _history_tool_id(call),
        "type": "function",
        "function": {
            "name": internal_name,
            "arguments": compact_json({arg_name: raw_input}),
        },
    }


def _normalize_chat_messages(
    messages: Any,
    ctx: RequestContext,
    wrapper_argument: str,
) -> list[dict[str, Any]]:
    if not isinstance(messages, list):
        raise CompatError("messages must be an array", param="messages")
    out: list[dict[str, Any]] = []
    for index, raw in enumerate(messages):
        msg = _ensure_dict(raw, f"messages[{index}]")
        role = str(msg.get("role") or "")
        if not role:
            raise CompatError(
                f"messages[{index}] has no role", param=f"messages[{index}].role"
            )
        new = copy.deepcopy(msg)
        new["content"] = _content_to_chat(msg.get("content"), ctx)
        calls = msg.get("tool_calls")
        if isinstance(calls, list):
            normalized_calls: list[dict[str, Any]] = []
            for call in calls:
                if not isinstance(call, dict):
                    continue
                if str(call.get("type") or "") == "custom" or isinstance(
                    call.get("custom"), dict
                ):
                    normalized_calls.append(
                        _custom_history_to_function(
                            call, ctx.custom_tools_by_internal_name, wrapper_argument
                        )
                    )
                else:
                    normalized_calls.append(copy.deepcopy(call))
            new["tool_calls"] = normalized_calls
        out.append(new)
    return out


def _response_input_to_messages(
    value: Any,
    ctx: RequestContext,
    wrapper_argument: str,
) -> list[dict[str, Any]]:
    if isinstance(value, str):
        return [{"role": "user", "content": value}]
    if isinstance(value, dict):
        value = [value]
    if not isinstance(value, list):
        raise CompatError("input must be a string, object, or array", param="input")

    out: list[dict[str, Any]] = []
    pending_calls: list[dict[str, Any]] = []

    def flush_calls() -> None:
        nonlocal pending_calls
        if pending_calls:
            out.append({"role": "assistant", "content": None, "tool_calls": pending_calls})
            pending_calls = []

    for index, item in enumerate(value):
        if isinstance(item, str):
            flush_calls()
            out.append({"role": "user", "content": item})
            continue
        obj = _ensure_dict(item, f"input[{index}]")
        typ = str(obj.get("type") or "")
        role = str(obj.get("role") or "")

        if role:
            flush_calls()
            out.append(
                {
                    "role": role,
                    "content": _content_to_chat(obj.get("content"), ctx),
                    **(
                        {"name": obj["name"]}
                        if isinstance(obj.get("name"), str)
                        else {}
                    ),
                }
            )
            continue

        if typ in {"message"}:
            flush_calls()
            out.append(
                {
                    "role": str(obj.get("role") or "user"),
                    "content": _content_to_chat(obj.get("content"), ctx),
                }
            )
            continue

        if typ in {"function_call"}:
            pending_calls.append(
                {
                    "id": _history_tool_id(obj, responses=True),
                    "type": "function",
                    "function": {
                        "name": str(obj.get("name") or ""),
                        "arguments": str(obj.get("arguments") or "{}"),
                    },
                }
            )
            continue

        if typ in {"custom_tool_call", "custom_call"}:
            pending_calls.append(
                _custom_history_to_function(
                    {
                        "id": _history_tool_id(obj, responses=True),
                        "name": obj.get("name"),
                        "input": obj.get("input"),
                    },
                    ctx.custom_tools_by_internal_name,
                    wrapper_argument,
                )
            )
            continue

        if typ in {"function_call_output", "custom_tool_call_output", "tool_result"}:
            flush_calls()
            output = obj.get("output")
            if output is None:
                output = obj.get("content")
            if not isinstance(output, str):
                output = compact_json(output)
            out.append(
                {
                    "role": "tool",
                    "tool_call_id": _history_tool_id(obj, responses=True),
                    "content": output,
                }
            )
            continue

        if typ in {"reasoning", "reasoning_item"}:
            ctx.dropped_reasoning_items += 1
            continue

        if typ in {"input_text", "input_image", "image_url", "text"}:
            flush_calls()
            out.append(
                {
                    "role": "user",
                    "content": [_content_part_to_chat(obj, ctx)],
                }
            )
            continue

        flush_calls()
        out.append(
            {
                "role": "user",
                "content": compact_json(obj),
            }
        )
    flush_calls()
    return out


def _normalize_tool_choice(
    value: Any,
    custom_map: dict[str, CustomToolSpec],
) -> Any:
    if not isinstance(value, dict):
        return copy.deepcopy(value)
    typ = str(value.get("type") or "")
    if typ == "function":
        if isinstance(value.get("function"), dict):
            return copy.deepcopy(value)
        name = str(value.get("name") or "")
        return {"type": "function", "function": {"name": name}}
    if typ == "custom":
        payload = value.get("custom") if isinstance(value.get("custom"), dict) else value
        public_name = str(payload.get("name") or "")
        spec = next(
            (v for v in custom_map.values() if v.public_name == public_name),
            None,
        )
        if not spec:
            raise CompatError(
                f"tool_choice names unknown custom tool {public_name!r}",
                status=409,
                code="unsupported_custom_tool",
                param="tool_choice",
            )
        return {"type": "function", "function": {"name": spec.internal_name}}
    return copy.deepcopy(value)


def _normalize_response_format(text_field: Any) -> dict[str, Any] | None:
    if not isinstance(text_field, dict):
        return None
    fmt = text_field.get("format")
    if not isinstance(fmt, dict):
        return None
    typ = str(fmt.get("type") or "")
    if typ == "json_schema":
        if isinstance(fmt.get("json_schema"), dict):
            return {"type": "json_schema", "json_schema": copy.deepcopy(fmt["json_schema"])}
        return {
            "type": "json_schema",
            "json_schema": {
                "name": str(fmt.get("name") or "response"),
                "schema": copy.deepcopy(fmt.get("schema") or {}),
                **({"strict": bool(fmt.get("strict"))} if "strict" in fmt else {}),
                **(
                    {"description": str(fmt.get("description"))}
                    if fmt.get("description")
                    else {}
                ),
            },
        }
    if typ in {"json_object", "text"}:
        return {"type": typ}
    return None


def _has_replayed_state(input_value: Any) -> bool:
    if not isinstance(input_value, list):
        return False
    for item in input_value:
        if not isinstance(item, dict):
            continue
        if str(item.get("role") or "") in {"assistant", "tool"}:
            return True
        if str(item.get("type") or "") in {
            "function_call",
            "function_call_output",
            "custom_tool_call",
            "custom_tool_call_output",
        }:
            return True
    return False


def normalize_cursor_request(
    body: dict[str, Any],
    *,
    path: str,
    custom_tool_allowlist: set[str] | None,
    wrapper_argument: str = "input",
    instructions_role: str = "developer",
    previous_response_policy: str = "reject_unreplayable",
) -> tuple[dict[str, Any], RequestContext]:
    if not isinstance(body, dict):
        raise CompatError("Request body must be a JSON object")
    ctx = RequestContext(
        original_path=path,
        response_dialect="responses" if path == RESPONSES_PATH else "chat",
        request_was_responses_shaped=detect_responses_shape(body, path),
        stream=bool(body.get("stream", False)),
    )
    lowered_tools, custom_map = _lower_tools(
        body.get("tools"),
        allowlist=custom_tool_allowlist,
        wrapper_argument=wrapper_argument,
    )
    ctx.custom_tools_by_internal_name = custom_map

    if ctx.request_was_responses_shaped:
        previous = body.get("previous_response_id")
        if previous and previous_response_policy == "reject_unreplayable":
            if not _has_replayed_state(body.get("input")):
                raise CompatError(
                    "previous_response_id cannot be lowered safely without replayed "
                    "assistant/tool state. Resend the relevant response items or use a "
                    "native Responses backend.",
                    status=409,
                    code="unreplayable_previous_response",
                    param="previous_response_id",
                )
        chat: dict[str, Any] = {
            k: copy.deepcopy(v)
            for k, v in body.items()
            if k not in _RESPONSES_ONLY_KEYS
        }
        messages: list[dict[str, Any]] = []
        instructions = body.get("instructions")
        if instructions:
            messages.append(
                {
                    "role": instructions_role
                    if instructions_role in {"system", "developer"}
                    else "developer",
                    "content": str(instructions),
                }
            )
        messages.extend(
            _response_input_to_messages(body.get("input", ""), ctx, wrapper_argument)
        )
        chat["messages"] = messages
        if "max_output_tokens" in body:
            chat["max_tokens"] = body["max_output_tokens"]
        reasoning = body.get("reasoning")
        if isinstance(reasoning, dict) and reasoning.get("effort"):
            chat["reasoning_effort"] = reasoning["effort"]
        response_format = _normalize_response_format(body.get("text"))
        if response_format:
            chat["response_format"] = response_format
        if isinstance(body.get("text"), dict) and body["text"].get("verbosity"):
            chat["verbosity"] = body["text"]["verbosity"]
    else:
        chat = copy.deepcopy(body)
        chat["messages"] = _normalize_chat_messages(
            body.get("messages"), ctx, wrapper_argument
        )

    if body.get("tools") is not None:
        chat["tools"] = lowered_tools
    if "tool_choice" in body:
        chat["tool_choice"] = _normalize_tool_choice(
            body.get("tool_choice"), custom_map
        )
    chat["stream"] = bool(body.get("stream", False))
    for key in _RESPONSES_ONLY_KEYS:
        chat.pop(key, None)
    return chat, ctx


def _unwrap_custom_arguments(raw: Any, spec: CustomToolSpec) -> str:
    if isinstance(raw, dict):
        obj = raw
    else:
        text = str(raw or "")
        try:
            obj = json.loads(text)
        except Exception as exc:
            raise CompatError(
                f"Custom tool {spec.public_name!r} wrapper arguments are not valid JSON",
                status=502,
                code="malformed_custom_tool_wrapper",
            ) from exc
    if not isinstance(obj, dict) or spec.wrapper_argument not in obj:
        raise CompatError(
            f"Custom tool {spec.public_name!r} wrapper is missing "
            f"{spec.wrapper_argument!r}",
            status=502,
            code="malformed_custom_tool_wrapper",
        )
    value = obj[spec.wrapper_argument]
    return value if isinstance(value, str) else compact_json(value)


def restore_custom_tool_calls_json(
    response: dict[str, Any],
    custom_map: dict[str, CustomToolSpec],
) -> dict[str, Any]:
    if not custom_map:
        return response
    out = copy.deepcopy(response)
    choices = out.get("choices")
    if not isinstance(choices, list):
        return out
    for choice in choices:
        if not isinstance(choice, dict):
            continue
        message = choice.get("message")
        if not isinstance(message, dict):
            continue
        calls = message.get("tool_calls")
        if not isinstance(calls, list):
            continue
        new_calls: list[dict[str, Any]] = []
        for call in calls:
            if not isinstance(call, dict):
                continue
            function = call.get("function")
            name = str(function.get("name") or "") if isinstance(function, dict) else ""
            spec = custom_map.get(name)
            if not spec:
                new_calls.append(call)
                continue
            if not isinstance(call.get("id"), str) or not call["id"]:
                raise CompatError("Upstream custom call has no original identity", status=502, code="upstream_tool_identity_invalid")
            input_text = _unwrap_custom_arguments(function.get("arguments"), spec)
            new_calls.append(
                {
                    "id": call["id"],
                    "type": "custom",
                    "custom": {
                        "name": spec.public_name,
                        "input": input_text,
                    },
                }
            )
        message["tool_calls"] = new_calls
    return out


def strip_reasoning_json(response: dict[str, Any]) -> dict[str, Any]:
    out = copy.deepcopy(response)
    for key in ("reasoning", "reasoning_content", "thinking"):
        out.pop(key, None)
    choices = out.get("choices")
    if isinstance(choices, list):
        for choice in choices:
            if not isinstance(choice, dict):
                continue
            for container_name in ("message", "delta"):
                container = choice.get(container_name)
                if isinstance(container, dict):
                    for key in ("reasoning", "reasoning_content", "thinking"):
                        container.pop(key, None)
    return out


def _parse_sse_events(raw: bytes) -> list[tuple[str | None, str]]:
    text = raw.decode("utf-8", errors="replace").replace("\r\n", "\n")
    events: list[tuple[str | None, str]] = []
    for block in re.split(r"\n\n+", text):
        if not block:
            continue
        event_name: str | None = None
        data_lines: list[str] = []
        for line in block.splitlines():
            if line.startswith(":"):
                events.append((None, line))
                continue
            if line.startswith("event:"):
                event_name = line[6:].strip()
            elif line.startswith("data:"):
                data_lines.append(line[5:].lstrip())
        if data_lines:
            events.append((event_name, "\n".join(data_lines)))
    return events


def _format_sse(event: str | None, data: str) -> bytes:
    prefix = f"event: {event}\n" if event else ""
    lines = "".join(f"data: {line}\n" for line in data.splitlines() or [""])
    return (prefix + lines + "\n").encode("utf-8")


def restore_custom_tool_calls_sse(
    raw: bytes,
    custom_map: dict[str, CustomToolSpec],
) -> bytes:
    if not custom_map:
        return raw
    # One completed buffered response, normalized by the production accumulator.
    # Presentation conversion cannot reorder or repair malformed source frames.
    chat = restore_custom_tool_calls_json(_merge_chat_sse(raw), custom_map)
    if isinstance(chat.get("error"), dict):
        return _format_sse(None, compact_json(chat)) + _format_sse(None, "[DONE]")
    choice = chat["choices"][0]
    delta = copy.deepcopy(choice["message"])
    if "tool_calls" in delta:
        delta["tool_calls"] = [{**call, "index": index} for index, call in enumerate(delta["tool_calls"])]
    frame = {**chat, "object": "chat.completion.chunk", "choices": [{"index": 0, "delta": delta, "finish_reason": choice["finish_reason"]}]}
    return _format_sse(None, compact_json(frame)) + _format_sse(None, "[DONE]")

def _merge_chat_sse(raw: bytes) -> dict[str, Any]:
    from .compat_stream_contract import merge, StreamContractError
    try:
        return merge(raw)
    except StreamContractError as exc:
        raise CompatError("Upstream Chat response violates the complete-response contract", status=502, code=exc.code) from exc


def chat_json_to_responses_json(chat: dict[str, Any]) -> dict[str, Any]:
    chat = strip_reasoning_json(chat)
    from .compat_stream_contract import normalize_nonstream, StreamContractError
    try:
        chat = normalize_nonstream(chat)
    except StreamContractError as exc:
        raise CompatError("Upstream response violates the complete-response contract", status=502, code=exc.code) from exc
    if isinstance(chat, dict) and isinstance(chat.get("error"), dict):
        return {"error": copy.deepcopy(chat["error"])}
    choice = (
        chat.get("choices", [{}])[0]
        if isinstance(chat.get("choices"), list) and chat.get("choices")
        else {}
    )
    if not isinstance(choice, dict) or choice.get("finish_reason") not in ("stop", "tool_calls"):
        raise CompatError("Upstream response is incomplete or non-successful", status=502, code="upstream_non_success_finish")
    message = choice.get("message") if isinstance(choice, dict) else {}
    if not isinstance(message, dict):
        message = {}
    response_id = "resp_p0_" + uuid.uuid4().hex
    output: list[dict[str, Any]] = []
    content = message.get("content")
    if isinstance(content, list):
        text = "".join(
            str(p.get("text") or "")
            for p in content
            if isinstance(p, dict)
        )
    else:
        text = str(content or "")
    if text:
        output.append(
            {
                "id": "msg_p0_" + uuid.uuid4().hex,
                "type": "message",
                "status": "completed",
                "role": "assistant",
                "content": [
                    {
                        "type": "output_text",
                        "text": text,
                        "annotations": [],
                    }
                ],
            }
        )
    for call in message.get("tool_calls") or []:
        if not isinstance(call, dict):
            continue
        if str(call.get("type") or "") == "custom" and isinstance(
            call.get("custom"), dict
        ):
            output.append(
                {
                    "id": "ctc_p0_" + uuid.uuid4().hex,
                    "type": "custom_tool_call",
                    "status": "completed",
                    "call_id": str(call.get("id") or ""),
                    "name": str(call["custom"].get("name") or ""),
                    "input": str(call["custom"].get("input") or ""),
                }
            )
        elif isinstance(call.get("function"), dict):
            output.append(
                {
                    "id": "fc_p0_" + uuid.uuid4().hex,
                    "type": "function_call",
                    "status": "completed",
                    "call_id": str(call.get("id") or ""),
                    "name": str(call["function"].get("name") or ""),
                    "arguments": str(call["function"].get("arguments") or "{}"),
                }
            )
    usage = chat.get("usage") if isinstance(chat.get("usage"), dict) else {}
    return {
        "id": response_id,
        "object": "response",
        "created_at": int(chat.get("created") or time.time()),
        "status": "completed",
        "background": False,
        "error": None,
        "incomplete_details": None,
        "instructions": None,
        "max_output_tokens": None,
        "model": str(chat.get("model") or ""),
        "output": output,
        "parallel_tool_calls": True,
        "previous_response_id": None,
        "reasoning": None,
        "store": False,
        "temperature": None,
        "text": {"format": {"type": "text"}},
        "tool_choice": "auto",
        "tools": [],
        "top_p": None,
        "truncation": "disabled",
        "usage": {
            "input_tokens": int(
                usage.get("prompt_tokens") or usage.get("input_tokens") or 0
            ),
            "output_tokens": int(
                usage.get("completion_tokens") or usage.get("output_tokens") or 0
            ),
            "total_tokens": int(usage.get("total_tokens") or 0),
        },
        "user": None,
        "metadata": {"gateway_compat": "p0-chat-lowering"},
    }


def chat_sse_to_responses_sse(raw: bytes) -> bytes:
    chat = _merge_chat_sse(raw)
    response = chat_json_to_responses_json(chat)
    if isinstance(response.get("error"), dict):
        # Preserve the Gateway's existing error envelope; never invent completed.
        return _format_sse(None, compact_json(response)) + b"data: [DONE]\n\n"
    created = copy.deepcopy(response)
    created["status"] = "in_progress"
    created["output"] = []
    chunks: list[bytes] = [
        _format_sse(
            "response.created",
            compact_json({"type": "response.created", "response": created}),
        )
    ]
    output_index = 0
    for item in response["output"]:
        chunks.append(
            _format_sse(
                "response.output_item.added",
                compact_json(
                    {
                        "type": "response.output_item.added",
                        "output_index": output_index,
                        "item": {**item, "status": "in_progress"},
                    }
                ),
            )
        )
        if item.get("type") == "message":
            text = str(item["content"][0].get("text") or "")
            chunks.append(
                _format_sse(
                    "response.content_part.added",
                    compact_json(
                        {
                            "type": "response.content_part.added",
                            "item_id": item["id"],
                            "output_index": output_index,
                            "content_index": 0,
                            "part": {
                                "type": "output_text",
                                "text": "",
                                "annotations": [],
                            },
                        }
                    ),
                )
            )
            if text:
                chunks.append(
                    _format_sse(
                        "response.output_text.delta",
                        compact_json(
                            {
                                "type": "response.output_text.delta",
                                "item_id": item["id"],
                                "output_index": output_index,
                                "content_index": 0,
                                "delta": text,
                            }
                        ),
                    )
                )
            chunks.append(
                _format_sse(
                    "response.output_text.done",
                    compact_json(
                        {
                            "type": "response.output_text.done",
                            "item_id": item["id"],
                            "output_index": output_index,
                            "content_index": 0,
                            "text": text,
                        }
                    ),
                )
            )
        elif item.get("type") == "function_call":
            chunks.append(
                _format_sse(
                    "response.function_call_arguments.done",
                    compact_json(
                        {
                            "type": "response.function_call_arguments.done",
                            "item_id": item["id"],
                            "output_index": output_index,
                            "arguments": item.get("arguments") or "{}",
                        }
                    ),
                )
            )
        elif item.get("type") == "custom_tool_call":
            chunks.append(
                _format_sse(
                    "response.custom_tool_call_input.done",
                    compact_json(
                        {
                            "type": "response.custom_tool_call_input.done",
                            "item_id": item["id"],
                            "output_index": output_index,
                            "input": item.get("input") or "",
                        }
                    ),
                )
            )
        chunks.append(
            _format_sse(
                "response.output_item.done",
                compact_json(
                    {
                        "type": "response.output_item.done",
                        "output_index": output_index,
                        "item": item,
                    }
                ),
            )
        )
        output_index += 1
    chunks.append(
        _format_sse(
            "response.completed",
            compact_json({"type": "response.completed", "response": response}),
        )
    )
    return b"".join(chunks)


def strip_reasoning_sse(raw: bytes) -> bytes:
    out: list[bytes] = []
    for event_name, data in _parse_sse_events(raw):
        if data.startswith(":") and event_name is None:
            out.append((data + "\n\n").encode())
            continue
        if data == "[DONE]":
            out.append(b"data: [DONE]\n\n")
            continue
        try:
            obj = strip_reasoning_json(json.loads(data))
        except Exception:
            out.append(_format_sse(event_name, data))
        else:
            out.append(_format_sse(event_name, compact_json(obj)))
    return b"".join(out)
