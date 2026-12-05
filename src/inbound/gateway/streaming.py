from __future__ import annotations

import asyncio
import json
import time
from typing import Any, AsyncIterator, Callable

import httpx

from .observability import Metrics, tool_signature
from .response_guard import strip_reasoning
from .tool_stream import ToolCallAccumulator
from .stream_transport_guard import ERROR_CODE, ERROR_MESSAGE, POLICY as STREAM_GUARD_POLICY


def _sse(value: Any) -> bytes:
    return b"data: " + json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8") + b"\n\n"


def _error(message: str, code: str) -> dict[str, Any]:
    return {"error": {"message": message, "type": code, "param": None, "code": code}}


def _terminal_error_payload(cleaned: dict[str, Any]) -> dict[str, Any] | None:
    """A legitimate error ends the stream whether or not it has a control id.

    An error beside a non-empty choices array is not this shape. The object is
    returned unchanged so a later notice cannot rewrite its fields.
    """
    choices = cleaned.get("choices")
    if isinstance(choices, list) and choices:
        return None
    error = cleaned.get("error")
    if not isinstance(error, dict):
        return None
    return cleaned


def _durable_control_payload(cleaned: dict[str, Any]) -> dict[str, Any] | None:
    """A persisted RunStep control has an error object and control id, and no choices.

    Candidate bytes are not part of this frame. The original object stays intact.
    """
    choices = cleaned.get("choices")
    if isinstance(choices, list) and choices:
        return None
    error = cleaned.get("error")
    control_id = cleaned.get("control_id")
    if not isinstance(error, dict) or not isinstance(control_id, str) or not control_id:
        return None
    return cleaned


def _gateway_failure_notice(control: dict[str, Any]) -> dict[str, Any]:
    """Readable gateway notice for a control already committed on an open 200 stream.

    This chunk is not a model answer and not a completion. It carries no finish_reason.
    Identity fields are omitted so a preceding candidate chunk cannot conflict with it.
    """
    error = control["error"]
    code = error.get("code") if isinstance(error.get("code"), str) and error.get("code") else "run_step_control"
    control_id = str(control["control_id"])
    retry_scope = control.get("retry_scope") if isinstance(control.get("retry_scope"), str) else "NEW_FRONTIER_ONLY"
    text = (
        f"Gateway control outcome ({code}). The task is not complete. "
        "This notice is from the gateway and has no completion authority. "
        f"control_id={control_id}."
    )
    return {
        "choices": [{"index": 0, "delta": {"content": text}}],
        "gateway_control": {
            "source": "gateway",
            "completion_authority": False,
            "task_complete": False,
            "code": code,
            "control_id": control_id,
            "retry_scope": retry_scope,
        },
    }


class StreamDeadlineExceeded(TimeoutError):
    pass


async def transport_keepalive_stream(
    source: AsyncIterator[bytes],
    *,
    interval_seconds: float,
    absolute_deadline_monotonic: float,
    metrics: Metrics,
) -> AsyncIterator[bytes]:
    """Emit SSE comments while the normalized upstream stream is idle.

    The pending upstream ``__anext__`` call is *not* cancelled on heartbeat
    timeout.  This matters for httpx streaming: cancelling a read merely to
    emit keepalive bytes can corrupt/close the upstream response.

    Keepalive comments are transport-only bytes. They carry no candidate
    content, do not create publication authority, and do not extend the
    absolute request deadline.
    """
    iterator = source.__aiter__()
    pending: asyncio.Task[bytes] | None = None
    first_heartbeat = True
    try:
        while True:
            now = time.monotonic()
            remaining = absolute_deadline_monotonic - now
            if remaining <= 0:
                metrics.stream_deadline_exceeded_total += 1
                raise StreamDeadlineExceeded("stream absolute request deadline exhausted")

            if pending is None:
                pending = asyncio.create_task(iterator.__anext__())

            timeout = min(float(interval_seconds), remaining)
            done, _ = await asyncio.wait({pending}, timeout=timeout)
            if pending not in done:
                if time.monotonic() >= absolute_deadline_monotonic:
                    metrics.stream_deadline_exceeded_total += 1
                    raise StreamDeadlineExceeded("stream absolute request deadline exhausted")
                metrics.stream_transport_heartbeat_total += 1
                if first_heartbeat:
                    metrics.stream_transport_heartbeat_streams_total += 1
                    first_heartbeat = False
                yield b": keepalive\n\n"
                continue

            task = pending
            pending = None
            try:
                chunk = task.result()
            except StopAsyncIteration:
                return
            yield chunk
    finally:
        if pending is not None and not pending.done():
            pending.cancel()
            await asyncio.gather(pending, return_exceptions=True)


def stream_error_event(message: str, code: str) -> bytes:
    return _sse(_error(message, code))


async def normalized_stream(
    response: httpx.Response,
    *,
    required_tool: bool,
    historical_signatures: set[str],
    metrics: Metrics,
    on_internal_control: Callable[[dict[str, Any]], None] | None = None,
) -> AsyncIterator[bytes]:
    accumulator = ToolCallAccumulator()
    reasoning_seen = False
    visible_seen = False
    finish_template: dict[str, Any] | None = None
    required_content_buffer: list[bytes] = []
    emitted_done = False
    try:
        async for line in response.aiter_lines():
            if not line:
                continue
            if line.startswith(":"):
                prefix = ": gateway-control "
                if line.startswith(prefix):
                    try:
                        control = json.loads(line[len(prefix):].strip())
                    except Exception:
                        metrics.invalid_upstream_sse_total += 1
                        yield _sse(_error("Upstream emitted invalid internal stream control.", "invalid_upstream_stream_control"))
                        yield b"data: [DONE]\n\n"
                        emitted_done = True
                        return
                    if isinstance(control, dict):
                        metrics.internal_stream_control_total += 1
                        if on_internal_control is not None:
                            on_internal_control(control)
                    continue
                yield (line + "\n\n").encode("utf-8")
                continue
            if not line.startswith("data:"):
                continue
            data = line[5:].strip()
            if data == "[DONE]":
                continue
            try:
                event = json.loads(data)
            except json.JSONDecodeError:
                yield _sse(_error("Upstream emitted malformed SSE JSON.", "invalid_upstream_sse"))
                yield b"data: [DONE]\n\n"
                emitted_done = True
                return
            cleaned, event_reasoning = strip_reasoning(event)
            reasoning_seen = reasoning_seen or event_reasoning
            if not isinstance(cleaned, dict):
                continue
            error_payload = _terminal_error_payload(cleaned)
            if error_payload is not None:
                # Stop at the error itself. A durable control id only adds the
                # gateway notice before the original object. Do not keep reading
                # the upstream, and do not flush an unpublished tool call,
                # finish marker, required-tool buffer, or later content.
                control_payload = _durable_control_payload(error_payload)
                if control_payload is not None:
                    yield _sse(_gateway_failure_notice(control_payload))
                yield _sse(error_payload)
                yield b"data: [DONE]\n\n"
                emitted_done = True
                return
            choices = cleaned.get("choices")
            if not isinstance(choices, list) or not choices:
                yield _sse(cleaned)
                continue
            choice = choices[0]
            if not isinstance(choice, dict):
                continue
            delta = choice.get("delta")
            if not isinstance(delta, dict):
                delta = {}
                choice["delta"] = delta
            calls = delta.pop("tool_calls", None)
            if calls is not None:
                accumulator.ingest(calls)
            content = delta.get("content")
            if isinstance(content, str) and content:
                visible_seen = True
            finish_reason = choice.get("finish_reason")
            if finish_reason is not None:
                finish_template = cleaned
                choice["finish_reason"] = None
            meaningful_delta = any(key not in {"role"} for key in delta)
            if meaningful_delta or ("role" in delta and not required_tool):
                encoded = _sse(cleaned)
                if required_tool:
                    required_content_buffer.append(encoded)
                else:
                    yield encoded

        if accumulator.has_calls:
            error = accumulator.validation_error()
            if error:
                metrics.invalid_tool_arguments_total += 1
                yield _sse(_error(error, "invalid_tool_arguments"))
                yield b"data: [DONE]\n\n"
                emitted_done = True
                return
            calls = accumulator.final_calls()
            for call in calls:
                signature = tool_signature(call)
                if signature and signature in historical_signatures:
                    metrics.repeated_tool_call_observations_total += 1
            base = finish_template or {"id": "chatcmpl-gateway", "object": "chat.completion.chunk", "choices": [{"index": 0, "delta": {}, "finish_reason": None}]}

            # Emit tool data before the terminal finish marker.  Some clients
            # execute a tool call from a combined chunk but do not schedule the
            # follow-up tool-result turn unless finish_reason arrives as the
            # subsequent terminal chunk.
            tool_event = json.loads(json.dumps(base))
            tool_choice = tool_event["choices"][0]
            tool_choice["delta"] = {"tool_calls": calls}
            tool_choice["finish_reason"] = None
            yield _sse(tool_event)

            finish_event = json.loads(json.dumps(base))
            finish_choice = finish_event["choices"][0]
            finish_choice["delta"] = {}
            finish_choice["finish_reason"] = "tool_calls"
            yield _sse(finish_event)

            yield b"data: [DONE]\n\n"
            emitted_done = True
            return

        if required_tool:
            metrics.required_tool_miss_total += 1
            yield _sse(_error(
                "The client required a tool call, but the upstream returned no valid tool call. No retry was attempted.",
                "required_tool_miss",
            ))
            yield b"data: [DONE]\n\n"
            emitted_done = True
            return

        if not visible_seen and reasoning_seen:
            metrics.reasoning_only_total += 1
            yield _sse(_error("The upstream returned reasoning but no visible answer or tool call.", "reasoning_only_completion"))
            yield b"data: [DONE]\n\n"
            emitted_done = True
            return

        if finish_template is not None:
            final_event = json.loads(json.dumps(finish_template))
            final_choice = final_event["choices"][0]
            final_choice["delta"] = {}
            if final_choice.get("finish_reason") is None:
                final_choice["finish_reason"] = "stop"
            yield _sse(final_event)
        yield b"data: [DONE]\n\n"
        emitted_done = True
    except httpx.RemoteProtocolError:
        # A fenced/replaced attachment can close the Primary chunked response
        # before its terminal body. Convert that transport break into one typed,
        # terminal SSE error instead of leaking an unhandled ASGI traceback.
        # This does not fabricate a candidate, publication authority, replay
        # artifact, or task completion.
        metrics.upstream_remote_protocol_error_total += 1
        yield _sse(_error(ERROR_MESSAGE, ERROR_CODE))
        yield b"data: [DONE]\n\n"
        emitted_done = True
        return
    except httpx.ReadError:
        metrics.upstream_read_error_total += 1
        yield _sse(_error(ERROR_MESSAGE, ERROR_CODE))
        yield b"data: [DONE]\n\n"
        emitted_done = True
        return
    finally:
        if not emitted_done:
            # Client cancellation intentionally has no terminal event.
            pass
