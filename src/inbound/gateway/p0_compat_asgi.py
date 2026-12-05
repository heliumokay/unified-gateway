from __future__ import annotations

import asyncio
import json
import logging
import os
import time
from typing import Any, Awaitable, Callable
from .compat_stream_contract import strict_object, normalize_nonstream, StreamContractError

from .p0_compat_core import (
    CHAT_PATH,
    RESPONSES_PATH,
    CompatError,
    RequestContext,
    chat_json_to_responses_json,
    chat_sse_to_responses_sse,
    compact_json,
    normalize_cursor_request,
    restore_custom_tool_calls_json,
    restore_custom_tool_calls_sse,
    strip_reasoning_json,
    strip_reasoning_sse,
    _merge_chat_sse,
)

ASGIApp = Callable[[dict[str, Any], Callable[..., Awaitable[dict[str, Any]]], Callable[..., Awaitable[None]]], Awaitable[None]]

LOG = logging.getLogger("unified_gateway.p0_compat")


def _env_bool(name: str, default: bool) -> bool:
    value = os.getenv(name)
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, str(default)))
    except Exception:
        return default


def _header_dict(scope: dict[str, Any]) -> dict[bytes, bytes]:
    return {k.lower(): v for k, v in scope.get("headers") or []}


def _replace_header(
    headers: list[tuple[bytes, bytes]], key: bytes, value: bytes
) -> list[tuple[bytes, bytes]]:
    key_l = key.lower()
    out = [(k, v) for k, v in headers if k.lower() != key_l]
    out.append((key, value))
    return out


def _remove_header(
    headers: list[tuple[bytes, bytes]], key: bytes
) -> list[tuple[bytes, bytes]]:
    key_l = key.lower()
    return [(k, v) for k, v in headers if k.lower() != key_l]


def _is_sse(headers: list[tuple[bytes, bytes]]) -> bool:
    for key, value in headers:
        if key.lower() == b"content-type" and b"text/event-stream" in value.lower():
            return True
    return False


def _content_type_json(headers: list[tuple[bytes, bytes]]) -> bool:
    for key, value in headers:
        if key.lower() == b"content-type" and b"json" in value.lower():
            return True
    return False


async def _read_request_body(
    receive: Callable[..., Awaitable[dict[str, Any]]], max_bytes: int
) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while True:
        message = await receive()
        if message["type"] == "http.disconnect":
            raise asyncio.CancelledError()
        if message["type"] != "http.request":
            continue
        body = message.get("body") or b""
        total += len(body)
        if total > max_bytes:
            raise CompatError(
                f"Request body exceeds P0 compatibility limit of {max_bytes} bytes",
                status=413,
                code="request_too_large",
            )
        chunks.append(body)
        if not message.get("more_body", False):
            break
    return b"".join(chunks)


def _receive_for(
    body: bytes,
    upstream: Callable[..., Awaitable[dict[str, Any]]],
) -> Callable[..., Awaitable[dict[str, Any]]]:
    """Deliver the converted body once, then the same upstream receive.

    The body is published only after an await checkpoint (``sleep(0)``).
    Starlette's ``Request.is_disconnected`` polls ``receive`` inside an already
    cancelled AnyIO scope (``cs.cancel(); await self._receive()``); that poll
    must NOT take the body and is not a disconnect. Later calls forward to
    ``upstream`` with no artificial sleep, so an ``http.disconnect`` already
    queued on the real connection stays visible to ``is_disconnected``.
    ``CancelledError`` is never rewritten into ``http.disconnect``. There is no
    second reader and no background poller: after ``_read_request_body``
    returns, this callable is the sole owner of ``upstream``.
    """
    delivered = False

    async def receive() -> dict[str, Any]:
        nonlocal delivered
        if not delivered:
            await asyncio.sleep(0)
            if not delivered:
                delivered = True
                return {"type": "http.request", "body": body, "more_body": False}
        return await upstream()

    return receive


def _error_response(exc: CompatError) -> tuple[dict[str, Any], bytes]:
    payload = compact_json(exc.as_openai_error()).encode("utf-8")
    start = {
        "type": "http.response.start",
        "status": exc.status,
        "headers": [
            (b"content-type", b"application/json"),
            (b"content-length", str(len(payload)).encode()),
            (b"x-unified-gateway-compat", b"p0"),
        ],
    }
    return start, payload


async def _send_error(send: Callable[..., Awaitable[None]], exc: CompatError) -> None:
    start, payload = _error_response(exc)
    await send(start)
    await send({"type": "http.response.body", "body": payload, "more_body": False})


async def _call_buffered(
    app: ASGIApp,
    scope: dict[str, Any],
    body: bytes,
    receive: Callable[..., Awaitable[dict[str, Any]]],
    *,
    send: Callable[..., Awaitable[None]] | None = None,
    keepalive_interval: float = 2.0,
    max_response_bytes: int = 67_108_864,
) -> tuple[dict[str, Any], bytes, bool]:
    queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue()

    async def capture(message: dict[str, Any]) -> None:
        await queue.put(message)

    task = asyncio.create_task(app(scope, _receive_for(body, receive), capture))
    start: dict[str, Any] | None = None
    chunks: list[bytes] = []
    total = 0
    sse = False
    start_sent = False
    complete = False
    try:
        while not complete:
            try:
                message = await asyncio.wait_for(
                    queue.get(), timeout=max(0.25, keepalive_interval)
                )
            except asyncio.TimeoutError:
                if send is not None and start_sent and sse:
                    await send(
                        {
                            "type": "http.response.body",
                            "body": b": p0-compat-buffering\n\n",
                            "more_body": True,
                        }
                    )
                if task.done() and queue.empty():
                    break
                continue
            typ = message.get("type")
            if typ == "http.response.start":
                start = message
                sse = _is_sse(message.get("headers") or [])
                if send is not None and sse:
                    headers = _remove_header(
                        list(message.get("headers") or []), b"content-length"
                    )
                    headers = _replace_header(
                        headers, b"x-unified-gateway-compat", b"p0"
                    )
                    await send({**message, "headers": headers})
                    start_sent = True
                continue
            if typ == "http.response.body":
                data = message.get("body") or b""
                total += len(data)
                if total > max_response_bytes:
                    task.cancel()
                    raise CompatError(
                        f"Buffered upstream response exceeds {max_response_bytes} bytes",
                        status=502,
                        code="upstream_response_too_large",
                    )
                chunks.append(data)
                if not message.get("more_body", False):
                    complete = True
        await task
    finally:
        if not task.done():
            task.cancel()
    if start is None:
        raise CompatError(
            "Wrapped application returned no HTTP response start",
            status=502,
            code="upstream_protocol_error",
        )
    return start, b"".join(chunks), start_sent


def _looks_like_vision_rejection(status: int, body: bytes) -> bool:
    if status not in {400, 409, 415, 422}:
        return False
    text = body.decode("utf-8", errors="ignore").lower()
    return any(
        token in text
        for token in (
            "vision",
            "image",
            "multimodal",
            "image_url",
            "unsupported content",
            "unsupported_image",
        )
    )


async def _raw_primary_vision(
    body: dict[str, Any],
    ctx: RequestContext,
) -> tuple[int, list[tuple[bytes, bytes]], bytes]:
    endpoint = os.getenv("P0_PRIMARY_VISION_URL", "").rstrip("/")
    if not endpoint:
        raise CompatError(
            "P0 vision compatibility is enabled but P0_PRIMARY_VISION_URL is unset",
            status=503,
            code="vision_backend_unconfigured",
        )
    model_override = os.getenv("P0_PRIMARY_VISION_MODEL", "").strip()
    payload = dict(body)
    if model_override:
        payload["model"] = model_override
    url = endpoint + CHAT_PATH
    headers = {"content-type": "application/json"}
    token = os.getenv("P0_PRIMARY_VISION_API_KEY", "").strip()
    if token:
        headers["authorization"] = f"Bearer {token}"
    timeout = float(os.getenv("P0_PRIMARY_VISION_TIMEOUT", "3600"))
    try:
        import httpx
    except Exception as exc:
        raise CompatError(
            "httpx is required for the bounded P0 primary-vision fallback",
            status=500,
            code="missing_runtime_dependency",
        ) from exc
    try:
        async with httpx.AsyncClient(timeout=timeout) as client:
            response = await client.post(url, headers=headers, json=payload)
    except Exception as exc:
        raise CompatError(
            f"Primary vision backend transport failed: {type(exc).__name__}",
            status=502,
            code="vision_backend_transport_error",
        ) from exc
    content_type = response.headers.get("content-type", "application/json")
    raw = response.content
    if "text/event-stream" in content_type:
        raw = strip_reasoning_sse(raw)
        if ctx.custom_tools_by_internal_name:
            raw = restore_custom_tool_calls_sse(
                raw, ctx.custom_tools_by_internal_name
            )
    elif raw:
        try:
            obj = json.loads(raw)
        except Exception:
            pass
        else:
            obj = strip_reasoning_json(obj)
            if ctx.custom_tools_by_internal_name:
                obj = restore_custom_tool_calls_json(
                    obj, ctx.custom_tools_by_internal_name
                )
            raw = compact_json(obj).encode()
    return (
        response.status_code,
        [(b"content-type", content_type.encode())],
        raw,
    )


class CursorP0CompatibilityApp:
    """Deterministic compatibility wrapper around the existing inbound ASGI app.

    It does not execute tools, modify tool_choice, summarize context, decide task
    completion, or replace Cursor's outer Agent lifecycle.
    """

    def __init__(self, base_app: ASGIApp) -> None:
        self.base_app = base_app
        self.enabled = _env_bool("P0_PROTOCOL_COMPAT_ENABLED", True)
        self.max_request_bytes = _env_int("P0_MAX_REQUEST_BYTES", 67_108_864)
        self.max_response_bytes = _env_int("P0_MAX_RESPONSE_BYTES", 67_108_864)
        self.keepalive_interval = float(
            os.getenv("P0_BUFFER_KEEPALIVE_INTERVAL", "2.0")
        )
        allow_raw = os.getenv("P0_CUSTOM_TOOL_ALLOWLIST", "ApplyPatch").strip()
        self.allowlist = (
            {x.strip() for x in allow_raw.split(",") if x.strip()}
            if allow_raw != "*"
            else None
        )
        self.wrapper_argument = (
            os.getenv("P0_CUSTOM_TOOL_WRAPPER_ARGUMENT", "input").strip()
            or "input"
        )
        self.instructions_role = (
            os.getenv("P0_RESPONSES_INSTRUCTIONS_ROLE", "developer").strip()
            or "developer"
        )
        self.previous_response_policy = (
            os.getenv(
                "P0_PREVIOUS_RESPONSE_ID_POLICY", "reject_unreplayable"
            ).strip()
            or "reject_unreplayable"
        )
        self.vision_fallback = _env_bool("P0_VISION_PRIMARY_FALLBACK", True)

    async def __call__(
        self,
        scope: dict[str, Any],
        receive: Callable[..., Awaitable[dict[str, Any]]],
        send: Callable[..., Awaitable[None]],
    ) -> None:
        if (
            not self.enabled
            or scope.get("type") != "http"
            or scope.get("method") != "POST"
            or scope.get("path") not in {CHAT_PATH, RESPONSES_PATH}
        ):
            await self.base_app(scope, receive, send)
            return

        response_started = False
        response_started_as_sse = False
        original_send = send
        async def tracked_send(message):
            nonlocal response_started, response_started_as_sse
            if message.get("type") == "http.response.start":
                response_started = True
                response_started_as_sse = _is_sse(message.get("headers", []))
            await original_send(message)
        send = tracked_send
        async def failure(exc):
            if response_started:
                if not response_started_as_sse:
                    raise exc  # HTTP framing cannot be restarted after headers.
                body = b"data: " + compact_json(exc.as_openai_error()).encode() + b"\n\ndata: [DONE]\n\n"
                await send({"type":"http.response.body", "body":body, "more_body":False})
            else:
                await _send_error(send, exc)
        try:
            raw_body = await _read_request_body(receive, self.max_request_bytes)
            try:
                original = strict_object(raw_body)
            except Exception as exc:
                raise CompatError(
                    "Request body must be valid JSON",
                    status=400,
                    code="invalid_json",
                ) from exc
            chat_body, ctx = normalize_cursor_request(
                original,
                path=str(scope.get("path")),
                custom_tool_allowlist=self.allowlist,
                wrapper_argument=self.wrapper_argument,
                instructions_role=self.instructions_role,
                previous_response_policy=self.previous_response_policy,
            )
            encoded = compact_json(chat_body).encode("utf-8")
            chat_scope = dict(scope)
            chat_scope["path"] = CHAT_PATH
            chat_scope["raw_path"] = CHAT_PATH.encode()
            headers = list(chat_scope.get("headers") or [])
            headers = _remove_header(headers, b"content-length")
            headers = _replace_header(
                headers, b"content-length", str(len(encoded)).encode()
            )
            headers = _replace_header(
                headers, b"x-unified-gateway-p0-input-dialect",
                (
                    b"responses"
                    if ctx.request_was_responses_shaped
                    else b"chat"
                ),
            )
            chat_scope["headers"] = headers

            needs_buffer = (
                ctx.response_dialect == "responses"
                or bool(ctx.custom_tools_by_internal_name)
                or (ctx.has_vision and self.vision_fallback)
            )
            if not needs_buffer:
                await self.base_app(chat_scope, _receive_for(encoded, receive), send)
                return

            start, response_body, start_sent = await _call_buffered(
                self.base_app,
                chat_scope,
                encoded,
                receive,
                send=send,
                keepalive_interval=self.keepalive_interval,
                max_response_bytes=self.max_response_bytes,
            )
            response_started = start_sent
            status = int(start.get("status") or 500)
            response_headers = list(start.get("headers") or [])
            response_is_sse = _is_sse(response_headers)

            if (
                ctx.has_vision
                and self.vision_fallback
                and _looks_like_vision_rejection(status, response_body)
            ):
                status, response_headers, response_body = await _raw_primary_vision(
                    chat_body, ctx
                )
                response_is_sse = _is_sse(response_headers)

            if 200 <= status < 300:
                if response_is_sse:
                    # Validate original bytes before any lossy legacy presentation.
                    _merge_chat_sse(response_body)
                    response_body = strip_reasoning_sse(response_body)
                    if ctx.custom_tools_by_internal_name:
                        response_body = restore_custom_tool_calls_sse(
                            response_body, ctx.custom_tools_by_internal_name
                        )
                    if ctx.response_dialect == "responses":
                        response_body = chat_sse_to_responses_sse(response_body)
                        response_headers = _replace_header(
                            response_headers,
                            b"content-type",
                            b"text/event-stream; charset=utf-8",
                        )
                else:
                    try:
                        obj = normalize_nonstream(strict_object(response_body))
                    except Exception as exc:
                        raise CompatError(
                            "Successful upstream response was not valid JSON",
                            status=502,
                            code="upstream_protocol_error",
                        ) from exc
                    obj = strip_reasoning_json(obj)
                    if ctx.custom_tools_by_internal_name:
                        obj = restore_custom_tool_calls_json(
                            obj, ctx.custom_tools_by_internal_name
                        )
                    if ctx.response_dialect == "responses":
                        obj = chat_json_to_responses_json(obj)
                    response_body = compact_json(obj).encode("utf-8")
                    response_headers = _replace_header(
                        response_headers, b"content-type", b"application/json"
                    )

            response_headers = _remove_header(
                response_headers, b"content-length"
            )
            response_headers = _replace_header(
                response_headers,
                b"x-unified-gateway-compat",
                b"p0",
            )
            if not response_is_sse:
                response_headers = _replace_header(
                    response_headers,
                    b"content-length",
                    str(len(response_body)).encode(),
                )
            if not start_sent:
                await send(
                    {
                        "type": "http.response.start",
                        "status": status,
                        "headers": response_headers,
                    }
                )
            # When SSE headers have already been emitted by the buffered runner,
            # only the transformed terminal payload remains to be sent.
            await send(
                {
                    "type": "http.response.body",
                    "body": response_body,
                    "more_body": False,
                }
            )
            LOG.info(
                "p0_compat request dialect=%s custom_tools=%d vision=%s status=%d "
                "dropped_reasoning_items=%d",
                "responses" if ctx.request_was_responses_shaped else "chat",
                len(ctx.custom_tools_by_internal_name),
                ctx.has_vision,
                status,
                ctx.dropped_reasoning_items,
            )
        except CompatError as exc:
            LOG.warning(
                "p0_compat rejected code=%s status=%d message=%s",
                exc.code,
                exc.status,
                exc.message,
            )
            await failure(exc)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            LOG.exception("p0_compat unexpected failure")
            await failure(
                CompatError(
                    f"P0 compatibility layer failed safely: {type(exc).__name__}",
                    status=500,
                    code="p0_compat_internal_error",
                ),
            )
