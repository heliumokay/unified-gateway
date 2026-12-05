from __future__ import annotations

import logging
import re
import time
import uuid
from typing import Any, Awaitable, Callable

from .edge_transport import edge_transport_bus, edge_transport_tracker

_REQUEST_ID = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
_CHAT_SURFACE_PATHS = frozenset({"/v1/chat/completions", "/v1/responses"})
logger = logging.getLogger("unified-gateway.inbound.request-context")


def request_identity_from_scope(scope: dict[str, Any]) -> tuple[str, str]:
    """Observed correlation reference and provenance, not execution identity."""
    for key, value in scope.get("headers", []):
        if key.lower() in {b"x-request-id", b"request-id"}:
            candidate = value.decode("latin-1", errors="replace").strip()
            if _REQUEST_ID.fullmatch(candidate):
                return candidate, "client_supplied"
    return f"gw-{int(time.time())}-{uuid.uuid4().hex[:12]}", "gateway_generated"


def request_id_from_scope(scope: dict[str, Any]) -> str:
    return request_identity_from_scope(scope)[0]


def request_id_from_request(request: Any) -> str:
    return scope_state(request)["request_id"]


def scope_state(request: Any) -> dict[str, Any]:
    return request.scope["state"]


def _replace(headers: list[tuple[bytes, bytes]], name: bytes, value: bytes) -> list[tuple[bytes, bytes]]:
    lname = name.lower()
    return [(k, v) for k, v in headers if k.lower() != lname] + [(name, value)]


class RequestContextMiddleware:
    """Request identity plus Cursor-facing Edge Transport Supervisor.

    Disconnect observation is application-level only: ASGI ``http.disconnect`` or
    a real send/write exception. In RUNSTEP those events detach EdgeAttachment; they
    do not cancel the RunStep. This middleware never peeks at the raw socket.
    """

    def __init__(self, app: Callable[..., Awaitable[None]]) -> None:
        self.app = app

    async def __call__(
        self,
        scope: dict[str, Any],
        receive: Callable[..., Awaitable[dict[str, Any]]],
        send: Callable[..., Awaitable[None]],
    ) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return
        scope = dict(scope)
        scope.setdefault("state", {})
        request_id, request_id_origin = request_identity_from_scope(scope)
        state = dict(scope["state"])
        state["request_id"] = request_id
        state["request_id_origin"] = request_id_origin
        is_chat = scope.get("path") in _CHAT_SURFACE_PATHS
        if is_chat:
            entry_mono_ns = time.monotonic_ns()
            state["request_entry_mono_ns"] = entry_mono_ns
            logger.info(
                "request_id=%s request_entry=true method=%s path=%s",
                request_id,
                scope.get("method"),
                scope.get("path"),
            )
        edge_id = f"edge-{uuid.uuid4().hex}" if is_chat else None
        if edge_id:
            state["edge_transaction_id"] = edge_id
            edge_transport_tracker.open(edge_id, request_id, request_id_origin=request_id_origin)
        scope["state"] = state
        edge_terminal = False

        async def wrapped_receive() -> dict[str, Any]:
            nonlocal edge_terminal
            message = await receive()
            if edge_id and message.get("type") == "http.disconnect" and not edge_terminal:
                edge_terminal = True
                record = edge_transport_tracker.disconnected(edge_id)
                edge_transport_bus.schedule_detach(record, reason="http_disconnect")
            return message

        async def wrapped_send(message: dict[str, Any]) -> None:
            nonlocal edge_terminal
            outbound = message
            if message["type"] == "http.response.start":
                outbound = dict(message)
                headers = list(message.get("headers", []))
                headers = _replace(headers, b"x-request-id", request_id.encode("ascii"))
                headers = _replace(headers, b"x-gateway-role", b"unified-gateway")
                outbound["headers"] = headers
                if edge_id:
                    # Observed response status for the intake-close fact.
                    status = message.get("status")
                    if isinstance(status, int) and not isinstance(status, bool):
                        edge_transport_tracker.bind_response_status(edge_id, status)
            try:
                await send(outbound)
            except (BrokenPipeError, ConnectionResetError, OSError):
                if edge_id and not edge_terminal:
                    edge_terminal = True
                    record = edge_transport_tracker.write_failed(edge_id)
                    edge_transport_bus.schedule_detach(record, reason="write_failure")
                raise
            if (
                edge_id
                and message.get("type") == "http.response.body"
                and not bool(message.get("more_body", False))
                and not edge_terminal
            ):
                edge_terminal = True
                record = edge_transport_tracker.settled(edge_id)
                edge_transport_bus.schedule_delivery(record)

        try:
            await self.app(scope, wrapped_receive, wrapped_send)
        finally:
            if edge_id and not edge_terminal:
                record = edge_transport_tracker.app_aborted(edge_id)
                edge_transport_bus.schedule_detach(record, reason="edge_shutdown")
