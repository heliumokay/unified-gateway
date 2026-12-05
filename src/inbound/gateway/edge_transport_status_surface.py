"""Local, read-only transport counters. Validate a single tracker snapshot and expose six
aggregate counters. Only a validated snapshot can fill absent counters with zero.
Invalid observations return 503; forwarded or non-local requests receive the usual
missing-route response."""
from __future__ import annotations

from typing import Any

from fastapi import Request
from fastapi.responses import JSONResponse
from fastapi.routing import APIRoute as _APIRoute
from starlette.routing import Match as _Match

from .edge_transport import edge_transport_tracker

ROUTE_PATH = "/internal/edge-transport/status"

# Only these six counters can be returned.
COUNTER_KEYS = (
    "edge_transactions_opened_total",
    "edge_transactions_settled_total",
    "edge_transactions_disconnected_total",
    "edge_transactions_write_failed_total",
    "edge_transactions_aborted_total",
    "edge_transactions_deadline_total",
)

# Uniform rejection body, byte-identical to Starlette/FastAPI's default 404
# for unknown routes: no existence leak, no counter data.
_NOT_FOUND_BODY = {"detail": "Not Found"}
_NO_STORE = {"Cache-Control": "no-store"}

# Any of these header names (case-insensitive; x-forwarded-* is a prefix
# match) marks the request as proxied/forwarded and rejects it, regardless of
# what the ASGI client address claims. Uvicorn's ProxyHeadersMiddleware may
# rewrite scope["client"] but keeps the forwarding headers, so this check
# closes that path.
_FORWARDED_EXACT = (b"forwarded", b"x-real-ip")
_FORWARDED_PREFIX = b"x-forwarded-"

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "::ffff:127.0.0.1"})


class _CounterSurfaceRoute(_APIRoute):
    """Match this path for every method, without changing other API routes."""

    def matches(self, scope):
        match, child_scope = super().matches(scope)
        if match == _Match.PARTIAL and scope.get("type") == "http":
            # The path matched but the method did not. Do not let Router
            # produce a 405 before our uniform rejection runs.
            return _Match.FULL, child_scope
        return match, child_scope

    async def handle(self, scope, receive, send):
        if scope.get("type") == "http" and scope.get("method") != "GET":
            await JSONResponse(_NOT_FOUND_BODY, status_code=404)(scope, receive, send)
            return
        await super().handle(scope, receive, send)


def _has_forwarded_marker(scope: dict[str, Any]) -> bool:
    for raw_name, _raw_value in scope.get("headers") or ():
        name = bytes(raw_name).lower()
        if name in _FORWARDED_EXACT or name.startswith(_FORWARDED_PREFIX):
            return True
    return False


def _is_loopback_direct(scope: dict[str, Any]) -> bool:
    client = scope.get("client")
    if not client:
        return False
    host = client[0]
    if not isinstance(host, str) or host not in _LOOPBACK_HOSTS:
        return False
    return not _has_forwarded_marker(scope)


def _is_count(value: Any) -> bool:
    # bool is an int subclass and is NOT a valid counter value.
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def project_snapshot(snapshot: Any) -> dict[str, int] | None:
    """Return the six public counters, or None if the tracker snapshot is invalid.
    Validate the active count even though it is not exported."""
    if not isinstance(snapshot, dict):
        return None
    if not _is_count(snapshot.get("active_edge_transactions")):
        return None
    metrics = snapshot.get("metrics")
    if not isinstance(metrics, dict):
        return None
    body: dict[str, int] = {}
    for key in COUNTER_KEYS:
        if key in metrics:
            value = metrics[key]
            if not _is_count(value):
                return None
            body[key] = value
        else:
            body[key] = 0
    if body[COUNTER_KEYS[0]] - sum(body[key] for key in COUNTER_KEYS[1:]) != snapshot["active_edge_transactions"]:
        return None
    return body


async def edge_transport_counter_snapshot(request: Request) -> JSONResponse:
    """GET-only diagnostic snapshot; every rejection is a uniform 404."""
    if request.method != "GET" or not _is_loopback_direct(request.scope):
        return JSONResponse(_NOT_FOUND_BODY, status_code=404)
    try:
        snapshot = edge_transport_tracker.status()
    except Exception:
        return JSONResponse(
            {"error": "edge_transport_snapshot_unavailable"},
            status_code=503,
            headers=_NO_STORE,
        )
    body = project_snapshot(snapshot)
    if body is None:
        return JSONResponse(
            {"error": "edge_transport_snapshot_invalid"},
            status_code=503,
            headers=_NO_STORE,
        )
    return JSONResponse(body, status_code=200, headers=_NO_STORE)
