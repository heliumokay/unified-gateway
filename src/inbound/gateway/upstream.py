from __future__ import annotations

import asyncio
from typing import Any

import httpx

from .config import Settings


async def _finish_cleanup(awaitable: Any) -> None:
    """Finish transport cleanup even when the request task is cancelling."""
    task = asyncio.create_task(awaitable)
    try:
        await asyncio.shield(task)
    except asyncio.CancelledError:
        try:
            await task
        except BaseException:
            pass


class GenerationStreamLease:
    """Request-owned Inbound-to-Primary long-stream transport.

    The shared generation AsyncClient is intentionally *not* used for streaming.
    A lease owns its AsyncClient and therefore can force-close every partially
    opened socket after a pre-header client disconnect without touching any
    unrelated request.
    """

    def __init__(
        self,
        settings: Settings,
        method: str,
        path: str,
        *,
        json_body: Any,
        headers: dict[str, str],
    ) -> None:
        self._settings = settings
        self._method = method
        self._path = path
        self._json_body = json_body
        self._headers = headers
        self._client: httpx.AsyncClient | None = None
        self._stream_cm: Any = None
        self._entered = False
        self._closed = False

    def _timeout(self) -> httpx.Timeout:
        # There is no shared-pool acquisition on a request-owned client.
        return httpx.Timeout(
            connect=self._settings.http_connect_timeout,
            read=self._settings.http_read_timeout,
            write=self._settings.http_write_timeout,
            pool=self._settings.http_connect_timeout,
        )

    async def enter(self) -> httpx.Response:
        if self._closed:
            raise RuntimeError("generation stream lease already closed")
        if self._client is not None:
            raise RuntimeError("generation stream lease entered more than once")

        self._client = httpx.AsyncClient(
            base_url=self._settings.upstream_base,
            timeout=self._timeout(),
            limits=httpx.Limits(max_connections=1, max_keepalive_connections=0),
            trust_env=self._settings.http_trust_env,
        )
        self._stream_cm = self._client.stream(
            self._method,
            self._path,
            json=self._json_body,
            headers=self._headers,
        )
        try:
            response = await self._stream_cm.__aenter__()
        except BaseException:
            # The caller may additionally call aclose(); make cleanup safe and
            # idempotent here so a cancelled __aenter__ never strands a socket.
            await self.aclose()
            raise
        self._entered = True
        return response

    async def aclose(self) -> None:
        if self._closed:
            return
        self._closed = True

        stream_cm = self._stream_cm
        client = self._client
        entered = self._entered

        self._stream_cm = None
        self._client = None
        self._entered = False

        # If __aenter__ yielded a Response, close the streaming context first.
        # If it was cancelled pre-header, closing the owner AsyncClient is the
        # authoritative cleanup path for any partially acquired socket.
        if entered and stream_cm is not None:
            try:
                await _finish_cleanup(stream_cm.__aexit__(None, None, None))
            except BaseException:
                pass
        if client is not None:
            try:
                await _finish_cleanup(client.aclose())
            except BaseException:
                pass


class UpstreamClients:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        pool_timeout = None if settings.http_pool_timeout == 0 else settings.http_pool_timeout
        timeout = httpx.Timeout(
            connect=settings.http_connect_timeout,
            read=settings.http_read_timeout,
            write=settings.http_write_timeout,
            pool=pool_timeout,
        )
        limits = httpx.Limits(
            max_connections=settings.http_max_connections,
            max_keepalive_connections=settings.http_max_keepalive,
        )

        # Bounded non-stream requests may share a client.
        self.generation = httpx.AsyncClient(
            base_url=settings.upstream_base,
            timeout=timeout,
            limits=limits,
            trust_env=settings.http_trust_env,
        )

        # apply-template/tokenize/transport-control remain isolated from
        # generation traffic exactly as before.
        self.control = httpx.AsyncClient(
            base_url=settings.upstream_base,
            timeout=httpx.Timeout(settings.inbound_exact_timeout),
            limits=httpx.Limits(max_connections=4, max_keepalive_connections=2),
            trust_env=settings.http_trust_env,
        )

    def stream_lease(
        self,
        method: str,
        path: str,
        *,
        json_body: Any,
        headers: dict[str, str],
    ) -> GenerationStreamLease:
        return GenerationStreamLease(
            self.settings,
            method,
            path,
            json_body=json_body,
            headers=headers,
        )

    async def close(self) -> None:
        await self.generation.aclose()
        await self.control.aclose()
