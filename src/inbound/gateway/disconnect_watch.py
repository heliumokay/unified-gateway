from __future__ import annotations

import asyncio
from typing import Any, Protocol

from starlette.requests import ClientDisconnect


class DisconnectAwareRequest(Protocol):
    async def is_disconnected(self) -> bool: ...


async def enter_stream_or_disconnect(
    stream_lease: Any,
    request: DisconnectAwareRequest,
    *,
    poll_seconds: float = 0.05,
) -> Any:
    """Enter a request-owned upstream stream while watching Cursor disconnect.

    Cancellation stops only this lease's enter task. The route then calls the
    lease's idempotent ``aclose()``, which force-closes any partially acquired
    socket. Shared control/non-stream clients are never touched.
    """
    poll_seconds = max(0.01, float(poll_seconds))
    enter_task = asyncio.create_task(stream_lease.enter())
    try:
        while not enter_task.done():
            if await request.is_disconnected():
                enter_task.cancel()
                await asyncio.gather(enter_task, return_exceptions=True)
                raise ClientDisconnect()
            try:
                await asyncio.wait_for(asyncio.shield(enter_task), timeout=poll_seconds)
            except asyncio.TimeoutError:
                continue
        return await enter_task
    except BaseException:
        if not enter_task.done():
            enter_task.cancel()
            await asyncio.gather(enter_task, return_exceptions=True)
        raise


async def await_or_disconnect(
    awaitable: Any,
    request: DisconnectAwareRequest,
    *,
    poll_seconds: float = 0.05,
) -> Any:
    """Await one request-scoped operation while watching client disconnect.

    Cancellation targets only the created task; shared HTTPX clients/pools remain
    open for unrelated transactions.
    """
    poll_seconds = max(0.01, float(poll_seconds))
    task = asyncio.create_task(awaitable)
    try:
        while not task.done():
            if await request.is_disconnected():
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)
                raise ClientDisconnect()
            try:
                await asyncio.wait_for(asyncio.shield(task), timeout=poll_seconds)
            except asyncio.TimeoutError:
                continue
        return await task
    except BaseException:
        if not task.done():
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
        raise
