from __future__ import annotations

import asyncio
import time
from contextlib import asynccontextmanager
from dataclasses import dataclass

from starlette.requests import ClientDisconnect


@dataclass(slots=True)
class AdmissionSnapshot:
    active: int
    waiting: int
    limit: int


class AdmissionController:
    def __init__(self, limit: int) -> None:
        self._semaphore = asyncio.Semaphore(limit)
        self._limit = limit
        self._active = 0
        self._waiting = 0
        self._lock = asyncio.Lock()

    @asynccontextmanager
    async def slot(
        self,
        *,
        deadline_monotonic: float | None = None,
        is_disconnected=None,
    ):
        """Acquire one slot within the original deadline. Recheck cancellation and
        disconnect after acquisition, then release the token exactly once on every
        exit."""
        async with self._lock:
            self._waiting += 1
        acquire_task = asyncio.create_task(self._semaphore.acquire())
        try:
            while True:
                # Acquire completed → break out and re-check below.
                if acquire_task.done():
                    break
                # Deadline check (before the await, so we don't block on a
                # disconnect check past the deadline).
                if deadline_monotonic is not None and time.monotonic() >= deadline_monotonic:
                    raise TimeoutError("admission slot deadline exhausted")
                # Disconnect check (may itself raise; handled by the except).
                if is_disconnected is not None and await is_disconnected():
                    raise ClientDisconnect()
                # Wait up to 50 ms for the acquire to complete. ``asyncio.wait``
                # does NOT cancel the acquire task on timeout (unlike
                # ``wait_for``), so a slow acquire keeps running and we simply
                # re-check on the next iteration. This avoids the
                # "acquire completes at the timeout boundary" race.
                await asyncio.wait({acquire_task}, timeout=0.05)
            # --- Token acquired. Post-acquisition re-check (closes the
            # late-admission gap: token acquired just after the deadline or
            # during a disconnect check). ---
            if deadline_monotonic is not None and time.monotonic() >= deadline_monotonic:
                raise TimeoutError("admission slot deadline exhausted after acquire")
            if is_disconnected is not None and await is_disconnected():
                raise ClientDisconnect()
        except BaseException:
            # A disconnect check can race a successful acquire. Release only a token
            # that the acquire task actually owns.
            if acquire_task.done() and not acquire_task.cancelled():
                self._semaphore.release()
            else:
                if not acquire_task.done():
                    acquire_task.cancel()
                # Best-effort: deliver the cancel (or await the completed task)
                # so no token is acquired after we give up. Swallow any
                # exception (including CancelledError) so the original
                # exception (the one that triggered this handler) re-raises.
                try:
                    await asyncio.wait_for(
                        asyncio.gather(acquire_task, return_exceptions=True),
                        timeout=1.0,
                    )
                except BaseException:
                    pass
            raise
        finally:
            async with self._lock:
                self._waiting -= 1
        # --- Token acquired and re-checked; pass ownership to the caller. ---
        async with self._lock:
            self._active += 1
        try:
            yield
        finally:
            async with self._lock:
                self._active -= 1
            self._semaphore.release()

    async def snapshot(self) -> AdmissionSnapshot:
        async with self._lock:
            return AdmissionSnapshot(self._active, self._waiting, self._limit)
