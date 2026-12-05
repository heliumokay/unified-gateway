from __future__ import annotations

import asyncio
from dataclasses import dataclass
import time
from typing import Awaitable, Callable, Generic, Protocol, TypeVar

from .observability import Metrics

T = TypeVar("T")


class MaterializationDetached(Exception):
    """The observing HTTP attachment disappeared; shared compute continues."""


class DisconnectAwareRequest(Protocol):
    async def is_disconnected(self) -> bool: ...


@dataclass(slots=True)
class _Job(Generic[T]):
    key: str
    created_monotonic: float
    deadline_monotonic: float
    task: asyncio.Task[T]
    attach_count: int = 0


@dataclass(frozen=True, slots=True)
class MaterializationLease(Generic[T]):
    key: str
    created: bool
    created_monotonic: float
    deadline_monotonic: float
    task: asyncio.Task[T]


class MaterializationJobManager(Generic[T]):
    """In-memory execution owner for expensive inbound materialization.

    HTTP/SSE attachments may attach and detach from one immutable job.  A
    downstream disconnect never cancels the shared task.  Equivalent requests
    reuse the same in-flight/terminal result until the immutable job deadline.

    This is deliberately *not* a durable transaction authority.  Gateway
    process shutdown cancels remaining jobs; no RunStep/task terminality is
    inferred from that process lifecycle.
    """

    def __init__(
        self,
        metrics: Metrics,
        *,
        job_budget_seconds: float,
        max_terminal_retained: int,
    ) -> None:
        self._metrics = metrics
        self._job_budget_seconds = max(1.0, float(job_budget_seconds))
        self._max_terminal_retained = max(1, int(max_terminal_retained))
        self._jobs: dict[str, _Job[T]] = {}
        self._lock = asyncio.Lock()
        self._closed = False

    async def _run(
        self,
        factory: Callable[[float], Awaitable[T]],
        deadline_monotonic: float,
    ) -> T:
        remaining = deadline_monotonic - time.monotonic()
        if remaining <= 0:
            self._metrics.inbound_materialization_job_expired_total += 1
            raise TimeoutError("materialization_job_deadline_exhausted_before_start")
        try:
            async with asyncio.timeout(remaining):
                result = await factory(deadline_monotonic)
        except TimeoutError:
            self._metrics.inbound_materialization_job_expired_total += 1
            self._metrics.inbound_materialization_job_failed_total += 1
            raise
        except asyncio.CancelledError:
            # Process shutdown is not a semantic/task failure.  Do not count it
            # as a materialization failure here.
            raise
        except BaseException:
            self._metrics.inbound_materialization_job_failed_total += 1
            raise
        else:
            self._metrics.inbound_materialization_job_completed_total += 1
            return result

    def _prune_locked(self, now: float) -> None:
        # Immutable job deadline is also the maximum terminal-result retention
        # horizon.  A reattach never moves this anchor.
        expired = [
            key for key, job in self._jobs.items()
            if job.task.done() and now >= job.deadline_monotonic
        ]
        for key in expired:
            self._jobs.pop(key, None)

        terminal = [job for job in self._jobs.values() if job.task.done()]
        if len(terminal) <= self._max_terminal_retained:
            return
        terminal.sort(key=lambda job: (job.created_monotonic, job.key))
        for job in terminal[: len(terminal) - self._max_terminal_retained]:
            self._jobs.pop(job.key, None)


    @staticmethod
    def _consume_terminal_exception(task: asyncio.Task[T]) -> None:
        if task.cancelled():
            return
        try:
            task.exception()
        except BaseException:
            # exception() itself only raises for cancellation, handled above;
            # stay defensive because this callback is observability-only.
            return

    async def attach(
        self,
        key: str,
        factory: Callable[[float], Awaitable[T]],
    ) -> MaterializationLease[T]:
        now = time.monotonic()
        async with self._lock:
            if self._closed:
                raise RuntimeError("materialization_job_manager_closed")
            self._prune_locked(now)
            job = self._jobs.get(key)
            if job is not None:
                job.attach_count += 1
                self._metrics.inbound_materialization_job_attached_total += 1
                self._metrics.inbound_materialization_job_deduped_compute_total += 1
                return MaterializationLease(
                    key=key,
                    created=False,
                    created_monotonic=job.created_monotonic,
                    deadline_monotonic=job.deadline_monotonic,
                    task=job.task,
                )

            deadline = now + self._job_budget_seconds
            task = asyncio.create_task(
                self._run(factory, deadline),
                name=f"inbound-materialization:{key[:16]}",
            )
            # Retrieve terminal exceptions eagerly so a detached job that later
            # fails does not emit "Task exception was never retrieved". Awaiting
            # the task later still reproduces the exact cached exception.
            task.add_done_callback(self._consume_terminal_exception)
            job = _Job(
                key=key,
                created_monotonic=now,
                deadline_monotonic=deadline,
                task=task,
                attach_count=1,
            )
            self._jobs[key] = job
            self._metrics.inbound_materialization_job_created_total += 1
            self._metrics.inbound_materialization_job_attached_total += 1
            return MaterializationLease(
                key=key,
                created=True,
                created_monotonic=now,
                deadline_monotonic=deadline,
                task=task,
            )

    async def await_or_detach(
        self,
        lease: MaterializationLease[T],
        request: DisconnectAwareRequest,
        *,
        poll_seconds: float = 0.05,
    ) -> T:
        """Await a shared job without making attachment closure its owner."""
        poll_seconds = max(0.01, float(poll_seconds))
        while not lease.task.done():
            if await request.is_disconnected():
                self._metrics.inbound_materialization_job_detached_total += 1
                raise MaterializationDetached()
            try:
                await asyncio.wait_for(asyncio.shield(lease.task), timeout=poll_seconds)
            except asyncio.TimeoutError:
                continue
        # Propagate the exact cached terminal result/exception.  No new compute.
        return await asyncio.shield(lease.task)

    async def status(self) -> dict[str, int | float | str]:
        now = time.monotonic()
        async with self._lock:
            self._prune_locked(now)
            running = sum(1 for job in self._jobs.values() if not job.task.done())
            terminal = len(self._jobs) - running
            return {
                "ownership": "materialization-job-not-http-attachment",
                "running_jobs": running,
                "terminal_cached_jobs": terminal,
                "total_jobs": len(self._jobs),
                "max_terminal_retained": self._max_terminal_retained,
                "job_budget_seconds": self._job_budget_seconds,
            }

    async def close(self) -> None:
        async with self._lock:
            self._closed = True
            tasks = [job.task for job in self._jobs.values() if not job.task.done()]
        for task in tasks:
            task.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
        async with self._lock:
            self._jobs.clear()
