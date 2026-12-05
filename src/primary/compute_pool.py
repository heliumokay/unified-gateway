from __future__ import annotations

from contextlib import contextmanager
import threading
from typing import Callable, Iterator


class ComputeLeaseTimeout(RuntimeError):
    pass


class ComputeLeasePool:
    """Bound Primary dispatches to the discovered physical slot count.

    HTTP attachments do not own these leases.  A detached RunStep keeps its
    lease only while a real model request is in flight, so new client requests
    cannot oversubscribe the external endpoint after an edge disconnect.
    """

    def __init__(self, limit: int) -> None:
        if int(limit) < 1:
            raise ValueError("compute lease limit must be positive")
        self.limit = int(limit)
        self._semaphore = threading.BoundedSemaphore(self.limit)
        self._lock = threading.Lock()
        self._active = 0
        self._waiting = 0
        self._acquired_total = 0
        self._waited_total = 0
        self._peak_active = 0

    @contextmanager
    def lease(
        self,
        *,
        check_cancelled: Callable[[], None],
        remaining_seconds: Callable[[], float],
    ) -> Iterator[None]:
        waited = False
        acquired = False
        announced = False
        with self._lock:
            self._waiting += 1
        try:
            while not acquired:
                check_cancelled()
                remaining = max(0.0, float(remaining_seconds()))
                if remaining <= 0.0:
                    check_cancelled()
                    raise ComputeLeaseTimeout("RunStep expired while waiting for Primary capacity")
                acquired = self._semaphore.acquire(timeout=min(0.25, remaining))
                waited = waited or not acquired
                if waited and not announced:
                    announced = True
                    print('{"event":"compute_lease_waiting"}', flush=True)
            with self._lock:
                self._waiting -= 1
                self._active += 1
                self._acquired_total += 1
                self._waited_total += int(waited)
                self._peak_active = max(self._peak_active, self._active)
            yield
        finally:
            if acquired:
                with self._lock:
                    self._active -= 1
                self._semaphore.release()
            else:
                with self._lock:
                    self._waiting -= 1

    def status(self) -> dict[str, int]:
        with self._lock:
            return {
                "limit": self.limit,
                "active": self._active,
                "waiting": self._waiting,
                "acquired_total": self._acquired_total,
                "waited_total": self._waited_total,
                "peak_active": self._peak_active,
            }
