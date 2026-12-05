from __future__ import annotations

import threading
import time
from dataclasses import dataclass
from typing import Any, Callable

BUILD_ID = "unified-gateway-critic-pipeline"


class CriticCoordinatorTimeout(RuntimeError):
    pass


class CriticCoordinator:
    """Priority coordinator for the physical Outbound critic pool.

    The configured physical pool is authoritative. PREPARE is bounded below the
    pool size so capacity remains available for publication-critical VERIFY
    work. VERIFY waiters always prevent new PREPARE admissions. Correctness
    never depends on slot affinity; this object only controls admission.
    """

    def __init__(self, *, max_slots: int = 4, max_prepare: int = 3) -> None:
        if max_slots < 1 or max_prepare < 0 or max_prepare >= max_slots:
            raise ValueError("invalid critic coordinator limits")
        self.max_slots = max_slots
        self.max_prepare = max_prepare
        self._cond = threading.Condition()
        self._active_total = 0
        self._active_prepare = 0
        self._active_verify = 0
        self._waiting_verify = 0
        self._metrics: dict[str, int] = {
            "prepare_admitted_total": 0,
            "verify_admitted_total": 0,
            "prepare_wait_total": 0,
            "verify_wait_total": 0,
            "prepare_timeout_total": 0,
            "verify_timeout_total": 0,
            "peak_active_total": 0,
            "peak_active_prepare": 0,
            "peak_active_verify": 0,
        }

    def acquire(self, kind: str, *, timeout: float, cancel_check: Callable[[], None] | None = None) -> None:
        kind = kind.upper()
        if kind not in {"PREPARE", "VERIFY"}:
            raise ValueError("critic slot kind must be PREPARE or VERIFY")
        deadline = time.monotonic() + max(0.001, float(timeout))
        waited = False
        with self._cond:
            if kind == "VERIFY":
                self._waiting_verify += 1
            try:
                while True:
                    if cancel_check is not None:
                        cancel_check()
                    if kind == "VERIFY":
                        allowed = self._active_total < self.max_slots
                    else:
                        allowed = (
                            self._active_total < self.max_slots
                            and self._active_prepare < self.max_prepare
                            and self._waiting_verify == 0
                        )
                    if allowed:
                        self._active_total += 1
                        if kind == "VERIFY":
                            self._active_verify += 1
                        else:
                            self._active_prepare += 1
                        self._metrics[f"{kind.lower()}_admitted_total"] += 1
                        if waited:
                            self._metrics[f"{kind.lower()}_wait_total"] += 1
                        self._metrics["peak_active_total"] = max(self._metrics["peak_active_total"], self._active_total)
                        self._metrics["peak_active_prepare"] = max(self._metrics["peak_active_prepare"], self._active_prepare)
                        self._metrics["peak_active_verify"] = max(self._metrics["peak_active_verify"], self._active_verify)
                        return
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        self._metrics[f"{kind.lower()}_timeout_total"] += 1
                        raise CriticCoordinatorTimeout(f"critic {kind.lower()} slot admission timed out")
                    waited = True
                    self._cond.wait(timeout=min(0.05, remaining))
            finally:
                if kind == "VERIFY":
                    self._waiting_verify = max(0, self._waiting_verify - 1)

    def release(self, kind: str) -> None:
        kind = kind.upper()
        with self._cond:
            self._active_total = max(0, self._active_total - 1)
            if kind == "VERIFY":
                self._active_verify = max(0, self._active_verify - 1)
            elif kind == "PREPARE":
                self._active_prepare = max(0, self._active_prepare - 1)
            self._cond.notify_all()

    def status(self) -> dict[str, Any]:
        with self._cond:
            return {
                "build_id": BUILD_ID,
                "policy": (
                    f"{self.max_slots}-slot; max-prepare={self.max_prepare}; "
                    "VERIFY-priority; correctness-independent-of-affinity"
                ),
                "max_slots": self.max_slots,
                "max_prepare": self.max_prepare,
                "active_total": self._active_total,
                "active_prepare": self._active_prepare,
                "active_verify": self._active_verify,
                "waiting_verify": self._waiting_verify,
                "metrics": dict(self._metrics),
            }


@dataclass
class PrepareResult:
    plan: dict[str, Any] | None
    error: str | None
    latency_ms: int


class PrepareHandle:
    def __init__(self, *, abort_handle: Any | None = None) -> None:
        self._event = threading.Event()
        self._lock = threading.Lock()
        self._result: PrepareResult | None = None
        self._cancelled = False
        self.abort_handle = abort_handle

    @property
    def done(self) -> bool:
        return self._event.is_set()

    @property
    def cancelled(self) -> bool:
        with self._lock:
            return self._cancelled

    def set_result(self, result: PrepareResult) -> None:
        with self._lock:
            if self._result is None:
                self._result = result
        self._event.set()

    def wait(self, timeout: float = 0.0) -> PrepareResult | None:
        if timeout > 0:
            self._event.wait(timeout)
        if not self._event.is_set():
            return None
        with self._lock:
            return self._result

    def cancel(self) -> None:
        with self._lock:
            self._cancelled = True
        if self.abort_handle is not None:
            try:
                self.abort_handle.abort()
            except Exception:
                pass
