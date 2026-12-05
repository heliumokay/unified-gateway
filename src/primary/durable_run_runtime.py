from __future__ import annotations

import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any, Callable, Iterator


@dataclass(frozen=True)
class AuthorizedPublication:
    candidate: Any
    candidate_sha256: str
    publication_id: str
    execution_id: str
    node_id: str
    branch_id: str
    parent_node_id: str | None
    identity_authority: str
    candidate_tool_calls: tuple[Any, ...]


class _Session:
    def __init__(self, run_step_id: str, owner_epoch: int, owner_transaction_id: str) -> None:
        self.run_step_id = run_step_id
        self.owner_epoch = int(owner_epoch)
        self.owner_transaction_id = owner_transaction_id
        self.condition = threading.Condition()
        self.supervisor: Any | None = None
        self.publication: AuthorizedPublication | None = None
        self.delivered = False
        self.owner_error: str | None = None
        self.created_at = time.monotonic()
        self.updated_at = self.created_at


class RunStepRuntimeRegistry:
    """RUNSTEP process-local owner/fencing registry.

    Authorized payload authority is now the encrypted durable spool + RunLedger.
    This registry remains only for live owner supervision, delivery write locks
    and bounded pre-bind detach tombstones.
    """

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._owner_condition = threading.Condition(self._lock)
        self._sessions: dict[str, _Session] = {}
        self._pending_detach: dict[str, tuple[str, float]] = {}
        self._delivery_locks: dict[str, threading.RLock] = {}
        self._metrics: dict[str, int] = {}

    def _inc(self, name: str, n: int = 1) -> None:
        self._metrics[name] = self._metrics.get(name, 0) + int(n)

    def _prune_pending(self) -> None:
        now = time.monotonic()
        for edge_id in [k for k,v in self._pending_detach.items() if v[1] <= now]:
            self._pending_detach.pop(edge_id, None)
            self._inc("prebind_detach_expired_total")

    def register_owner(self, run_step_id: str, owner_epoch: int, transaction_id: str) -> None:
        with self._owner_condition:
            existing = self._sessions.get(run_step_id)
            if existing is not None and existing.owner_epoch != int(owner_epoch):
                raise RuntimeError("conflicting RunStep runtime owner")
            if existing is None:
                self._sessions[run_step_id] = _Session(run_step_id, owner_epoch, transaction_id)
                self._inc("runtime_owner_registered_total")
            self._owner_condition.notify_all()

    def wait_for_owner_transaction_id(self, run_step_id: str, *, timeout_seconds: float) -> str | None:
        deadline = time.monotonic() + max(0.0, float(timeout_seconds))
        with self._owner_condition:
            while True:
                session = self._sessions.get(run_step_id)
                if session is not None:
                    return session.owner_transaction_id
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return None
                self._owner_condition.wait(timeout=min(0.05, remaining))

    def _delivery_lock(self, run_step_id: str) -> threading.RLock:
        with self._lock:
            lock = self._delivery_locks.get(run_step_id)
            if lock is None:
                lock = threading.RLock()
                self._delivery_locks[run_step_id] = lock
            return lock

    @contextmanager
    def delivery_guard(self, run_step_id: str) -> Iterator[None]:
        """Serialize attachment epoch changes against candidate-byte writes.

        SQLite is the durable authority. This process-local guard closes the
        check/write race: attach/detach cannot commit in the middle of a guarded
        delivery segment, and any segment that begins after a fence must fail
        the SQLite epoch check before writing.
        """
        lock = self._delivery_lock(run_step_id)
        lock.acquire()
        try:
            yield
        finally:
            lock.release()

    def bind_supervisor(self, run_step_id: str, owner_epoch: int, supervisor: Any) -> None:
        with self._lock:
            session = self._sessions.get(run_step_id)
            if session is None or session.owner_epoch != int(owner_epoch):
                raise RuntimeError("RunStep runtime owner missing")
            session.supervisor = supervisor
            session.updated_at = time.monotonic()

    def owner_transaction_id(self, run_step_id: str) -> str | None:
        with self._lock:
            session = self._sessions.get(run_step_id)
            return session.owner_transaction_id if session else None

    def publish_authorized(self, run_step_id: str, owner_epoch: int, publication: AuthorizedPublication) -> None:
        with self._lock:
            session = self._sessions.get(run_step_id)
            if session is None or session.owner_epoch != int(owner_epoch):
                raise RuntimeError("stale RunStep runtime owner publication")
            with session.condition:
                if session.publication is not None:
                    if session.publication.candidate_sha256 != publication.candidate_sha256:
                        raise RuntimeError("conflicting authorized publication")
                    return
                session.publication = publication
                session.updated_at = time.monotonic()
                session.condition.notify_all()
            self._inc("authorized_handoff_created_total")

    def publication(self, run_step_id: str) -> AuthorizedPublication | None:
        with self._lock:
            session = self._sessions.get(run_step_id)
            return session.publication if session else None

    def wait_for_publication(
        self, run_step_id: str, *, timeout_seconds: float,
        attachment_is_current: Callable[[], bool], poll_seconds: float = 0.1,
    ) -> tuple[str, AuthorizedPublication | None]:
        deadline = time.monotonic() + max(0.0, float(timeout_seconds))
        while True:
            with self._lock:
                session = self._sessions.get(run_step_id)
                if session is None:
                    return "OWNER_MISSING", None
                publication = session.publication
                delivered = session.delivered
                owner_error = session.owner_error
                condition = session.condition
            if delivered:
                return "ALREADY_DELIVERED", publication
            if publication is not None:
                return "AUTHORIZED", publication
            if owner_error is not None:
                return "OWNER_FAILED", None
            if not attachment_is_current():
                return "DETACHED_OR_FENCED", None
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return "TIMEOUT", None
            with condition:
                condition.wait(timeout=min(max(0.01, poll_seconds), remaining))

    def wait_for_delivery(self, run_step_id: str, *, timeout_seconds: float, cancelled: Callable[[], bool]) -> str:
        deadline = time.monotonic() + max(0.0, float(timeout_seconds))
        while True:
            with self._lock:
                session = self._sessions.get(run_step_id)
                if session is None:
                    return "SESSION_GONE"
                if session.delivered:
                    return "DELIVERED"
                if session.owner_error is not None:
                    return "OWNER_FAILED"
                condition = session.condition
            if cancelled():
                return "CANCELLED"
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return "TIMEOUT"
            with condition:
                condition.wait(timeout=min(0.1, remaining))

    def mark_delivered(self, run_step_id: str, candidate_sha256: str) -> None:
        with self._lock:
            session = self._sessions.get(run_step_id)
            if session is None:
                return
            with session.condition:
                if session.publication and session.publication.candidate_sha256 != candidate_sha256:
                    raise RuntimeError("delivered candidate hash mismatch")
                session.delivered = True
                session.updated_at = time.monotonic()
                session.condition.notify_all()
            self._inc("authorized_handoff_delivered_total")

    def mark_owner_failed(self, run_step_id: str, owner_epoch: int, error: str) -> None:
        with self._lock:
            session = self._sessions.get(run_step_id)
            if session is None or session.owner_epoch != int(owner_epoch):
                return
            with session.condition:
                session.owner_error = str(error)[:128]
                session.updated_at = time.monotonic()
                session.condition.notify_all()
            self._inc("runtime_owner_failed_total")

    def cancel_owner(self, run_step_id: str, reason: str) -> bool:
        with self._lock:
            session = self._sessions.get(run_step_id)
            supervisor = session.supervisor if session else None
        if supervisor is None:
            return False
        try:
            applied = bool(supervisor.cancel(str(reason), "durable_run_detach_grace"))
        except Exception:
            return False
        if applied:
            with self._lock:
                self._inc("runtime_owner_cancelled_total")
        return applied

    def scrub(self, run_step_id: str) -> None:
        with self._owner_condition:
            session = self._sessions.pop(run_step_id, None)
            if session is not None:
                with session.condition:
                    session.publication = None
                    session.supervisor = None
                    session.condition.notify_all()
                self._inc("runtime_session_scrubbed_total")
            self._owner_condition.notify_all()

        # Terminal RunSteps cannot accept a new valid AttachmentLease. Removing
        # this lock after terminal scrub keeps the process registry bounded.
        with self._lock:
            lock = self._delivery_locks.get(run_step_id)
        if lock is not None:
            with lock:
                with self._lock:
                    if self._delivery_locks.get(run_step_id) is lock:
                        self._delivery_locks.pop(run_step_id, None)

    def remember_prebind_detach(self, edge_transaction_id: str, reason: str, ttl_seconds: float = 30.0) -> None:
        with self._lock:
            self._prune_pending()
            self._pending_detach[str(edge_transaction_id)] = (str(reason), time.monotonic() + max(1.0, ttl_seconds))
            self._inc("prebind_detach_recorded_total")

    def consume_prebind_detach(self, edge_transaction_id: str) -> str | None:
        with self._lock:
            self._prune_pending()
            item = self._pending_detach.pop(str(edge_transaction_id), None)
            if item is None:
                return None
            self._inc("prebind_detach_consumed_total")
            return item[0]

    def status(self) -> dict[str, Any]:
        with self._lock:
            self._prune_pending()
            sessions = list(self._sessions.values())
            return {
                "mode": "runstep-owner-supervision-and-delivery-locks; authorized-payload-in-durable-spool",
                "active_sessions": len(sessions),
                "sessions_with_authorized_candidate": sum(1 for s in sessions if s.publication is not None),
                "sessions_delivered": sum(1 for s in sessions if s.delivered),
                "authorized_candidate_bytes": sum(len(s.publication.candidate.body) for s in sessions if s.publication is not None),
                "pending_prebind_detach": len(self._pending_detach),
                "delivery_fence_locks": len(self._delivery_locks),
                "metrics": dict(sorted(self._metrics.items())),
                "private_candidate_persistence": False,
                "authorized_spool_durable": True,
            }
