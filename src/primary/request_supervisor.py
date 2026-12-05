from __future__ import annotations

import socket
import threading
import time
import weakref
from dataclasses import dataclass
from typing import Any, Callable


class RequestCancelled(RuntimeError):
    def __init__(self, reason: str, source: str) -> None:
        super().__init__(reason)
        self.reason = reason
        self.source = source


class RequestAbortHandle:
    """Abort only one request-owned backend transport; never a shared pool."""

    def __init__(self, name: str) -> None:
        self.name = name
        self._lock = threading.Lock()
        self._connection: Any | None = None
        self._response: Any | None = None
        self._socket: socket.socket | None = None
        self._aborted = False

    @staticmethod
    def _interrupt(connection: Any | None, response: Any | None, transport_socket: socket.socket | None) -> None:
        sock = transport_socket or (getattr(connection, "sock", None) if connection is not None else None)
        if sock is None:
            return
        try:
            sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            sock.close()
        except OSError:
            pass

    def bind_connection(self, connection: Any) -> None:
        with self._lock:
            aborted = self._aborted
            if not aborted:
                self._connection = connection
            transport_socket = self._socket
        if aborted:
            self._interrupt(connection, None, transport_socket)

    def bind_socket(self, transport_socket: socket.socket | None) -> None:
        if transport_socket is None:
            return
        with self._lock:
            aborted = self._aborted
            connection = self._connection
            if not aborted:
                self._socket = transport_socket
        if aborted:
            self._interrupt(connection, None, transport_socket)

    def bind_response(self, response: Any) -> None:
        with self._lock:
            aborted = self._aborted
            connection = self._connection
            transport_socket = self._socket
            if not aborted:
                self._response = response
        if aborted:
            self._interrupt(connection, response, transport_socket)

    def clear(self) -> None:
        with self._lock:
            self._connection = None
            self._response = None
            self._socket = None

    def reset_after_soft_abort(self) -> None:
        """Re-arm this request-owned handle after a bounded *soft* Primary abort.

        The Supervisor lifecycle lock decides whether a hard request cancellation has
        already won before this method is called.  This method never clears any
        Supervisor cancellation state; it only makes the per-request transport handle
        reusable for the one remaining FINALIZE call.
        """
        with self._lock:
            if self._connection is not None or self._response is not None or self._socket is not None:
                raise RuntimeError("cannot reset abort handle while transport is still bound")
            self._aborted = False

    def abort(self) -> bool:
        with self._lock:
            first = not self._aborted
            self._aborted = True
            connection = self._connection
            response = self._response
            transport_socket = self._socket
        self._interrupt(connection, response, transport_socket)
        return first

    @property
    def aborted(self) -> bool:
        with self._lock:
            return self._aborted


@dataclass(frozen=True)
class FinalizeResult:
    first: bool
    final_state: str
    error: str | None = None


class RequestSupervisor:
    """Primary-hop lifecycle owner.

    Raw downstream socket state is not cancellation authority.
    Cursor-facing disconnect truth belongs to Inbound and reaches this hop through a
    signed Cancel Contract. The local watcher owns only the absolute deadline;
    actual response write failures are observed by the Handler publication path.
    """

    def __init__(
        self,
        *,
        transaction_id: str,
        deadline_seconds: float,
        core: Any,
        execution_graph: Any,
        metric_inc: Callable[[str, int], None],
        unregister: Callable[[str], None],
        edge_transaction_id: str | None = None,
        request_hash: str | None = None,
        cleanup_grace_seconds: float = 2.0,
        terminal_callback: Callable[[str, str | None], None] | None = None,
    ) -> None:
        self.transaction_id = transaction_id
        self.edge_transaction_id = edge_transaction_id
        self.request_hash = request_hash
        self.absolute_deadline = time.monotonic() + max(0.001, float(deadline_seconds))
        self.core = core
        self.execution_graph = execution_graph
        self.metric_inc = metric_inc
        self.unregister = unregister
        self.cleanup_grace_seconds = max(0.1, min(float(cleanup_grace_seconds), 30.0))
        self.terminal_callback = terminal_callback
        self.primary_abort_handle = RequestAbortHandle("primary")
        self.critic_abort_handle = RequestAbortHandle("critic-verify")
        self.critic_prepare_abort_handle = RequestAbortHandle("critic-prepare")

        self._lifecycle_lock = threading.RLock()
        self._cancel_event = threading.Event()
        self._stop_event = threading.Event()
        self._finalized = False
        self._final_state: str | None = None
        self._cancel_reason: str | None = None
        self._cancel_source: str | None = None
        self._cancelled_at: float | None = None
        self._publication_started = False
        # Execution release drops reader/abort handles after authorization.
        # It does not close the transport transaction or write the cancel tombstone.
        self._execution_released = False
        self._attachment_left = False
        # Set in the same critical section that commits the authorized spool.
        # A later signed cancel observes this and must not revoke that spool.
        self._authorization_committed = False
        self._owner_thread = weakref.ref(threading.current_thread())
        # Owner-thread override: after a successful Thread.start(), the execution
        # session binds this to the worker. Until that assignment, the creator
        # remains the sole owner. A transferred owner is only the worker; the
        # creator's liveness must not mask a dead worker.
        self._owner_thread_override: threading.Thread | None = None
        # Test schedule point. Production leaves this None. When set, the janitor
        # calls it inside the lifecycle lock before the reclaim decision. It must
        # return without taking this lock or waiting for an action that needs it.
        self._reclaim_schedule_hook: Callable[[RequestSupervisor], None] | None = None
        self._watcher = threading.Thread(
            target=self._watch_loop,
            daemon=True,
            name=f"unified-gateway-deadline-{transaction_id[-12:]}",
        )
        self._force_finalizer: threading.Thread | None = None

    def start(self) -> None:
        self._watcher.start()
        self.metric_inc("request_supervisor_started_total", 1)

    def remaining_seconds(self) -> float:
        return max(0.0, self.absolute_deadline - time.monotonic())

    @property
    def finalized(self) -> bool:
        with self._lifecycle_lock:
            return self._finalized

    @property
    def cancelled(self) -> bool:
        return self._cancel_event.is_set()

    @property
    def cancel_source(self) -> str | None:
        with self._lifecycle_lock:
            return self._cancel_source

    @property
    def cancel_reason(self) -> str | None:
        with self._lifecycle_lock:
            return self._cancel_reason

    @property
    def publication_started(self) -> bool:
        with self._lifecycle_lock:
            return self._publication_started

    @property
    def execution_released(self) -> bool:
        with self._lifecycle_lock:
            return self._execution_released

    def release_execution(self) -> str:
        """Drop execution transports after the authorized result is committed.

        The transport transaction stays open for the current attachment.
        Returns attachment_left when this caller must record UNSETTLED once,
        because the attachment already left and nobody else will settle.
        """
        with self._lifecycle_lock:
            if self._finalized:
                return "finalized"
            left = self._attachment_left
            if not left:
                self._execution_released = True
        self.primary_abort_handle.clear()
        self.critic_abort_handle.clear()
        self.critic_prepare_abort_handle.clear()
        self.metric_inc("execution_resources_released_total", 1)
        return "attachment_left" if left else "released"

    def note_attachment_left(self) -> str:
        """Record that this attachment will not write the authorized result.

        Returns settle_unsettled when execution already finished and this
        caller must close the transport once. Does not revoke an authorized spool.
        """
        with self._lifecycle_lock:
            if self._finalized:
                return "finalized"
            self._attachment_left = True
            released = self._execution_released
        return "settle_unsettled" if released else "noted"

    @property
    def cancelled_age_seconds(self) -> float | None:
        with self._lifecycle_lock:
            if self._cancelled_at is None:
                return None
            return max(0.0, time.monotonic() - self._cancelled_at)

    def set_owner_thread(self, owner: threading.Thread) -> None:
        """Bind execution-owner liveness to a worker that has already started.

        Call only after Thread.start() has returned. Before that assignment the
        creator remains the sole owner, so the janitor cannot observe an
        unstarted worker as a dead owner. After the assignment the worker is
        the only owner.
        """
        with self._lifecycle_lock:
            self._owner_thread_override = owner

    def _owner_alive_locked(self) -> bool:
        """Caller holds the lifecycle lock. One owner, never creator-or-worker."""
        override = self._owner_thread_override
        if override is not None:
            return override.is_alive()
        owner = self._owner_thread()
        return owner is not None and owner.is_alive()

    def owner_alive(self) -> bool:
        # Before ownership transfers, the creator thread determines liveness. After
        # transfer only the worker owns the computation; a live handler cannot mask a
        # dead worker.
        with self._lifecycle_lock:
            return self._owner_alive_locked()

    def begin_publication(self) -> None:
        with self._lifecycle_lock:
            if self._cancel_event.is_set() or self._finalized:
                raise RequestCancelled(self._cancel_reason or "request_cancelled", self._cancel_source or "supervisor")
            self._publication_started = True

    def authorize_commit(self, commit):
        """Bind an authorized spool only if signed cancel has not already won.

        The ledger call runs while this lifecycle lock is held, so a cancel
        cannot pass the check and then lose the race to the SQLite commit.
        The callable may take the ledger write lock. It must not take this
        lifecycle lock, wait on a test barrier, or write the HTTP response.
        """
        with self._lifecycle_lock:
            if not self._authorization_committed and (self._cancel_event.is_set() or self._finalized):
                raise RequestCancelled(self._cancel_reason or "request_cancelled", self._cancel_source or "supervisor")
            result = commit()
            self._authorization_committed = True
            return result

    def apply_signed_cancel(self, reason: str) -> str:
        """Linearize a signed cancel against authorize_commit.

        Returns CANCELLED when this call sets the cancel event before the
        spool bind. Returns AUTHORIZATION_RETAINED when the bind already
        committed; that path does not set the cancel event and does not
        abort the attachment, because the spool is no longer revocable.
        """
        with self._lifecycle_lock:
            if self._authorization_committed:
                return "AUTHORIZATION_RETAINED"
            if self._finalized or self._cancel_event.is_set():
                return "ALREADY_TERMINAL_OR_CANCELLED"
            force_finalizer = self._arm_cancel_locked(reason, "signed_edge_cancel")
            if force_finalizer is None:
                return "ALREADY_TERMINAL_OR_CANCELLED"
        self._emit_cancel_effects("signed_edge_cancel", force_finalizer)
        return "CANCELLED"

    def _arm_cancel_locked(self, reason: str, source: str) -> threading.Thread | None:
        """Caller holds the lifecycle lock. Record cancel. Do not abort or join."""
        if self._finalized or self._cancel_event.is_set():
            return None
        self._cancel_reason = str(reason)[:256]
        self._cancel_source = str(source)[:64]
        self._cancelled_at = time.monotonic()
        self._cancel_event.set()
        self._force_finalizer = threading.Thread(
            target=self._force_finalize_after_grace,
            daemon=True,
            name=f"unified-gateway-force-finalize-{self.transaction_id[-12:]}",
        )
        return self._force_finalizer

    def _emit_cancel_effects(self, source: str, force_finalizer: threading.Thread) -> None:
        """Abort handles and the grace thread run outside the lifecycle lock."""
        self.metric_inc("request_cancel_total", 1)
        self.metric_inc(f"request_cancel_{source}_total", 1)
        self.primary_abort_handle.abort()
        self.critic_abort_handle.abort()
        self.critic_prepare_abort_handle.abort()
        force_finalizer.start()

    def check_cancelled(self) -> None:
        if self._cancel_event.is_set():
            raise RequestCancelled(self.cancel_reason or "request_cancelled", self.cancel_source or "supervisor")
        if time.monotonic() >= self.absolute_deadline:
            self.cancel("request_deadline_exceeded", "deadline")
            raise RequestCancelled("request_deadline_exceeded", "deadline")

    def reset_primary_abort_after_soft_timeout(self) -> None:
        """Re-arm Primary transport only when the request itself is still live."""
        with self._lifecycle_lock:
            if self._cancel_event.is_set() or self._finalized:
                raise RequestCancelled(self._cancel_reason or "request_cancelled", self._cancel_source or "supervisor")
            self.primary_abort_handle.reset_after_soft_abort()
        self.metric_inc("primary_soft_abort_handle_reset_total", 1)

    def _watch_loop(self) -> None:
        while not self._stop_event.is_set() and not self.finalized:
            remaining = self.remaining_seconds()
            if remaining <= 0:
                self.metric_inc("request_deadline_total", 1)
                self.cancel("request_deadline_exceeded", "deadline")
                return
            self._stop_event.wait(min(0.25, remaining))

    def _force_finalize_after_grace(self) -> None:
        if self._stop_event.wait(self.cleanup_grace_seconds):
            return
        with self._lifecycle_lock:
            if self._finalized:
                return
            reason = self._cancel_reason or "request_cancelled_cleanup_timeout"
            final_state = "UNSETTLED" if self._publication_started else "ABORTED"
        self.metric_inc("request_force_finalize_total", 1)
        self.finalize_once(final_state, reason)

    def cancel(self, reason: str, source: str) -> bool:
        with self._lifecycle_lock:
            force_finalizer = self._arm_cancel_locked(reason, source)
            if force_finalizer is None:
                return False
            chosen_source = self._cancel_source or str(source)[:64]
        self._emit_cancel_effects(chosen_source, force_finalizer)
        return True

    def decide_reclaim(self) -> tuple[str, threading.Thread | None, bool]:
        """Re-read release, owner, and deadline, and authorize cancel together.

        The lifecycle lock is held from the schedule hook through the cancel
        write. Abort, socket close, the grace thread, and finalize stay outside.
        Returns (action, force_finalizer_or_none, publication_started).
        action is drop, released, orphan, deadline, or live.
        """
        with self._lifecycle_lock:
            hook = self._reclaim_schedule_hook
            if hook is not None:
                hook(self)
            if self._finalized:
                return "drop", None, self._publication_started
            released = self._execution_released
            alive = self._owner_alive_locked()
            deadline_due = self.remaining_seconds() <= 0
            published = self._publication_started
            if released:
                if not deadline_due:
                    return "released", None, published
                return "deadline", self._arm_cancel_locked(
                    "request_deadline_exceeded", "janitor_deadline"
                ), published
            if not alive:
                return "orphan", self._arm_cancel_locked(
                    "orphaned_request_owner", "janitor_orphan"
                ), published
            if deadline_due:
                return "deadline", self._arm_cancel_locked(
                    "request_deadline_exceeded", "janitor_deadline"
                ), published
            return "live", None, published

    def finish_reclaim(
        self,
        action: str,
        force_finalizer: threading.Thread | None,
        published: bool,
    ) -> None:
        """Side effects for a decision already authorized under the lifecycle lock."""
        if force_finalizer is not None:
            with self._lifecycle_lock:
                source = self._cancel_source or ""
            self._emit_cancel_effects(source, force_finalizer)
        if action == "orphan":
            final_state = "UNSETTLED" if published else "ABORTED"
            self.finalize_once(final_state, "orphaned_request_owner")

    def _core_has_transaction(self) -> bool:
        probe = getattr(self.core, "has_transaction", None)
        if callable(probe):
            try:
                return bool(probe(self.transaction_id))
            except Exception:
                self.metric_inc("request_finalize_probe_error_total", 1)
                return False
        return False

    def _apply_core_terminal(self, final_state: str, error_code: str | None) -> None:
        if final_state == "SETTLED_TRANSPORT":
            self.core.settle(self.transaction_id)
        elif final_state == "UNSETTLED":
            try:
                self.execution_graph.mark_publication_unsettled(publication_id=self.transaction_id)
            except Exception:
                self.metric_inc("execution_graph_unsettled_record_error_total", 1)
            self.core.unsettle(self.transaction_id, error_code or "gateway_transport_unsettled")
        elif final_state == "ABORTED":
            self.core.abort(self.transaction_id, error_code or "gateway_transaction_aborted")
        else:
            raise ValueError(f"unsupported final state: {final_state}")

    def finalize_once(self, final_state: str, error_code: str | None = None) -> FinalizeResult:
        with self._lifecycle_lock:
            if self._finalized:
                return FinalizeResult(False, self._final_state or final_state)
            if final_state == "SETTLED_TRANSPORT" and self._cancel_event.is_set():
                final_state = "UNSETTLED" if self._publication_started else "ABORTED"
                error_code = error_code or self._cancel_reason or "request_cancelled_before_settlement"
            self._finalized = True
            self._final_state = final_state
            self._stop_event.set()

        error: str | None = None
        try:
            self._apply_core_terminal(final_state, error_code)
        except Exception as exc:
            error = type(exc).__name__
            self.metric_inc("request_finalize_error_total", 1)
            if self._core_has_transaction():
                fallback_state = "UNSETTLED" if self.publication_started else "ABORTED"
                fallback_code = error_code or f"terminal_fallback_after_{type(exc).__name__}"
                self.metric_inc("request_finalize_fallback_total", 1)
                with self._lifecycle_lock:
                    self._final_state = fallback_state
                try:
                    self._apply_core_terminal(fallback_state, fallback_code)
                    final_state = fallback_state
                except Exception as fallback_exc:
                    error = f"{type(exc).__name__}/{type(fallback_exc).__name__}"
                    self.metric_inc("request_finalize_fallback_error_total", 1)
                    final_state = fallback_state
                    if self._core_has_transaction():
                        self.metric_inc("request_finalize_residual_active_total", 1)
        finally:
            if self.terminal_callback is not None:
                try:
                    self.terminal_callback(final_state, error_code)
                except Exception:
                    self.metric_inc("run_step_terminal_callback_error_total", 1)
            try:
                self.critic_prepare_abort_handle.abort()
            except Exception:
                pass
            self.unregister(self.transaction_id)
            self.metric_inc("request_finalize_total", 1)
            self.metric_inc(f"request_finalize_{final_state.lower()}_total", 1)
            self.close(self.cleanup_grace_seconds)
        return FinalizeResult(True, final_state, error)

    def close(self, grace_seconds: float = 0.25) -> None:
        self._stop_event.set()
        if threading.current_thread() is not self._watcher and self._watcher.is_alive():
            self._watcher.join(timeout=max(0.0, float(grace_seconds)))


@dataclass
class _PendingCancel:
    request_hash: str
    reason: str
    expires_at: float


@dataclass
class _TerminalEdge:
    request_hash: str
    primary_transaction_id: str
    expires_at: float


class SupervisorRegistry:
    """Primary supervisors indexed by local tx and signed Edge tx.

    A small pending-cancel map closes the race where the Edge cancel control
    request arrives before the main chat request has registered its supervisor.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._items: dict[str, RequestSupervisor] = {}
        self._edge_index: dict[str, str] = {}
        self._pending: dict[str, _PendingCancel] = {}
        self._terminal_edges: dict[str, _TerminalEdge] = {}

    def _prune_locked(self) -> None:
        now = time.monotonic()
        for edge_id in [k for k, v in self._pending.items() if v.expires_at <= now]:
            self._pending.pop(edge_id, None)
        for edge_id in [k for k, v in self._terminal_edges.items() if v.expires_at <= now]:
            self._terminal_edges.pop(edge_id, None)

    def register(self, supervisor: RequestSupervisor) -> None:
        pending: _PendingCancel | None = None
        with self._lock:
            self._prune_locked()
            if supervisor.transaction_id in self._items:
                raise RuntimeError("duplicate request supervisor")
            self._items[supervisor.transaction_id] = supervisor
            if supervisor.edge_transaction_id:
                self._edge_index[supervisor.edge_transaction_id] = supervisor.transaction_id
                item = self._pending.get(supervisor.edge_transaction_id)
                if item and item.request_hash == supervisor.request_hash:
                    pending = self._pending.pop(supervisor.edge_transaction_id)
        if pending is not None:
            supervisor.cancel(pending.reason, "signed_edge_cancel")
            supervisor.metric_inc("signed_cancel_race_applied_total", 1)

    def unregister(self, transaction_id: str) -> None:
        with self._lock:
            self._prune_locked()
            item = self._items.pop(transaction_id, None)
            if item and item.edge_transaction_id:
                self._edge_index.pop(item.edge_transaction_id, None)
                if item.request_hash:
                    self._terminal_edges[item.edge_transaction_id] = _TerminalEdge(
                        request_hash=item.request_hash,
                        primary_transaction_id=item.transaction_id,
                        expires_at=time.monotonic() + 60.0,
                    )

    def request_cancel(self, *, edge_transaction_id: str, request_hash: str, reason: str, primary_transaction_id: str | None = None) -> str:
        supervisor: RequestSupervisor | None = None
        with self._lock:
            self._prune_locked()
            txid = self._edge_index.get(edge_transaction_id)
            if txid:
                supervisor = self._items.get(txid)
            if supervisor is None:
                terminal = self._terminal_edges.get(edge_transaction_id)
                if terminal is not None:
                    if terminal.request_hash != request_hash:
                        return "REQUEST_HASH_MISMATCH"
                    if primary_transaction_id is not None and terminal.primary_transaction_id != primary_transaction_id:
                        return "PRIMARY_TRANSACTION_MISMATCH"
                    return "LATE_AFTER_TERMINAL"
                self._pending[edge_transaction_id] = _PendingCancel(
                    request_hash=request_hash,
                    reason=reason,
                    expires_at=time.monotonic() + 30.0,
                )
                return "PENDING_BEFORE_REGISTER"
            if supervisor.request_hash != request_hash:
                return "REQUEST_HASH_MISMATCH"
            if primary_transaction_id is not None and supervisor.transaction_id != primary_transaction_id:
                return "PRIMARY_TRANSACTION_MISMATCH"
        return supervisor.apply_signed_cancel(reason)

    def snapshot(self) -> list[RequestSupervisor]:
        with self._lock:
            return list(self._items.values())

    def status(self) -> dict[str, Any]:
        items = self.snapshot()
        with self._lock:
            self._prune_locked()
            pending = len(self._pending)
            terminal_tombstones = len(self._terminal_edges)
        return {
            "active_supervisors": len(items),
            "pending_signed_cancels": pending,
            "terminal_edge_tombstones": terminal_tombstones,
            "deadline_due": sum(1 for item in items if item.remaining_seconds() <= 0),
            "cancelled_pending_finalize": sum(1 for item in items if item.cancelled and not item.finalized),
            "owner_dead": sum(1 for item in items if not item.owner_alive()),
            "execution_released_open": sum(1 for item in items if item.execution_released and not item.finalized),
            "disconnect_authority": "signed-edge-cancel-or-local-write-failure-or-deadline",
            "raw_msg_peek": False,
        }

    def janitor(self) -> dict[str, int]:
        deadline = 0
        orphan = 0
        for supervisor in self.snapshot():
            action, force_finalizer, published = supervisor.decide_reclaim()
            if action == "drop":
                self.unregister(supervisor.transaction_id)
                continue
            if action == "orphan":
                orphan += 1
                supervisor.finish_reclaim(action, force_finalizer, published)
            elif action == "deadline":
                deadline += 1
                supervisor.finish_reclaim(action, force_finalizer, published)
        return {"deadline_cancelled": deadline, "orphan_cancelled": orphan}
