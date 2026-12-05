"""Run generation and validation on one worker per step, owner epoch, and scope. Transfer
ownership after the worker starts so detaching an HTTP handler cannot cancel the
computation. Track actual model dispatches separately from logical attempts."""
from __future__ import annotations

import threading
from dataclasses import dataclass, field
from typing import Any, Callable

from request_supervisor import RequestCancelled, RequestSupervisor


class ExecutionAlreadyFinished(RuntimeError):
    """This Step, Owner, and scope already finished. Do not start another flight."""


class ExecutionSessionError(RuntimeError):
    """Behavioral rejection of a second start for the same Step/Owner."""


@dataclass
class WorkerOutcome:
    final_state: str = "PENDING"
    reason: str | None = None
    candidate_sha256: str | None = None
    publication_id: str | None = None
    logical_attempts: int = 0      # times the generate callback was entered
    callback_exceptions: int = 0  # generate callback raised
    http_send_attempts: int = 0   # real backend POST attempts (send boundary)
    cancelled_by: str | None = None

    @property
    def model_send_count(self) -> int:
        # Real HTTP sends at the send boundary. NOT inferred from callbacks.
        return self.http_send_attempts


class SendBoundary:
    """Counts a real backend send. The production code wraps its open_upstream
    POST call so that a send is counted ONLY when the request is actually
    dispatched (connection established + request written), not when the
    generate function is entered."""

    def __init__(self, outcome: WorkerOutcome) -> None:
        self._outcome = outcome

    def __enter__(self) -> "SendBoundary":
        return self

    def __exit__(self, exc_type, exc, tb) -> bool:
        return False


# The worker queues delivery commands; only the HTTP handler uses the request socket.

@dataclass
class SinkCommand:
    """One transport-agnostic delivery command posted by the Worker."""
    kind: str            # "json" | "stream_handshake" | "authorized" | "control"
    status: int = 200
    body: Any = None
    request_id: str = ""
    # For "authorized" / "control" deliveries:
    publication: Any = None   # AuthorizedPublication object
    control: Any = None       # control publication dict
    # For "stream_handshake":
    handshake: bool = False


class DeliverySink:
    """Thread-safe command queue: Worker posts (non-blocking), Handler drains.

    The Worker calls `post(cmd)` to hand off a delivery command. It does NOT
    block waiting for the Handler to process it (non-blocking post), so the
    Worker never depends on Handler liveness.

    The Handler calls `drain()` to get all pending commands (non-blocking)
    and executes them on its own thread (owning `self.wfile`).

    The Worker posts to the sink AND commits to the durable spool. The spool
    is the durable source of truth; the sink is just the in-process handoff.
    If the Handler has already exited, a reattach serves the spool.
    """

    def __init__(self) -> None:
        self._queue: list[SinkCommand] = []
        self._lock = threading.Lock()
        self._not_empty = threading.Condition(self._lock)

    def post(self, cmd: SinkCommand) -> None:
        """Worker calls this to post a delivery command (non-blocking)."""
        with self._not_empty:
            self._queue.append(cmd)
            self._not_empty.notify()

    def drain(self) -> list[SinkCommand]:
        """Handler calls this to get all pending commands (non-blocking)."""
        with self._lock:
            items = list(self._queue)
            self._queue.clear()
            return items

    def next(self, timeout_seconds: float | None = None) -> SinkCommand | None:
        """Handler calls this to block until one command is available.

        Returns the command, or None on timeout.
        """
        with self._not_empty:
            if not self._queue and timeout_seconds is not None:
                if not self._not_empty.wait(timeout_seconds):
                    return None
            if not self._queue:
                return None
            return self._queue.pop(0)

    def __len__(self) -> int:
        with self._lock:
            return len(self._queue)

    @property
    def empty(self) -> bool:
        return len(self) == 0

    # -- Worker-side convenience post methods (non-blocking) --

    def post_json(self, *, status: int, body: Any, request_id: str = "") -> None:
        self.post(SinkCommand(kind="json", status=status, body=body, request_id=request_id))

    def post_authorized_publication(self, *, publication: Any) -> str:
        """Post an authorized publication for handler delivery.

        Returns a sentinel string; the handler drains and delivers.
        The actual "DELIVERED"/"DETACHED" result is determined by the handler
        when it performs the wire write. The worker does NOT block on it.
        """
        self.post(SinkCommand(kind="authorized", publication=publication))
        return "HANDED_OFF"

    def post_control_publication(self, *, control: Any, request_id: str = "",
                                 ledger_result: Any = None, attachment: Any = None,
                                 stream_handshake_started: bool = False) -> None:
        self.post(SinkCommand(kind="control", control=control, request_id=request_id,
                              body={"ledger_result": ledger_result, "attachment": attachment,
                                    "stream_handshake_started": stream_handshake_started}))

    def post_stream_handshake(self) -> None:
        self.post(SinkCommand(kind="stream_handshake"))

    @property
    def stream_handshake_started(self) -> bool:
        """Reflect whether a stream handshake has been posted (handler sets True
        after successful handshake). The worker reads this to decide delivery mode."""
        return getattr(self, "_handshake_started", False)

    @stream_handshake_started.setter
    def stream_handshake_started(self, value: bool) -> None:
        self._handshake_started = bool(value)


class ExecutionHost:
    """Transport-agnostic execution input. This is not an HTTP Handler.

    The worker loop calls the same method names the production loop already
    uses, but every HTTP write is recorded on `sink` and performed later by
    the Handler that still owns the socket. This object does not keep a
    Handler, wfile, or request socket.
    """

    def __init__(self, *, state: Any, path: str, headers: Any, sink: DeliverySink) -> None:
        self.state = state
        self.path = path
        self.headers = headers
        self.sink = sink
        self.bind: dict[str, Any] = {}
        self.session: Any = None
        self.phase = "armed"
        self.handler_attached = True
        self._stream_handshake_started = False
        self._commit_authorized_publication: Any = None
        self._apply_run_step_outcome: Any = None
        self._lifecycle_fact: Any = None

    def set_phase(self, phase: str) -> None:
        """Record the same execution phase on the host and its attached session."""
        self.phase = phase
        session = self.session
        if session is not None:
            session.phase = phase

    def _send_json(self, status: int, body: Any, request_id: str) -> None:
        self.sink.post_json(status=int(status), body=body, request_id=request_id)

    def _deliver_control_publication(
        self, control: Any, request_id: str, ledger_result: Any, attachment: Any,
        *, stream_handshake_started: bool,
    ) -> str:
        self.sink.post_control_publication(
            control=control, request_id=request_id, ledger_result=ledger_result,
            attachment=attachment, stream_handshake_started=stream_handshake_started,
        )
        return "PENDING_DELIVERY"


@dataclass
class ExecutionSession:
    """One bounded execution session for a (run_step_id, owner_epoch)."""
    run_step_id: str
    owner_epoch: int
    transaction_id: str
    supervisor: RequestSupervisor
    # The real generation loop (generate -> validate -> authorize) as a callable.
    # It must NOT capture the Handler's wfile for delivery; it only computes the
    # authorized publication and hands it to the registry. It uses
    # supervisor.primary_abort_handle and the registry for authority.
    execute: Callable[["ExecutionSession"], WorkerOutcome]
    # Real send-boundary notifier: called exactly once per real backend POST.
    on_send: Callable[[], None] | None = field(default=None, repr=False)
    # Registry hook for unique-start + publication handoff.
    registry: Any = field(default=None, repr=False)
    phase: str = field(default="armed", repr=False)
    handler_attached: bool = field(default=True, repr=False)
    handler_thread_ident: int | None = field(default=None, repr=False)

    _worker_thread: threading.Thread | None = field(default=None, repr=False, init=False)
    _started: bool = field(default=False, repr=False, init=False)
    _start_failed: bool = field(default=False, repr=False, init=False)
    _start_lock: threading.Lock = field(default_factory=threading.Lock, repr=False, init=False)
    _outcome: WorkerOutcome = field(default_factory=WorkerOutcome, repr=False, init=False)
    _done: threading.Event = field(default_factory=threading.Event, repr=False, init=False)
    # The worker keeps the original result or exception for the waiting handler.
    _result: Any = field(default=None, repr=False, init=False)
    _exc: BaseException | None = field(default=None, repr=False, init=False)

    @property
    def outcome(self) -> WorkerOutcome:
        return self._outcome

    @property
    def worker_thread(self) -> threading.Thread | None:
        return self._worker_thread

    def is_alive(self) -> bool:
        t = self._worker_thread
        return t is not None and t.is_alive()

    def wait_result(self, timeout_seconds: float | None = None) -> Any:
        """Wait for the worker and propagate its result or original exception."""
        self._done.wait(timeout_seconds)
        if self._exc is not None:
            raise self._exc
        return self._result

    def wait(self, timeout_seconds: float | None = None) -> WorkerOutcome:
        if timeout_seconds is None:
            self._done.wait()
        else:
            self._done.wait(timeout_seconds)
        return self._outcome

    # ------------------------------------------------------------------ start
    def start(self) -> "ExecutionSession":
        """Start one worker and transfer ownership only after its thread is live."""
        with self._start_lock:
            if self._started or self._start_failed:
                raise ExecutionSessionError(
                    f"execution session already started for "
                    f"{self.run_step_id}/{self.owner_epoch}"
                )
            if self.supervisor.cancelled:
                self._start_failed = True
                self._exc = RequestCancelled(
                    self.supervisor.cancel_reason or "request_cancelled",
                    self.supervisor.cancel_source or "supervisor",
                )
                self._done.set()
                return self
            thread = threading.Thread(
                target=self._run,
                daemon=True,
                name=f"exec-session-{self.transaction_id[-12:]}",
            )
            self._worker_thread = thread
            try:
                thread.start()
            except BaseException as exc:
                self._worker_thread = None
                self._start_failed = True
                self._exc = exc
                self._done.set()
                raise
            self._started = True
        # The creating thread is still inside start(), so it is alive if it is
        # the owner. Publish the worker only after start() has returned.
        self.supervisor.set_owner_thread(thread)
        return self

    # -------------------------------------------------------------------- run
    def _run(self) -> None:
        """Run execute() on the WORKER (owner) thread and capture its result or
        the exception it raised. We do NOT finalize/cancel the supervisor here:
        the production loop (which runs on the same thread via execute) owns the
        terminal decision, and on a client *detach* the work is meant to continue
        under its deadline (durable_detach_policy: compute continues)."""
        try:
            self._result = self.execute(self)
            if isinstance(self._result, WorkerOutcome):
                out = self._outcome
                out.logical_attempts = max(out.logical_attempts, self._result.logical_attempts)
                out.callback_exceptions = max(out.callback_exceptions, self._result.callback_exceptions)
                out.http_send_attempts = max(out.http_send_attempts, self._result.http_send_attempts)
                out.final_state = self._result.final_state
                out.reason = self._result.reason
                out.candidate_sha256 = self._result.candidate_sha256
                out.publication_id = self._result.publication_id
        except BaseException as exc:  # noqa: BLE001 - propagate to the waiting thread
            self._exc = exc
            self._outcome.callback_exceptions += 1
        finally:
            # Release the transport abort handle without issuing a cancellation.
            try:
                self.supervisor.primary_abort_handle.clear()
            except Exception:
                pass
            self._done.set()

    # ------------------------------------------------------------------ send
    def record_send(self) -> None:
        """Record a REAL send at the send boundary. The production code calls
        this immediately after a successful dispatch of the backend POST (and
        NOT when the generate callback is entered)."""
        with self._start_lock:
            self._outcome.http_send_attempts += 1
        if self.on_send is not None:
            try:
                self.on_send()
            except Exception:
                pass


class ExecutionSessionRegistry:
    """Process-local unique-start + lookup for execution sessions.

    get_or_create is the single entry the production path uses. It is atomic
    under one lock: for a given (run_step_id, owner_epoch) exactly one
    ExecutionSession exists; a second call returns the SAME instance (idempotent
    precise-retry / reattach) and never spawns a second worker.
    """

    def __init__(self, flight_closed: Callable[[str, int], bool] | None = None) -> None:
        self._lock = threading.Lock()
        self._sessions: dict[tuple[str, int, str], ExecutionSession] = {}
        self._finished: set[tuple[str, int, str]] = set()
        self._flight_closed = flight_closed
        self._created_total = 0
        self._reused_total = 0

    def _key(self, run_step_id: str, owner_epoch: int, scope: str = "") -> tuple[str, int, str]:
        return (str(run_step_id), int(owner_epoch), str(scope or ""))

    def _is_closed(self, run_step_id: str, owner_epoch: int) -> bool:
        probe = self._flight_closed
        if probe is None:
            return False
        try:
            return bool(probe(str(run_step_id), int(owner_epoch)))
        except Exception:
            return False

    def reclaim(self, run_step_id: str | None = None, owner_epoch: int | None = None, scope: str = "") -> int:
        """Drop tombstones the ledger has already closed.

        A tombstone remains only while this Step and Owner could still be
        mistaken for a first flight. Terminal state, spool, control, a moved
        epoch, or a recorded primary call removes it. No separate TTL.
        """
        with self._lock:
            keys = list(self._finished)
        if run_step_id is not None:
            wanted = self._key(run_step_id, int(owner_epoch or 0), scope)
            keys = [key for key in keys if key == wanted]
        closed = [key for key in keys if self._is_closed(key[0], key[1])]
        with self._lock:
            for key in closed:
                self._finished.discard(key)
        return len(closed)

    def get_or_create(
        self,
        *,
        run_step_id: str,
        owner_epoch: int,
        transaction_id: str,
        supervisor: RequestSupervisor,
        execute: Callable[[ExecutionSession], WorkerOutcome],
        on_send: Callable[[], None] | None = None,
        registry: Any = None,
        auto_start: bool = True,
        scope: str = "",
    ) -> tuple[ExecutionSession, bool]:
        """Return the session and whether this call created it. Reattachments share the
        session for the same step, owner epoch, and scope. Sequential phases use
        distinct scopes."""
        key = self._key(run_step_id, owner_epoch, scope)
        self.reclaim()
        with self._lock:
            closed = self._is_closed(key[0], key[1])
            if closed:
                self._finished.discard(key)
            if key in self._finished or closed:
                self._reused_total += 1
                raise ExecutionAlreadyFinished(f"{run_step_id}:{owner_epoch}:{scope}")
            existing = self._sessions.get(key)
            if existing is not None:
                # Idempotent: same Step/Owner/scope must not spawn a second worker.
                self._reused_total += 1
                return existing, False
            session = ExecutionSession(
                run_step_id=run_step_id,
                owner_epoch=owner_epoch,
                transaction_id=transaction_id,
                supervisor=supervisor,
                execute=execute,
                on_send=on_send,
                registry=registry,
            )
            self._sessions[key] = session
            self._created_total += 1
            created_now = True
        if created_now and auto_start:
            # Start outside the registry lock. Ownership is published only after
            # Thread.start() returns. A refused or failed start leaves no session.
            try:
                session.start()
            except BaseException:
                with self._lock:
                    if self._sessions.get(key) is session and not session.is_alive():
                        self._sessions.pop(key, None)
                raise
            if not session._started:
                with self._lock:
                    if self._sessions.get(key) is session and not session.is_alive():
                        self._sessions.pop(key, None)
        return session, created_now

    def get(self, run_step_id: str, owner_epoch: int, scope: str = "") -> ExecutionSession | None:
        with self._lock:
            return self._sessions.get(self._key(run_step_id, owner_epoch, scope))

    def drop(self, run_step_id: str, owner_epoch: int, scope: str = "") -> None:
        key = self._key(run_step_id, owner_epoch, scope)
        closed = self._is_closed(key[0], key[1])
        with self._lock:
            self._sessions.pop(key, None)
            if closed:
                self._finished.discard(key)
            else:
                self._finished.add(key)

    def status(self) -> dict[str, Any]:
        self.reclaim()
        with self._lock:
            rows = []
            for session in self._sessions.values():
                worker = session.worker_thread
                rows.append({
                    "run_step_id": session.run_step_id,
                    "owner_epoch": session.owner_epoch,
                    "phase": session.phase,
                    "alive": session.is_alive(),
                    "handler_attached": bool(session.handler_attached),
                    "handler_thread_ident": session.handler_thread_ident,
                    "worker_thread_ident": None if worker is None else worker.ident,
                    "done": session._done.is_set(),
                })
            return {
                "sessions": len(self._sessions),
                "finished": len(self._finished),
                "alive": sum(1 for s in self._sessions.values() if s.is_alive()),
                "created_total": self._created_total,
                "reused_total": self._reused_total,
                "rows": rows,
                "inline": None,
            }
