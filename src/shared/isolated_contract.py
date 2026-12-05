"""Validate a batch of original tool contracts in a killable child. Nonblocking reads and
writes, cancellation and result accounting share one deadline."""
from __future__ import annotations

import json
import os
import selectors
import signal
import subprocess
import sys
import threading
import time
from typing import Any, Callable

MAX_LIVE_CHILDREN = 2
MAX_INPUT_BYTES = 6 * 1024 * 1024
MAX_OUTPUT_BYTES = 256 * 1024
MAX_STDERR_BYTES = 16 * 1024
MAX_AS_BYTES = 256 * 1024 * 1024
MAX_NOFILE = 32
POLL_SECONDS = 0.05
WRITE_CHUNK = 65536
READ_CHUNK = 65536
MAX_RESULT_CODE_CHARS = 128
MAX_RESULT_PARAM_CHARS = 4096
ALLOWED_TOP_KEYS = frozenset({"status", "results"})
ALLOWED_OK_KEYS = frozenset({"index", "ok", "param"})
ALLOWED_FAIL_KEYS = frozenset({"index", "ok", "code", "param"})
WORKER_MODULE = "shared.isolated_contract_worker"
CHILD_ENV = "GATEWAY_CONTRACT_ISOLATED_CHILD"

_slots = threading.BoundedSemaphore(MAX_LIVE_CHILDREN)
_live_lock = threading.Lock()
LIVE_PIDS: set[int] = set()


def live_validator_pids() -> set[int]:
    with _live_lock:
        return set(LIVE_PIDS)


def isolation_slots_free() -> bool:
    """True when all parent concurrency slots can be acquired without blocking."""
    grabbed = 0
    try:
        for _ in range(MAX_LIVE_CHILDREN):
            if not _slots.acquire(blocking=False):
                return False
            grabbed += 1
        return True
    finally:
        for _ in range(grabbed):
            _slots.release()


def _track(pid: int) -> None:
    with _live_lock:
        LIVE_PIDS.add(pid)


def _untrack(pid: int) -> None:
    with _live_lock:
        LIVE_PIDS.discard(pid)


def pid_is_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    if os.path.isdir("/proc"):
        try:
            text = open(f"/proc/{pid}/stat", "r", encoding="ascii").read()
        except OSError:
            return False
        try:
            state = text.split(") ", 1)[1].split()[0]
        except (IndexError, ValueError):
            return True
        return state != "Z"
    try:
        os.kill(pid, 0)
    except OSError:
        return False
    return True


def _kill_tree(proc: subprocess.Popen[bytes]) -> None:
    pid = int(proc.pid or 0)
    if pid <= 0:
        return
    try:
        os.killpg(pid, signal.SIGKILL)
    except OSError:
        try:
            proc.kill()
        except OSError:
            pass


def _close_pipe(stream: Any) -> None:
    if stream is None:
        return
    try:
        stream.close()
    except Exception:
        pass


def _reap(proc: subprocess.Popen[bytes]) -> None:
    try:
        proc.wait(timeout=1.0)
    except Exception:
        try:
            proc.kill()
        except OSError:
            pass
        try:
            proc.wait(timeout=1.0)
        except Exception:
            pass
    for stream in (proc.stdin, proc.stdout, proc.stderr):
        _close_pipe(stream)
    _untrack(int(proc.pid or 0))


def _is_job_index(value: Any) -> bool:
    return type(value) is int


def _param_belongs(param: str, job_param: str) -> bool:
    if param == job_param:
        return True
    prefix = job_param if job_param.endswith("/") else job_param + "/"
    return param.startswith(prefix)


def _protocol_error(error_cls: Callable[..., Exception], param: str) -> Exception:
    return error_cls(
        "isolated original-contract validator returned an invalid result",
        code="tool_schema_validator_failed",
        param=param,
        category="client_schema_invalid",
        phase="outbound_original_contract",
        contract_origin="validation_incomplete",
    )


def accepted_worker_results(
    parsed: Any,
    jobs: list[dict[str, Any]],
    *,
    param: str,
    error_cls: Callable[..., Exception],
) -> list[dict[str, Any]]:
    """Accept a worker JSON document only if it covers this parent job table."""
    if not isinstance(parsed, dict) or set(parsed.keys()) - ALLOWED_TOP_KEYS:
        raise _protocol_error(error_cls, param)
    if parsed.get("status") != "ok" or type(parsed.get("status")) is not str:
        raise _protocol_error(error_cls, param)
    results = parsed.get("results")
    if not isinstance(results, list) or len(results) != len(jobs):
        raise _protocol_error(error_cls, param)
    job_by_index: dict[int, dict[str, Any]] = {}
    for job in jobs:
        if not isinstance(job, dict) or not _is_job_index(job.get("index")):
            raise _protocol_error(error_cls, param)
        index = int(job["index"])
        if index in job_by_index:
            raise _protocol_error(error_cls, param)
        job_by_index[index] = job
    seen: dict[int, dict[str, Any]] = {}
    for item in results:
        if not isinstance(item, dict):
            raise _protocol_error(error_cls, param)
        if not _is_job_index(item.get("index")) or type(item.get("ok")) is not bool:
            raise _protocol_error(error_cls, param)
        index = int(item["index"])
        if index not in job_by_index or index in seen:
            raise _protocol_error(error_cls, param)
        job_param = str(job_by_index[index].get("param") or f"tool_calls/{index}")
        if item["ok"] is True:
            if set(item.keys()) - ALLOWED_OK_KEYS:
                raise _protocol_error(error_cls, param)
            if "code" in item:
                raise _protocol_error(error_cls, param)
            reported = item.get("param", job_param)
            if not isinstance(reported, str) or len(reported) > MAX_RESULT_PARAM_CHARS:
                raise _protocol_error(error_cls, param)
            if not _param_belongs(reported, job_param):
                raise _protocol_error(error_cls, param)
        else:
            if set(item.keys()) - ALLOWED_FAIL_KEYS:
                raise _protocol_error(error_cls, param)
            code = item.get("code")
            reported = item.get("param")
            if not isinstance(code, str) or not code or len(code) > MAX_RESULT_CODE_CHARS:
                raise _protocol_error(error_cls, param)
            if not isinstance(reported, str) or not reported or len(reported) > MAX_RESULT_PARAM_CHARS:
                raise _protocol_error(error_cls, param)
            if not _param_belongs(reported, job_param):
                raise _protocol_error(error_cls, param)
        if item["ok"] is False:
            from shared.tool_contract import origin_for_worker_code

            item = dict(item)
            item["contract_origin"] = origin_for_worker_code(str(item.get("code") or ""))
        seen[index] = item
    if set(seen) != set(job_by_index):
        raise _protocol_error(error_cls, param)
    return [seen[int(job["index"])] for job in jobs]


class _Session:
    def __init__(self) -> None:
        self.proc: subprocess.Popen[bytes] | None = None
        self.selector: selectors.DefaultSelector | None = None
        self.slot_held = False
        self.cleaned = False

    def cleanup(self) -> None:
        if self.cleaned:
            return
        selector = self.selector
        self.selector = None
        if selector is not None:
            try:
                selector.close()
            except Exception:
                pass
        proc = self.proc
        self.proc = None
        if proc is not None:
            if proc.poll() is None:
                _kill_tree(proc)
            _reap(proc)
        if self.slot_held:
            _slots.release()
            self.slot_held = False
        self.cleaned = True


def _fail(
    error_cls: Callable[..., Exception],
    *,
    message: str,
    code: str,
    param: str,
    origin: str,
) -> Exception:
    return error_cls(
        message,
        code=code,
        param=param,
        category="client_schema_invalid",
        phase="outbound_original_contract",
        contract_origin=origin,
    )


def run_isolated_validation(
    payload: dict[str, Any],
    *,
    budget: Any,
    param: str,
    error_cls: Callable[..., Exception],
) -> list[dict[str, Any]]:
    """Run one isolated batch. `budget` is a ContractBudget. Never ACCEPT on failure."""
    budget.checkpoint(param)
    raw = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if len(raw) > MAX_INPUT_BYTES:
        raise _fail(
            error_cls,
            message="original contract validation payload exceeds size limit",
            code="tool_schema_too_complex",
            param=param,
            origin="schema_input_capability_limit",
        )
    session = _Session()
    try:
        while True:
            budget.checkpoint(param)
            remaining = budget.deadline - time.monotonic()
            if remaining <= 0:
                raise _fail(
                    error_cls,
                    message="tool schema validation exceeded time limit",
                    code="tool_schema_too_complex",
                    param=param,
                    origin="validation_incomplete",
                )
            if _slots.acquire(timeout=min(POLL_SECONDS, remaining)):
                session.slot_held = True
                break
        budget.checkpoint(param)
        remaining = budget.deadline - time.monotonic()
        if remaining <= 0:
            raise _fail(
                error_cls,
                message="tool schema validation exceeded time limit",
                code="tool_schema_too_complex",
                param=param,
                origin="validation_incomplete",
            )
        env = dict(os.environ)
        env[CHILD_ENV] = "1"
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        env["PYTHONNOUSERSITE"] = "1"
        env["GATEWAY_CONTRACT_CPU_SECONDS"] = str(max(1, int(remaining) + 1))
        path_parts: list[str] = []
        existing = env.get("PYTHONPATH") or ""
        if existing:
            path_parts.extend([item for item in existing.split(os.pathsep) if item])
        for item in sys.path:
            if item and item not in path_parts:
                path_parts.append(item)
        env["PYTHONPATH"] = os.pathsep.join(path_parts)
        proc = subprocess.Popen(
            [sys.executable, "-B", "-m", WORKER_MODULE],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
            start_new_session=True,
            bufsize=0,
        )
        session.proc = proc
        _track(int(proc.pid))
        if proc.stdin is None or proc.stdout is None or proc.stderr is None:
            raise _fail(
                error_cls,
                message="isolated original-contract validator failed",
                code="tool_schema_validator_failed",
                param=param,
                origin="validation_incomplete",
            )
        stdin_fd = proc.stdin.fileno()
        stdout_fd = proc.stdout.fileno()
        stderr_fd = proc.stderr.fileno()
        os.set_blocking(stdin_fd, False)
        os.set_blocking(stdout_fd, False)
        os.set_blocking(stderr_fd, False)
        selector = selectors.DefaultSelector()
        session.selector = selector
        selector.register(stdin_fd, selectors.EVENT_WRITE)
        selector.register(stdout_fd, selectors.EVENT_READ)
        selector.register(stderr_fd, selectors.EVENT_READ)
        write_offset = 0
        stdin_closed = False
        stdout = bytearray()
        stderr = bytearray()
        stdout_eof = False
        stderr_eof = False

        def close_stdin() -> None:
            nonlocal stdin_closed
            if stdin_closed:
                return
            try:
                selector.unregister(stdin_fd)
            except Exception:
                pass
            _close_pipe(proc.stdin)
            proc.stdin = None
            stdin_closed = True

        if not raw:
            close_stdin()

        def read_pipe(fd: int, buf: bytearray, limit: int) -> bool:
            try:
                chunk = os.read(fd, READ_CHUNK)
            except BlockingIOError:
                return False
            except OSError:
                return True
            if not chunk:
                return True
            buf.extend(chunk)
            if len(buf) > limit:
                raise _fail(
                    error_cls,
                    message="isolated original-contract validator returned an incomplete result",
                    code="tool_schema_validator_failed",
                    param=param,
                    origin="validation_incomplete",
                )
            return False

        while True:
            budget.checkpoint(param)
            remaining = budget.deadline - time.monotonic()
            if remaining <= 0:
                raise _fail(
                    error_cls,
                    message="tool schema validation exceeded time limit",
                    code="tool_schema_too_complex",
                    param=param,
                    origin="validation_incomplete",
                )
            timeout = min(POLL_SECONDS, max(0.0, remaining))
            try:
                events = selector.select(timeout)
            except (InterruptedError, OSError):
                events = []
            for key, mask in events:
                if key.fd == stdin_fd and mask & selectors.EVENT_WRITE and not stdin_closed:
                    try:
                        wrote = os.write(stdin_fd, raw[write_offset:write_offset + WRITE_CHUNK])
                    except BlockingIOError:
                        wrote = 0
                    except BrokenPipeError:
                        close_stdin()
                        wrote = 0
                    except OSError:
                        close_stdin()
                        wrote = 0
                    if wrote:
                        write_offset += wrote
                    if write_offset >= len(raw):
                        close_stdin()
                if key.fd == stdout_fd and mask & selectors.EVENT_READ and not stdout_eof:
                    stdout_eof = read_pipe(stdout_fd, stdout, MAX_OUTPUT_BYTES)
                    if stdout_eof:
                        try:
                            selector.unregister(stdout_fd)
                        except Exception:
                            pass
                if key.fd == stderr_fd and mask & selectors.EVENT_READ and not stderr_eof:
                    stderr_eof = read_pipe(stderr_fd, stderr, MAX_STDERR_BYTES)
                    if stderr_eof:
                        try:
                            selector.unregister(stderr_fd)
                        except Exception:
                            pass
            exited = proc.poll() is not None
            if exited:
                if not stdin_closed:
                    close_stdin()
                if not stdout_eof:
                    stdout_eof = read_pipe(stdout_fd, stdout, MAX_OUTPUT_BYTES) or stdout_eof
                if not stderr_eof:
                    stderr_eof = read_pipe(stderr_fd, stderr, MAX_STDERR_BYTES) or stderr_eof
                if stdout_eof and stderr_eof:
                    break
            if stdin_closed and stdout_eof and stderr_eof and exited:
                break

        budget.checkpoint(param)
        code = int(proc.returncode if proc.returncode is not None else -1)
        if not stdin_closed or write_offset < len(raw):
            raise _fail(
                error_cls,
                message="isolated original-contract validator exited before accepting the full payload",
                code="tool_schema_validator_failed",
                param=param,
                origin="validation_incomplete",
            )
        if code != 0:
            raise _fail(
                error_cls,
                message="isolated original-contract validator exited abnormally",
                code="tool_schema_validator_failed",
                param=param,
                origin="validation_incomplete",
            )
        if not stdout:
            raise _fail(
                error_cls,
                message="isolated original-contract validator returned an incomplete result",
                code="tool_schema_validator_failed",
                param=param,
                origin="validation_incomplete",
            )
        try:
            parsed = json.loads(bytes(stdout).decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
            raise _fail(
                error_cls,
                message="isolated original-contract validator returned invalid JSON",
                code="tool_schema_validator_failed",
                param=param,
                origin="validation_incomplete",
            ) from exc
        jobs = payload.get("jobs") if isinstance(payload.get("jobs"), list) else []
        verified = accepted_worker_results(parsed, jobs, param=param, error_cls=error_cls)
        budget.checkpoint(param)
        return verified
    finally:
        session.cleanup()
