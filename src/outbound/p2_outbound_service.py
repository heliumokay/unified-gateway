#!/usr/bin/env python3
from __future__ import annotations

import http.client
import json
import os
import queue
import signal
import socketserver
import threading
import time
import urllib.parse
from pathlib import Path
from typing import Any

from p2_rpc import (
    ReplayWindow,
    RpcError,
    build_envelope,
    credential_path,
    load_key,
    recv_frame,
    send_frame,
    verify_envelope,
)
from p2_reviewer import OutboundSemanticReviewer, ReviewerConfig
from p2_review_contract import POLICY, PROJECTION_SCHEMA, RESULT_SCHEMA, digest

BUILD_ID = "unified-gateway-outbound-review"


def _int(name: str, default: int, lower: int, upper: int) -> int:
    value = int(os.environ.get(name, str(default)))
    if not lower <= value <= upper:
        raise ValueError(f"{name} out of range")
    return value


def _float(name: str, default: float, lower: float, upper: float) -> float:
    value = float(os.environ.get(name, str(default)))
    if not lower <= value <= upper:
        raise ValueError(f"{name} out of range")
    return value


def _discover_model(endpoint: str, timeout: float) -> str:
    override = os.environ.get("P2_OUTBOUND_MODEL_ID", "").strip()
    if override:
        return override
    parsed = urllib.parse.urlsplit(endpoint.rstrip("/"))
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise RuntimeError("invalid outbound endpoint")
    conn_cls = http.client.HTTPSConnection if parsed.scheme == "https" else http.client.HTTPConnection
    conn = conn_cls(parsed.hostname, parsed.port or (443 if parsed.scheme == "https" else 80), timeout=timeout)
    try:
        path = (parsed.path.rstrip("/") + "/v1/models") or "/v1/models"
        conn.request("GET", path, headers={"Accept": "application/json"})
        response = conn.getresponse()
        data = response.read(1_048_576)
        if not 200 <= response.status < 300:
            raise RuntimeError(f"models HTTP {response.status}")
        value = json.loads(data)
        models = value.get("data") if isinstance(value, dict) else None
        if not isinstance(models, list) or not models or not isinstance(models[0], dict) or not models[0].get("id"):
            raise RuntimeError("no model id")
        return str(models[0]["id"])
    finally:
        conn.close()


class Runtime:
    def __init__(self) -> None:
        self.socket_path = Path(os.environ.get("P2_SHADOW_SOCKET", "/run/unified-gateway/outbound/outbound.sock"))
        self.results_path = Path(os.environ.get("P2_SHADOW_RESULTS", "/run/unified-gateway/outbound/shadow-results.jsonl"))
        self.max_results_bytes = _int("P2_SHADOW_RESULTS_MAX_BYTES", 8_388_608, 65_536, 67_108_864)
        self.queue_max = _int("P2_SHADOW_QUEUE_MAX", 64, 1, 4096)
        self.worker_count = _int("P2_SHADOW_WORKERS", 2, 1, 8)
        self.ttl = _int("P2_SHADOW_RPC_TTL_SECONDS", 30, 5, 300)
        self.timeout = _float("P2_OUTBOUND_TIMEOUT_SECONDS", 180.0, 5.0, 600.0)
        self.sync_max_inflight = _int("P2_REPAIR_CANARY_SYNC_MAX_INFLIGHT", 1, 1, 4)
        self.sync_acquire_timeout = _float("P2_REPAIR_CANARY_SYNC_ACQUIRE_TIMEOUT_SECONDS", 5.0, 0.1, 60.0)
        self.endpoint = os.environ.get(
            "P2_OUTBOUND_LLM_URL", os.environ.get("OUTBOUND_LLM_URL", "")
        ).strip().rstrip("/")
        if not self.endpoint:
            raise RuntimeError("set the outbound model endpoint before starting the shadow service")
        self.key = load_key(credential_path(os.environ.get("P2_SHADOW_HMAC_KEY_FILE")))
        self.replay = ReplayWindow(ttl_seconds=self.ttl, max_entries=8192)
        self.model_id = _discover_model(self.endpoint, min(10.0, self.timeout))
        self.reviewer = OutboundSemanticReviewer(
            ReviewerConfig(
                self.endpoint,
                self.model_id,
                self.timeout,
                _int("P2_OUTBOUND_MAX_TOKENS", 768, 128, 2048),
            )
        )
        self.queue: queue.Queue[dict[str, Any] | None] = queue.Queue(maxsize=self.queue_max)
        self.stop_event = threading.Event()
        self.lock = threading.Lock()
        self.result_lock = threading.Lock()
        self.sync_sem = threading.BoundedSemaphore(self.sync_max_inflight)
        self.started = int(time.time() * 1000)
        self.counters = {
            key: 0
            for key in (
                "received_total",
                "accepted_total",
                "rejected_total",
                "queue_full_total",
                "review_completed_total",
                "review_error_total",
                "pass_total",
                "repair_required_total",
                "block_misrepresentation_total",
                "sync_review_requested_total",
                "sync_review_completed_total",
                "sync_review_error_total",
                "sync_review_busy_total",
                "signed_result_total",
            )
        }
        self.last_result: dict[str, Any] | None = None
        self.workers: list[threading.Thread] = []

    def inc(self, key: str) -> None:
        with self.lock:
            self.counters[key] = self.counters.get(key, 0) + 1

    def status(self) -> dict[str, Any]:
        with self.lock:
            counters = dict(self.counters)
            last = dict(self.last_result) if self.last_result else None
        return {
            "schema": "p2-canary-status/1",
            "build_id": BUILD_ID,
            "policy": POLICY,
            "mode": "shadow+explicit-repair-canary",
            "ready": not self.stop_event.is_set(),
            "socket_path": str(self.socket_path),
            "queue_depth": self.queue.qsize(),
            "queue_max": self.queue_max,
            "worker_count": self.worker_count,
            "sync_max_inflight": self.sync_max_inflight,
            "replay_window_size": self.replay.size(),
            "uptime_ms": int(time.time() * 1000) - self.started,
            "counters": counters,
            "last_result": last,
            "public_tcp_listener": False,
            "database_access": False,
            "plaintext_persisted": False,
            "publication_authority": False,
            "tool_execution_authority": False,
            "tool_choice_mutation_authority": False,
            "cursor_task_authority": False,
        }

    def _validate_projection(self, projection: dict[str, Any]) -> None:
        if projection.get("schema") != PROJECTION_SCHEMA or projection.get("policy") != POLICY:
            raise RpcError("p2_projection_schema_invalid", "invalid projection schema or policy")
        for key in ("job_id", "request_sha256", "candidate_sha256", "review_context_sha256"):
            if not isinstance(projection.get(key), str) or not projection.get(key):
                raise RpcError("p2_projection_binding_missing", f"projection binding missing: {key}")

    def enqueue(self, projection: dict[str, Any]) -> str:
        self._validate_projection(projection)
        job_id = str(projection["job_id"])
        try:
            self.queue.put_nowait(projection)
        except queue.Full as exc:
            self.inc("queue_full_total")
            raise RpcError("p2_queue_full", "queue full") from exc
        self.inc("accepted_total")
        return job_id

    def append(self, result: dict[str, Any]) -> None:
        data = (json.dumps(result, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n").encode()
        with self.result_lock:
            self.results_path.parent.mkdir(parents=True, exist_ok=True)
            if self.results_path.exists() and self.results_path.stat().st_size + len(data) > self.max_results_bytes:
                rotated = self.results_path.with_suffix(".jsonl.1")
                rotated.unlink(missing_ok=True)
                self.results_path.replace(rotated)
            with self.results_path.open("ab", buffering=0) as handle:
                handle.write(data)
                os.fsync(handle.fileno())

    def _record_result(self, result: dict[str, Any], *, sync: bool) -> None:
        self.append(result)
        self.inc("review_completed_total")
        self.inc(str(result.get("verdict") or "").lower() + "_total")
        if sync:
            self.inc("sync_review_completed_total")
        with self.lock:
            self.last_result = {
                "job_id": result.get("job_id"),
                "candidate_sha256": result.get("candidate_sha256"),
                "verdict": result.get("verdict"),
                "defect_codes": result.get("defect_codes"),
                "result_sha256": result.get("result_sha256"),
                "latency_ms": result.get("latency_ms"),
                "sync": sync,
            }
        print(
            json.dumps(
                {
                    "event": "p2_review_completed",
                    "job_id": result.get("job_id"),
                    "candidate_sha256": result.get("candidate_sha256"),
                    "verdict": result.get("verdict"),
                    "defect_codes": result.get("defect_codes"),
                    "latency_ms": result.get("latency_ms"),
                    "sync": sync,
                    "plaintext_persisted": False,
                },
                separators=(",", ":"),
            ),
            flush=True,
        )

    def _safe_error_result(self, projection: dict[str, Any], exc: Exception) -> dict[str, Any]:
        result = {
            "schema": RESULT_SCHEMA,
            "policy": POLICY,
            "job_id": str(projection.get("job_id") or ""),
            "request_sha256": str(projection.get("request_sha256") or ""),
            "candidate_sha256": str(projection.get("candidate_sha256") or ""),
            "current_frontier_sha256": str((projection.get("current_frontier") or {}).get("full_text_sha256") or ""),
            "review_context_sha256": str(projection.get("review_context_sha256") or ""),
            "verdict": "SHADOW_ERROR",
            "repair_constraints": [],
            "defect_codes": [],
            "evidence_refs": [],
            "decision_source": "infrastructure-error",
            "semantic_review_required": True,
            "semantic_model_called": False,
            "semantic_model_succeeded": False,
            "protocol_attempts": 0,
            "semantic_error_code": getattr(exc, "code", type(exc).__name__),
            "latency_ms": 0,
            "result_sha256": "",
            "plaintext_persisted": False,
            "publication_authority": False,
            "tool_execution_authority": False,
            "tool_choice_mutation_authority": False,
            "cursor_task_authority": False,
        }
        result["result_sha256"] = digest({key: value for key, value in result.items() if key != "result_sha256"})
        return result

    def review_sync(self, projection: dict[str, Any]) -> dict[str, Any]:
        self._validate_projection(projection)
        self.inc("sync_review_requested_total")
        acquired = self.sync_sem.acquire(timeout=self.sync_acquire_timeout)
        if not acquired:
            self.inc("sync_review_busy_total")
            raise RpcError("p2_sync_review_busy", "synchronous review capacity is busy")
        try:
            result = self.reviewer.review(projection)
            self._record_result(result, sync=True)
            return result
        except Exception:
            self.inc("sync_review_error_total")
            raise
        finally:
            self.sync_sem.release()

    def worker(self) -> None:
        while not self.stop_event.is_set():
            try:
                item = self.queue.get(timeout=0.5)
            except queue.Empty:
                continue
            if item is None:
                self.queue.task_done()
                return
            try:
                result = self.reviewer.review(item)
                self._record_result(result, sync=False)
            except Exception as exc:
                self.inc("review_error_total")
                self.append(self._safe_error_result(item, exc))
            finally:
                self.queue.task_done()

    def start(self) -> None:
        for index in range(self.worker_count):
            thread = threading.Thread(target=self.worker, name=f"p2-worker-{index}", daemon=True)
            thread.start()
            self.workers.append(thread)

    def stop(self) -> None:
        self.stop_event.set()
        for _ in self.workers:
            try:
                self.queue.put_nowait(None)
            except queue.Full:
                break


class Handler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        runtime: Runtime = self.server.runtime  # type: ignore[attr-defined]
        runtime.inc("received_total")
        try:
            payload = verify_envelope(recv_frame(self.request), runtime.key, runtime.replay, ttl_seconds=runtime.ttl)
            kind = str(payload.get("kind") or "review")
            if kind == "status":
                send_frame(self.request, {"ok": True, "status": runtime.status()})
                return
            projection = payload.get("projection")
            if kind not in {"review", "review_sync"} or not isinstance(projection, dict):
                raise RpcError("p2_rpc_kind_invalid", "invalid kind")
            if kind == "review":
                job_id = runtime.enqueue(dict(projection))
                send_frame(
                    self.request,
                    {
                        "ok": True,
                        "accepted": True,
                        "job_id": job_id,
                        "mode": "shadow",
                        "publication_authority": False,
                    },
                )
                return
            result = runtime.review_sync(dict(projection))
            response_payload = {
                "kind": "review_result",
                "result": result,
                "result_sha256": str(result.get("result_sha256") or ""),
            }
            runtime.inc("signed_result_total")
            send_frame(
                self.request,
                {
                    "ok": True,
                    "mode": "repair-canary",
                    "result_envelope": build_envelope(response_payload, runtime.key),
                    "publication_authority": False,
                },
            )
        except RpcError as exc:
            runtime.inc("rejected_total")
            try:
                send_frame(self.request, {"ok": False, "error": {"code": exc.code, "message": str(exc)}})
            except Exception:
                pass
        except Exception as exc:
            runtime.inc("rejected_total")
            try:
                send_frame(
                    self.request,
                    {
                        "ok": False,
                        "error": {
                            "code": getattr(exc, "code", "p2_rpc_internal_error"),
                            "message": type(exc).__name__,
                        },
                    },
                )
            except Exception:
                pass


class Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True

    def __init__(self, path: str, runtime: Runtime) -> None:
        self.runtime = runtime
        super().__init__(path, Handler)


def main() -> int:
    runtime = Runtime()
    runtime.socket_path.parent.mkdir(parents=True, exist_ok=True)
    runtime.socket_path.unlink(missing_ok=True)
    runtime.start()
    server = Server(str(runtime.socket_path), runtime)
    os.chmod(runtime.socket_path, 0o660)
    stopping = threading.Event()

    def stop(_signal: int, _frame: Any) -> None:
        if stopping.is_set():
            return
        stopping.set()
        runtime.stop()
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    print(
        json.dumps(
            {
                "event": "p2_outbound_ready",
                "policy": POLICY,
                "mode": "shadow+explicit-repair-canary",
                "socket_path": str(runtime.socket_path),
                "public_tcp_listener": False,
                "database_access": False,
                "publication_authority": False,
                "tool_execution_authority": False,
            },
            separators=(",", ":"),
        ),
        flush=True,
    )
    try:
        server.serve_forever(poll_interval=0.5)
    finally:
        runtime.stop()
        server.server_close()
        runtime.socket_path.unlink(missing_ok=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
