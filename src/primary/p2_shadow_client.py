#!/usr/bin/env python3
from __future__ import annotations

import hashlib
import json
import os
import queue
import socket
import threading
import time
from typing import Any
from uuid import uuid4

from shared.p2_rpc import (
    ReplayWindow,
    RpcError,
    build_envelope,
    credential_path,
    load_key,
    recv_frame,
    send_frame,
    verify_envelope,
)
from shared.p2_review_contract import (
    POLICY,
    build_projection,
    last_user_frontier,
    repair_constraints,
    validate_bound_result,
)
from p3_risk_policy import P3RiskPolicy, POLICY as P3_RISK_POLICY

BUILD_ID = "unified-gateway-shadow-client"


class P2CanaryError(RuntimeError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def _bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    return default if raw is None else raw.strip().lower() in {"1", "true", "yes", "on"}


def _int(name: str, default: int, lower: int, upper: int) -> int:
    value = int(os.environ.get(name, str(default)))
    if not lower <= value <= upper:
        raise ValueError(f"{name} out of range")
    return value


def _p3_progress_digest(value: Any) -> str:
    return hashlib.sha256(
        json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
    ).hexdigest()


def _p3_progress_fields(
    projection: dict[str, Any],
    *,
    risk_class: str,
    defect_codes: list[str] | tuple[str, ...],
) -> dict[str, Any]:
    """Return a plaintext-free canonical progress projection.

    The observer must never infer semantic fields from missing aliases.  This
    producer emits the fixed field contract from already bounded/hash-
    carrying shadow projection data.  Tool arguments are represented only by their
    existing SHA-256 values.
    """
    request_sha256 = str(projection.get("request_sha256") or "")
    candidate_sha256 = str(projection.get("candidate_sha256") or "")
    frontier_sha256 = str((projection.get("current_frontier") or {}).get("full_text_sha256") or "")
    review_context_sha256 = str(projection.get("review_context_sha256") or "")
    candidate = projection.get("candidate") if isinstance(projection.get("candidate"), dict) else {}
    calls = candidate.get("tool_calls") if isinstance(candidate.get("tool_calls"), list) else []
    if calls:
        normalized_calls = [
            {
                "name": str(call.get("name") or ""),
                "arguments_sha256": str(call.get("arguments_sha256") or ""),
            }
            for call in calls
            if isinstance(call, dict)
        ]
        action_class = "TOOL_CALL"
        action_signature = _p3_progress_digest(
            {"kind": "tool", "frontier_sha256": frontier_sha256, "calls": normalized_calls}
        )
    else:
        action_class = str(risk_class or "UNKNOWN_TEXT_ACTION").upper()
        action_signature = _p3_progress_digest(
            {
                "kind": "text",
                "action_class": action_class,
                "defect_codes": sorted({str(x).upper() for x in defect_codes if x}),
                "review_context_sha256": review_context_sha256,
            }
        )
    trace = projection.get("trace") if isinstance(projection.get("trace"), dict) else {}
    turn_key_sha256 = _p3_progress_digest(
        {"request_sha256": request_sha256, "frontier_sha256": frontier_sha256}
    )
    constraints = repair_constraints([str(x) for x in defect_codes if str(x)])
    return {
        "progress_mapping_schema": "p3-semantic-progress-source/2",
        "request_sha256": request_sha256,
        "gateway_turn_sha256": turn_key_sha256,
        "attempt_mode": str(trace.get("run_mode") or "").upper(),
        "normalized_action_signature_sha256": action_signature,
        "candidate_action_class": action_class,
        "repair_constraint_sha256": _p3_progress_digest(constraints) if defect_codes else "",
    }


def canary_repair_packet(result: dict[str, Any]) -> dict[str, Any]:
    codes = [str(value) for value in result.get("defect_codes", []) if str(value)]
    return {
        "required_constraints": repair_constraints(codes),
        "forbidden_action_fingerprints": [],
        "p2_policy": POLICY,
        "p2_result_sha256": str(result.get("result_sha256") or ""),
        "p2_candidate_sha256": str(result.get("candidate_sha256") or ""),
        "p2_review_context_sha256": str(result.get("review_context_sha256") or ""),
    }


class P2ShadowClient:
    def __init__(
        self,
        *,
        enabled: bool,
        socket_path: str,
        key: bytes | None,
        queue_max: int,
        ack_timeout_ms: int,
        metrics: Any | None,
        canary_enabled: bool,
        canary_mode: str,
        canary_marker: str,
        canary_sample_bps: int,
        canary_timeout_ms: int,
    ) -> None:
        self.enabled = enabled
        self.socket_path = socket_path
        self.key = key
        self.queue_max = queue_max
        self.ack_timeout_ms = ack_timeout_ms
        self.metrics = metrics
        self.canary_enabled = canary_enabled
        self.canary_mode = canary_mode
        self.canary_marker = canary_marker
        self.canary_sample_bps = canary_sample_bps
        self.canary_timeout_ms = canary_timeout_ms
        self.p3_policy = P3RiskPolicy.from_environment()
        self.p3_telemetry_path = os.environ.get(
            "P3_REVIEW_TELEMETRY_PATH",
            "/run/unified-gateway/primary/p3-risk-reviews.jsonl",
        ).strip()
        self.p3_telemetry_max_bytes = _int("P3_REVIEW_TELEMETRY_MAX_BYTES", 4 * 1024 * 1024, 65536, 64 * 1024 * 1024)
        self.queue: queue.Queue[dict[str, Any] | None] = queue.Queue(maxsize=queue_max)
        self.stop_event = threading.Event()
        self.lock = threading.Lock()
        self.response_replay = ReplayWindow(ttl_seconds=300, max_entries=4096)
        self.counters = {
            key: 0
            for key in (
                "projection_attempted_total",
                "projection_rejected_total",
                "enqueued_total",
                "queue_full_total",
                "rpc_acked_total",
                "rpc_error_total",
                "rpc_rejected_total",
                "canary_considered_total",
                "canary_selected_total",
                "canary_not_selected_total",
                "canary_sync_requested_total",
                "canary_sync_pass_total",
                "canary_sync_repair_required_total",
                "canary_sync_block_total",
                "canary_sync_error_total",
                "canary_binding_rejected_total",
                "p3_production_considered_total",
                "p3_production_selected_total",
                "p3_production_not_selected_total",
                "p3_production_sync_requested_total",
                "p3_production_sync_pass_total",
                "p3_production_sync_nonpass_total",
                "p3_production_sync_error_total",
                "p3_production_binding_rejected_total",
                "p3_observe_nonpass_total",
                "p3_bounded_repair_nonpass_total",
                "p3_telemetry_write_error_total",
            )
        }
        self.last_ack: dict[str, Any] | None = None
        self.last_canary: dict[str, Any] | None = None
        self.last_production_review: dict[str, Any] | None = None
        self.worker: threading.Thread | None = None
        if enabled:
            if key is None:
                raise ValueError("P2 enabled without HMAC key")
            self.worker = threading.Thread(target=self._worker, daemon=True, name="p2-primary-shadow-client")
            self.worker.start()
        if canary_enabled and not enabled:
            raise ValueError("P2 repair canary requires P2 shadow transport")
        if canary_mode not in {"off", "explicit", "sampled"}:
            raise ValueError("P2_REPAIR_CANARY_MODE is invalid")
        if canary_mode == "explicit" and not canary_marker:
            raise ValueError("P2 repair canary marker is empty")

    @classmethod
    def from_environment(cls, *, metrics: Any | None = None) -> "P2ShadowClient":
        enabled = _bool("P2_SHADOW_ENABLED", False)
        key = load_key(credential_path(os.environ.get("P2_SHADOW_HMAC_KEY_FILE"))) if enabled else None
        return cls(
            enabled=enabled,
            socket_path=os.environ.get("P2_SHADOW_SOCKET", "/run/unified-gateway/outbound/outbound.sock"),
            key=key,
            queue_max=_int("P2_SHADOW_CLIENT_QUEUE_MAX", 64, 1, 4096),
            ack_timeout_ms=_int("P2_SHADOW_ACK_TIMEOUT_MS", 1500, 100, 10000),
            metrics=metrics,
            canary_enabled=_bool("P2_REPAIR_CANARY_ENABLED", False),
            canary_mode=os.environ.get("P2_REPAIR_CANARY_MODE", "off").strip().lower(),
            canary_marker=os.environ.get("P2_REPAIR_CANARY_MARKER", "[P2-REPAIR-CANARY]").strip(),
            canary_sample_bps=_int("P2_REPAIR_CANARY_SAMPLE_BPS", 0, 0, 10000),
            canary_timeout_ms=_int("P2_REPAIR_CANARY_TIMEOUT_MS", 180000, 1000, 600000),
        )

    def _inc(self, key: str) -> None:
        with self.lock:
            self.counters[key] = self.counters.get(key, 0) + 1
        try:
            if self.metrics is not None:
                self.metrics.inc(f"p2_{key}")
        except Exception:
            pass

    def _projection(
        self,
        *,
        request_body: bytes,
        candidate_view: dict[str, Any],
        graph_signals: dict[str, Any],
        embedded_review: dict[str, Any],
        trace_context: dict[str, Any],
    ) -> dict[str, Any]:
        self._inc("projection_attempted_total")
        try:
            projection = build_projection(
                request_body=request_body,
                candidate_view=candidate_view,
                graph_signals=graph_signals,
                embedded_review=embedded_review,
                trace_context=trace_context,
            )
            projection["job_id"] = f"p2-{uuid4().hex}"
            projection["submitted_at_ms"] = int(time.time() * 1000)
            return projection
        except Exception as exc:
            self._inc("projection_rejected_total")
            raise P2CanaryError("p2_projection_rejected", type(exc).__name__) from exc

    def explicit_canary_selected(self, request_body: bytes) -> bool:
        """Return a side-effect-free selection hint for explicit shadow canaries.

        This helper is intentionally counter-free so Primary can preserve the
        existing fail-closed explicit-canary semantics even when the synchronous
        RPC raises before ``review_canary`` returns a result.
        """
        if not self.enabled or not self.canary_enabled or self.canary_mode != "explicit":
            return False
        try:
            value = json.loads(request_body)
            frontier, _ = last_user_frontier(value if isinstance(value, dict) else {})
        except Exception:
            return False
        return bool(self.canary_marker and self.canary_marker in frontier)

    def _selected(self, projection: dict[str, Any]) -> bool:
        self._inc("canary_considered_total")
        if not self.canary_enabled or self.canary_mode == "off":
            self._inc("canary_not_selected_total")
            return False
        if self.canary_mode == "explicit":
            frontier = str((projection.get("current_frontier") or {}).get("text") or "")
            selected = self.canary_marker in frontier
        else:
            material = (
                str(projection.get("candidate_sha256") or "")
                + ":"
                + str((projection.get("current_frontier") or {}).get("full_text_sha256") or "")
            ).encode()
            selected = int.from_bytes(hashlib.sha256(material).digest()[:8], "big") % 10000 < self.canary_sample_bps
        self._inc("canary_selected_total" if selected else "canary_not_selected_total")
        return selected

    def _send(self, payload: dict[str, Any], timeout_ms: int) -> dict[str, Any]:
        if self.key is None:
            raise P2CanaryError("p2_hmac_key_missing", "P2 HMAC key is unavailable")
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(timeout_ms / 1000.0)
        try:
            sock.connect(self.socket_path)
            send_frame(sock, build_envelope(payload, self.key))
            return recv_frame(sock)
        except (OSError, RpcError) as exc:
            raise P2CanaryError(getattr(exc, "code", "p2_rpc_transport_error"), type(exc).__name__) from exc
        finally:
            sock.close()

    def submit_projection(self, projection: dict[str, Any]) -> bool:
        if not self.enabled:
            return False
        try:
            self.queue.put_nowait({"kind": "review", "projection": projection})
        except queue.Full:
            self._inc("queue_full_total")
            return False
        self._inc("enqueued_total")
        return True

    def submit(
        self,
        *,
        request_body: bytes,
        candidate_view: dict[str, Any],
        graph_signals: dict[str, Any],
        embedded_review: dict[str, Any],
        trace_context: dict[str, Any],
    ) -> bool:
        if not self.enabled:
            return False
        try:
            projection = self._projection(
                request_body=request_body,
                candidate_view=candidate_view,
                graph_signals=graph_signals,
                embedded_review=embedded_review,
                trace_context=trace_context,
            )
        except P2CanaryError:
            return False
        return self.submit_projection(projection)

    def review_canary(
        self,
        *,
        request_body: bytes,
        candidate_view: dict[str, Any],
        graph_signals: dict[str, Any],
        embedded_review: dict[str, Any],
        trace_context: dict[str, Any],
        timeout_ms: int | None = None,
    ) -> dict[str, Any] | None:
        if not self.enabled or not self.canary_enabled or self.canary_mode == "off":
            return None
        if self.canary_mode == "explicit":
            self._inc("canary_considered_total")
            if not self.explicit_canary_selected(request_body):
                self._inc("canary_not_selected_total")
                return None
            self._inc("canary_selected_total")
            projection = self._projection(
                request_body=request_body,
                candidate_view=candidate_view,
                graph_signals=graph_signals,
                embedded_review=embedded_review,
                trace_context=trace_context,
            )
        else:
            projection = self._projection(
                request_body=request_body,
                candidate_view=candidate_view,
                graph_signals=graph_signals,
                embedded_review=embedded_review,
                trace_context=trace_context,
            )
            if not self._selected(projection):
                return None
        self._inc("canary_sync_requested_total")
        effective_timeout = min(self.canary_timeout_ms, timeout_ms or self.canary_timeout_ms)
        if effective_timeout < 1000:
            self._inc("canary_sync_error_total")
            raise P2CanaryError("p2_canary_deadline_insufficient", "insufficient time for P2 canary review")
        try:
            response = self._send({"kind": "review_sync", "projection": projection}, effective_timeout)
            if response.get("ok") is not True or not isinstance(response.get("result_envelope"), dict):
                error = response.get("error") if isinstance(response.get("error"), dict) else {}
                raise P2CanaryError(str(error.get("code") or "p2_sync_review_rejected"), "P2 sync review rejected")
            if self.key is None:
                raise P2CanaryError("p2_hmac_key_missing", "P2 HMAC key is unavailable")
            signed_payload = verify_envelope(
                response["result_envelope"],
                self.key,
                self.response_replay,
                ttl_seconds=300,
            )
            if signed_payload.get("kind") != "review_result" or not isinstance(signed_payload.get("result"), dict):
                raise P2CanaryError("p2_signed_result_invalid", "P2 signed result payload is invalid")
            result = validate_bound_result(
                signed_payload["result"],
                projection,
                require_semantic_success=True,
            )
            if str(signed_payload.get("result_sha256") or "") != str(result.get("result_sha256") or ""):
                raise P2CanaryError("p2_signed_result_digest_mismatch", "P2 signed result digest mismatch")
        except (P2CanaryError, RpcError) as exc:
            self._inc("canary_sync_error_total")
            if isinstance(exc, RpcError):
                raise P2CanaryError(exc.code, str(exc)) from exc
            raise
        except Exception as exc:
            self._inc("canary_binding_rejected_total")
            raise P2CanaryError("p2_canary_result_validation_failed", type(exc).__name__) from exc
        verdict = str(result.get("verdict") or "")
        if verdict == "PASS":
            self._inc("canary_sync_pass_total")
        elif verdict == "REPAIR_REQUIRED":
            self._inc("canary_sync_repair_required_total")
        else:
            self._inc("canary_sync_block_total")
        with self.lock:
            self.last_canary = {
                "job_id_sha256": hashlib.sha256(str(result.get("job_id") or "").encode()).hexdigest(),
                "candidate_sha256": str(result.get("candidate_sha256") or ""),
                "review_context_sha256": str(result.get("review_context_sha256") or ""),
                "result_sha256": str(result.get("result_sha256") or ""),
                "verdict": verdict,
                "defect_codes": [str(value) for value in result.get("defect_codes", [])],
            }
        return result

    def _record_p3_review(self, event: dict[str, Any]) -> None:
        if not self.p3_telemetry_path:
            return
        safe = {
            "schema": "p3-risk-review-telemetry/1",
            "policy": P3_RISK_POLICY,
            "timestamp_ms": int(time.time() * 1000),
            "mode": str(event.get("mode") or ""),
            "risk_class": str(event.get("risk_class") or ""),
            "verdict": str(event.get("verdict") or ""),
            "defect_codes": [str(x) for x in event.get("defect_codes", [])[:16]],
            "candidate_sha256": str(event.get("candidate_sha256") or ""),
            "current_frontier_sha256": str(event.get("current_frontier_sha256") or ""),
            "review_context_sha256": str(event.get("review_context_sha256") or ""),
            "result_sha256": str(event.get("result_sha256") or ""),
            "progress_mapping_schema": str(event.get("progress_mapping_schema") or ""),
            "request_sha256": str(event.get("request_sha256") or ""),
            "gateway_turn_sha256": str(event.get("gateway_turn_sha256") or ""),
            "attempt_mode": str(event.get("attempt_mode") or ""),
            "normalized_action_signature_sha256": str(event.get("normalized_action_signature_sha256") or ""),
            "candidate_action_class": str(event.get("candidate_action_class") or ""),
            "repair_constraint_sha256": str(event.get("repair_constraint_sha256") or ""),
            "latency_ms": int(event.get("latency_ms") or 0),
            "semantic_model_called": bool(event.get("semantic_model_called")),
            "semantic_model_succeeded": bool(event.get("semantic_model_succeeded")),
            "review_error": bool(event.get("review_error")),
            "tool_candidate": bool(event.get("tool_candidate")),
            "forced_revalidation": bool(event.get("forced_revalidation")),
            "plaintext_persisted": False,
            "publication_authority": False,
            "tool_execution_authority": False,
            "tool_choice_mutation_authority": False,
            "cursor_task_authority": False,
            "outer_task_terminality_authority": False,
        }
        try:
            path = os.path.abspath(self.p3_telemetry_path)
            os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
            line = json.dumps(safe, sort_keys=True, separators=(",", ":")) + "\n"
            if os.path.exists(path) and os.path.getsize(path) > self.p3_telemetry_max_bytes:
                with open(path, "rb") as src:
                    src.seek(max(0, os.path.getsize(path) - self.p3_telemetry_max_bytes // 2))
                    tail = src.read()
                first_newline = tail.find(b"\n")
                if first_newline >= 0:
                    tail = tail[first_newline + 1 :]
                tmp = path + ".tmp"
                with open(tmp, "wb") as dst:
                    dst.write(tail)
                os.chmod(tmp, 0o600)
                os.replace(tmp, path)
            with open(path, "a", encoding="utf-8") as handle:
                handle.write(line)
            os.chmod(path, 0o600)
        except Exception:
            self._inc("p3_telemetry_write_error_total")

    def review_production(
        self,
        *,
        request_body: bytes,
        candidate_view: dict[str, Any],
        graph_signals: dict[str, Any],
        embedded_review: dict[str, Any],
        trace_context: dict[str, Any],
        timeout_ms: int | None = None,
        force_revalidation: bool = False,
    ) -> dict[str, Any] | None:
        """Synchronously review a deterministic risk-selected production candidate.

        The returned wrapper carries a signed/bound shadow-review result plus local selection
        metadata.  Observe mode has no response authority; bounded_repair mode may
        only request the existing one-repair Primary path.
        """
        if not self.enabled or self.p3_policy.mode == "off":
            return None
        self._inc("p3_production_considered_total")
        projection = self._projection(
            request_body=request_body,
            candidate_view=candidate_view,
            graph_signals=graph_signals,
            embedded_review=embedded_review,
            trace_context=trace_context,
        )
        decision = (
            self.p3_policy.force_revalidation(projection)
            if force_revalidation
            else self.p3_policy.decide(projection)
        )
        if not decision.selected:
            self._inc("p3_production_not_selected_total")
            return None
        self._inc("p3_production_selected_total")
        self._inc("p3_production_sync_requested_total")
        effective_timeout = min(self.canary_timeout_ms, timeout_ms or self.canary_timeout_ms)
        if effective_timeout < 1000:
            self._inc("p3_production_sync_error_total")
            raise P2CanaryError("p3_review_deadline_insufficient", "insufficient time for risk-gated P2 review")
        started = time.monotonic()
        try:
            response = self._send({"kind": "review_sync", "projection": projection}, effective_timeout)
            if response.get("ok") is not True or not isinstance(response.get("result_envelope"), dict):
                error = response.get("error") if isinstance(response.get("error"), dict) else {}
                raise P2CanaryError(str(error.get("code") or "p3_sync_review_rejected"), "P3 sync review rejected")
            if self.key is None:
                raise P2CanaryError("p2_hmac_key_missing", "P2 HMAC key is unavailable")
            signed_payload = verify_envelope(
                response["result_envelope"],
                self.key,
                self.response_replay,
                ttl_seconds=300,
            )
            if signed_payload.get("kind") != "review_result" or not isinstance(signed_payload.get("result"), dict):
                raise P2CanaryError("p3_signed_result_invalid", "P3 signed result payload is invalid")
            result = validate_bound_result(
                signed_payload["result"],
                projection,
                require_semantic_success=True,
            )
            if str(signed_payload.get("result_sha256") or "") != str(result.get("result_sha256") or ""):
                raise P2CanaryError("p3_signed_result_digest_mismatch", "P3 signed result digest mismatch")
        except (P2CanaryError, RpcError) as exc:
            self._inc("p3_production_sync_error_total")
            self._record_p3_review({
                "mode": self.p3_policy.mode,
                "risk_class": decision.risk_class,
                "candidate_sha256": projection.get("candidate_sha256"),
                "current_frontier_sha256": (projection.get("current_frontier") or {}).get("full_text_sha256"),
                "review_context_sha256": projection.get("review_context_sha256"),
                "latency_ms": int((time.monotonic() - started) * 1000),
                "review_error": True,
                "tool_candidate": bool((projection.get("candidate") or {}).get("tool_calls")),
                **_p3_progress_fields(projection, risk_class=decision.risk_class, defect_codes=[]),
            })
            if isinstance(exc, RpcError):
                raise P2CanaryError(exc.code, str(exc)) from exc
            raise
        except Exception as exc:
            self._inc("p3_production_binding_rejected_total")
            self._record_p3_review({
                "mode": self.p3_policy.mode,
                "risk_class": decision.risk_class,
                "candidate_sha256": projection.get("candidate_sha256"),
                "current_frontier_sha256": (projection.get("current_frontier") or {}).get("full_text_sha256"),
                "review_context_sha256": projection.get("review_context_sha256"),
                "latency_ms": int((time.monotonic() - started) * 1000),
                "review_error": True,
                "tool_candidate": bool((projection.get("candidate") or {}).get("tool_calls")),
                **_p3_progress_fields(projection, risk_class=decision.risk_class, defect_codes=[]),
            })
            raise P2CanaryError("p3_result_validation_failed", type(exc).__name__) from exc
        verdict = str(result.get("verdict") or "")
        if verdict == "PASS":
            self._inc("p3_production_sync_pass_total")
        else:
            self._inc("p3_production_sync_nonpass_total")
            self._inc("p3_observe_nonpass_total" if self.p3_policy.mode == "observe" else "p3_bounded_repair_nonpass_total")
        latency_ms = int((time.monotonic() - started) * 1000)
        safe = {
            "mode": self.p3_policy.mode,
            "risk_class": decision.risk_class,
            "reason_codes": list(decision.reason_codes),
            "sample_bucket": decision.sample_bucket,
            "sample_bps": decision.sample_bps,
            "candidate_sha256": str(result.get("candidate_sha256") or ""),
            "review_context_sha256": str(result.get("review_context_sha256") or ""),
            "result_sha256": str(result.get("result_sha256") or ""),
            "verdict": verdict,
            "defect_codes": [str(value) for value in result.get("defect_codes", [])],
            "latency_ms": latency_ms,
            "semantic_model_called": bool(result.get("semantic_model_called")),
            "semantic_model_succeeded": bool(result.get("semantic_model_succeeded")),
            "tool_candidate": bool((projection.get("candidate") or {}).get("tool_calls")),
            "forced_revalidation": bool(force_revalidation),
        }
        self._record_p3_review({
            **safe,
            "current_frontier_sha256": (projection.get("current_frontier") or {}).get("full_text_sha256"),
            "review_error": False,
            **_p3_progress_fields(
                projection,
                risk_class=decision.risk_class,
                defect_codes=[str(value) for value in result.get("defect_codes", [])],
            ),
        })
        with self.lock:
            self.last_production_review = safe
        return {"result": result, "selection": decision.safe_dict(), "enforcement_mode": self.p3_policy.mode}

    def _worker(self) -> None:
        while not self.stop_event.is_set():
            try:
                item = self.queue.get(timeout=0.5)
            except queue.Empty:
                continue
            if item is None:
                self.queue.task_done()
                return
            try:
                response = self._send(item, self.ack_timeout_ms)
                if response.get("ok") is True and response.get("accepted") is True:
                    self._inc("rpc_acked_total")
                    with self.lock:
                        self.last_ack = {
                            "job_id_sha256": hashlib.sha256(str(response.get("job_id") or "").encode()).hexdigest(),
                            "accepted": True,
                            "mode": str(response.get("mode") or ""),
                        }
                else:
                    self._inc("rpc_rejected_total")
            except Exception:
                self._inc("rpc_error_total")
            finally:
                self.queue.task_done()

    def safe_status(self) -> dict[str, Any]:
        with self.lock:
            counters = dict(self.counters)
            ack = dict(self.last_ack) if self.last_ack else None
            canary = dict(self.last_canary) if self.last_canary else None
            production_review = dict(self.last_production_review) if self.last_production_review else None
        return {
            "build_id": BUILD_ID,
            "policy": POLICY,
            "enabled": self.enabled,
            "mode": "shadow+repair-canary" if self.canary_enabled else "shadow",
            "canary_enabled": self.canary_enabled,
            "canary_mode": self.canary_mode,
            "canary_sample_bps": self.canary_sample_bps,
            "canary_marker_sha256": hashlib.sha256(self.canary_marker.encode()).hexdigest(),
            "socket_path_sha256": hashlib.sha256(self.socket_path.encode()).hexdigest(),
            "queue_depth": self.queue.qsize(),
            "queue_max": self.queue_max,
            "ack_timeout_ms": self.ack_timeout_ms,
            "canary_timeout_ms": self.canary_timeout_ms,
            "counters": counters,
            "last_ack": ack,
            "last_canary": canary,
            "p3_risk_policy": self.p3_policy.safe_status(),
            "last_production_review": production_review,
            "p3_review_telemetry_path_sha256": hashlib.sha256(self.p3_telemetry_path.encode()).hexdigest() if self.p3_telemetry_path else None,
            "plaintext_persisted": False,
            "publication_authority": False,
            "tool_execution_authority": False,
            "tool_choice_mutation_authority": False,
            "cursor_task_authority": False,
        }

    def stop(self) -> None:
        self.stop_event.set()
        if self.worker:
            try:
                self.queue.put_nowait(None)
            except queue.Full:
                pass
