from __future__ import annotations

import asyncio
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx

from .transport_control import create_cancel, load_hmac_key
from .durable_run_control import create_detach, create_prebind_detach, create_delivery_receipt
from .intake_facts import edge_record_snapshot, intake_fact_sink


@dataclass
class EdgeRecord:
    edge_transaction_id: str
    request_id: str
    opened_at: float
    request_hash: str | None = None
    primary_transaction_id: str | None = None
    candidate_sha256: str | None = None
    publication_started: bool = False
    agent_run_id: str | None = None
    run_step_id: str | None = None
    run_step_key: str | None = None
    attachment_id: str | None = None
    attachment_epoch: int | None = None
    reattached: bool = False
    authorized_event_offset: int = 0
    last_delivered_event_offset: int = 0
    terminal: bool = False
    response_status: int | None = None
    request_id_origin: str = "unknown"


class EdgeTransportTracker:
    """Hop observations; persistence permits bounded request correlation IDs."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._active: dict[str, EdgeRecord] = {}
        self._counters: dict[str, int] = {}

    def _inc(self, name: str, amount: int = 1) -> None:
        self._counters[name] = self._counters.get(name, 0) + int(amount)

    def open(self, edge_transaction_id: str, request_id: str, *, request_id_origin: str = "unknown") -> None:
        opened_at = time.time()
        with self._lock:
            self._active[edge_transaction_id] = EdgeRecord(
                edge_transaction_id, request_id, opened_at, request_id_origin=request_id_origin)
            self._inc("edge_transactions_opened_total")
        # Notify the intake observer outside the tracker lock.
        try:
            intake_fact_sink.record_opened(
                edge_transaction_id, request_id, int(opened_at * 1000), request_id_origin=request_id_origin)
        except Exception:
            self.inc("intake_facts_emit_error_total")

    def bind_response_status(self, edge_transaction_id: str, status: int) -> None:
        if not isinstance(status, int) or isinstance(status, bool):
            return
        with self._lock:
            item = self._active.get(edge_transaction_id)
            if item is not None and item.response_status is None:
                item.response_status = int(status)

    def bind_request(self, edge_transaction_id: str, request_hash: str) -> None:
        with self._lock:
            item = self._active.get(edge_transaction_id)
            if item:
                item.request_hash = request_hash

    def bind_primary(self, edge_transaction_id: str, primary_transaction_id: str, candidate_sha256: str | None) -> None:
        with self._lock:
            item = self._active.get(edge_transaction_id)
            if item:
                item.primary_transaction_id = primary_transaction_id
                self._inc("edge_primary_transaction_bound_total")
                # Streaming exposes hop headers before
                # a candidate exists.  Transport readiness is not publication.
                # Only a candidate hash from final gated response headers (non-
                # stream) or the private stream control may mark publication.
                if candidate_sha256:
                    item.candidate_sha256 = candidate_sha256
                    item.publication_started = True


    def bind_run_attachment(
        self, edge_transaction_id: str, *, agent_run_id: str, run_step_id: str,
        run_step_key: str, attachment_id: str, attachment_epoch: int,
        reattached: bool = False, authorized_event_offset: int = 0,
    ) -> None:
        with self._lock:
            item = self._active.get(edge_transaction_id)
            if item:
                item.agent_run_id = str(agent_run_id)
                item.run_step_id = str(run_step_id)
                item.run_step_key = str(run_step_key)
                item.attachment_id = str(attachment_id)
                item.attachment_epoch = int(attachment_epoch)
                item.reattached = bool(reattached)
                item.authorized_event_offset = max(0, int(authorized_event_offset))
                self._inc("edge_run_attachment_bound_total")
                if item.reattached:
                    self._inc("edge_run_attachment_reattached_total")

    def bind_candidate(self, edge_transaction_id: str, candidate_sha256: str, event_offset: int = 0) -> bool:
        """Bind the accepted candidate hash learned from an internal SSE control.

        Stream transport headers may be opened before the candidate exists. The
        candidate hash therefore arrives immediately before gated candidate bytes
        as a private hop-local SSE comment and is never forwarded to Cursor.
        """
        if not isinstance(candidate_sha256, str) or len(candidate_sha256) != 64:
            return False
        if any(ch not in "0123456789abcdef" for ch in candidate_sha256.lower()):
            return False
        with self._lock:
            item = self._active.get(edge_transaction_id)
            if not item:
                return False
            item.candidate_sha256 = candidate_sha256.lower()
            item.authorized_event_offset = max(item.authorized_event_offset, int(event_offset or 0))
            item.publication_started = True
            self._inc("edge_candidate_hash_bound_total")
            return True

    def _close(self, edge_transaction_id: str, counter: str) -> EdgeRecord | None:
        with self._lock:
            item = self._active.pop(edge_transaction_id, None)
            if item is not None:
                item.terminal = True
                self._inc(counter)
            return item

    def _emit_intake_closed(self, record: EdgeRecord | None, reason: str) -> None:
        # The observer sees the final corrected record after the tracker releases its
        # lock.
        if record is None:
            return
        try:
            intake_fact_sink.record_closed(edge_record_snapshot(record, reason))
        except Exception:
            self.inc("intake_facts_emit_error_total")

    def settled(self, edge_transaction_id: str) -> EdgeRecord | None:
        record = self._close(edge_transaction_id, "edge_transactions_settled_total")
        if record is not None and record.authorized_event_offset > 0:
            record.last_delivered_event_offset = record.authorized_event_offset
            self._inc("edge_authorized_event_fully_delivered_total")
        self._emit_intake_closed(record, "settled")
        return record

    def disconnected(self, edge_transaction_id: str) -> EdgeRecord | None:
        record = self._close(edge_transaction_id, "edge_transactions_disconnected_total")
        self._emit_intake_closed(record, "disconnected")
        return record

    def write_failed(self, edge_transaction_id: str) -> EdgeRecord | None:
        record = self._close(edge_transaction_id, "edge_transactions_write_failed_total")
        self._emit_intake_closed(record, "write_failed")
        return record

    def app_aborted(self, edge_transaction_id: str) -> EdgeRecord | None:
        record = self._close(edge_transaction_id, "edge_transactions_aborted_total")
        self._emit_intake_closed(record, "app_aborted")
        return record

    def deadline(self, edge_transaction_id: str) -> EdgeRecord | None:
        record = self._close(edge_transaction_id, "edge_transactions_deadline_total")
        self._emit_intake_closed(record, "deadline")
        return record

    def inc(self, name: str, amount: int = 1) -> None:
        with self._lock:
            self._inc(name, amount)

    def status(self) -> dict[str, Any]:
        with self._lock:
            return {
                "active_edge_transactions": len(self._active),
                "metrics": dict(sorted(self._counters.items())),
                "policy": {
                    "disconnect_authority": "ASGI-http.disconnect-or-send-failure => EDGE_DETACH",
                    "raw_msg_peek": False,
                    "delivery_receipt": "durable-run/2 attachment-epoch-aware signed receipt",
                    "stream_candidate_metadata": "private-sse-comment; not forwarded to client",
                    "stream_prepublication_handshake": "accept-Primary-headers-before-candidate; candidate-bytes-remain-gated",
                    "stream_transport_keepalive": "cursor-facing-sse-comment-on-idle; no-publication-authority; request-deadline-only; Primary-RunStep-deadline-authoritative",
                    "generation_stream_ownership": "request-owned-client; Cursor detach closes only attachment transport, not RunStep",
                    "durable_run_protocol": "durable-run/2",
                    "durable_run_mode": "ACTIVE",
                    "replay_cursor": "event-boundary; partial payload conservatively replays whole authorized event",
                    "detach_semantics": "EDGE_DETACH; never RUN_CANCEL solely from http.disconnect",
                },
            }


class EdgeTransportControlBus:
    """Best-effort signed control-plane delivery, decoupled from client bytes."""

    def __init__(self, tracker: EdgeTransportTracker) -> None:
        self.tracker = tracker
        self._client: httpx.AsyncClient | None = None
        self._key: bytes | None = None
        self._queue: asyncio.Queue[tuple[str, dict[str, Any]]] | None = None
        self._worker: asyncio.Task[Any] | None = None
        self._stopping = False

    async def configure(self, client: httpx.AsyncClient, key_file: Path) -> None:
        self._client = client
        self._key = load_hmac_key(key_file)
        self._queue = asyncio.Queue(maxsize=1024)
        self._stopping = False
        self._worker = asyncio.create_task(self._run(), name="unified-gateway-inbound-transport-control")

    async def close(self) -> None:
        self._stopping = True
        if self._worker is not None:
            self._worker.cancel()
            await asyncio.gather(self._worker, return_exceptions=True)
        self._worker = None
        self._queue = None
        self._client = None
        self._key = None

    def _enqueue(self, path: str, payload: dict[str, Any]) -> None:
        queue = self._queue
        if queue is None:
            self.tracker.inc("transport_control_not_ready_total")
            return
        try:
            queue.put_nowait((path, payload))
            self.tracker.inc("transport_control_enqueued_total")
        except asyncio.QueueFull:
            self.tracker.inc("transport_control_queue_full_total")

    def schedule_cancel(self, record: EdgeRecord | None, *, reason: str) -> None:
        if record is None or not record.request_hash or self._key is None:
            return
        payload = create_cancel(
            key=self._key,
            edge_transaction_id=record.edge_transaction_id,
            primary_transaction_id=record.primary_transaction_id,
            request_hash=record.request_hash,
            reason=reason,
        )
        self._enqueue("/internal/v1/transport/cancel", payload)

    def schedule_detach(self, record: EdgeRecord | None, *, reason: str) -> None:
        if record is None or self._key is None:
            return
        if (record.agent_run_id and record.run_step_id and record.attachment_id
                and isinstance(record.attachment_epoch, int)):
            payload = create_detach(
                key=self._key,
                agent_run_id=record.agent_run_id,
                run_step_id=record.run_step_id,
                attachment_id=record.attachment_id,
                attachment_epoch=record.attachment_epoch,
                edge_transaction_id=record.edge_transaction_id,
                reason=reason,
                last_delivered_event_offset=record.last_delivered_event_offset,
            )
            path = f"/internal/v2/runs/{record.agent_run_id}/steps/{record.run_step_id}/detach"
            self.tracker.inc("durable_detach_canonical_enqueued_total")
        else:
            # Pre-header/pre-bind disconnect race. Primary resolves this signed Edge
            # id to the canonical AttachmentLease, or keeps a bounded pending
            # tombstone until the chat request attaches.
            payload = create_prebind_detach(
                key=self._key, edge_transaction_id=record.edge_transaction_id, reason=reason
            )
            path = "/internal/v2/runs/detach-by-edge"
            self.tracker.inc("durable_detach_prebind_enqueued_total")
        self._enqueue(path, payload)

    def schedule_delivery(self, record: EdgeRecord | None) -> None:
        if (
            record is None or self._key is None or not record.candidate_sha256
            or not record.agent_run_id or not record.run_step_id or not record.attachment_id
            or not isinstance(record.attachment_epoch, int)
            or record.last_delivered_event_offset <= 0
        ):
            return
        payload = create_delivery_receipt(
            key=self._key, agent_run_id=record.agent_run_id, run_step_id=record.run_step_id,
            attachment_id=record.attachment_id, attachment_epoch=record.attachment_epoch,
            edge_transaction_id=record.edge_transaction_id, candidate_sha256=record.candidate_sha256,
            last_delivered_event_offset=record.last_delivered_event_offset, terminal_observed=True,
        )
        path = f"/internal/v2/runs/{record.agent_run_id}/steps/{record.run_step_id}/delivery-receipt"
        self.tracker.inc("durable_delivery_receipt_enqueued_total")
        self._enqueue(path, payload)

    async def _run(self) -> None:
        while not self._stopping:
            queue = self._queue
            if queue is None:
                return
            try:
                path, payload = await queue.get()
            except asyncio.CancelledError:
                return
            client = self._client
            try:
                if client is None:
                    self.tracker.inc("transport_control_not_ready_total")
                    continue
                delivered = False
                for attempt in range(1, 4):
                    send_payload = payload
                    # A signed envelope nonce is transport replay protection, not
                    # the semantic receipt identity. If the first HTTP response is
                    # lost, retry the same receipt_hash under a fresh nonce so the
                    # Primary ledger can exercise duplicate-receipt idempotency rather
                    # than being blocked by envelope anti-replay.
                    if payload.get("kind") == "DELIVERY_RECEIPT" and self._key is not None:
                        send_payload = create_delivery_receipt(
                            key=self._key,
                            agent_run_id=str(payload["agent_run_id"]),
                            run_step_id=str(payload["run_step_id"]),
                            attachment_id=str(payload["attachment_id"]),
                            attachment_epoch=int(payload["attachment_epoch"]),
                            edge_transaction_id=str(payload["edge_transaction_id"]),
                            candidate_sha256=str(payload["candidate_sha256"]),
                            last_delivered_event_offset=int(payload["last_delivered_event_offset"]),
                            terminal_observed=True,
                        )
                        if send_payload.get("receipt_hash") != payload.get("receipt_hash"):
                            self.tracker.inc("durable_delivery_receipt_rebuild_mismatch_total")
                            break
                    elif payload.get("kind") == "DETACH" and self._key is not None:
                        send_payload = create_detach(
                            key=self._key,
                            agent_run_id=str(payload["agent_run_id"]),
                            run_step_id=str(payload["run_step_id"]),
                            attachment_id=str(payload["attachment_id"]),
                            attachment_epoch=int(payload["attachment_epoch"]),
                            edge_transaction_id=str(payload["edge_transaction_id"]),
                            reason=str(payload["reason"]),
                            last_delivered_event_offset=int(payload.get("last_delivered_event_offset") or 0),
                        )
                    elif payload.get("kind") == "DETACH_BY_EDGE" and self._key is not None:
                        send_payload = create_prebind_detach(
                            key=self._key,
                            edge_transaction_id=str(payload["edge_transaction_id"]),
                            reason=str(payload["reason"]),
                        )
                    try:
                        response = await client.post(path, json=send_payload)
                        if 200 <= response.status_code < 300:
                            delivered = True
                            self.tracker.inc("transport_control_delivered_total")
                            if attempt > 1:
                                self.tracker.inc("transport_control_retry_success_total")
                            break
                        self.tracker.inc("transport_control_http_error_total")
                        # Auth/identity conflicts are permanent for this signed
                        # control. Retry only server-side/transient failures.
                        if response.status_code < 500:
                            break
                    except Exception:
                        self.tracker.inc("transport_control_delivery_error_total")
                    if attempt < 3:
                        self.tracker.inc("transport_control_retry_total")
                        await asyncio.sleep(0.1 * attempt)
                if not delivered:
                    self.tracker.inc("transport_control_exhausted_total")
                # Control-plane loss must not retroactively fail already-delivered
                # Cursor bytes. Deadlines/janitors remain the liveness fallback.
            finally:
                queue.task_done()


edge_transport_tracker = EdgeTransportTracker()
edge_transport_bus = EdgeTransportControlBus(edge_transport_tracker)
