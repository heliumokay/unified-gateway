"""Pass publication descriptors from the execution worker to the HTTP handler. The
handler owns the socket and performs the write; a detached handler can serve the
authorized result from the spool."""
from __future__ import annotations
import threading
from dataclasses import dataclass, field
from typing import Any, Optional


@dataclass
class DeliveryDescriptor:
    """Transport-agnostic result of the execution loop (worker → handler)."""
    kind: str                          # "authorized" | "control" | "error"
    status: int = 0                    # HTTP status code
    body: bytes = b""                 # response body (JSON or candidate bytes)
    headers: list[tuple[str, str]] = field(default_factory=list)
    # For kind="authorized": the committed publication (spool-bound).
    publication: Any = None
    # For kind="error": typed error code.
    error_code: str | None = None
    # Whether the stream handshake was started (for reattach fidelity).
    stream_handshake_started: bool = False
    # Set to True once the Handler has performed the HTTP write (or spooled).
    delivered: bool = False
    # Final settlement state: "DELIVERED" | "DETACHED_OR_FENCED" | "SPOOLED"
    settlement: str = "PENDING"


class DeliverySink:
    """Transport-agnostic handoff between execution worker and HTTP handler.

    The worker calls `record(descriptor)` exactly once at its terminal site.
    The handler calls `wait_for_delivery(timeout)` then reads `descriptor`
    and performs the HTTP write (or spool/detach if the handler is gone).

    Thread-safety: `record` and `wait_for_delivery` are safe across threads
    (single producer, single consumer, Event-based notification).
    """

    def __init__(self) -> None:
        self._desc: Optional[DeliveryDescriptor] = None
        self._event = threading.Event()

    def record(self, desc: DeliveryDescriptor) -> None:
        """Worker: record the terminal delivery descriptor (exactly once)."""
        self._desc = desc
        self._event.set()

    def wait_for_delivery(self, timeout: float | None = None) -> bool:
        """Handler: block until the worker records a descriptor.

        Returns True if a descriptor is available within the timeout.
        """
        return self._event.wait(timeout)

    @property
    def descriptor(self) -> Optional[DeliveryDescriptor]:
        return self._desc

    @property
    def ready(self) -> bool:
        return self._event.is_set()

    def mark_delivered(self, settlement: str = "DELIVERED") -> None:
        """Handler: mark the descriptor as delivered/settled."""
        if self._desc is not None:
            self._desc.delivered = True
            self._desc.settlement = settlement
