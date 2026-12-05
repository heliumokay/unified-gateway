from __future__ import annotations

from enum import Enum


BUILD_ID = "unified-gateway-egress-transport"


class DispatchOutcome(str, Enum):
    """Conservative outcome of one HTTP egress attempt.

    NOT_DISPATCHED is positive proof that no HTTP request bytes were handed to
    the connected transport.  UNKNOWN_DISPATCH means transmission may have
    begun but no authoritative HTTP response headers were received.
    """

    NOT_DISPATCHED = "NOT_DISPATCHED"
    UNKNOWN_DISPATCH = "UNKNOWN_DISPATCH"
    RESPONSE_INCOMPLETE = "RESPONSE_INCOMPLETE"
    RESPONSE_COMPLETE = "RESPONSE_COMPLETE"


class EgressTransportError(RuntimeError):
    def __init__(self, *, outcome: DispatchOutcome, phase: str, cause: BaseException) -> None:
        self.outcome = DispatchOutcome(outcome)
        self.phase = str(phase)
        self.cause_type = type(cause).__name__
        super().__init__(f"egress transport {self.outcome.value} during {self.phase}")


def not_dispatched(*, phase: str, cause: BaseException) -> EgressTransportError:
    return EgressTransportError(
        outcome=DispatchOutcome.NOT_DISPATCHED,
        phase=phase,
        cause=cause,
    )


def unknown_dispatch(*, phase: str, cause: BaseException) -> EgressTransportError:
    return EgressTransportError(
        outcome=DispatchOutcome.UNKNOWN_DISPATCH,
        phase=phase,
        cause=cause,
    )


def response_incomplete(*, phase: str, cause: BaseException) -> EgressTransportError:
    return EgressTransportError(
        outcome=DispatchOutcome.RESPONSE_INCOMPLETE,
        phase=phase,
        cause=cause,
    )
