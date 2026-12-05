from __future__ import annotations

from dataclasses import dataclass
from email.message import Message
import math
import time
from typing import Mapping


class DeadlineContractError(ValueError):
    pass


@dataclass(frozen=True)
class ChildBudget:
    parent_deadline: float
    child_deadline: float
    budget_seconds: float
    mandatory_tail_reserve_seconds: float
    transport_guard_seconds: float
    phase_max_lease_seconds: float


def _header(headers: Mapping[str, str] | Message, name: str) -> str | None:
    value = headers.get(name)
    if value is None:
        return None
    text = str(value).strip()
    return text or None


def clamp_client_budget_seconds(
    headers: Mapping[str, str] | Message,
    *,
    configured_max_seconds: float,
    configured_min_seconds: float = 1.0,
    wall_now_seconds: float | None = None,
) -> float:
    """Treat client deadline headers as hints and clamp them to local policy.

    ``X-Request-Timeout-Ms`` is relative. ``X-Request-Deadline-Ms`` is an
    absolute Unix timestamp in milliseconds. Invalid hints never gain
    authority; local policy remains the upper bound.
    """
    maximum = float(configured_max_seconds)
    minimum = float(configured_min_seconds)
    if not math.isfinite(maximum) or not math.isfinite(minimum):
        raise DeadlineContractError("deadline bounds must be finite")
    if minimum <= 0 or maximum < minimum:
        raise DeadlineContractError("invalid deadline bounds")

    relative = _header(headers, "x-request-timeout-ms")
    absolute = _header(headers, "x-request-deadline-ms")
    candidates = [maximum]
    if relative is not None:
        try:
            value = float(relative) / 1000.0
            if math.isfinite(value) and value > 0:
                candidates.append(value)
        except ValueError:
            pass
    if absolute is not None:
        try:
            now = time.time() if wall_now_seconds is None else float(wall_now_seconds)
            value = float(absolute) / 1000.0 - now
            if math.isfinite(value) and value > 0:
                candidates.append(value)
        except ValueError:
            pass
    return max(minimum, min(candidates))


def child_budget(
    *,
    parent_deadline: float,
    phase_max_lease_seconds: float,
    mandatory_tail_reserve_seconds: float,
    transport_guard_seconds: float,
    monotonic_now: float | None = None,
) -> ChildBudget:
    """Derive a strictly decreasing child budget from a parent deadline."""
    now = time.monotonic() if monotonic_now is None else float(monotonic_now)
    values = (
        parent_deadline,
        phase_max_lease_seconds,
        mandatory_tail_reserve_seconds,
        transport_guard_seconds,
        now,
    )
    if not all(math.isfinite(float(value)) for value in values):
        raise DeadlineContractError("deadline values must be finite")
    if phase_max_lease_seconds <= 0:
        raise DeadlineContractError("phase lease must be positive")
    if mandatory_tail_reserve_seconds < 0 or transport_guard_seconds < 0:
        raise DeadlineContractError("deadline reserves must be non-negative")

    deadline = min(
        float(parent_deadline) - float(mandatory_tail_reserve_seconds),
        now + float(phase_max_lease_seconds),
    )
    budget = max(0.0, deadline - now - float(transport_guard_seconds))
    return ChildBudget(
        parent_deadline=float(parent_deadline),
        child_deadline=deadline,
        budget_seconds=budget,
        mandatory_tail_reserve_seconds=float(mandatory_tail_reserve_seconds),
        transport_guard_seconds=float(transport_guard_seconds),
        phase_max_lease_seconds=float(phase_max_lease_seconds),
    )
