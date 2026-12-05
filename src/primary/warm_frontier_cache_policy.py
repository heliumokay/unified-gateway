from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Any

POLICY = "p1-v1.1.6-backend-cache-arbitration"
ENV_NAME = "PRIMARY_CACHE_SLOT_AFFINITY_MODE"
_ALLOWED = {"backend_auto", "legacy_pin"}


@dataclass(frozen=True, slots=True)
class CacheSlotAffinitySettings:
    mode: str

    @classmethod
    def from_env(cls) -> "CacheSlotAffinitySettings":
        mode = os.environ.get(ENV_NAME, "backend_auto").strip().lower()
        if mode not in _ALLOWED:
            raise ValueError(
                f"{ENV_NAME} must be one of {sorted(_ALLOWED)}; got {mode!r}"
            )
        return cls(mode=mode)

    @property
    def backend_selects_slot(self) -> bool:
        return self.mode == "backend_auto"

    def safe_status(self) -> dict[str, Any]:
        return {
            "policy": POLICY,
            "mode": self.mode,
            "backend_selects_slot": self.backend_selects_slot,
            "client_slot_authority": False,
            "semantic_authority": False,
            "tool_execution_authority": False,
            "reason": (
                "llama.cpp selects the cache slot; controller token-LCP evidence remains "
                "admission telemetry only"
                if self.backend_selects_slot
                else "legacy exact-slot pinning retained only for explicit rollback"
            ),
        }


def shape_cache_request(
    backend_obj: dict[str, Any],
    *,
    settings: CacheSlotAffinitySettings,
    stable_slot_id: int | None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Apply the cache-routing policy without changing semantic request content.

    ``cache_prompt`` remains enabled.  In ``backend_auto`` mode every explicit
    ``id_slot`` is removed so the raw llama.cpp scheduler can select the best
    compatible prompt cache for the *complete* request, including its fresh
    final-user frontier.  The controller may still observe a stable LCP and
    report which slot it would previously have pinned, but that observation is
    never slot-selection authority.
    """

    shaped = dict(backend_obj)
    client_supplied_slot = shaped.pop("id_slot", None)
    shaped["cache_prompt"] = True

    would_pin = (
        int(stable_slot_id)
        if isinstance(stable_slot_id, int) and not isinstance(stable_slot_id, bool)
        else None
    )
    pinned: int | None = None
    if settings.mode == "legacy_pin" and would_pin is not None:
        shaped["id_slot"] = would_pin
        pinned = would_pin

    return shaped, {
        "cache_slot_affinity_policy": POLICY,
        "cache_slot_affinity_mode": settings.mode,
        "backend_selects_slot": settings.backend_selects_slot,
        "would_pin_slot_id": would_pin,
        "pinned_slot_id": pinned,
        "client_id_slot_suppressed": client_supplied_slot is not None,
    }
