from __future__ import annotations

from dataclasses import dataclass, asdict
from typing import Any, Mapping

BUILD_ID = "unified-gateway-tool-effect"

_VALID_TRI = {"YES", "NO", "UNKNOWN"}
_VALID_SOURCE = {"LOCAL_POLICY", "VERIFIED_ADAPTER", "MCP_HINT", "HEURISTIC", "UNKNOWN"}
_VALID_AUTHORITY = {"HARD", "ADVISORY"}


@dataclass(frozen=True)
class ToolEffectProfile:
    mutation: str = "UNKNOWN"
    idempotency: str = "UNKNOWN"
    destructive: str = "UNKNOWN"
    open_world: str = "UNKNOWN"
    source: str = "UNKNOWN"
    authority: str = "ADVISORY"

    def __post_init__(self) -> None:
        for name in ("mutation", "idempotency", "destructive", "open_world"):
            if getattr(self, name) not in _VALID_TRI:
                raise ValueError(f"invalid ToolEffectProfile {name}")
        if self.source not in _VALID_SOURCE or self.authority not in _VALID_AUTHORITY:
            raise ValueError("invalid ToolEffectProfile source/authority")
        if self.authority == "HARD" and self.source not in {"LOCAL_POLICY", "VERIFIED_ADAPTER"}:
            raise ValueError("only LOCAL_POLICY/VERIFIED_ADAPTER may establish HARD tool effect authority")

    def safe_view(self) -> dict[str, str]:
        return asdict(self)


def _tri(value: Any) -> str:
    if value is True:
        return "YES"
    if value is False:
        return "NO"
    return "UNKNOWN"


def advisory_profile(tool: Mapping[str, Any]) -> ToolEffectProfile:
    """Extract only advisory metadata from an untrusted client/MCP tool schema.

    MCP annotations and tool-name conventions are hints. They can improve semantic
    review but can never create deterministic duplicate-safety authority.
    """
    annotations = tool.get("annotations") if isinstance(tool.get("annotations"), Mapping) else {}
    if annotations:
        read_only = annotations.get("readOnlyHint")
        return ToolEffectProfile(
            mutation="NO" if read_only is True else ("YES" if read_only is False else "UNKNOWN"),
            idempotency=_tri(annotations.get("idempotentHint")),
            destructive=_tri(annotations.get("destructiveHint")),
            open_world=_tri(annotations.get("openWorldHint")),
            source="MCP_HINT",
            authority="ADVISORY",
        )
    function = tool.get("function") if isinstance(tool.get("function"), Mapping) else {}
    name = function.get("name") if isinstance(function.get("name"), str) else ""
    lowered = name.casefold()
    if lowered.startswith(("get_", "read_", "list_", "search_", "fetch_", "inspect_")):
        return ToolEffectProfile(mutation="NO", source="HEURISTIC", authority="ADVISORY")
    return ToolEffectProfile()


def profiles_for_request(request: Mapping[str, Any]) -> dict[str, dict[str, str]]:
    out: dict[str, dict[str, str]] = {}
    tools = request.get("tools") if isinstance(request.get("tools"), list) else []
    for tool in tools:
        if not isinstance(tool, Mapping):
            continue
        function = tool.get("function") if isinstance(tool.get("function"), Mapping) else {}
        name = function.get("name") if isinstance(function.get("name"), str) else None
        if name:
            out[name] = advisory_profile(tool).safe_view()
    return out


def hard_duplicate_hold_allowed(profile: ToolEffectProfile, *, prior_success_confirmed: bool) -> bool:
    return bool(
        profile.authority == "HARD"
        and profile.mutation == "YES"
        and profile.idempotency == "NO"
        and prior_success_confirmed
    )
