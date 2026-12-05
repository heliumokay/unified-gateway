from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, asdict
from typing import Any, Iterable, Mapping

BUILD_ID = "unified-gateway-finalize-projection"
SCHEMA_VERSION = "finalize-projection/1"
HARD_TOKEN_BOUND = 8192
MAX_GOAL_CHARS = 4096
MAX_FACT_CHARS = 2048
MAX_INCIDENT_CHARS = 2048
MAX_UNRESOLVED = 32
MAX_FACTS = 24
MAX_ARTIFACTS = 24
MAX_BLOCKERS = 16


class ProjectionTooLarge(ValueError):
    code = "FINALIZE_PROJECTION_BOUND_EXCEEDED"


@dataclass(frozen=True)
class CatalogEntry:
    ref: str
    kind: str
    text: str
    requires_user_input: bool = False


@dataclass(frozen=True)
class FinalizeProjection:
    schema_version: str
    latest_user_goal_ref: str
    verified_fact_refs: tuple[str, ...]
    artifact_state_refs: tuple[str, ...]
    blocker_refs: tuple[str, ...]
    incident_summary: str
    unresolved_refs: tuple[str, ...]
    catalog: tuple[CatalogEntry, ...]

    def catalog_map(self) -> dict[str, CatalogEntry]:
        return {item.ref: item for item in self.catalog}

    def public_view(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "latest_user_goal_ref": self.latest_user_goal_ref,
            "verified_fact_refs": list(self.verified_fact_refs),
            "artifact_state_refs": list(self.artifact_state_refs),
            "blocker_refs": list(self.blocker_refs),
            "incident_summary": self.incident_summary,
            "unresolved_refs": list(self.unresolved_refs),
            "catalog": [asdict(x) for x in self.catalog],
        }

    def with_blockers(
        self,
        *,
        reason_codes: Iterable[str],
        incident_summary: str | None = None,
        requires_user_input: bool = False,
    ) -> "FinalizeProjection":
        entries = list(self.catalog)
        refs = list(self.blocker_refs)
        existing = {entry.ref for entry in entries}
        for raw in reason_codes:
            code = str(raw).strip()[:128]
            if not code:
                continue
            digest = hashlib.sha256(code.encode("utf-8")).hexdigest()[:20]
            ref = f"blocker:{digest}"
            if ref not in existing:
                entries.append(CatalogEntry(
                    ref=ref,
                    kind="blocker",
                    text=_blocker_text(code),
                    requires_user_input=requires_user_input or code in USER_INPUT_BLOCKER_CODES,
                ))
                existing.add(ref)
            if ref not in refs:
                refs.append(ref)
            if len(refs) >= MAX_BLOCKERS:
                break
        value = FinalizeProjection(
            schema_version=self.schema_version,
            latest_user_goal_ref=self.latest_user_goal_ref,
            verified_fact_refs=self.verified_fact_refs,
            artifact_state_refs=self.artifact_state_refs,
            blocker_refs=tuple(refs[:MAX_BLOCKERS]),
            incident_summary=(incident_summary if incident_summary is not None else self.incident_summary)[:MAX_INCIDENT_CHARS],
            unresolved_refs=self.unresolved_refs,
            catalog=tuple(entries[: 1 + MAX_FACTS + MAX_ARTIFACTS + MAX_BLOCKERS]),
        )
        _enforce_bound(value)
        return value


USER_INPUT_BLOCKER_CODES = {
    "USER_INPUT_REQUIRED",
    "MISSING_REQUIRED_USER_INPUT",
    "BLOCKED_REQUIRES_USER_INPUT",
}

_BLOCKER_TEXT = {
    "NO_PROGRESS": "The run could not verify further material progress within the bounded recovery policy.",
    "PRIMARY_GENERATION_BUDGET_EXHAUSTED": "The bounded Primary generation budget was exhausted before a publishable result was verified.",
    "RECOVERY_TAIL_BUDGET_UNAVAILABLE": "Remaining RunStep budget was reserved for safe finalization instead of starting a doomed recovery call.",
    "RECOVERY_EXHAUSTED": "The bounded recovery budget was exhausted without a verified publishable result.",
    "CRITIC_TIMEOUT": "Semantic validation timed out; unverified candidate text was not published.",
    "CRITIC_PROTOCOL_FAILURE": "Semantic validation failed its protocol contract; unverified candidate text was not published.",
    "CRITIC_CAPACITY_UNAVAILABLE": "Semantic validation capacity was unavailable for this RunStep.",
}


def _blocker_text(code: str) -> str:
    return _BLOCKER_TEXT.get(code, f"The run stopped at a verified blocker ({code}).")[:512]


def _canonical(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")


def _sha(value: Any) -> str:
    return hashlib.sha256(_canonical(value)).hexdigest()


def estimate_tokens(value: Any) -> int:
    return (len(_canonical(value)) + 3) // 4


def _content_text(content: Any, limit: int) -> str:
    if isinstance(content, str):
        return content[:limit]
    if isinstance(content, list):
        parts: list[str] = []
        for item in content:
            if not isinstance(item, dict):
                continue
            if item.get("type") == "text" and isinstance(item.get("text"), str):
                parts.append(item["text"])
            elif isinstance(item.get("content"), str):
                parts.append(item["content"])
            if sum(len(x) for x in parts) >= limit:
                break
        return "\n".join(parts)[:limit]
    if content is None:
        return ""
    return json.dumps(content, ensure_ascii=False, separators=(",", ":"), default=str)[:limit]


def _latest_user_goal(messages: list[Any]) -> str:
    for message in reversed(messages):
        if isinstance(message, dict) and message.get("role") == "user":
            text = _content_text(message.get("content"), MAX_GOAL_CHARS).strip()
            if text:
                return text
    return "Current user goal"


def _verified_frontier_texts(messages: list[Any], verified_tool_results: Iterable[Mapping[str, Any]]) -> list[tuple[str, str]]:
    verified: dict[tuple[str, str], int] = {}
    for idx, item in enumerate(verified_tool_results):
        if not isinstance(item, Mapping) or item.get("authority") != "deterministic-tool-owner":
            continue
        call_hash = item.get("tool_call_id_sha256")
        result_hash = item.get("result_sha256")
        if isinstance(call_hash, str) and len(call_hash) == 64 and isinstance(result_hash, str) and len(result_hash) == 64:
            verified[(call_hash.lower(), result_hash.lower())] = idx
    if not verified:
        return []

    out: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()
    # Only verified result identities become facts. Scanning is done once at RunStep
    # setup, never when FINALIZE is triggered.
    for message in messages:
        if not isinstance(message, dict) or message.get("role") != "tool":
            continue
        tool_call_id = message.get("tool_call_id")
        if not isinstance(tool_call_id, str) or not tool_call_id:
            continue
        identity = (
            hashlib.sha256(tool_call_id.encode("utf-8")).hexdigest(),
            _sha(message.get("content")),
        )
        if identity not in verified or identity in seen:
            continue
        seen.add(identity)
        idx = verified[identity]
        ref = f"fact:verified_tool_result:{idx}"
        text = _content_text(message.get("content"), MAX_FACT_CHARS).strip()
        if not text:
            text = f"Verified tool result {identity[1][:16]}"
        out.append((ref, text))
        if len(out) >= MAX_FACTS:
            break
    return out


def build_projection(
    request: Mapping[str, Any],
    *,
    verified_tool_results: Iterable[Mapping[str, Any]],
    incident_summary: str = "",
    artifact_entries: Iterable[tuple[str, str]] = (),
    unresolved_refs: Iterable[str] = (),
    hard_token_bound: int = HARD_TOKEN_BOUND,
    goal_text: str | None = None,
) -> FinalizeProjection:
    messages = request.get("messages") if isinstance(request.get("messages"), list) else []
    # An explicit goal is the shared snapshot's review text. The last-user
    # fallback remains only for callers that have not been given that snapshot.
    if goal_text is None:
        goal_text = _latest_user_goal(messages)
    else:
        goal_text = str(goal_text)
        if len(goal_text) > 8192:
            raise ProjectionTooLarge(ProjectionTooLarge.code)
    goal_ref = "goal:latest-user"
    catalog: list[CatalogEntry] = [CatalogEntry(goal_ref, "goal", goal_text)]

    fact_refs: list[str] = []
    for ref, text in _verified_frontier_texts(messages, verified_tool_results):
        fact_refs.append(ref)
        catalog.append(CatalogEntry(ref, "fact", text[:MAX_FACT_CHARS]))

    artifact_refs: list[str] = []
    for raw_ref, raw_text in artifact_entries:
        ref = str(raw_ref)[:256]
        if not ref or ref in artifact_refs:
            continue
        artifact_refs.append(ref)
        catalog.append(CatalogEntry(ref, "artifact", str(raw_text)[:MAX_FACT_CHARS]))
        if len(artifact_refs) >= MAX_ARTIFACTS:
            break

    value = FinalizeProjection(
        schema_version=SCHEMA_VERSION,
        latest_user_goal_ref=goal_ref,
        verified_fact_refs=tuple(fact_refs),
        artifact_state_refs=tuple(artifact_refs),
        blocker_refs=(),
        incident_summary=str(incident_summary)[:MAX_INCIDENT_CHARS],
        unresolved_refs=tuple(dict.fromkeys(str(x)[:256] for x in unresolved_refs if str(x)))[:MAX_UNRESOLVED],
        catalog=tuple(catalog),
    )
    _enforce_bound(value, hard_token_bound)
    return value


def _enforce_bound(value: FinalizeProjection, hard_token_bound: int = HARD_TOKEN_BOUND) -> None:
    if estimate_tokens(value.public_view()) > int(hard_token_bound):
        raise ProjectionTooLarge(ProjectionTooLarge.code)


def bounded_request_template(request: Mapping[str, Any]) -> dict[str, Any]:
    """Keep only bounded generation metadata needed to construct FINALIZE later.

    Messages, tools, response_format, streaming controls and Gateway private fields
    are intentionally excluded so FINALIZE construction never has to reparse or
    copy the raw transcript.
    """
    allowed = ("model", "seed", "user")
    out: dict[str, Any] = {}
    for key in allowed:
        value = request.get(key)
        if value is None:
            continue
        if isinstance(value, str):
            out[key] = value[:1024]
        elif isinstance(value, (int, float, bool)):
            out[key] = value
    # Client output caps are generation metadata. Dropping them here is what
    # let FINALIZE manufacture a larger cap later. Transcript fields stay out.
    for key in ("max_tokens", "max_completion_tokens"):
        value = request.get(key)
        if isinstance(value, int) and not isinstance(value, bool) and value > 0:
            out[key] = value
    return out
