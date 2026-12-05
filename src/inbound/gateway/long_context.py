from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import os
import re
from typing import Any

from .p1_context_inventory import (
    ContextCategory,
    classify_message,
    classify_tool_chain,
    stable_hash,
)


def _recent_protected_groups_default() -> int:
    raw = os.getenv("P1_RECENT_RAW_GROUPS", "4").strip()
    try:
        value = int(raw)
    except ValueError as exc:
        raise RuntimeError("P1_RECENT_RAW_GROUPS must be an integer") from exc
    if not 0 <= value <= 64:
        raise RuntimeError("P1_RECENT_RAW_GROUPS must be between 0 and 64")
    return value


RECENT_PROTECTED_GROUPS = _recent_protected_groups_default()
_INJECTION_MARKERS = (
    "<rules", "</rules", "<skills", "</skills", "<mcp", "</mcp",
    "<subagent", "</subagent", "begin rules", "begin skills", "begin mcp",
    "begin subagent", "project instructions", "workspace instructions",
)
_HARD_CONSTRAINT_RE = re.compile(
    r"\b(must(?:\s+not)?|never|do\s+not|don't|required|forbidden|prohibited|shall(?:\s+not)?|cannot|can't)\b",
    re.IGNORECASE,
)
# Exact literals inside otherwise compressible historical conversation are not a
# reason to freeze an entire message.  They are validated against the source-
# cited semantic contract instead.  This prevents log/ID-heavy histories from
# making long-context restructuring impossible while still fail-closing on a
# lost path/marker/identifier.
_URL_RE = re.compile(r"https?://[^\s\]\[(){}<>\"']+")
_PATH_RE = re.compile(r"(?:/[A-Za-z0-9._-]+){2,}")
_RETRIEVAL_MARKER_RE = re.compile(r"(?i:retrieval_marker)\s*=\s*([^\s,;]+)")
_UPPER_ID_RE = re.compile(r"\b[A-Z][A-Z0-9_.:-]{7,}\b")
_GRAPH_REASONING_KEYS = {
    "reasoning", "reasoning_content", "thinking", "thinking_content",
    "continuation_token", "reasoning_id", "reasoning_token",
    "execution_id", "node_id", "parent_node_id", "subagent_id",
    "branch_id", "conversation_branch_id", "agent_id",
}


class LongContextError(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class ConversationGroup:
    indices: tuple[int, ...]
    source_ids: tuple[str, ...]
    byte_length: int
    protected: bool
    reason: str
    category: str = "conversation"
    confidence: str = "high"
    compression_authorized: bool = False

    @property
    def first_index(self) -> int:
        return self.indices[0]


@dataclass(frozen=True, slots=True)
class LongContextPlan:
    selected_indices: tuple[int, ...]
    selected_source_ids: tuple[str, ...]
    selected_groups: int
    selected_messages: int
    candidate_groups: int
    target_prompt_tokens: int
    original_prompt_tokens: int
    removed_only_prompt_tokens: int


def _json_bytes(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")


def _content_text(value: Any) -> str:
    if isinstance(value, str):
        return value
    if isinstance(value, list):
        parts: list[str] = []
        for item in value:
            if isinstance(item, dict) and isinstance(item.get("text"), str):
                parts.append(item["text"])
        return "".join(parts)
    return ""


def _walk_has_key(value: Any, keys: set[str]) -> bool:
    if isinstance(value, dict):
        for key, item in value.items():
            if key in keys and item not in (None, "", [], {}, False):
                return True
            if isinstance(item, (dict, list)) and _walk_has_key(item, keys):
                return True
    elif isinstance(value, list):
        return any(_walk_has_key(item, keys) for item in value)
    return False


def _message_requires_raw_preservation(message: dict[str, Any]) -> str | None:
    classification = classify_message(message)
    if classification.compressible:
        return None
    return f"context_category:{classification.category.value}:{classification.reason}"


def exact_anchors(value: Any) -> tuple[str, ...]:
    """Return bounded high-signal literals that a semantic summary must retain.

    Deliberately ignore synthetic/log-style CTX-* row identifiers.  They are
    useful filler identities, not durable project facts.  Retrieval markers,
    paths, URLs and non-CTX uppercase identifiers remain exact literals.
    """
    text = _content_text(value)
    anchors: list[str] = []
    anchors.extend(match.group(1) for match in _RETRIEVAL_MARKER_RE.finditer(text))
    anchors.extend(match.group(0) for match in _URL_RE.finditer(text))
    anchors.extend(match.group(0).rstrip(".,;:") for match in _PATH_RE.finditer(text))
    for match in _UPPER_ID_RE.finditer(text):
        token = match.group(0)
        if token.startswith("CTX-"):
            continue
        # Generic protocol words add no preservation value by themselves.
        if token in {"HTTP", "HTTPS", "JSON", "OPENAI", "PRIMARY", "INBOUND", "OUTBOUND"}:
            continue
        anchors.append(token)
    # Stable de-duplication and a hard bound prevent pathological log lines from
    # inflating the semantic contract.  Exceeding the bound fails closed rather
    # than silently dropping literals.
    out: list[str] = []
    seen: set[str] = set()
    for anchor in anchors:
        if anchor not in seen:
            out.append(anchor)
            seen.add(anchor)
    if len(out) > 256:
        raise LongContextError("selected conversation contains more than 256 exact anchors")
    return tuple(out)


def exact_anchor_sources_for_indices(
    messages: list[dict[str, Any]], selected_indices: set[int]
) -> tuple[tuple[str, str], ...]:
    """Return de-duplicated exact literals with deterministic source provenance."""
    out: list[tuple[str, str]] = []
    seen: set[str] = set()
    for index in sorted(selected_indices):
        for anchor in exact_anchors(messages[index].get("content")):
            if anchor not in seen:
                out.append((f"m{index:05d}", anchor))
                seen.add(anchor)
    if len(out) > 512:
        raise LongContextError("selected conversation contains more than 512 exact anchors across the plan")
    return tuple(out)


def exact_anchors_for_indices(messages: list[dict[str, Any]], selected_indices: set[int]) -> tuple[str, ...]:
    return tuple(anchor for _source_id, anchor in exact_anchor_sources_for_indices(messages, selected_indices))


def _tool_call_ids(message: dict[str, Any]) -> list[str]:
    if message.get("role") != "assistant" or not isinstance(message.get("tool_calls"), list):
        return []
    out: list[str] = []
    for call in message["tool_calls"]:
        if isinstance(call, dict) and isinstance(call.get("id"), str) and call["id"]:
            out.append(call["id"])
    return out


def build_legacy_conversation_groups(messages: list[dict[str, Any]], *, recent_protected_groups: int = RECENT_PROTECTED_GROUPS) -> list[ConversationGroup]:
    if not messages:
        return []
    last_user = next((i for i in range(len(messages) - 1, -1, -1) if messages[i].get("role") == "user"), -1)
    results_by_id: dict[str, list[int]] = {}
    for index, message in enumerate(messages):
        if message.get("role") == "tool" and isinstance(message.get("tool_call_id"), str):
            results_by_id.setdefault(message["tool_call_id"], []).append(index)

    consumed: set[int] = set()
    groups: list[ConversationGroup] = []
    for index, message in enumerate(messages):
        if index in consumed:
            continue
        role = message.get("role")
        call_ids = _tool_call_ids(message)
        if call_ids:
            result_indices: list[int] = []
            complete = True
            for call_id in call_ids:
                matches = results_by_id.get(call_id, [])
                if not matches:
                    complete = False
                    continue
                result_indices.extend(matches)
            indices = tuple(sorted({index, *result_indices}))
            consumed.update(indices)
            contiguous = indices == tuple(range(indices[0], indices[-1] + 1))
            raw_reason = _message_requires_raw_preservation(message)
            protected = not complete or not contiguous or raw_reason is not None
            reason = raw_reason or ("open_tool_chain" if not complete else "noncontiguous_tool_chain" if not contiguous else "complete_tool_chain")
            groups.append(ConversationGroup(
                indices=indices,
                source_ids=tuple(f"m{i:05d}" for i in indices),
                byte_length=sum(len(_json_bytes(messages[i])) + 256 for i in indices),
                protected=protected,
                reason=reason,
            ))
            continue

        raw_reason = _message_requires_raw_preservation(message)
        protected = raw_reason is not None
        reason = raw_reason or "historical_conversation"
        if role == "tool":
            protected = True
            reason = "unbound_or_external_tool_result"
        if index == last_user:
            protected = True
            reason = "current_user"
        groups.append(ConversationGroup(
            indices=(index,),
            source_ids=(f"m{index:05d}",),
            byte_length=len(_json_bytes(message)) + 256,
            protected=protected,
            reason=reason,
        ))

    # Keep a bounded recent working set raw.  This is applied after structural
    # protection so it never weakens a stronger reason above.
    eligible_positions = [i for i, group in enumerate(groups) if not group.protected and group.first_index < last_user]
    if recent_protected_groups > 0:
        for pos in eligible_positions[-recent_protected_groups:]:
            group = groups[pos]
            groups[pos] = ConversationGroup(
                indices=group.indices,
                source_ids=group.source_ids,
                byte_length=group.byte_length,
                protected=True,
                reason="recent_working_set",
            )
    return groups



def _strict_turn_group(
    messages: list[dict[str, Any]],
    indices: tuple[int, ...],
    *,
    last_user: int,
) -> ConversationGroup:
    source_ids = tuple(f"m{i:05d}" for i in indices)
    byte_length = sum(len(_json_bytes(messages[i])) + 256 for i in indices)
    first = indices[0]
    if first == last_user:
        return ConversationGroup(
            indices, source_ids, byte_length, True, "current_user",
            ContextCategory.CONVERSATION.value, "protocol", False,
        )
    roles = [str(messages[i].get("role") or "").lower() for i in indices]
    if not roles or roles[0] != "user" or "assistant" not in roles:
        return ConversationGroup(
            indices, source_ids, byte_length, True, "unclosed_or_nonconversation_turn",
            ContextCategory.UNKNOWN_PROTECTED.value, "low", False,
        )

    call_ids: list[str] = []
    result_ids: list[str] = []
    for i in indices:
        message = messages[i]
        role = str(message.get("role") or "").lower()
        if role == "assistant" and isinstance(message.get("tool_calls"), list) and message.get("tool_calls"):
            call_ids.extend(_tool_call_ids(message))
            continue
        if role == "tool":
            call_id = message.get("tool_call_id")
            if not isinstance(call_id, str) or not call_id:
                return ConversationGroup(
                    indices, source_ids, byte_length, True, "unbound_tool_result",
                    ContextCategory.UNKNOWN_PROTECTED.value, "protocol", False,
                )
            result_ids.append(call_id)
            continue
        classification = classify_message(message)
        if not classification.compressible:
            return ConversationGroup(
                indices, source_ids, byte_length, True,
                f"context_category:{classification.category.value}:{classification.reason}",
                classification.category.value, classification.confidence.value, False,
            )

    if len(call_ids) != len(set(call_ids)) or len(result_ids) != len(set(result_ids)):
        return ConversationGroup(
            indices, source_ids, byte_length, True, "duplicate_tool_identity",
            ContextCategory.UNKNOWN_PROTECTED.value, "protocol", False,
        )
    if set(call_ids) != set(result_ids):
        return ConversationGroup(
            indices, source_ids, byte_length, True, "open_or_unbound_tool_chain",
            ContextCategory.UNKNOWN_PROTECTED.value, "protocol", False,
        )
    if call_ids:
        tool_classification = classify_tool_chain(
            [messages[i] for i in indices if str(messages[i].get("role") or "").lower() in {"assistant", "tool"}],
            complete=True,
            contiguous=True,
        )
        if not tool_classification.compressible:
            return ConversationGroup(
                indices, source_ids, byte_length, True,
                f"context_category:{tool_classification.category.value}:{tool_classification.reason}",
                tool_classification.category.value, tool_classification.confidence.value, False,
            )
        category = ContextCategory.CONVERSATION_TOOL_CHAIN.value
    else:
        category = ContextCategory.CONVERSATION.value
    return ConversationGroup(
        indices, source_ids, byte_length, False, "closed_high_confidence_conversation_turn",
        category, "high", True,
    )


def build_strict_conversation_groups(
    messages: list[dict[str, Any]],
    *,
    recent_protected_groups: int = RECENT_PROTECTED_GROUPS,
) -> list[ConversationGroup]:
    if not messages:
        return []
    last_user = next(
        (i for i in range(len(messages) - 1, -1, -1) if messages[i].get("role") == "user"),
        -1,
    )
    groups: list[ConversationGroup] = []
    i = 0
    while i < len(messages):
        role = str(messages[i].get("role") or "").lower()
        if role != "user":
            classification = classify_message(messages[i])
            groups.append(ConversationGroup(
                indices=(i,),
                source_ids=(f"m{i:05d}",),
                byte_length=len(_json_bytes(messages[i])) + 256,
                protected=True,
                reason=f"context_category:{classification.category.value}:{classification.reason}",
                category=classification.category.value,
                confidence=classification.confidence.value,
                compression_authorized=False,
            ))
            i += 1
            continue
        j = i + 1
        while j < len(messages) and str(messages[j].get("role") or "").lower() not in {"user", "system", "developer"}:
            j += 1
        indices = tuple(range(i, j))
        groups.append(_strict_turn_group(messages, indices, last_user=last_user))
        i = j

    eligible_positions = [
        pos for pos, group in enumerate(groups)
        if group.compression_authorized and not group.protected
    ]
    if recent_protected_groups > 0:
        for pos in eligible_positions[-recent_protected_groups:]:
            group = groups[pos]
            groups[pos] = ConversationGroup(
                indices=group.indices,
                source_ids=group.source_ids,
                byte_length=group.byte_length,
                protected=True,
                reason="recent_working_set",
                category=group.category,
                confidence=group.confidence,
                compression_authorized=False,
            )
    return groups


def build_conversation_groups(
    messages: list[dict[str, Any]],
    *,
    recent_protected_groups: int = RECENT_PROTECTED_GROUPS,
) -> list[ConversationGroup]:
    # The strict compiler runs in overflow_only mode. The fallback retains
    # the audited legacy behavior for rollback/offline comparison, never as a
    # production Enforce bypass.
    import os
    mode = os.getenv("P1_CONTEXT_MODE", "off").strip().lower()
    if mode in {"overflow_only", "overflow-only"}:
        return build_strict_conversation_groups(
            messages, recent_protected_groups=recent_protected_groups
        )
    return build_legacy_conversation_groups(
        messages, recent_protected_groups=recent_protected_groups
    )

def candidate_groups(messages: list[dict[str, Any]]) -> list[ConversationGroup]:
    return [group for group in build_conversation_groups(messages) if not group.protected]


def selected_groups(messages: list[dict[str, Any]], selected_indices: set[int]) -> list[ConversationGroup]:
    """Map an already-authorized selection to structural ConversationGroups.

    Candidate recency is planner policy.  At this stage selection has already
    passed planner authorization, so only structural/authority protection and
    complete-group membership are validation authority.
    """
    selected: list[ConversationGroup] = []
    for group in build_conversation_groups(messages, recent_protected_groups=0):
        if any(index in selected_indices for index in group.indices):
            if (
                group.protected
                or any(index not in selected_indices for index in group.indices)
                or (
                    __import__("os").getenv("P1_CONTEXT_MODE", "off").strip().lower() in {"overflow_only", "overflow-only"}
                    and not group.compression_authorized
                )
            ):
                raise LongContextError("selected group is protected, non-conversation, or structurally incomplete")
            selected.append(group)
    if {index for group in selected for index in group.indices} != selected_indices:
        raise LongContextError("selected indices do not map exactly to conversation groups")
    return selected


def materialize_without_indices(body: dict[str, Any], selected_indices: set[int]) -> dict[str, Any]:
    messages = body.get("messages")
    if not isinstance(messages, list):
        raise LongContextError("messages must be an array")
    out = dict(body)
    out["messages"] = [message for index, message in enumerate(messages) if index not in selected_indices]
    return out


def validate_materialization(original: dict[str, Any], materialized: dict[str, Any], selected_indices: set[int]) -> None:
    original_messages = original.get("messages")
    materialized_messages = materialized.get("messages")
    if not isinstance(original_messages, list) or not isinstance(materialized_messages, list):
        raise LongContextError("messages missing during materialization validation")

    expected = [message for index, message in enumerate(original_messages) if index not in selected_indices]
    if _json_bytes(expected) != _json_bytes(materialized_messages):
        raise LongContextError("unselected_messages_byte_identical validation failed")

    original_nonmessages = {key: value for key, value in original.items() if key != "messages"}
    materialized_nonmessages = {key: value for key, value in materialized.items() if key != "messages"}
    if _json_bytes(original_nonmessages) != _json_bytes(materialized_nonmessages):
        raise LongContextError("nonmessage_fields_unchanged validation failed")

    if _json_bytes(original.get("tools")) != _json_bytes(materialized.get("tools")):
        raise LongContextError("tools_unchanged validation failed")

    last_user = next((i for i in range(len(original_messages) - 1, -1, -1) if isinstance(original_messages[i], dict) and original_messages[i].get("role") == "user"), -1)
    if last_user in selected_indices:
        raise LongContextError("current_user_protected validation failed")

    # Validation owns structural/authority safety, not the planner's soft
    # recent-working-set quality preference. EVIDENCE_GAIN may deliberately select
    # groups protected only by recency under real capacity pressure.
    groups = build_conversation_groups(
        [m for m in original_messages if isinstance(m, dict)],
        recent_protected_groups=0,
    )
    index_to_group = {index: group for group in groups for index in group.indices}
    for index in selected_indices:
        group = index_to_group.get(index)
        if (
            group is None
            or group.protected
            or (
                __import__("os").getenv("P1_CONTEXT_MODE", "off").strip().lower() in {"overflow_only", "overflow-only"}
                and not group.compression_authorized
            )
        ):
            raise LongContextError("selected_conversation_only validation failed")
        if any(member not in selected_indices for member in group.indices):
            raise LongContextError("selected_complete_tool_chains_atomic validation failed")


def selected_message_source_ids(selected_indices: set[int]) -> tuple[str, ...]:
    return tuple(f"m{index:05d}" for index in sorted(selected_indices))


@dataclass(frozen=True, slots=True)
class ContextInventoryReport:
    policy_generation: str
    message_classifications: tuple[Any, ...]
    strict_groups: tuple[ConversationGroup, ...]
    top_level_tool_count: int
    current_user_index: int
    inventory_sha256: str

    @property
    def compressible_groups(self) -> int:
        return sum(1 for group in self.strict_groups if group.compression_authorized and not group.protected)

    @property
    def unknown_messages(self) -> int:
        return sum(1 for item in self.message_classifications if item.category is ContextCategory.UNKNOWN_PROTECTED)

    def safe_summary(self) -> dict[str, Any]:
        category_counts: dict[str, int] = {}
        for item in self.message_classifications:
            key = item.category.value
            category_counts[key] = category_counts.get(key, 0) + 1
        protected_groups = sum(1 for group in self.strict_groups if group.protected)
        return {
            "schema": "p1-context-inventory/1",
            "policy_generation": self.policy_generation,
            "inventory_sha256": self.inventory_sha256,
            "message_count": len(self.message_classifications),
            "strict_group_count": len(self.strict_groups),
            "compressible_groups": self.compressible_groups,
            "protected_groups": protected_groups,
            "unknown_messages": self.unknown_messages,
            "cursor_summary_messages": category_counts.get(ContextCategory.CURSOR_SUMMARY.value, 0),
            "top_level_tool_count": self.top_level_tool_count,
            "current_user_index": self.current_user_index,
            "category_counts": dict(sorted(category_counts.items())),
            "plaintext_persisted": False,
        }


def build_context_inventory(body: dict[str, Any]) -> ContextInventoryReport:
    from .p1_context_inventory import POLICY_GENERATION

    raw_messages = body.get("messages")
    messages = raw_messages if isinstance(raw_messages, list) else []
    message_dicts = [item if isinstance(item, dict) else {"role": "unknown", "content": None} for item in messages]
    classifications = tuple(classify_message(message) for message in message_dicts)
    current_user_index = next(
        (i for i in range(len(message_dicts) - 1, -1, -1) if message_dicts[i].get("role") == "user"),
        -1,
    )
    # Recency is a quality preference, not compression authority. Inventory
    # reports structural eligibility with recency disabled; the actual planner
    # first keeps the configured recent working set and relaxes it only if real
    # Primary overflow cannot otherwise be resolved.
    strict_groups = tuple(build_strict_conversation_groups(message_dicts, recent_protected_groups=0))
    tools = body.get("tools")
    top_level_tool_count = len(tools) if isinstance(tools, list) else 0
    structural = {
        "policy_generation": POLICY_GENERATION,
        "message_classifications": [item.safe_dict() for item in classifications],
        "groups": [
            {
                "indices": list(group.indices),
                "source_ids": list(group.source_ids),
                "protected": group.protected,
                "reason": group.reason,
                "category": group.category,
                "confidence": group.confidence,
                "compression_authorized": group.compression_authorized,
            }
            for group in strict_groups
        ],
        "message_hashes": [stable_hash(message) for message in message_dicts],
        "tool_hashes": [stable_hash(tool) for tool in tools] if isinstance(tools, list) else [],
        "current_user_index": current_user_index,
    }
    return ContextInventoryReport(
        policy_generation=POLICY_GENERATION,
        message_classifications=classifications,
        strict_groups=strict_groups,
        top_level_tool_count=top_level_tool_count,
        current_user_index=current_user_index,
        inventory_sha256=stable_hash(structural),
    )
