from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
import hashlib
import json
import re
from typing import Any, Iterable, Mapping, Sequence


POLICY_GENERATION = "p1-v1.1.0-byok-inventory-overflow-only"


class ContextCategory(str, Enum):
    CURSOR_SYSTEM = "cursor_system"
    DEVELOPER_INSTRUCTION = "developer_instruction"
    TOOL_DEFINITION = "tool_definition"
    RULE = "rule"
    SKILL = "skill"
    MCP_INSTRUCTION = "mcp_instruction"
    MCP_DYNAMIC_TOOL = "mcp_dynamic_tool"
    SUBAGENT_DEFINITION = "subagent_definition"
    CURSOR_SUMMARY = "cursor_summary"
    CONVERSATION = "conversation"
    CONVERSATION_CONSTRAINT = "conversation_constraint"
    CONVERSATION_TOOL_CHAIN = "conversation_tool_chain"
    TOOL_CALL = "tool_call"
    TOOL_RESULT = "tool_result"
    IMAGE = "image"
    ATTACHMENT = "attachment"
    OPAQUE_CONTINUATION = "opaque_continuation"
    UNKNOWN_PROTECTED = "unknown_protected"


class Confidence(str, Enum):
    PROTOCOL = "protocol"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


@dataclass(frozen=True, slots=True)
class Classification:
    category: ContextCategory
    confidence: Confidence
    compressible: bool
    reason: str

    def safe_dict(self) -> dict[str, Any]:
        return {
            "category": self.category.value,
            "confidence": self.confidence.value,
            "compressible": self.compressible,
            "reason": self.reason,
        }


_AUTHORITY_MARKERS: tuple[tuple[ContextCategory, re.Pattern[str]], ...] = (
    (
        ContextCategory.RULE,
        re.compile(
            r"(?is)(?:</?rules?\b|\bbegin\s+(?:project\s+|workspace\s+)?rules?\b|"
            r"\bproject\s+rules?\b|\bworkspace\s+rules?\b|\buser\s+rules?\b)"
        ),
    ),
    (
        ContextCategory.SKILL,
        re.compile(r"(?is)(?:</?skills?\b|\bbegin\s+skills?\b|\bavailable\s+skills?\b)"),
    ),
    (
        ContextCategory.MCP_INSTRUCTION,
        re.compile(
            r"(?is)(?:</?mcp\b|\bbegin\s+mcp\b|\bmcp\s+(?:server|instruction|resource|prompt)s?\b)"
        ),
    ),
    (
        ContextCategory.SUBAGENT_DEFINITION,
        re.compile(
            r"(?is)(?:</?subagents?\b|\bbegin\s+subagents?\b|\bsubagent\s+definitions?\b)"
        ),
    ),
)

_SUMMARY_PREFIX_RE = re.compile(
    r"(?is)^\s*(?:"
    r"<\s*(?:summarized[_ -]?conversation|conversation[_ -]?summary|context[_ -]?summary)\b|"
    r"\[\s*(?:summarized\s+conversation|conversation\s+summary|context\s+summary)\s*\]|"
    r"#{1,6}\s*(?:summarized\s+conversation|conversation\s+summary|context\s+summary)\b|"
    r"(?:this|the\s+following)\s+is\s+(?:a\s+)?summary\s+of\s+(?:the\s+)?(?:conversation|prior\s+messages)|"
    r"summary\s+of\s+(?:the\s+)?conversation\s+(?:so\s+far|to\s+date)|"
    r"summarized\s+conversation\s*:|conversation\s+summary\s*:"
    r")"
)

_HARD_CONSTRAINT_RE = re.compile(
    r"\b(must(?:\s+not)?|never|do\s+not|don't|required|forbidden|prohibited|"
    r"shall(?:\s+not)?|cannot|can't)\b",
    re.IGNORECASE,
)

_OPAQUE_KEYS = {
    "reasoning", "reasoning_content", "thinking", "thinking_content",
    "encrypted_content", "continuation_token", "reasoning_id", "reasoning_token",
    "execution_id", "node_id", "parent_node_id", "subagent_id", "branch_id",
    "conversation_branch_id", "agent_id",
}
_SUMMARY_METADATA_KEYS = {
    "is_summary", "summarized", "conversation_summary", "summary_of_conversation",
}
_CATEGORY_METADATA_KEYS = {
    "context_category", "context_type", "cursor_context_category", "source_kind",
}


def canonical_bytes(value: Any) -> bytes:
    return json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str
    ).encode("utf-8")


def stable_hash(value: Any) -> str:
    return hashlib.sha256(canonical_bytes(value)).hexdigest()


def _walk_has_nonempty_key(value: Any, keys: set[str]) -> bool:
    if isinstance(value, Mapping):
        for raw_key, item in value.items():
            key = str(raw_key).lower()
            if key in keys and item not in (None, "", [], {}, False):
                return True
            if isinstance(item, (Mapping, list, tuple)) and _walk_has_nonempty_key(item, keys):
                return True
    elif isinstance(value, (list, tuple)):
        return any(_walk_has_nonempty_key(item, keys) for item in value)
    return False


def _content_shape(content: Any) -> tuple[str, bool, bool, bool]:
    """Return text, has_image, has_attachment_or_unknown, text_only."""
    if isinstance(content, str):
        return content, False, False, True
    if content is None:
        return "", False, False, True
    if not isinstance(content, list):
        return "", False, content not in (None, ""), False

    text_parts: list[str] = []
    has_image = False
    has_attachment = False
    text_only = True
    for item in content:
        if not isinstance(item, Mapping):
            has_attachment = True
            text_only = False
            continue
        item_type = str(item.get("type") or "").strip().lower()
        if item_type in {"text", "input_text", "output_text"} and isinstance(item.get("text"), str):
            text_parts.append(str(item["text"]))
            continue
        if item_type in {"image", "image_url", "input_image"} or "image_url" in item:
            has_image = True
            text_only = False
            continue
        has_attachment = True
        text_only = False
    return "".join(text_parts), has_image, has_attachment, text_only


def _explicit_metadata_category(metadata: Any) -> ContextCategory | None:
    if not isinstance(metadata, Mapping):
        return None
    for raw_key, value in metadata.items():
        key = str(raw_key).lower()
        if key in _SUMMARY_METADATA_KEYS and value not in (None, "", False, 0, [], {}):
            return ContextCategory.CURSOR_SUMMARY
        if key not in _CATEGORY_METADATA_KEYS:
            continue
        normalized = str(value).strip().lower().replace("-", "_").replace(" ", "_")
        if "summary" in normalized or "summarized" in normalized:
            return ContextCategory.CURSOR_SUMMARY
        if "rule" in normalized:
            return ContextCategory.RULE
        if "skill" in normalized:
            return ContextCategory.SKILL
        if "mcp" in normalized:
            return ContextCategory.MCP_INSTRUCTION
        if "subagent" in normalized:
            return ContextCategory.SUBAGENT_DEFINITION
    return None


def _metadata_nonempty(metadata: Any) -> bool:
    return metadata not in (None, {}, [])


def _authority_marker_category(text: str) -> ContextCategory | None:
    for category, pattern in _AUTHORITY_MARKERS:
        if pattern.search(text):
            return category
    return None


def _classify_content_risk(message: Mapping[str, Any]) -> Classification | None:
    if _walk_has_nonempty_key(message, _OPAQUE_KEYS):
        return Classification(
            ContextCategory.OPAQUE_CONTINUATION, Confidence.PROTOCOL, False,
            "opaque_or_graph_continuation",
        )

    text, has_image, has_attachment, text_only = _content_shape(message.get("content"))
    if has_image:
        return Classification(ContextCategory.IMAGE, Confidence.PROTOCOL, False, "image_content")
    if has_attachment or not text_only:
        return Classification(
            ContextCategory.ATTACHMENT, Confidence.PROTOCOL, False,
            "attachment_or_unknown_typed_content",
        )

    metadata = message.get("metadata")
    metadata_category = _explicit_metadata_category(metadata)
    if metadata_category is not None:
        return Classification(metadata_category, Confidence.HIGH, False, "explicit_category_metadata")
    if _metadata_nonempty(metadata):
        return Classification(
            ContextCategory.UNKNOWN_PROTECTED, Confidence.MEDIUM, False,
            "metadata_bearing_message",
        )

    if _SUMMARY_PREFIX_RE.search(text):
        return Classification(
            ContextCategory.CURSOR_SUMMARY, Confidence.HIGH, False,
            "summary_prefix_marker",
        )

    marker_category = _authority_marker_category(text)
    if marker_category is not None:
        return Classification(marker_category, Confidence.HIGH, False, "authority_marker")

    if _HARD_CONSTRAINT_RE.search(text):
        return Classification(
            ContextCategory.CONVERSATION_CONSTRAINT, Confidence.HIGH, False,
            "historical_hard_constraint",
        )
    return None


def classify_message(message: Mapping[str, Any]) -> Classification:
    role = str(message.get("role") or "").strip().lower()

    # Concrete protocol/content evidence can refine a system/developer block to
    # RULE/SKILL/MCP/SUBAGENT/SUMMARY, but it never weakens authority protection.
    if role in {"system", "developer"}:
        risk = _classify_content_risk(message)
        if risk is not None and risk.category is not ContextCategory.CONVERSATION_CONSTRAINT:
            return Classification(risk.category, risk.confidence, False, risk.reason)
        return Classification(
            ContextCategory.CURSOR_SYSTEM if role == "system" else ContextCategory.DEVELOPER_INSTRUCTION,
            Confidence.PROTOCOL, False, f"{role}_role",
        )
    if role == "tool":
        return Classification(ContextCategory.TOOL_RESULT, Confidence.PROTOCOL, False, "tool_result_requires_group_authority")
    if role == "assistant" and isinstance(message.get("tool_calls"), list) and message.get("tool_calls"):
        return Classification(ContextCategory.TOOL_CALL, Confidence.PROTOCOL, False, "tool_call_requires_group_authority")
    if role not in {"user", "assistant"}:
        return Classification(ContextCategory.UNKNOWN_PROTECTED, Confidence.LOW, False, "unknown_message_role")

    risk = _classify_content_risk(message)
    if risk is not None:
        return risk
    return Classification(
        ContextCategory.CONVERSATION, Confidence.HIGH, True,
        "plain_historical_conversation",
    )


def classify_tool_chain(
    chain_messages: Sequence[Mapping[str, Any]], *, complete: bool, contiguous: bool,
) -> Classification:
    if not complete:
        return Classification(ContextCategory.CONVERSATION_TOOL_CHAIN, Confidence.PROTOCOL, False, "open_tool_chain")
    if not contiguous:
        return Classification(ContextCategory.CONVERSATION_TOOL_CHAIN, Confidence.PROTOCOL, False, "noncontiguous_tool_chain")
    if not chain_messages or str(chain_messages[0].get("role") or "") != "assistant":
        return Classification(ContextCategory.UNKNOWN_PROTECTED, Confidence.LOW, False, "invalid_tool_chain_shape")

    for message in chain_messages:
        role = str(message.get("role") or "").strip().lower()
        if role not in {"assistant", "tool"}:
            return Classification(ContextCategory.UNKNOWN_PROTECTED, Confidence.LOW, False, "mixed_role_tool_chain")
        probe = dict(message)
        probe.pop("tool_calls", None)
        probe.pop("tool_call_id", None)
        risk = _classify_content_risk(probe)
        if risk is not None:
            return Classification(risk.category, risk.confidence, False, f"tool_chain_{risk.reason}")

    return Classification(
        ContextCategory.CONVERSATION_TOOL_CHAIN, Confidence.HIGH, True,
        "closed_contiguous_historical_tool_chain",
    )


def inventory_category_counts(messages: Iterable[Mapping[str, Any]]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for message in messages:
        key = classify_message(message).category.value
        counts[key] = counts.get(key, 0) + 1
    return dict(sorted(counts.items()))
