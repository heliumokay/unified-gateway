"""Local operator binding for one execution obligation.

Inbound seals this fact. Primary reads the sealed fact and does not consult
the operator environment or the client body. A client name, user agent, tool
list, prompt keyword, or self-reported trusted flag is not a source.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
from typing import Any

ADAPTER_ID = "gateway-local-execution-adapter/1"
SOURCE = "local-operator-binding"
ACCEPTANCE = "unbound"
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_FIELD_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")
_OBLIGATION_KEYS = {"adapter_id", "source", "goal_sha256", "acceptance"}
_INPUT_KEYS = {"required_input_path", "required_input_field", "required_input_keys"}


def user_goal_texts(body: dict[str, Any]) -> list[str]:
    """String user messages only. Non-text user content is an incomplete source."""
    messages = body.get("messages")
    if not isinstance(messages, list):
        return []
    texts: list[str] = []
    for message in messages:
        if not isinstance(message, dict) or message.get("role") != "user":
            continue
        content = message.get("content")
        if isinstance(content, str):
            if content:
                texts.append(content)
            continue
        if content is not None:
            return []
    return texts


def goal_sha256(texts: list[Any]) -> str | None:
    if len(texts) != 1 or not isinstance(texts[0], str) or not texts[0]:
        return None
    return hashlib.sha256(texts[0].encode("utf-8")).hexdigest()


def configured_obligation_sha() -> str | None:
    adapter = os.environ.get("GATEWAY_EXECUTION_ADAPTER_ID", "").strip()
    digest = os.environ.get("GATEWAY_EXECUTION_OBLIGATION_SHA256", "").strip().lower()
    if adapter != ADAPTER_ID or _HEX64.fullmatch(digest) is None:
        return None
    return digest


# Only these adapter-defined argument fields identify tool-namespace objects.
# A tool description supplied by a client cannot expand this mapping.
TRUSTED_OBJECT_FIELDS = {
    "read_file_v2": ("read", "path"),
    "edit_file_v2": ("write", "relativeWorkspacePath"),
}
_OBJECT_NAMESPACE = "tool-namespace"


def object_digest(named_path: str) -> str:
    """Hash of one tool-namespace path. The raw path is not the digest."""
    return hashlib.sha256(f"{_OBJECT_NAMESPACE}\n{named_path}".encode("utf-8")).hexdigest()


def trusted_object_binding(name: str, arguments: Any) -> tuple[str, str] | None:
    """Role and target digest for one adapter-declared tool call.

    The path is taken only from the declared field and normalized with
    normalize_tool_path. A missing or un-normalizable field is no binding.
    """
    if not isinstance(name, str) or not isinstance(arguments, dict):
        return None
    spec = TRUSTED_OBJECT_FIELDS.get(name.strip())
    if spec is None:
        return None
    role, field_name = spec
    raw = arguments.get(field_name)
    if not isinstance(raw, str):
        return None
    named = normalize_tool_path(raw)
    if named is None:
        return None
    return role, object_digest(named)


def _json_object(content: Any) -> dict[str, Any] | None:
    """Decode one executor payload. Ordinary text and non-objects are not receipts."""
    value = content
    for _ in range(2):
        if isinstance(value, dict):
            return value
        if not isinstance(value, str):
            return None
        try:
            value = json.loads(value)
        except (TypeError, ValueError, json.JSONDecodeError):
            return None
    return value if isinstance(value, dict) else None


def executor_receipt_outcome(content: Any) -> str | None:
    """Success, failure, or unknown for a closed executor status object.

    The payload is parsed as JSON. Only an object that carries `ok` or `error`
    is a status receipt. `ok: true` without `error` succeeded. `ok: false`, or
    a non-empty string `error`, failed. A status object whose fields have
    another shape is unknown. Any other payload, including file text that
    happens to contain those words, is not a status receipt and returns None.
    """
    value = _json_object(content)
    if value is None or ("ok" not in value and "error" not in value):
        return None
    if "error" in value:
        error = value.get("error")
        if isinstance(error, str) and error:
            return "failed"
        return "unknown"
    ok = value.get("ok")
    if ok is True:
        return "succeeded"
    if ok is False:
        return "failed"
    return "unknown"


def normalize_tool_path(raw: str) -> str | None:
    """POSIX tool-namespace identity. A backslash stays a character in the name.

    Only "/" separates segments. This does not resolve or stat a host file, and
    it does not treat a backslash as another name for a slash. A symlink is not
    given a second name. `.` and `..` are rejected.
    """
    if not isinstance(raw, str) or not raw or "\x00" in raw or len(raw) > 512:
        return None
    absolute = raw.startswith("/")
    parts = [part for part in raw.split("/") if part]
    if not parts or len(parts) > 32:
        return None
    for part in parts:
        if part in {".", ".."} or len(part) > 128 or any(ord(char) < 32 for char in part):
            return None
    body = "/".join(parts)
    return f"/{body}" if absolute else body


def declared_required_input() -> dict[str, str] | None:
    """Operator declaration of one required field and one lookup object.

    The path is the tool-namespace name, absolute or relative, not a basename.
    A name that does not normalize is not a declaration.
    """
    path = os.environ.get("GATEWAY_REQUIRED_INPUT_PATH", "")
    field = os.environ.get("GATEWAY_REQUIRED_INPUT_FIELD", "")
    raw_keys = os.environ.get("GATEWAY_REQUIRED_INPUT_KEYS", "")
    if not path and not field and not raw_keys:
        return None
    named = normalize_tool_path(path)
    names = [item.strip() for item in raw_keys.split(",") if item.strip()]
    if (
        named is None
        or _FIELD_NAME.fullmatch(field) is None
        or not names
        or len(names) > 8
        or any(_FIELD_NAME.fullmatch(item) is None for item in names)
        or field not in names
        or len(set(names)) != len(names)
    ):
        return None
    return {
        "required_input_path": named,
        "required_input_field": field,
        "required_input_keys": ",".join(sorted(names)),
    }


def bind_obligation(body: dict[str, Any]) -> dict[str, str] | None:
    expected = configured_obligation_sha()
    actual = goal_sha256(user_goal_texts(body))
    if expected is None or actual is None or expected != actual:
        return None
    sealed = {
        "adapter_id": ADAPTER_ID,
        "source": SOURCE,
        "goal_sha256": actual,
        "acceptance": ACCEPTANCE,
    }
    declared = declared_required_input()
    if declared is not None:
        sealed.update(declared)
    return sealed


def validate_sealed_obligation(value: Any) -> dict[str, str] | None:
    if value is None:
        return None
    keys = set(value) if isinstance(value, dict) else set()
    if keys != _OBLIGATION_KEYS and keys != (_OBLIGATION_KEYS | _INPUT_KEYS):
        raise ValueError("execution_obligation shape is invalid")
    if (
        value.get("adapter_id") != ADAPTER_ID
        or value.get("source") != SOURCE
        or value.get("acceptance") != ACCEPTANCE
    ):
        raise ValueError("execution_obligation identity is not the local adapter")
    digest = value.get("goal_sha256")
    if not isinstance(digest, str) or _HEX64.fullmatch(digest) is None:
        raise ValueError("execution_obligation goal hash is invalid")
    sealed = {
        "adapter_id": ADAPTER_ID,
        "source": SOURCE,
        "goal_sha256": digest,
        "acceptance": ACCEPTANCE,
    }
    if _INPUT_KEYS.issubset(value):
        path = value.get("required_input_path")
        field = value.get("required_input_field")
        raw_keys = value.get("required_input_keys")
        names = raw_keys.split(",") if isinstance(raw_keys, str) else []
        if (
            not isinstance(path, str)
            or normalize_tool_path(path) != path
            or not isinstance(field, str)
            or _FIELD_NAME.fullmatch(field) is None
            or not names
            or len(names) > 8
            or any(_FIELD_NAME.fullmatch(item) is None for item in names)
            or field not in names
            or names != sorted(names)
            or len(set(names)) != len(names)
        ):
            raise ValueError("execution_obligation required input is invalid")
        sealed["required_input_path"] = path
        sealed["required_input_field"] = field
        sealed["required_input_keys"] = raw_keys
    return sealed
