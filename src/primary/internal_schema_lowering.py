from __future__ import annotations

import copy
import hashlib
import json
from typing import Any

BUILD_ID = "unified-gateway-internal-schema-lowering"
POLICY = "internal-json-schema-string-bounds-kernel-validated-manifested"

# Keywords the internal validator understands. Internal schemas using anything
# else fail loudly instead of being silently half-validated.
_SUPPORTED_KEYWORDS = {
    "type", "const", "enum", "required", "properties", "additionalProperties",
    "items", "maxItems", "minItems", "uniqueItems", "maxLength", "minLength",
}

# JSON ensure_ascii worst case per Unicode scalar: a supplementary-plane character
# is one Python character but serializes as a surrogate pair "\uXXXX\uXXXX"
# (12 bytes). BMP non-ASCII is "\uXXXX" (6). This constant is a serialized-byte
# cost only. It is not a token count and must not be used as max_tokens.
_WORST_CASE_BYTES_PER_CHAR = 12

# Public diagnostic caps. Exceeding them adds an explicit truncation record;
# it never drops the failure or copies instance text into the diagnostic.
_MAX_PUBLIC_ERRORS = 8
_MAX_PUBLIC_ERROR_BYTES = 2048
_MAX_SCHEMA_DEPTH = 12
_MAX_SCHEMA_NODES = 128

# Largest string length bound that is proven safe for llama.cpp grammar
# sampling at the pinned backend commit e9fa0781 (MAX_REPETITION_THRESHOLD is
# 2000 there; bounds above it make llama_grammar_init_impl fail the request
# before inference).  Proven by the official-source CPU driver receipt
# (cpu-grammar-internal.json): maxLength 256/512 build and enforce, 4096 fails
# grammar init.  Bounds at or under this limit are KEPT in the backend schema;
# larger bounds are lowered and enforced by the Kernel parser only.
GRAMMAR_SAFE_LENGTH_BOUND = 512


def lower_internal_json_schema_for_llamacpp(schema: dict[str, Any]) -> dict[str, Any]:
    """Drop every string minLength/maxLength.

    Preparation, scoped review and terminal reporting use this schema. Graded retention of proven-safe bounds is only
    lower_internal_json_schema_with_manifest, used by review_effect_progress.

    This function MUST NOT be applied to arbitrary client-supplied schemas.
    """
    out = copy.deepcopy(schema)

    def walk(value: Any) -> None:
        if isinstance(value, dict):
            if value.get("type") == "string":
                value.pop("minLength", None)
                value.pop("maxLength", None)
            for child in value.values():
                walk(child)
        elif isinstance(value, list):
            for child in value:
                walk(child)

    walk(out)
    return out


def lower_internal_json_schema_with_manifest(
    schema: dict[str, Any],
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Lowering with an explicit manifest of every string-length constraint.

    Bounds proven safe for the pinned backend grammar engine
    (<= GRAMMAR_SAFE_LENGTH_BOUND) are KEPT in the backend schema, so the
    sampling grammar itself refuses over-limit strings.  Bounds above the
    proven-safe limit would fail official grammar construction, so they are
    removed from the backend schema and enforced by the Kernel parser only.
    Every bound appears in the manifest with its disposition; nothing is
    dropped silently.
    """
    out = copy.deepcopy(schema)
    manifest: list[dict[str, Any]] = []

    def walk(value: Any, pointer: str) -> None:
        if isinstance(value, dict):
            # Only lexical string-length constraints are graded.  enum/const,
            # patterns, object shape, required/additionalProperties, numeric
            # bounds, and bounded arrays remain backend-enforced.
            if value.get("type") == "string":
                for keyword in ("minLength", "maxLength"):
                    if keyword in value:
                        bound = int(value[keyword])
                        kept = bound <= GRAMMAR_SAFE_LENGTH_BOUND
                        manifest.append({
                            "pointer": pointer,
                            "keyword": keyword,
                            "bound": value[keyword],
                            "disposition": (
                                "kept_grammar_enforced" if kept else "lowered_parser_only"
                            ),
                        })
                        if not kept:
                            value.pop(keyword, None)
            # anyOf branches can contain string schemas without a direct
            # top-level type; recursion handles them.
            for key, child in value.items():
                walk(child, f"{pointer}/{key}")
        elif isinstance(value, list):
            for index, child in enumerate(value):
                walk(child, f"{pointer}/{index}")

    walk(out, "")
    return out, manifest


def contains_string_length_keywords(schema: Any) -> bool:
    if isinstance(schema, dict):
        if "minLength" in schema or "maxLength" in schema:
            return True
        return any(contains_string_length_keywords(v) for v in schema.values())
    if isinstance(schema, list):
        return any(contains_string_length_keywords(v) for v in schema)
    return False


def _join_pointer(parent: str, token: str) -> str:
    """RFC 6901: escape '~' then '/' before appending one reference token."""
    escaped = str(token).replace("~", "~0").replace("/", "~1")
    return f"{parent}/{escaped}"


def _pointer_to_field_path(pointer: str) -> str:
    """Render a schema pointer like /properties/missing_evidence/items/properties/note
    as the instance path missing_evidence[].note for model-visible contract text."""
    parts = [p for p in pointer.split("/") if p]
    path: list[str] = []
    index = 0
    while index < len(parts):
        part = parts[index]
        if part == "properties" and index + 1 < len(parts):
            path.append(parts[index + 1])
            index += 2
            continue
        if part == "items":
            if path:
                path[-1] = path[-1] + "[]"
            else:
                path.append("[]")
            index += 1
            continue
        # anyOf/branch indexes and unknown segments are kept verbatim so the
        # rendering never hides where a constraint lives.
        path.append(part)
        index += 1
    return ".".join(path) if path else "(root)"


def render_model_visible_constraints(manifest: list[dict[str, Any]]) -> str:
    """Deterministic model-visible text for every manifested length bound.

    Rendered from the lowering manifest so prompt text and enforcement cannot
    drift.  Bounds the grammar keeps are stated too: a backend without grammar
    sampling (or a degraded path) still receives the executable contract, and
    the corrective-retry text can cite exactly the same limits the parser
    enforces."""
    if not manifest:
        return ""
    lines: list[str] = []
    rendered = {
        "maxLength": "at most {bound} characters",
        "minLength": "at least {bound} characters",
    }
    for item in sorted(manifest, key=lambda x: (str(x.get("pointer")), str(x.get("keyword")))):
        keyword = str(item.get("keyword"))
        template = rendered.get(keyword)
        if template is None:
            template = keyword + " {bound}"
        lines.append(
            f"- {_pointer_to_field_path(str(item.get('pointer')))}: "
            + template.format(bound=item.get("bound"))
        )
    return (
        "OUTPUT CONTRACT (Gateway-enforced string limits):\n"
        + "\n".join(lines)
        + "\nResponses violating these limits are rejected and retried; keep every listed field within its limit."
    )


class InternalSchemaError(ValueError):
    pass


def _string_array_items(node: dict[str, Any]) -> bool:
    """uniqueItems is a string-array dialect, not general JSON equality."""
    if node.get("type") != "array":
        return False
    items = node.get("items")
    return isinstance(items, dict) and items.get("type") == "string"


def require_unique_items_capability(node: dict[str, Any]) -> None:
    """Raise when this schema uses uniqueItems outside the supported dialect.

    The decision uses only the schema. An empty array or an all-string instance
    does not make an unrestricted schema supported.
    """
    if "uniqueItems" not in node:
        return
    flag = node.get("uniqueItems")
    if type(flag) is not bool or not _string_array_items(node):
        raise InternalSchemaError(
            "uniqueItems-capability: boolean uniqueItems is supported only on "
            "type=array schemas whose items.type is string"
        )


def _type_name(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, int):
        return "integer"
    if isinstance(value, float):
        return "number"
    if isinstance(value, str):
        return "string"
    if isinstance(value, list):
        return "array"
    if isinstance(value, dict):
        return "object"
    return type(value).__name__


def _type_matches(expected: str, value: Any) -> bool:
    if expected == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if expected == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if expected == "boolean":
        return isinstance(value, bool)
    if expected == "string":
        return isinstance(value, str)
    if expected == "array":
        return isinstance(value, list)
    if expected == "object":
        return isinstance(value, dict)
    if expected == "null":
        return value is None
    raise InternalSchemaError(f"unsupported internal schema type: {expected}")


def validate_internal_instance(schema: dict[str, Any], instance: Any) -> list[dict[str, Any]]:
    """Deterministic validation of an internal instance against a Gateway-owned
    canonical schema.

    Public diagnostics use canonical pointers only. Unknown object members stay
    at the parent pointer with a count, a max key length, and a sha256 of the
    key bytes. Instance text never appears. Collection stops at the public caps
    and appends internal_diagnostic_truncated; the original failure remains.
    """
    errors: list[dict[str, Any]] = []
    nodes = 0
    omitted = 0

    def _error(code: str, pointer: str, keyword: str, expected: Any, actual: Any) -> bool:
        nonlocal omitted
        if len(errors) >= _MAX_PUBLIC_ERRORS:
            omitted += 1
            return False
        if len(errors) >= _MAX_PUBLIC_ERRORS - 1 and code != "internal_diagnostic_truncated":
            omitted += 1
            return False
        errors.append({
            "code": code, "pointer": pointer, "keyword": keyword,
            "expected": expected, "actual": actual,
        })
        return True

    def check(node: dict[str, Any], value: Any, pointer: str, depth: int) -> None:
        nonlocal nodes
        if len(errors) >= _MAX_PUBLIC_ERRORS - 1:
            return
        nodes += 1
        if nodes > _MAX_SCHEMA_NODES:
            _error(
                "internal_diagnostic_truncated", pointer, "limit",
                {"max_nodes": _MAX_SCHEMA_NODES}, {"nodes": nodes},
            )
            return
        if depth > _MAX_SCHEMA_DEPTH:
            _error(
                "internal_diagnostic_truncated", pointer, "limit",
                {"max_depth": _MAX_SCHEMA_DEPTH}, {"depth": depth},
            )
            return
        if not isinstance(node, dict):
            raise InternalSchemaError("internal schema node must be an object")
        unsupported = set(node) - _SUPPORTED_KEYWORDS
        if unsupported:
            raise InternalSchemaError(f"unsupported internal schema keywords: {sorted(unsupported)}")
        require_unique_items_capability(node)
        expected_type = node.get("type")
        if expected_type is not None and not _type_matches(str(expected_type), value):
            _error("internal_type_mismatch", pointer, "type", str(expected_type), {"type": _type_name(value)})
            return
        if "const" in node and value != node["const"]:
            _error("internal_const_mismatch", pointer, "const", node["const"], {"type": _type_name(value)})
            return
        if "enum" in node and value not in node["enum"]:
            _error(
                "internal_enum_violation", pointer, "enum",
                {"enum_size": len(node["enum"])},
                {"type": _type_name(value), "length": len(value) if isinstance(value, str) else None},
            )
            return
        if isinstance(value, str):
            if "maxLength" in node and len(value) > int(node["maxLength"]):
                _error(
                    "internal_max_length_exceeded", pointer, "maxLength",
                    {"maxLength": int(node["maxLength"])},
                    {"type": "string", "length": len(value)},
                )
            if "minLength" in node and len(value) < int(node["minLength"]):
                _error(
                    "internal_min_length_violation", pointer, "minLength",
                    {"minLength": int(node["minLength"])},
                    {"type": "string", "length": len(value)},
                )
            return
        if isinstance(value, list):
            if "maxItems" in node and len(value) > int(node["maxItems"]):
                _error(
                    "internal_max_items_exceeded", pointer, "maxItems",
                    {"maxItems": int(node["maxItems"])},
                    {"type": "array", "length": len(value)},
                )
            if "minItems" in node and len(value) < int(node["minItems"]):
                _error(
                    "internal_min_items_violation", pointer, "minItems",
                    {"minItems": int(node["minItems"])},
                    {"type": "array", "length": len(value)},
                )
            if node.get("uniqueItems") is True:
                seen: list[str] = []
                repeated = 0
                for item in value:
                    if type(item) is not str:
                        continue
                    if item in seen:
                        repeated += 1
                    else:
                        seen.append(item)
                if repeated:
                    _error(
                        "internal_unique_items_violation", pointer, "uniqueItems",
                        True,
                        {"type": "array", "length": len(value), "repeated": repeated},
                    )
            items = node.get("items")
            if isinstance(items, dict):
                for index, child in enumerate(value):
                    check(items, child, _join_pointer(pointer, str(index)), depth + 1)
            return
        if isinstance(value, dict):
            properties = node.get("properties") if isinstance(node.get("properties"), dict) else {}
            for name in node.get("required", []) or []:
                if name not in value:
                    _error(
                        "internal_required_missing", pointer, "required",
                        {"property": str(name)}, {"type": "object", "length": len(value)},
                    )
            if node.get("additionalProperties") is False:
                unknown = [name for name in value if name not in properties]
                if unknown:
                    digest = hashlib.sha256()
                    max_key = 0
                    for name in unknown:
                        encoded = str(name).encode("utf-8")
                        digest.update(b"\0")
                        digest.update(encoded)
                        max_key = max(max_key, len(str(name)))
                    _error(
                        "internal_additional_property", pointer, "additionalProperties",
                        {"allowed_properties": sorted(str(name) for name in properties)},
                        {
                            "type": "object",
                            "unknown_member_count": len(unknown),
                            "unknown_key_max_length": max_key,
                            "unknown_key_sha256": digest.hexdigest(),
                        },
                    )
            for name, child_schema in properties.items():
                if name in value and isinstance(child_schema, dict):
                    check(child_schema, value[name], _join_pointer(pointer, str(name)), depth + 1)
            return

    check(schema, instance, "", 0)
    if omitted:
        errors.append({
            "code": "internal_diagnostic_truncated",
            "pointer": "",
            "keyword": "limit",
            "expected": {"max_errors": _MAX_PUBLIC_ERRORS, "max_bytes": _MAX_PUBLIC_ERROR_BYTES},
            "actual": {"omitted": omitted},
        })
    errors.sort(key=lambda item: (str(item.get("pointer")), str(item.get("code"))))
    encoded = json.dumps(errors, ensure_ascii=True, separators=(",", ":")).encode("utf-8")
    if len(encoded) > _MAX_PUBLIC_ERROR_BYTES:
        errors = [{
            "code": "internal_diagnostic_truncated",
            "pointer": "",
            "keyword": "limit",
            "expected": {"max_bytes": _MAX_PUBLIC_ERROR_BYTES},
            "actual": {"error_count": len(errors), "encoded_bytes": len(encoded)},
        }]
    return errors


def _literal_bytes(value: Any) -> int:
    return len(json.dumps(value, ensure_ascii=True, separators=(",", ":")).encode("utf-8"))


def internal_worst_case_output_bytes(schema: dict[str, Any]) -> int:
    """Upper bound, in bytes, of compact ensure_ascii JSON for any instance
    accepted by a Gateway-owned canonical schema.

    Free-form strings are costed at 12 bytes per character (a supplementary
    scalar's surrogate-pair escape). This is not a token budget and is not
    sufficient-output proof: grammar whitespace and the real tokenizer are
    outside this function."""

    def cost(node: dict[str, Any], pointer: str) -> int:
        if not isinstance(node, dict):
            raise InternalSchemaError(f"internal schema node at {pointer or '/'} must be an object")
        require_unique_items_capability(node)
        unsupported = set(node) - _SUPPORTED_KEYWORDS
        if unsupported:
            raise InternalSchemaError(
                f"unsupported internal schema keywords at {pointer or '/'}: {sorted(unsupported)}"
            )
        if "const" in node:
            return _literal_bytes(node["const"])
        if "enum" in node:
            options = list(node["enum"])
            if not options:
                raise InternalSchemaError(f"empty enum at {pointer or '/'}")
            return max(_literal_bytes(option) for option in options)
        node_type = node.get("type")
        if node_type == "string":
            if "maxLength" not in node:
                raise InternalSchemaError(f"unbounded string at {pointer or '/'}")
            return 2 + int(node["maxLength"]) * _WORST_CASE_BYTES_PER_CHAR
        if node_type == "boolean":
            return len(b"false")
        if node_type == "array":
            if "maxItems" not in node or not isinstance(node.get("items"), dict):
                raise InternalSchemaError(f"unbounded array at {pointer or '/'}")
            max_items = int(node["maxItems"])
            item_cost = cost(node["items"], f"{pointer}/items")
            return 2 + max_items * item_cost + max(0, max_items - 1)
        if node_type == "object":
            if node.get("additionalProperties") is not False:
                raise InternalSchemaError(f"open object at {pointer or '/'}")
            properties = node.get("properties")
            if not isinstance(properties, dict) or not properties:
                raise InternalSchemaError(f"object without properties at {pointer or '/'}")
            total = 2
            entries = []
            for name, child in properties.items():
                key_cost = _literal_bytes(str(name)) + 1
                entries.append(key_cost + cost(child, f"{pointer}/properties/{name}"))
            total += sum(entries) + max(0, len(entries) - 1)
            return total
        raise InternalSchemaError(f"unsupported internal schema construct at {pointer or '/'}")

    return cost(schema, "")


def internal_compact_output_chars(schema: dict[str, Any]) -> int:
    """Character length of one compact JSON instance that fills every bound
    with unescaped characters. Used only as a minimal output reservation under
    an explicit, unbound assumption (one token per character, no extra
    whitespace, no \\\\u escapes). Not a proof that every legal serialization fits."""

    def cost(node: dict[str, Any], pointer: str) -> int:
        if "const" in node:
            return len(json.dumps(node["const"], ensure_ascii=False, separators=(",", ":")))
        if "enum" in node:
            options = list(node["enum"])
            if not options:
                raise InternalSchemaError(f"empty enum at {pointer or '/'}")
            return max(len(json.dumps(option, ensure_ascii=False, separators=(",", ":"))) for option in options)
        node_type = node.get("type")
        if node_type == "string":
            if "maxLength" not in node:
                raise InternalSchemaError(f"unbounded string at {pointer or '/'}")
            return 2 + int(node["maxLength"])
        if node_type == "boolean":
            return len("false")
        if node_type == "array":
            if "maxItems" not in node or not isinstance(node.get("items"), dict):
                raise InternalSchemaError(f"unbounded array at {pointer or '/'}")
            max_items = int(node["maxItems"])
            item_cost = cost(node["items"], f"{pointer}/items")
            return 2 + max_items * item_cost + max(0, max_items - 1)
        if node_type == "object":
            if node.get("additionalProperties") is not False:
                raise InternalSchemaError(f"open object at {pointer or '/'}")
            properties = node.get("properties")
            if not isinstance(properties, dict) or not properties:
                raise InternalSchemaError(f"object without properties at {pointer or '/'}")
            entries = []
            for name, child in properties.items():
                key_cost = len(json.dumps(str(name), ensure_ascii=False)) + 1
                entries.append(key_cost + cost(child, f"{pointer}/properties/{name}"))
            return 2 + sum(entries) + max(0, len(entries) - 1)
        raise InternalSchemaError(f"unsupported internal schema construct at {pointer or '/'}")

    return cost(schema, "")
