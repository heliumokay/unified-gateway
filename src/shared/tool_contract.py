#!/usr/bin/env python3
"""Validate and lower tool contracts for OpenClaw-compatible requests. Missing dialects
use Draft 2020-12. Validation leaves caller objects and defaults untouched and does
not fetch remote references."""
from __future__ import annotations

import copy
import hashlib
import json
import os
import re
import time
from collections import OrderedDict
from typing import Any, Callable, Mapping

ADAPTER_VERSION = "openclaw-tool-contract/9"
DEFAULT_DIALECT = "https://json-schema.org/draft/2020-12/schema"
SUPPORTED_DIALECTS = {
    "https://json-schema.org/draft/2020-12/schema": "draft2020-12",
    "http://json-schema.org/draft-07/schema#": "draft7",
    "https://json-schema.org/draft-07/schema#": "draft7",
    "http://json-schema.org/draft-07/schema": "draft7",
    "http://json-schema.org/draft-04/schema#": "draft4",
    "https://json-schema.org/draft-04/schema#": "draft4",
    "http://json-schema.org/draft-04/schema": "draft4",
}
ALLOWED_FORMATS = frozenset({
    "date-time", "date", "time", "email", "hostname",
    "ipv4", "ipv6", "uri", "uri-reference", "uuid",
})
ANNOTATION_KEYWORDS = frozenset({
    "title", "description", "$comment", "examples", "default",
    "deprecated", "readOnly", "writeOnly",
})
SHAPE_KEYWORDS = frozenset({
    "$schema", "$id", "$anchor", "$defs", "definitions",
    "type", "properties", "patternProperties", "additionalProperties",
    "items", "additionalItems", "required", "enum", "const",
    "allOf", "anyOf", "oneOf",
    "minLength", "maxLength", "pattern", "format",
    "minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum", "multipleOf",
    "minItems", "maxItems", "uniqueItems",
    "minProperties", "maxProperties",
})
ALLOWED_KEYWORDS = SHAPE_KEYWORDS | ANNOTATION_KEYWORDS
UNSUPPORTED_KEYWORDS = frozenset({
    "$ref", "$dynamicRef", "$recursiveRef", "$dynamicAnchor", "$recursiveAnchor",
    "not", "if", "then", "else",
    "dependentSchemas", "dependentRequired",
    "unevaluatedProperties", "unevaluatedItems",
    "prefixItems", "contains", "minContains", "maxContains",
    "propertyNames",
    "contentEncoding", "contentMediaType", "contentSchema",
})
SCHEMA_MAP_KEYS = frozenset({
    "properties", "patternProperties", "$defs", "definitions",
})
SCHEMA_LIST_KEYS = frozenset({"allOf", "anyOf", "oneOf"})
SCHEMA_CHILD_KEYS = frozenset({
    "additionalProperties", "items", "additionalItems",
})
COMBINATOR_KEYS = frozenset({"allOf", "anyOf", "oneOf"})

MAX_TOOLS = 128
MAX_NAME_BYTES = 256
MAX_SCHEMA_BYTES = 262144
MAX_DEPTH = 24
MAX_NODES = 4096
MAX_PATTERN_BYTES = 4096
MAX_COMPILE_CACHE = 32
MAX_MODEL_VISIBLE_DESCRIPTION = 4096
VALIDATE_DEADLINE_SECONDS = 2.0
ORIGIN_DETERMINISTIC = "candidate_deterministic_violation"
ORIGIN_LIMIT = "schema_input_capability_limit"
ORIGIN_INCOMPLETE = "validation_incomplete"
CONTRACT_ORIGINS = frozenset({ORIGIN_DETERMINISTIC, ORIGIN_LIMIT, ORIGIN_INCOMPLETE})


def origin_for_worker_code(code: str) -> str:
    """Map a protocol-accepted worker code. The parent assigns this; workers cannot."""
    if code in {"tool_arguments_contract_failed", "tool_arguments_invalid", "unknown_tool"}:
        return ORIGIN_DETERMINISTIC
    if code == "tool_schema_too_complex":
        return ORIGIN_LIMIT
    return ORIGIN_INCOMPLETE
TOOL_CONTRACT_BINDING_FIELD = "_gateway_tool_contract_binding"
TOOL_PLAN_FIELD = "_gateway_tool_plan"
TOOL_PLAN_BINDING_FIELD = "_unified_gateway_tool_plan_binding"
TEMPLATE_VERSION = "llamacpp-apply-template/e9fa0781"
COMPACT_TOOL_CALL_LIMIT = 64
COMPACT_ARGUMENT_CHARS = 65536
TRUSTED_BACKEND_SCHEMA_MARKERS = (
    "JSON schema conversion failed",
    "Pattern must start with '^' and end with '$'",
    "Unrecognized schema:",
    "Unable to generate parser for this template",
    "Failed to initialize samplers: failed to parse grammar",
)
MAX_BACKEND_ERROR_BYTES = 65536
ALLOWED_BACKEND_ERROR_FIELDS = ("message",)

BACKEND_CAPABILITY = {
    "engine": "llama.cpp-schema-to-grammar",
    "pattern": "caret-dollar-anchored-only",
    "format": False,
    "ref": False,
    "combinator_constraint_relaxation": False,
    "grammar_commit": "e9fa0781f1c25fc4fe8c86be1edc6970661ad6f0",
    "grammar_max_repetition_threshold": 2000,
}


class ContractBudget:
    """Single request-scoped deadline. Does not spawn work."""

    def __init__(
        self,
        seconds: float = VALIDATE_DEADLINE_SECONDS,
        cancel_check: Callable[[], None] | None = None,
    ) -> None:
        self.seconds = float(seconds)
        self.deadline = time.monotonic() + self.seconds
        self.cancelled = False
        self.cancel_check = cancel_check

    def cancel(self) -> None:
        self.cancelled = True

    def checkpoint(self, param: str = "") -> None:
        if self.cancel_check is not None:
            self.cancel_check()
        if self.cancelled:
            raise ToolContractError(
                "tool schema validation was cancelled",
                code="tool_schema_cancelled",
                param=param or None,
                category="client_schema_invalid",
                contract_origin=ORIGIN_INCOMPLETE,
            )
        if time.monotonic() > self.deadline:
            raise ToolContractError(
                "tool schema validation exceeded time limit",
                code="tool_schema_too_complex",
                param=param or None,
                category="client_schema_invalid",
                contract_origin=ORIGIN_INCOMPLETE,
            )


_LOOKAROUND_MARKERS = ("(?=", "(?!", "(?<=", "(?<!")
_FLAG_GROUP = re.compile(r"\(\?[aiLmsux]+[):]")
_NAMED_BACKREF = re.compile(r"\(\?P=")
_NUMERIC_BACKREF = re.compile(r"\\[1-9](?![0-7])")
ISOLATED_CHILD_ENV = "GATEWAY_CONTRACT_ISOLATED_CHILD"


def _pattern_has_unsupported_construct(pattern: str) -> bool:
    if any(marker in pattern for marker in _LOOKAROUND_MARKERS):
        return True
    if _FLAG_GROUP.search(pattern) or _NAMED_BACKREF.search(pattern):
        return True
    return _NUMERIC_BACKREF.search(pattern) is not None


def pattern_is_linear_time(pattern: str) -> bool:
    """True when inbound will admit the pattern for locked jsonschema matching."""
    try:
        _require_admitted_pattern(pattern, param="pattern")
    except ToolContractError:
        return False
    return True


def _require_admitted_pattern(pattern: str, *, param: str) -> None:
    if not isinstance(pattern, str) or not pattern:
        raise ToolContractError(
            "tool schema pattern must be a non-empty string",
            code="tool_schema_pattern_invalid",
            param=param,
            category="client_schema_invalid",
            contract_origin=ORIGIN_INCOMPLETE,
        )
    if len(pattern.encode("utf-8")) > MAX_PATTERN_BYTES:
        raise ToolContractError(
            "tool schema pattern exceeds size limit",
            code="tool_schema_too_complex",
            param=param,
            category="client_schema_invalid",
            contract_origin=ORIGIN_LIMIT,
        )
    if _pattern_has_unsupported_construct(pattern):
        raise ToolContractError(
            "tool schema pattern uses an unsupported regular-expression construct",
            code="tool_schema_pattern_invalid",
            param=param,
            category="client_schema_invalid",
            contract_origin=ORIGIN_INCOMPLETE,
        )
    try:
        re.compile(pattern)
    except re.error as exc:
        raise ToolContractError(
            "tool schema pattern is not a valid regular expression",
            code="tool_schema_pattern_invalid",
            param=param,
            category="client_schema_invalid",
            contract_origin=ORIGIN_INCOMPLETE,
        ) from exc


def original_tools_binding(original_tools: Any) -> dict[str, Any]:
    return {
        "original_tools_sha256": sha256_json(original_tools),
        "adapter_version": ADAPTER_VERSION,
        "capability": BACKEND_CAPABILITY,
    }


def attach_original_tools_binding(backend_obj: dict[str, Any], original_tools: Any) -> dict[str, Any]:
    out = dict(backend_obj)
    out[TOOL_CONTRACT_BINDING_FIELD] = original_tools_binding(original_tools)
    return out


def backend_wire_request(backend_obj: dict[str, Any]) -> dict[str, Any]:
    out = dict(backend_obj)
    out.pop(TOOL_CONTRACT_BINDING_FIELD, None)
    out.pop(TOOL_PLAN_FIELD, None)
    return out


def classify_backend_http_error(
    status: int,
    body: bytes | bytearray | None,
    *,
    tools_present: bool,
) -> str:
    """Return backend_schema only from a bounded known error.message.

    Allowed structure, from llama.cpp OpenAI-style failures used by this
    gateway: a JSON object with `error` as an object and `error.message` as
    a string. 400 + tools are required but not sufficient. Markers in
    request_echo, other fields, non-JSON, oversize, or parse failure stay
    unknown. Never returns upstream text.
    """
    if int(status) != 400 or not tools_present:
        return "unknown"
    if not isinstance(body, (bytes, bytearray)) or not body:
        return "unknown"
    if len(body) > MAX_BACKEND_ERROR_BYTES:
        return "unknown"
    try:
        parsed = json.loads(bytes(body).decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, TypeError):
        return "unknown"
    if not isinstance(parsed, dict):
        return "unknown"
    error = parsed.get("error")
    if not isinstance(error, dict):
        return "unknown"
    message = error.get("message")
    if not isinstance(message, str):
        return "unknown"
    for marker in TRUSTED_BACKEND_SCHEMA_MARKERS:
        if marker in message:
            return "backend_schema"
    return "unknown"


class ToolContractError(ValueError):
    def __init__(
        self,
        message: str,
        *,
        code: str,
        param: str | None = None,
        category: str,
        phase: str = "inbound_tool_contract",
        contract_origin: str | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.code = code
        self.param = param
        self.category = category
        self.phase = phase
        if contract_origin is not None and contract_origin not in CONTRACT_ORIGINS:
            contract_origin = ORIGIN_INCOMPLETE
        self.contract_origin = contract_origin

    def public_error(self) -> dict[str, Any]:
        return {
            "message": self.message,
            "type": "invalid_request_error" if self.category == "client_schema_invalid" else self.category,
            "param": self.param,
            "code": self.code,
            "category": self.category,
            "phase": self.phase,
            "adapter_version": ADAPTER_VERSION,
        }


def canonical_json(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sha256_json(value: Any) -> str:
    return hashlib.sha256(canonical_json(value)).hexdigest()


def _object_key_sort(key: Any) -> tuple[str, str]:
    return (str(type(key).__name__), str(key))


def canonicalize_json_object_keys(value: Any) -> Any:
    """Copy `value` with JSON object keys sorted. Arrays and scalars unchanged.

    Does not mutate the input, does not sort arrays, and does not drop schema
    constraints. Used so compile/hash/cache see one object-key order.
    """
    if isinstance(value, dict):
        return {
            key: canonicalize_json_object_keys(value[key])
            for key in sorted(value.keys(), key=_object_key_sort)
        }
    if isinstance(value, list):
        return [canonicalize_json_object_keys(item) for item in value]
    return value


def original_parameters_digest(parameters: Any) -> str:
    return sha256_json(parameters)


def json_pointer(parts: list[Any]) -> str:
    tokens: list[str] = []
    for part in parts:
        text = str(part)
        tokens.append(text.replace("~", "~0").replace("/", "~1"))
    return "/" + "/".join(tokens) if tokens else ""


def _jsonschema_modules():
    from jsonschema import Draft4Validator, Draft7Validator, Draft202012Validator, FormatChecker
    from jsonschema.exceptions import SchemaError, ValidationError
    from jsonschema.validators import RefResolver, extend
    from jsonschema._utils import extras_msg
    return {
        "draft2020-12": Draft202012Validator,
        "draft7": Draft7Validator,
        "draft4": Draft4Validator,
        "FormatChecker": FormatChecker,
        "SchemaError": SchemaError,
        "ValidationError": ValidationError,
        "RefResolver": RefResolver,
        "extend": extend,
        "extras_msg": extras_msg,
        "draft202012_format_checker": Draft202012Validator.FORMAT_CHECKER,
    }


class _BlockedRefResolver:
    """RefResolver stand-in that never retrieves URIs."""

    def __init__(self, referrer: Any) -> None:
        self.referrer = referrer

    def push_scope(self, scope: str) -> None:
        return None

    def pop_scope(self) -> None:
        return None

    def resolve(self, ref: str) -> tuple[str, Any]:
        raise ToolContractError(
            "tool schema $ref is not supported",
            code="tool_schema_ref_unsupported",
            param="$ref",
            category="client_schema_invalid",
        )

    def resolve_remote(self, uri: str) -> Any:
        raise ToolContractError(
            "remote tool schema $ref is not supported",
            code="tool_schema_ref_unsupported",
            param="$ref",
            category="client_schema_invalid",
        )


def dialect_for_schema(schema: Any) -> str:
    if schema is True or schema is False:
        return "draft2020-12"
    if not isinstance(schema, dict):
        raise ToolContractError(
            "tool parameters must be a JSON Schema object or boolean",
            code="tool_parameters_invalid",
            param="function.parameters",
            category="client_schema_invalid",
        )
    declared = schema.get("$schema")
    if declared is None:
        return "draft2020-12"
    if not isinstance(declared, str) or declared not in SUPPORTED_DIALECTS:
        raise ToolContractError(
            "tool schema $schema dialect is not supported",
            code="tool_schema_dialect_unsupported",
            param="function.parameters.$schema",
            category="client_schema_invalid",
        )
    return SUPPORTED_DIALECTS[declared]


def _implemented_formats(mods: dict[str, Any]) -> frozenset[str]:
    return frozenset(mods["draft202012_format_checker"].checkers)


def _format_checker(mods: dict[str, Any]):
    # Accept only formats that the installed Draft 2020-12 checker can evaluate.
    draft = mods["draft202012_format_checker"]
    checker = mods["FormatChecker"]()
    checker.checkers = {
        name: impl
        for name, impl in draft.checkers.items()
        if name in ALLOWED_FORMATS
    }
    return checker


def _validator_class(dialect: str, mods: dict[str, Any]):
    return mods[dialect]


def _is_schema_node(value: Any) -> bool:
    return value is True or value is False or isinstance(value, dict)


def _walk_schema(
    schema: Any,
    visitor: Callable[[Any, list[Any]], None],
    path: list[Any] | None = None,
    *,
    depth: int = 0,
    counter: dict[str, int] | None = None,
    budget: ContractBudget | None = None,
) -> None:
    if path is None:
        path = []
    if counter is None:
        counter = {"nodes": 0}
    if budget is not None:
        budget.checkpoint(json_pointer(path))
    if depth > MAX_DEPTH:
        raise ToolContractError(
            "tool schema exceeds depth limit",
            code="tool_schema_too_deep",
            param=json_pointer(path),
            category="client_schema_invalid",
            contract_origin=ORIGIN_INCOMPLETE,
        )
    counter["nodes"] += 1
    if counter["nodes"] > MAX_NODES:
        raise ToolContractError(
            "tool schema exceeds node limit",
            code="tool_schema_too_complex",
            param=json_pointer(path),
            category="client_schema_invalid",
            contract_origin=ORIGIN_LIMIT,
        )
    visitor(schema, path)
    if schema is True or schema is False:
        return
    if not isinstance(schema, dict):
        return
    for key, child in schema.items():
        if key in SCHEMA_MAP_KEYS:
            if not isinstance(child, dict):
                continue
            for name, sub in child.items():
                _walk_schema(
                    sub, visitor, path + [key, name], depth=depth + 1, counter=counter, budget=budget,
                )
        elif key in SCHEMA_LIST_KEYS:
            if not isinstance(child, list):
                continue
            for index, sub in enumerate(child):
                _walk_schema(
                    sub, visitor, path + [key, index], depth=depth + 1, counter=counter, budget=budget,
                )
        elif key in SCHEMA_CHILD_KEYS:
            if key == "items" and isinstance(child, list):
                for index, sub in enumerate(child):
                    _walk_schema(
                        sub, visitor, path + [key, index], depth=depth + 1, counter=counter, budget=budget,
                    )
            else:
                _walk_schema(
                    child, visitor, path + [key], depth=depth + 1, counter=counter, budget=budget,
                )


def _reject_invalid_schema_node(schema: Any, path: list[Any]) -> None:
    # Every walked node is a schema position. Integers/strings here are the
    # truncated-marker failure (limitDepth: 6, reason: "<string>"), not a
    # ban on those property names.
    if not _is_schema_node(schema):
        raise ToolContractError(
            "tool schema contains a non-schema value where a schema is required",
            code="tool_schema_invalid_node",
            param=json_pointer(path) or "function.parameters",
            category="client_schema_invalid",
        )
    if not isinstance(schema, dict):
        return
    for key in schema:
        if key in UNSUPPORTED_KEYWORDS:
            raise ToolContractError(
                f"tool schema keyword {key} is not supported",
                code="tool_schema_keyword_unsupported",
                param=json_pointer(path + [key]),
                category="client_schema_invalid",
            )
        if key not in ALLOWED_KEYWORDS:
            raise ToolContractError(
                f"tool schema keyword {key} is outside the declared dialect subset",
                code="tool_schema_keyword_unsupported",
                param=json_pointer(path + [key]),
                category="client_schema_invalid",
            )
    pattern = schema.get("pattern")
    if "pattern" in schema:
            _require_admitted_pattern(pattern, param=json_pointer(path + ["pattern"]))
    if "patternProperties" in schema:
        props = schema.get("patternProperties")
        if not isinstance(props, dict):
            raise ToolContractError(
                "patternProperties must be an object",
                code="tool_schema_invalid_node",
                param=json_pointer(path + ["patternProperties"]),
                category="client_schema_invalid",
            )
        for key in props:
            if not isinstance(key, str):
                raise ToolContractError(
                    "patternProperties keys must be strings",
                    code="tool_schema_invalid_node",
                    param=json_pointer(path + ["patternProperties"]),
                    category="client_schema_invalid",
                )
            _require_admitted_pattern(key, param=json_pointer(path + ["patternProperties", key]))
    fmt = schema.get("format")
    if "format" in schema:
        if not isinstance(fmt, str) or fmt not in ALLOWED_FORMATS:
            raise ToolContractError(
                "tool schema format is not in the supported set",
                code="tool_schema_format_unsupported",
                param=json_pointer(path + ["format"]),
                category="client_schema_invalid",
            )
        mods = _jsonschema_modules()
        if fmt not in _implemented_formats(mods):
            raise ToolContractError(
                "tool schema format cannot be enforced with the locked jsonschema checker",
                code="tool_schema_format_unsupported",
                param=json_pointer(path + ["format"]),
                category="client_schema_invalid",
            )


def validate_parameters_schema(
    parameters: Any,
    *,
    param_prefix: str,
    budget: ContractBudget | None = None,
) -> None:
    if budget is None:
        budget = ContractBudget()
    budget.checkpoint(param_prefix)
    if not _is_schema_node(parameters):
        raise ToolContractError(
            "tool parameters must be a JSON Schema object or boolean",
            code="tool_parameters_invalid",
            param=param_prefix,
            category="client_schema_invalid",
        )
    encoded = canonical_json(parameters)
    if len(encoded) > MAX_SCHEMA_BYTES:
        raise ToolContractError(
            "tool parameters schema exceeds size limit",
            code="tool_schema_too_large",
            param=param_prefix,
            category="client_schema_invalid",
        )
    dialect = dialect_for_schema(parameters)
    _walk_schema(parameters, _reject_invalid_schema_node, budget=budget)
    if not isinstance(parameters, dict):
        return
    budget.checkpoint(param_prefix)
    mods = _jsonschema_modules()
    validator_cls = _validator_class(dialect, mods)
    try:
        validator_cls.check_schema(parameters)
    except mods["SchemaError"] as exc:
        path = list(exc.absolute_path) if getattr(exc, "absolute_path", None) else []
        raise ToolContractError(
            "tool parameters are not a valid JSON Schema for the declared dialect",
            code="tool_schema_invalid_node",
            param=param_prefix + (json_pointer(path) if path else ""),
            category="client_schema_invalid",
        ) from exc


def enforce_inbound_tool_contract(
    tools: Any,
    *,
    budget: ContractBudget | None = None,
) -> list[dict[str, Any]] | None:
    """Validate tool definitions. Returns None when tools are omitted.

    Does not mutate `tools`. Does not invent replacements for truncated nodes.
    """
    if tools is None:
        return None
    if budget is None:
        budget = ContractBudget()
    budget.checkpoint("tools")
    if not isinstance(tools, list):
        raise ToolContractError(
            "tools must be an array",
            code="tools_shape_invalid",
            param="tools",
            category="client_schema_invalid",
        )
    if len(tools) > MAX_TOOLS:
        raise ToolContractError(
            "tools exceed count limit",
            code="tools_too_many",
            param="tools",
            category="client_schema_invalid",
        )
    names: dict[str, int] = {}
    frozen: list[dict[str, Any]] = []
    for index, raw in enumerate(tools):
        prefix = f"tools/{index}"
        if not isinstance(raw, dict):
            raise ToolContractError(
                "each tool must be an object",
                code="tool_shape_invalid",
                param=prefix,
                category="client_schema_invalid",
            )
        typ = raw.get("type", "function")
        if typ != "function":
            raise ToolContractError(
                "only function tools are accepted on the chat contract path",
                code="tool_type_unsupported",
                param=f"{prefix}/type",
                category="client_schema_invalid",
            )
        function = raw.get("function")
        if not isinstance(function, dict):
            raise ToolContractError(
                "function tool requires a function object",
                code="tool_function_invalid",
                param=f"{prefix}/function",
                category="client_schema_invalid",
            )
        name = function.get("name")
        if not isinstance(name, str) or not name.strip():
            raise ToolContractError(
                "function tool name is required",
                code="tool_name_invalid",
                param=f"{prefix}/function/name",
                category="client_schema_invalid",
            )
        if len(name.encode("utf-8")) > MAX_NAME_BYTES:
            raise ToolContractError(
                "function tool name exceeds size limit",
                code="tool_name_invalid",
                param=f"{prefix}/function/name",
                category="client_schema_invalid",
            )
        if name in names:
            raise ToolContractError(
                "function tool names must be unique",
                code="tool_name_duplicate",
                param=f"{prefix}/function/name",
                category="client_schema_invalid",
            )
        names[name] = index
        budget.checkpoint(prefix)
        if "parameters" not in function:
            raise ToolContractError(
                "function tool parameters schema is required",
                code="tool_parameters_missing",
                param=f"{prefix}/function/parameters",
                category="client_schema_invalid",
            )
        validate_parameters_schema(
            function["parameters"],
            param_prefix=f"{prefix}/function/parameters",
            budget=budget,
        )
        frozen.append(copy.deepcopy(raw))
    return frozen


def _pattern_anchored(pattern: str) -> bool:
    return isinstance(pattern, str) and len(pattern) >= 2 and pattern.startswith("^") and pattern.endswith("$")


def _declared_json_types(schema: Any) -> frozenset[str] | None:
    """Declared `type` values, or None when the instance type cannot be proven."""
    if not isinstance(schema, dict):
        return None
    declared = schema.get("type")
    if isinstance(declared, str) and declared:
        return frozenset({declared})
    if isinstance(declared, list) and declared and all(isinstance(item, str) and item for item in declared):
        return frozenset(declared)
    return None


def _json_types_overlap(left: frozenset[str], right: frozenset[str]) -> bool:
    if not left.isdisjoint(right):
        return True
    # JSON Schema: every integer is also a number.
    return ("integer" in left and "number" in right) or ("number" in left and "integer" in right)


def _one_of_alternative_omit_unsafe(alternatives: list[Any], index: int) -> bool:
    """True unless this oneOf alternative is type-disjoint from every sibling.

    oneOf is exclusive. Omitting a bound widens this alternative; if a sibling
    can match the same JSON type, values exclusive in O can fail oneOf in B.
    Unknown types are treated as overlapping. anyOf is a union and is not
    routed through this helper.
    """
    mine = _declared_json_types(alternatives[index])
    if mine is None:
        return True
    for other_index, other in enumerate(alternatives):
        if other_index == index:
            continue
        other_types = _declared_json_types(other)
        if other_types is None or _json_types_overlap(mine, other_types):
            return True
    return False


def _compile_node(
    schema: Any,
    *,
    path: list[Any],
    omit_unsafe: bool,
    cap: dict[str, Any],
    dispositions: list[dict[str, Any]],
) -> Any:
    if schema is True or schema is False:
        return schema
    if not isinstance(schema, dict):
        raise ToolContractError(
            "backend adapter cannot compile a non-schema node",
            code="backend_tool_schema_unsupported",
            param=json_pointer(path),
            category="backend_capability_unsupported",
            phase="primary_schema_compile",
        )
    out: dict[str, Any] = {}
    additional = schema.get("additionalProperties")
    for key, value in sorted(schema.items(), key=lambda item: _object_key_sort(item[0])):
        if key in UNSUPPORTED_KEYWORDS:
            raise ToolContractError(
                f"backend adapter does not support keyword {key}",
                code="backend_tool_schema_unsupported",
                param=json_pointer(path + [key]),
                category="backend_capability_unsupported",
                phase="primary_schema_compile",
            )
        if key in {"$schema", "$id", "$anchor"} or key in ANNOTATION_KEYWORDS:
            continue
        if key == "pattern":
            if _pattern_anchored(value):
                out[key] = value
                continue
            if omit_unsafe:
                raise ToolContractError(
                    "unanchored pattern cannot be relaxed when omit is not a proven L(O) ⊆ L(B) widen",
                    code="backend_tool_schema_unsupported",
                    param=json_pointer(path + [key]),
                    category="backend_capability_unsupported",
                    phase="primary_schema_compile",
                )
            dispositions.append({
                "pointer": json_pointer(path + [key]),
                "keyword": "pattern",
                "action": "omit_from_grammar_widen",
                "original": value,
                "reason": "unanchored-pattern",
            })
            continue
        if key == "format":
            if omit_unsafe:
                raise ToolContractError(
                    "format cannot be relaxed when omit is not a proven L(O) ⊆ L(B) widen",
                    code="backend_tool_schema_unsupported",
                    param=json_pointer(path + [key]),
                    category="backend_capability_unsupported",
                    phase="primary_schema_compile",
                )
            dispositions.append({
                "pointer": json_pointer(path + [key]),
                "keyword": "format",
                "action": "omit_from_grammar_widen",
                "original": value,
                "reason": "backend-format-unsupported",
            })
            continue
        if key in SCHEMA_MAP_KEYS:
            if not isinstance(value, dict):
                raise ToolContractError(
                    f"{key} must be an object",
                    code="backend_tool_schema_unsupported",
                    param=json_pointer(path + [key]),
                    category="backend_capability_unsupported",
                    phase="primary_schema_compile",
                )
            compiled_map: dict[str, Any] = {}
            dropped_unanchored_pp = 0
            for name, child in sorted(value.items(), key=lambda item: _object_key_sort(item[0])):
                child_path = path + [key, name]
                compiled_child = _compile_node(child, path=child_path, omit_unsafe=omit_unsafe, cap=cap, dispositions=dispositions)
                if key == "patternProperties" and not _pattern_anchored(name):
                    if omit_unsafe:
                        raise ToolContractError(
                            "unanchored patternProperties cannot be relaxed when omit is not a proven L(O) ⊆ L(B) widen",
                            code="backend_tool_schema_unsupported",
                            param=json_pointer(child_path),
                            category="backend_capability_unsupported",
                            phase="primary_schema_compile",
                        )
                    if additional is False or isinstance(additional, dict):
                        raise ToolContractError(
                            "unanchored patternProperties cannot be dropped when additionalProperties is false or a schema",
                            code="backend_tool_schema_unsupported",
                            param=json_pointer(child_path),
                            category="backend_capability_unsupported",
                            phase="primary_schema_compile",
                        )
                    # The compiled child is discarded below. Keep the original
                    # child schema so its constraints can be placed on the
                    # surviving object after the final B exists.
                    dispositions.append({
                        "pointer": json_pointer(child_path),
                        "keyword": "patternProperties",
                        "action": "omit_from_grammar_widen",
                        "original": copy.deepcopy(child),
                        "reason": "unanchored-patternProperties",
                    })
                    dropped_unanchored_pp += 1
                    continue
                compiled_map[name] = compiled_child
            if key == "patternProperties" and not compiled_map and dropped_unanchored_pp:
                continue
            out[key] = compiled_map
            continue
        if key in SCHEMA_LIST_KEYS:
            if not isinstance(value, list) or not value:
                raise ToolContractError(
                    f"{key} must be a non-empty array of schemas",
                    code="backend_tool_schema_unsupported",
                    param=json_pointer(path + [key]),
                    category="backend_capability_unsupported",
                    phase="primary_schema_compile",
                )
            compiled_alts: list[Any] = []
            for index, child in enumerate(value):
                child_unsafe = omit_unsafe
                if key == "oneOf":
                    child_unsafe = omit_unsafe or _one_of_alternative_omit_unsafe(value, index)
                compiled_alts.append(
                    _compile_node(
                        child,
                        path=path + [key, index],
                        omit_unsafe=child_unsafe,
                        cap=cap,
                        dispositions=dispositions,
                    )
                )
            out[key] = compiled_alts
            continue
        if key in SCHEMA_CHILD_KEYS:
            if key == "items" and isinstance(value, list):
                out[key] = [
                    _compile_node(child, path=path + [key, index], omit_unsafe=omit_unsafe, cap=cap, dispositions=dispositions)
                    for index, child in enumerate(value)
                ]
            elif key == "additionalProperties" and isinstance(value, bool):
                out[key] = value
            else:
                out[key] = _compile_node(value, path=path + [key], omit_unsafe=omit_unsafe, cap=cap, dispositions=dispositions)
            continue
        if key in {"maxLength", "minLength", "maxItems", "minItems"}:
            threshold = int(cap.get("grammar_max_repetition_threshold") or 2000)
            if isinstance(value, int) and value >= threshold:
                if omit_unsafe:
                    raise ToolContractError(
                        f"{key} cannot be omitted here; oneOf exclusivity is not proven to keep L(O) ⊆ L(B)",
                        code="backend_tool_schema_unsupported",
                        param=json_pointer(path + [key]),
                        category="backend_capability_unsupported",
                        phase="primary_schema_compile",
                    )
                # Omitting the bound widens L(B); L(O) ⊆ L(B). Never shrink the number.
                dispositions.append({
                    "pointer": json_pointer(path + [key]),
                    "keyword": key,
                    "action": "omit_from_grammar_widen",
                    "original": value,
                    "reason": "llama.cpp-e9fa0781-MAX_REPETITION_THRESHOLD",
                })
                continue
        out[key] = copy.deepcopy(value)
    return out


def _model_constraint_text(items: list[dict[str, Any]]) -> str:
    """Compact constraint facts for a node that still exists in B."""
    ordered = sorted(
        items,
        key=lambda item: (str(item.get("keyword") or ""), str(item.get("pointer") or "")),
    )
    parts = []
    for item in ordered:
        keyword = str(item.get("keyword") or "")
        rendered = json.dumps(item.get("original"), ensure_ascii=True, separators=(",", ":"))
        parts.append(f"{keyword}={rendered}")
    return "required " + "; ".join(parts)


def _pointer_tokens(pointer: str) -> list[str]:
    if not pointer:
        return []
    tokens = []
    for part in pointer.split("/")[1:]:
        tokens.append(part.replace("~1", "/").replace("~0", "~"))
    return tokens


def _resolve_tokens(node: Any, tokens: list[str]) -> Any:
    current = node
    for token in tokens:
        if isinstance(current, list):
            if not token.isdigit() or int(token) >= len(current):
                return None
            current = current[int(token)]
        elif isinstance(current, dict):
            if token not in current:
                return None
            current = current[token]
        else:
            return None
    return current


def _covered_by_dropped_branch(item: Mapping[str, Any], dispositions: list[dict[str, Any]]) -> bool:
    if item.get("keyword") == "patternProperties":
        return False
    pointer = str(item.get("pointer") or "")
    for other in dispositions:
        if other.get("keyword") != "patternProperties":
            continue
        prefix = str(other.get("pointer") or "")
        if pointer.startswith(prefix + "/"):
            return True
    return False


def _step_token(node: Any, token: str) -> Any:
    if isinstance(node, list):
        if not token.isdigit() or int(token) >= len(node):
            return None
        return node[int(token)]
    if isinstance(node, dict) and token in node:
        return node[token]
    return None


def _next_role(parent_role: str, parent: Any, token: str) -> str:
    """Role of the child selected by `token`. Business key text is not a keyword."""
    if parent_role == "root":
        return "tool-list"
    if parent_role == "tool-list":
        return "tool"
    if parent_role == "tool":
        return "function" if token == "function" else "container"
    if parent_role == "function":
        return "schema" if token == "parameters" else "container"
    if parent_role == "schema" and isinstance(parent, dict):
        if token in SCHEMA_MAP_KEYS:
            return "map"
        if token in SCHEMA_LIST_KEYS:
            return "schema-list"
        if token == "items" and isinstance(parent.get("items"), list):
            return "schema-list"
        if token in SCHEMA_CHILD_KEYS:
            return "schema"
        return "keyword"
    if parent_role == "map":
        return "schema"
    if parent_role == "schema-list":
        return "schema"
    return "container"


def _pointer_roles(root: Any, tokens: list[str]) -> list[str]:
    roles: list[str] = []
    node = root
    role = "root"
    for token in tokens:
        child_role = _next_role(role, node, token)
        roles.append(child_role)
        node = _step_token(node, token)
        role = child_role
    return roles


def _regex_pattern_scope(scope: list[str], roles: list[str], start: int) -> bool:
    for offset, token in enumerate(scope):
        if roles[start + offset] == "map" and token == "patternProperties":
            return True
    return False


def _place_model_constraints(
    original_tools: Any,
    compiled_tools: list[Any],
    dispositions: list[dict[str, Any]],
) -> None:
    """Write constraint notes only onto schema nodes that remain in final B.

    A note attached during recursion is lost when a later step discards that
    node. Placement therefore happens after patternProperties deletion.
    """
    original_doc = {"tools": original_tools}
    compiled_doc = {"tools": compiled_tools}
    grouped: dict[tuple[str, ...], list[tuple[list[str], dict[str, Any]]]] = {}
    for item in dispositions:
        if _covered_by_dropped_branch(item, dispositions):
            continue
        tokens = _pointer_tokens(str(item.get("pointer") or ""))
        if len(tokens) < 2:
            continue
        roles = _pointer_roles(original_doc, tokens)
        surviving = None
        for end in range(len(tokens), 0, -1):
            if roles[end - 1] != "schema":
                continue
            found = _resolve_tokens(compiled_doc, tokens[:end])
            if isinstance(found, dict):
                surviving = end
                break
        if surviving is None:
            continue
        if item.get("keyword") == "patternProperties":
            scope = tokens[surviving:]
        else:
            scope = tokens[surviving:-1]
        grouped.setdefault(tuple(tokens[:surviving]), []).append((scope, roles, surviving, item))
    for key, records in grouped.items():
        node = _resolve_tokens(compiled_doc, list(key))
        if not isinstance(node, dict):
            continue
        direct = [item for scope, _roles, _start, item in records if not scope]
        scoped = [(scope, roles, start, item) for scope, roles, start, item in records if scope]
        chunks: list[str] = []
        if direct:
            chunks.append(_model_constraint_text(direct))
        if scoped:
            bits = []
            for scope, roles, start, item in sorted(scoped, key=lambda pair: (
                pair[0],
                str(pair[3].get("keyword") or ""),
                str(pair[3].get("pointer") or ""),
            )):
                scope_json = json.dumps(scope, ensure_ascii=True, separators=(",", ":"))
                flag = " regular-expression-not-exact-name" if _regex_pattern_scope(scope, roles, start) else ""
                if item.get("keyword") == "patternProperties":
                    rendered = "schema=" + json.dumps(item.get("original"), ensure_ascii=True, separators=(",", ":"))
                else:
                    rendered = (
                        f"{item.get('keyword')}="
                        + json.dumps(item.get("original"), ensure_ascii=True, separators=(",", ":"))
                    )
                bits.append(f"scope={scope_json}{flag} {rendered}")
            chunks.append("required " + "; ".join(bits))
        if not chunks:
            continue
        line = "\n".join(chunks)
        original = _resolve_tokens(original_doc, list(key))
        user = original.get("description") if isinstance(original, dict) else None
        if isinstance(user, str) and user:
            node["description"] = user + "\n" + line
        else:
            node["description"] = line


def _model_visible_disposition(item: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "pointer": item.get("pointer"),
        "keyword": item.get("keyword"),
        "action": item.get("action"),
        "original": item.get("original"),
        "reason": item.get("reason"),
    }


def compile_tools_for_backend(
    tools: Any,
    *,
    capability: dict[str, Any] | None = None,
    cache: "ToolSchemaCompileCache | None" = None,
    template_version: str = TEMPLATE_VERSION,
) -> tuple[Any, dict[str, Any]]:
    """Return backend tools and metadata. Original `tools` is not mutated."""
    cap = capability or BACKEND_CAPABILITY
    trusted_template = str(template_version or TEMPLATE_VERSION)
    original_digest = sha256_json(tools)
    compile_input = None if tools is None else canonicalize_json_object_keys(tools)
    cache_key = sha256_json({
        "adapter_version": ADAPTER_VERSION,
        "capability": cap,
        "template_version": trusted_template,
        "tools": compile_input,
    })
    if cache is not None:
        hit = cache.get(cache_key)
        if hit is not None:
            compiled, meta = hit
            return copy.deepcopy(compiled), dict(meta)
    if tools is None:
        meta = {
            "adapter_version": ADAPTER_VERSION,
            "original_tools_sha256": original_digest,
            "compiled_tools_sha256": original_digest,
            "capability": cap,
            "template_version": trusted_template,
        }
        return None, meta
    if not isinstance(tools, list):
        raise ToolContractError(
            "tools must be an array",
            code="backend_tool_schema_unsupported",
            param="tools",
            category="backend_capability_unsupported",
            phase="primary_schema_compile",
        )
    compiled_tools: list[Any] = []
    dispositions: list[dict[str, Any]] = []
    for index, tool in enumerate(compile_input):
        item = copy.deepcopy(tool)
        if not isinstance(item, dict):
            compiled_tools.append(item)
            continue
        function = item.get("function")
        if isinstance(function, dict) and "parameters" in function:
            function["parameters"] = _compile_node(
                function["parameters"],
                path=["tools", index, "function", "parameters"],
                omit_unsafe=False,
                cap=cap,
                dispositions=dispositions,
            )
            # User function description stays intact. Omitted constraints are
            # on the compiled parameter nodes. Full dispositions stay in meta
            # for audit and plan binding. Do not append audit JSON here and
            # do not raise MAX_MODEL_VISIBLE_DESCRIPTION to make that append fit.
        compiled_tools.append(item)
    dispositions.sort(key=lambda item: (
        str(item.get("pointer") or ""),
        str(item.get("keyword") or ""),
        str(item.get("action") or ""),
    ))
    _place_model_constraints(compile_input, compiled_tools, dispositions)
    meta = {
        "adapter_version": ADAPTER_VERSION,
        "original_tools_sha256": original_digest,
        "compiled_tools_sha256": sha256_json(compiled_tools),
        "capability": cap,
        "dispositions": dispositions,
        "template_version": trusted_template,
    }
    if cache is not None:
        cache.put(cache_key, compiled_tools, meta)
    return compiled_tools, meta


def compile_tool_plan(
    tools: Any,
    tool_choice: Any = None,
    *,
    capability: dict[str, Any] | None = None,
    cache: "ToolSchemaCompileCache | None" = None,
    template_version: str = TEMPLATE_VERSION,
) -> dict[str, Any]:
    """One plan for count, template, and generate. O is never mutated."""
    trusted_template = str(template_version or TEMPLATE_VERSION)
    compiled, meta = compile_tools_for_backend(
        tools,
        capability=capability,
        cache=cache,
        template_version=trusted_template,
    )
    core = {
        "original_tools_sha256": meta["original_tools_sha256"],
        "backend_tools_sha256": meta["compiled_tools_sha256"],
        "compiler_version": ADAPTER_VERSION,
        "capability": dict(meta.get("capability") or {}),
        "template_version": trusted_template,
        "dispositions": list(meta.get("dispositions") or []),
        "tool_choice_sha256": sha256_json(tool_choice),
    }
    core["plan_sha256"] = sha256_json(core)
    return {
        "original": copy.deepcopy(tools),
        "backend": compiled,
        "tool_choice": copy.deepcopy(tool_choice),
        **core,
    }


def public_tool_plan(plan: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "original_tools_sha256": plan.get("original_tools_sha256"),
        "backend_tools_sha256": plan.get("backend_tools_sha256"),
        "compiler_version": plan.get("compiler_version"),
        "template_version": plan.get("template_version"),
        "plan_sha256": plan.get("plan_sha256"),
        "disposition_count": len(plan.get("dispositions") or []),
    }


def public_tool_plan_binding(plan: Mapping[str, Any]) -> dict[str, Any]:
    """Hash-only cross-process identity. Never includes B, ciphertext, or keys."""
    return {
        "plan_sha256": str(plan.get("plan_sha256") or ""),
        "original_tools_sha256": str(plan.get("original_tools_sha256") or ""),
        "backend_tools_sha256": str(plan.get("backend_tools_sha256") or ""),
        "compiler_version": str(plan.get("compiler_version") or ""),
        "template_version": str(plan.get("template_version") or ""),
        "tool_choice_sha256": str(plan.get("tool_choice_sha256") or ""),
        "capability_sha256": sha256_json(plan.get("capability") or {}),
    }


def compile_matching_tool_plan(
    tools: Any,
    tool_choice: Any,
    binding: Any,
    *,
    capability: dict[str, Any] | None = None,
    template_version: str,
) -> dict[str, Any]:
    """Recompile with this process's trusted config and compare the HMAC binding."""
    if not isinstance(binding, Mapping):
        raise ToolContractError(
            "trusted tool plan binding is required",
            code="tool_plan_binding_missing",
            category="tool_plan_binding",
            phase="primary_tool_plan_binding",
        )
    plan = compile_tool_plan(
        tools,
        tool_choice,
        capability=capability,
        template_version=template_version,
    )
    expected = public_tool_plan_binding(plan)
    for key, value in expected.items():
        got = binding.get(key)
        if got != value:
            raise ToolContractError(
                "trusted tool plan binding does not match this process",
                code="tool_plan_binding_mismatch",
                param=str(key),
                category="tool_plan_binding",
                phase="primary_tool_plan_binding",
            )
    return plan


class ToolSchemaCompileCache:
    def __init__(self, max_entries: int = MAX_COMPILE_CACHE) -> None:
        if max_entries < 1:
            raise ValueError("compile cache must be bounded")
        self.max_entries = max_entries
        self._data: OrderedDict[str, tuple[Any, dict[str, Any]]] = OrderedDict()

    def get(self, key: str) -> tuple[Any, dict[str, Any]] | None:
        item = self._data.get(key)
        if item is None:
            return None
        self._data.move_to_end(key)
        compiled, meta = item
        return copy.deepcopy(compiled), dict(meta)

    def put(self, key: str, compiled: Any, meta: dict[str, Any]) -> None:
        self._data[key] = (copy.deepcopy(compiled), dict(meta))
        self._data.move_to_end(key)
        while len(self._data) > self.max_entries:
            self._data.popitem(last=False)


def _parameters_for_name(tools: Any, name: str) -> Any:
    if not isinstance(tools, list):
        return None
    match = None
    for item in tools:
        if not isinstance(item, dict):
            continue
        function = item.get("function")
        if isinstance(function, dict) and function.get("name") == name:
            if match is not None:
                return None
            match = function.get("parameters")
    return match


def _jsonschema_validate_local(
    tools: Any,
    name: str,
    arguments: Any,
    *,
    param: str,
    budget: ContractBudget | None = None,
) -> None:
    """Validate tool arguments inside the isolated child process."""
    if budget is not None:
        budget.checkpoint(param)
    schema = _parameters_for_name(tools, name)
    if schema is None:
        raise ToolContractError(
            "tool is not declared on the original contract",
            code="unknown_tool",
            param=param,
            category="client_schema_invalid",
            phase="outbound_original_contract",
            contract_origin=ORIGIN_DETERMINISTIC,
        )
    if not isinstance(arguments, dict):
        raise ToolContractError(
            "tool arguments must be a JSON object",
            code="tool_arguments_invalid",
            param=param,
            category="client_schema_invalid",
            phase="outbound_original_contract",
            contract_origin=ORIGIN_DETERMINISTIC,
        )
    _walk_schema(schema, _reject_invalid_schema_node, budget=budget)
    dialect = dialect_for_schema(schema)
    mods = _jsonschema_modules()
    validator_cls = _validator_class(dialect, mods)
    format_checker = _format_checker(mods)
    resolver = _BlockedRefResolver(schema)
    if budget is not None:
        budget.checkpoint(param)
    try:
        validator = validator_cls(
            schema,
            resolver=resolver,
            format_checker=format_checker,
        )
        validator.validate(arguments)
    except ToolContractError:
        raise
    except mods["ValidationError"] as exc:
        path = list(exc.absolute_path) if getattr(exc, "absolute_path", None) else []
        raise ToolContractError(
            "tool arguments do not satisfy the original tool schema",
            code="tool_arguments_contract_failed",
            param=param + json_pointer(path),
            category="original_contract_failed",
            phase="outbound_original_contract",
            contract_origin=ORIGIN_DETERMINISTIC,
        ) from exc


def validate_jobs_locally(payload: dict[str, Any]) -> list[dict[str, Any]]:
    """Validate a batch inside the isolated child. Never spawns another child."""
    tools = payload.get("tools")
    jobs = payload.get("jobs")
    if not isinstance(jobs, list):
        return []
    results: list[dict[str, Any]] = []
    for job in jobs:
        if not isinstance(job, dict):
            results.append({"index": None, "ok": False, "code": "tool_arguments_invalid", "param": "tool_calls"})
            continue
        index = job.get("index")
        param = str(job.get("param") or f"tool_calls/{index}")
        name = job.get("name")
        arguments = job.get("arguments")
        try:
            _jsonschema_validate_local(
                tools,
                name if isinstance(name, str) else "",
                arguments,
                param=param,
            )
            results.append({"index": index, "ok": True, "param": param})
        except ToolContractError as exc:
            results.append({
                "index": index,
                "ok": False,
                "code": exc.code,
                "param": exc.param or param,
            })
    return results


def validate_original_tool_call_batch(
    tools: Any,
    jobs: list[dict[str, Any]],
    *,
    budget: ContractBudget | None = None,
) -> list[dict[str, Any]]:
    """Validate many decoded calls with one isolated child sharing `budget`."""
    if budget is None:
        budget = ContractBudget()
    param = str(jobs[0].get("param") or "tool_calls") if jobs else "tool_calls"
    budget.checkpoint(param)
    if not jobs:
        return []
    from shared.isolated_contract import accepted_worker_results, run_isolated_validation

    if os.environ.get(ISOLATED_CHILD_ENV) == "1":
        local = validate_jobs_locally({"tools": tools, "jobs": jobs})
        return accepted_worker_results(
            {"status": "ok", "results": local},
            jobs,
            param=param,
            error_cls=ToolContractError,
        )
    return run_isolated_validation(
        {"tools": tools, "jobs": jobs},
        budget=budget,
        param=param,
        error_cls=ToolContractError,
    )


def validate_tool_arguments_against_original(
    tools: Any,
    name: str,
    arguments: Any,
    *,
    param: str,
    budget: ContractBudget | None = None,
) -> None:
    """Validate decoded arguments against the original schema. No coercion."""
    if budget is None:
        budget = ContractBudget()
    budget.checkpoint(param)
    if os.environ.get(ISOLATED_CHILD_ENV) == "1":
        _jsonschema_validate_local(tools, name, arguments, param=param, budget=budget)
        return
    results = validate_original_tool_call_batch(
        tools,
        [{"index": 0, "name": name, "arguments": arguments, "param": param}],
        budget=budget,
    )
    if not results:
        raise ToolContractError(
            "isolated original-contract validator returned an incomplete result",
            code="tool_schema_validator_failed",
            param=param,
            category="client_schema_invalid",
            phase="outbound_original_contract",
        )
    item = results[0]
    if item["ok"] is True:
        return
    if item["ok"] is not False:
        raise ToolContractError(
            "isolated original-contract validator returned an invalid result",
            code="tool_schema_validator_failed",
            param=param,
            category="client_schema_invalid",
            phase="outbound_original_contract",
        )
    code = str(item["code"])
    category = "original_contract_failed" if code == "tool_arguments_contract_failed" else "client_schema_invalid"
    raise ToolContractError(
        "tool arguments do not satisfy the original tool schema" if code == "tool_arguments_contract_failed" else "original contract validation failed",
        code=code,
        param=str(item["param"]),
        category=category,
        phase="outbound_original_contract",
    )


def l0_original_contract_defects(request: dict[str, Any], calls: Any) -> list[dict[str, Any]]:
    """Return L0 defects for original-schema failures. Does not repair arguments."""
    defects: list[dict[str, Any]] = []
    if not isinstance(calls, list):
        return defects
    tools = request.get("tools")
    jobs: list[dict[str, Any]] = []
    for index, call in enumerate(calls):
        if not isinstance(call, dict):
            continue
        function = call.get("function")
        if not isinstance(function, dict):
            continue
        name = function.get("name")
        args = function.get("arguments")
        if not isinstance(name, str) or not name or not isinstance(args, str):
            continue
        try:
            decoded = json.loads(args)
        except Exception:
            continue
        if not isinstance(decoded, dict):
            continue
        jobs.append({"index": index, "name": name, "arguments": decoded, "param": f"tool_calls/{index}"})
    if not jobs:
        return defects
    try:
        results = validate_original_tool_call_batch(tools, jobs)
    except ToolContractError as exc:
        defects.append({
            "code": "MALFORMED_TOOL_CALL",
            "evidence": f"original contract validation failed ({exc.code})",
        })
        return defects
    for item in results:
        if item["ok"] is True:
            continue
        if item["ok"] is not False:
            defects.append({
                "code": "MALFORMED_TOOL_CALL",
                "evidence": "original contract validation failed (tool_schema_validator_failed)",
            })
            return defects
        defects.append({
            "code": "MALFORMED_TOOL_CALL",
            "evidence": f"tool_calls[{item['index']}] original contract failed at {item['param']}",
        })
    return defects


def identity_adapter_build(base_build: str, *, enabled: bool) -> str:
    if not enabled:
        return base_build
    return f"{base_build}+{ADAPTER_VERSION}"
