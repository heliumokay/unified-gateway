#!/usr/bin/env python3
from __future__ import annotations

import copy
import hashlib
import http.client
import json
import os
import threading
import time
import urllib.parse
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

from run_control import SUGGESTION_PREFIX, generation_contract, minimal_generation_suggestion
from shared.tool_contract import (
    BACKEND_CAPABILITY,
    TOOL_CONTRACT_BINDING_FIELD,
    TOOL_PLAN_FIELD,
    ToolContractError,
    ToolSchemaCompileCache,
    compile_tool_plan,
    original_tools_binding,
    backend_wire_request,
    public_tool_plan,
)

BUILD_ID = "unified-gateway-model-adapter"
MAX_EXTERNAL_TOOL_ID_BYTES = 4096

# Fields consumed by Gateway control-plane / identity logic but never forwarded
# to the physical llama.cpp OpenAI endpoint. They remain present in the signed
# original request and in Execution Graph observation; only the backend render
# strips them.
RUN_CONTROL_FIELD = "_cursor_run_control"

GATEWAY_CONTROL_ONLY_FIELDS = {
    "metadata",
    "execution_id",
    "node_id",
    "parent_node_id",
    "subagent_id",
    "branch_id",
    "conversation_branch_id",
    "agent_id",
    RUN_CONTROL_FIELD,
    TOOL_CONTRACT_BINDING_FIELD,
    TOOL_PLAN_FIELD,
}


# SHA256 of the external generation-boundary template that the matching CPU
# parser accepted. This is not tool_template_version and not a GGUF metadata hash.
PROVEN_BOUNDARY_TEMPLATE_SHA256 = "67350b3813a529e83f48b1bc82e571238d787cd1328eb9aaaddd691261097aca"
_ROLE_DELIMITERS = ("<|im_start|>", "<|im_end|>")


# A live /props socket is an observation fact. It is not a binding to the
# connection ``open_upstream`` will dial next, so this module does not retain one.
DISPATCH_BINDING_GAP = "generation_boundary_dispatch_binding_unavailable"
BINDING_VERSION_V2 = "gateway-template-binding/v2"
BINDING_CHAT_PATH_V2 = "/v1/gateway-template-binding/v2/chat/completions"
BINDING_APPLY_PATH_V2 = "/v1/gateway-template-binding/v2/apply-template"
BINDING_COUNT_PATH_V2 = "/v1/gateway-template-binding/v2/chat/completions/input_tokens"


class BindingWireError(ValueError):
    """The final wire carries a binding that cannot be sent safely."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def parse_final_backend_wire(body: dict[str, Any] | bytes | bytearray | str | None) -> dict[str, Any] | None:
    """Parse the exact object that will be posted.

    Dicts are the pre-serialization snapshot. Bytes and strings are parsed as
    JSON and must be objects. A non-object or unreadable payload is rejected.
    """
    if body is None:
        return None
    if isinstance(body, dict):
        return body
    if isinstance(body, str):
        raw = body.encode("utf-8")
    elif isinstance(body, (bytes, bytearray)):
        raw = bytes(body)
    else:
        raise BindingWireError("template_binding_wire_type")
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise BindingWireError("template_binding_wire_unreadable") from exc
    if not isinstance(parsed, dict):
        raise BindingWireError("template_binding_wire_type")
    return parsed


def _validated_binding(wire: dict[str, Any]) -> dict[str, Any] | None:
    if "gateway_template_binding" not in wire:
        return None
    binding = wire.get("gateway_template_binding")
    if not isinstance(binding, dict):
        raise BindingWireError("template_binding_bad_type")
    version = binding.get("version")
    digest = binding.get("expected_sha256")
    if not isinstance(version, str) or version != BINDING_VERSION_V2:
        raise BindingWireError("template_binding_bad_version")
    if not isinstance(digest, str) or len(digest) != 64 or any(char not in "0123456789abcdef" for char in digest):
        raise BindingWireError("template_binding_bad_hash_format")
    return binding


def _boundary_controls_present(wire: dict[str, Any]) -> bool:
    kwargs = wire.get("chat_template_kwargs")
    if not isinstance(kwargs, dict):
        return False
    if kwargs.get("gateway_generation_boundary") is True:
        return True
    advice = kwargs.get("gateway_generation_advice")
    return isinstance(advice, str) and bool(advice)


def final_wire_routes(body: dict[str, Any] | bytes | bytearray | str | None, ordinary_chat_path: str) -> dict[str, str]:
    """Choose chat/apply/count paths from one final wire snapshot.

    An unbound compatible request keeps the ordinary paths. A binding object,
    or generation-boundary controls without a usable v2 binding, fails closed.
    """
    wire = parse_final_backend_wire(body)
    if wire is None:
        return {
            "chat": ordinary_chat_path,
            "apply": "/apply-template",
            "count": "/tokenize",
            "constraint": "ordinary",
        }
    binding = _validated_binding(wire)
    controls = _boundary_controls_present(wire)
    if binding is None and not controls:
        return {
            "chat": ordinary_chat_path,
            "apply": "/apply-template",
            "count": "/tokenize",
            "constraint": "ordinary",
        }
    if binding is None:
        raise BindingWireError("template_binding_control_without_binding")
    return {
        "chat": BINDING_CHAT_PATH_V2,
        "apply": BINDING_APPLY_PATH_V2,
        "count": BINDING_COUNT_PATH_V2,
        "constraint": "v2",
    }


def backend_wire_binding_version(body: dict[str, Any] | None) -> str | None:
    try:
        routes = final_wire_routes(body, "/v1/chat/completions")
    except BindingWireError:
        raise
    if routes["constraint"] != "v2":
        return None
    wire = parse_final_backend_wire(body)
    binding = _validated_binding(wire or {})
    return None if binding is None else str(binding.get("version"))


def backend_binding_upstream_path(body: dict[str, Any] | bytes | bytearray | str | None, ordinary_path: str) -> str:
    """Select the chat path from the same bytes or object the sender posts."""
    return final_wire_routes(body, ordinary_path)["chat"]


def _drop_connection(conn: http.client.HTTPConnection | None) -> None:
    if conn is None:
        return
    try:
        conn.close()
    except Exception:
        return


def http_get_bounded(
    host: str,
    port: int,
    path: str,
    *,
    idle_timeout: float,
    deadline_monotonic: float | None = None,
    max_bytes: int = 2_000_001,
    use_https: bool = False,
) -> tuple[int, bytes]:
    """GET one observation response under one absolute monotonic deadline.

    ``idle_timeout`` is only the socket idle cap. ``deadline_monotonic`` is not
    restarted for connect, headers, or the body. When it is due, the same
    request-owned abort closes the socket so a trickle of bytes cannot keep
    the read alive. Success and failure both close the connection here.
    """
    from request_supervisor import RequestAbortHandle

    if deadline_monotonic is not None and time.monotonic() >= float(deadline_monotonic):
        raise TimeoutError("observation_deadline_exhausted")
    idle = max(0.001, float(idle_timeout))
    if use_https:
        import ssl
        conn: http.client.HTTPConnection = http.client.HTTPSConnection(
            host, port, timeout=idle, context=ssl.create_default_context(),
        )
    else:
        conn = http.client.HTTPConnection(host, port, timeout=idle)
    handle = RequestAbortHandle("cache-observation")
    timer: threading.Timer | None = None
    try:
        if deadline_monotonic is not None:
            delay = float(deadline_monotonic) - time.monotonic()
            if delay <= 0:
                raise TimeoutError("observation_deadline_exhausted")
            timer = threading.Timer(delay, handle.abort)
            timer.daemon = True
            timer.name = "cache-observation-deadline"
            timer.start()
        handle.bind_connection(conn)
        conn.connect()
        handle.bind_socket(getattr(conn, "sock", None))
        if handle.aborted:
            raise TimeoutError("observation_deadline_exhausted")
        conn.request("GET", path, headers={"Accept": "application/json", "Connection": "close"})
        response = conn.getresponse()
        handle.bind_response(response)
        if handle.aborted:
            raise TimeoutError("observation_deadline_exhausted")
        raw = response.read(max_bytes)
        if handle.aborted or (deadline_monotonic is not None and time.monotonic() >= float(deadline_monotonic)):
            raise TimeoutError("observation_deadline_exhausted")
        return int(response.status), bytes(raw)
    finally:
        if timer is not None:
            timer.cancel()
            if timer.is_alive() and threading.current_thread() is not timer:
                timer.join(0.2)
        _drop_connection(conn)
        handle.clear()


@dataclass(frozen=True)
class LoadedTemplateObservation:
    """One read of a ``/props`` chat template.

    The read is a snapshot. It does not name the backend that will receive a
    later generation request. ``GATEWAY_GENERATION_BOUNDARY_BACKEND_SHA256``
    is not an observation.
    """

    endpoint: str | None = None
    model_alias: str | None = None
    template_sha256: str | None = None
    recognizes_boundary: bool = False
    gap: str | None = "generation_boundary_template_observation_missing"


@dataclass(frozen=True)
class GenerationBoundaryProfile:
    """Opt-in profile for the external generation-boundary template.

    ``active`` is request-preparation eligibility for one dial. It is true only
    when the operator requested the proven template file and the sender already
    has the dial endpoint and model id. A props snapshot, a loaded-hash
    observation, one accepted request, or an open socket does not make it true.
    Default off stays inactive. ``tool_template_version`` is not consulted.
    """

    requested: bool = False
    expected_template_sha256: str | None = None
    loaded_template_sha256: str | None = None
    observation: LoadedTemplateObservation = LoadedTemplateObservation()
    bound_endpoint: str | None = None
    bound_model_id: str | None = None

    def _template_identity_matches(self) -> bool:
        """Identity of a props snapshot. Not a dispatch binding and not ``active``."""
        observed = self.observation
        return (
            self.requested is True
            and observed.gap is None
            and observed.recognizes_boundary is True
            and isinstance(self.expected_template_sha256, str)
            and self.expected_template_sha256
            == self.loaded_template_sha256
            == observed.template_sha256
            == PROVEN_BOUNDARY_TEMPLATE_SHA256
            and isinstance(self.bound_endpoint, str)
            and isinstance(observed.endpoint, str)
            and self.bound_endpoint.rstrip("/") == observed.endpoint.rstrip("/")
            and isinstance(self.bound_model_id, str)
            and self.bound_model_id == observed.model_alias
        )

    def request_preparation_eligible(self) -> bool:
        return (
            self.requested is True
            and self.expected_template_sha256 == PROVEN_BOUNDARY_TEMPLATE_SHA256
            and self.loaded_template_sha256 == PROVEN_BOUNDARY_TEMPLATE_SHA256
            and isinstance(self.bound_endpoint, str)
            and bool(self.bound_endpoint.strip())
            and isinstance(self.bound_model_id, str)
            and bool(self.bound_model_id.strip())
        )

    @property
    def active(self) -> bool:
        return self.request_preparation_eligible()

    @property
    def gap(self) -> str | None:
        if self.requested is not True:
            return None
        if self.request_preparation_eligible():
            return None
        expected = self.expected_template_sha256
        loaded = self.loaded_template_sha256
        if not isinstance(expected, str) or not expected or not isinstance(loaded, str) or not loaded:
            return "generation_boundary_template_identity_unknown"
        if expected != loaded:
            return "generation_boundary_template_identity_mismatch"
        if expected != PROVEN_BOUNDARY_TEMPLATE_SHA256:
            return "generation_boundary_template_identity_not_proven"
        return DISPATCH_BINDING_GAP

    def with_observation(
        self,
        observation: LoadedTemplateObservation,
        *,
        endpoint: str,
        model_id: str,
    ) -> "GenerationBoundaryProfile":
        bound = str(endpoint or "").rstrip("/") or None
        return GenerationBoundaryProfile(
            requested=self.requested,
            expected_template_sha256=self.expected_template_sha256,
            loaded_template_sha256=self.loaded_template_sha256,
            observation=observation,
            bound_endpoint=bound,
            bound_model_id=str(model_id or "") or None,
        )


def generation_boundary_profile_from_env() -> GenerationBoundaryProfile:
    """Read configuration only. This does not observe a loaded template."""
    raw = os.environ.get("GATEWAY_GENERATION_BOUNDARY_ENABLED")
    requested = False if raw is None else raw.strip().lower() in {"1", "true", "yes", "on"}
    expected = (os.environ.get("GATEWAY_GENERATION_BOUNDARY_EXPECTED_SHA256") or "").strip().lower() or None
    loaded = None
    text = (os.environ.get("GATEWAY_GENERATION_BOUNDARY_TEMPLATE_FILE") or "").strip()
    if text:
        path = Path(text)
        if path.is_file():
            loaded = hashlib.sha256(path.read_bytes()).hexdigest()
    return GenerationBoundaryProfile(
        requested=requested,
        expected_template_sha256=expected,
        loaded_template_sha256=loaded,
    )


def observe_loaded_template(
    endpoint: str, *, timeout: float = 2.0, deadline_monotonic: float | None = None,
) -> LoadedTemplateObservation:
    """GET ``{endpoint}/props`` once and hash the loaded ``chat_template``.

    This is the llama.cpp props field written from the template source the
    same server instance applies. The read is loopback-only. Connection,
    status, or shape failures stay an observation gap and do not raise.
    """
    raw_endpoint = str(endpoint or "").strip()
    parsed = urllib.parse.urlsplit(raw_endpoint)
    host = parsed.hostname
    if parsed.scheme != "http" or host not in {"127.0.0.1", "localhost", "::1"} or parsed.port is None:
        return LoadedTemplateObservation(
            endpoint=raw_endpoint or None,
            gap="generation_boundary_observation_not_loopback",
        )
    path = (parsed.path or "").rstrip("/") + "/props"
    try:
        status, raw = http_get_bounded(
            host, parsed.port, path or "/props",
            idle_timeout=timeout, deadline_monotonic=deadline_monotonic, max_bytes=2_000_001,
        )
    except Exception:
        return LoadedTemplateObservation(
            endpoint=raw_endpoint.rstrip("/"),
            gap="generation_boundary_template_observation_missing",
        )
    endpoint = raw_endpoint.rstrip("/")

    def _invalid() -> LoadedTemplateObservation:
        return LoadedTemplateObservation(
            endpoint=endpoint,
            gap="generation_boundary_template_observation_invalid",
        )

    if status != 200 or len(raw) > 2_000_000:
        return _invalid()
    try:
        payload = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return _invalid()
    if not isinstance(payload, dict):
        return _invalid()
    template = payload.get("chat_template")
    alias = payload.get("model_alias")
    model_alias = alias if isinstance(alias, str) and alias else None
    if not isinstance(template, str) or template == "":
        return LoadedTemplateObservation(
            endpoint=endpoint,
            model_alias=model_alias,
            gap="generation_boundary_template_observation_missing",
        )
    digest = hashlib.sha256(template.encode("utf-8")).hexdigest()
    recognizes = "gateway_generation_boundary" in template
    if model_alias is None:
        return LoadedTemplateObservation(
            endpoint=endpoint,
            template_sha256=digest,
            recognizes_boundary=recognizes,
            gap="generation_boundary_backend_instance_unbound",
        )
    return LoadedTemplateObservation(
        endpoint=endpoint,
        model_alias=model_alias,
        template_sha256=digest,
        recognizes_boundary=recognizes,
        gap=None,
    )


def _stable_json_object(value: Any) -> Any:
    """Sort object keys only. Arrays, including tool order, stay in place."""
    if isinstance(value, dict):
        return {key: _stable_json_object(value[key]) for key in sorted(value)}
    if isinstance(value, list):
        return [_stable_json_object(item) for item in value]
    return value


def advice_json(suggestion: dict[str, Any]) -> str:
    """Encode the adapter-owned suggestion for the template slot.

    Only the two role delimiters inside this JSON text are written as JSON
    unicode escapes. ``json.loads`` of the result equals the suggestion.
    Formal message text is not rewritten.
    """
    if not isinstance(suggestion, dict):
        raise AdapterError("generation advice must be an object")
    raw = compact_json(suggestion)
    escaped = raw
    for marker in _ROLE_DELIMITERS:
        escaped = escaped.replace(marker, "\\u003c" + marker[1:])
    if any(marker in escaped for marker in _ROLE_DELIMITERS):
        raise AdapterError("generation advice delimiter encoding failed")
    try:
        decoded = json.loads(escaped)
    except json.JSONDecodeError as exc:
        raise AdapterError("generation advice is not valid JSON") from exc
    if decoded != suggestion:
        raise AdapterError("generation advice round-trip mismatch")
    return escaped


def trailing_assistant_continuation(messages: list[Any]) -> bool:
    """Match the live backend continuation rule.

    With prefill_assistant left at its server default, a trailing assistant
    message is a continuation. This does not consult Jinja
    ``add_generation_prompt``, which the autoparser toggles internally.
    """
    if not messages or not isinstance(messages[-1], dict):
        return False
    return messages[-1].get("role") == "assistant"


class AdapterError(ValueError):
    def __init__(self, message: str, *, code: str | None = None, param: str | None = None) -> None:
        super().__init__(message)
        self.code = code or "unsupported_backend_request"
        self.param = param


def compact_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _require_object(value: Any, label: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise AdapterError(f"{label} must be an object")
    return value


def _normalize_arguments(arguments: Any) -> str:
    """Normalize only representation; never invent or repair arguments."""
    if isinstance(arguments, str):
        # Validate that a model claiming JSON arguments actually produced JSON.
        try:
            parsed = json.loads(arguments)
        except json.JSONDecodeError as exc:
            raise AdapterError("tool arguments are not valid JSON") from exc
        if not isinstance(parsed, dict):
            raise AdapterError("tool arguments must decode to an object")
        return compact_json(parsed)
    if isinstance(arguments, dict):
        return compact_json(arguments)
    raise AdapterError("tool arguments must be a JSON string or object")


def canonical_tool_call(raw: Any, index: int = 0) -> dict[str, Any]:
    obj = _require_object(raw, "tool call")
    call_id = obj.get("id")
    call_type = obj.get("type", "function")
    function = _require_object(obj.get("function"), "tool call function")
    name = function.get("name")
    if not isinstance(call_id, str) or call_id == "":
        raise AdapterError("tool call id missing")
    try:
        call_id_bytes = len(call_id.encode("utf-8", "strict"))
    except UnicodeEncodeError as exc:
        raise AdapterError("tool call id is not valid UTF-8") from exc
    if call_id_bytes > MAX_EXTERNAL_TOOL_ID_BYTES:
        raise AdapterError(f"tool call id exceeds {MAX_EXTERNAL_TOOL_ID_BYTES} UTF-8 bytes")
    if call_type != "function":
        raise AdapterError(f"unsupported tool call type: {call_type!r}")
    if not isinstance(name, str) or not name.strip():
        raise AdapterError("tool name missing")
    arguments = _normalize_arguments(function.get("arguments"))
    return {
        "index": int(obj.get("index", index)),
        "id": call_id,
        "type": "function",
        "function": {"name": name, "arguments": arguments},
    }


def canonical_message(raw: Any) -> dict[str, Any]:
    obj = _require_object(raw, "message")
    role = obj.get("role", "assistant")
    if role != "assistant":
        raise AdapterError(f"formal response role must be assistant, got {role!r}")
    content = obj.get("content")
    if content is not None and not isinstance(content, str):
        raise AdapterError("assistant content must be string or null")
    reasoning = obj.get("reasoning_content", obj.get("reasoning"))
    if reasoning is not None and not isinstance(reasoning, str):
        raise AdapterError("reasoning side-channel must be string or null")
    tool_calls_raw = obj.get("tool_calls") or []
    if not isinstance(tool_calls_raw, list):
        raise AdapterError("tool_calls must be an array")
    tool_calls = [canonical_tool_call(item, index) for index, item in enumerate(tool_calls_raw)]
    return {
        "role": "assistant",
        "content": content,
        "reasoning": reasoning,
        "tool_calls": tool_calls,
    }


FINISH_REASON_MAP = {
    None: None,
    "stop": "STOP",
    "length": "LENGTH",
    "tool_calls": "TOOL_CALLS",
    "function_call": "TOOL_CALLS",
    "content_filter": "CONTENT_FILTER",
    "error": "ERROR",
}


def canonical_finish_reason(value: Any) -> str | None:
    if value in FINISH_REASON_MAP:
        return FINISH_REASON_MAP[value]
    if isinstance(value, str) and value:
        return f"ENGINE:{value}"
    raise AdapterError("invalid finish reason")


@dataclass(frozen=True)
class CanonicalResponse:
    response_id: str
    model: str
    created: int | None
    message: dict[str, Any]
    finish_reason: str | None
    usage: dict[str, int] | None

    def safe_view(self) -> dict[str, Any]:
        return {
            "response_id": self.response_id,
            "model": self.model,
            "created": self.created,
            "message": copy.deepcopy(self.message),
            "finish_reason": self.finish_reason,
            "usage": copy.deepcopy(self.usage),
        }


class LlamaCppOpenAIAdapter:
    # llama.cpp tool-control surface. These are protocol sentinels, not
    # semantic keywords. Terminal Report output may never expose them as user text.
    RESERVED_TOOL_CONTROL_MARKERS = ("<tool_call>", "</tool_call>", "<tool_response>", "</tool_response>")

    @classmethod
    def reserved_control_markers(cls) -> tuple[str, ...]:
        return tuple(cls.RESERVED_TOOL_CONTROL_MARKERS)

    """Model-independent OpenAI-compatible adapter for llama.cpp endpoints.

    The adapter only normalizes protocol representation. It does not repair
    semantics, invent content, or fill missing tool arguments.
    """

    adapter_id = "llama.cpp-openai"
    supports_private_tail_control = True

    def __init__(
        self,
        tool_contract_compat_enabled: bool = False,
        template_version: str | None = None,
        capability: dict[str, Any] | None = None,
        generation_boundary: GenerationBoundaryProfile | None = None,
    ) -> None:
        self.tool_contract_compat_enabled = bool(tool_contract_compat_enabled)
        # Tool-plan binding only. This string is not proof of the loaded
        # generation-template hash.
        self.template_version = str(template_version or "").strip() or None
        self.backend_capability = dict(capability) if isinstance(capability, dict) else dict(BACKEND_CAPABILITY)
        self.generation_boundary = (
            generation_boundary if isinstance(generation_boundary, GenerationBoundaryProfile)
            else GenerationBoundaryProfile()
        )
        self._tool_schema_cache = (
            ToolSchemaCompileCache() if self.tool_contract_compat_enabled else None
        )

    def _apply_backend_tool_contract(self, out: dict[str, Any], original_tools: Any) -> dict[str, Any]:
        if not self.tool_contract_compat_enabled:
            return out
        out.pop(TOOL_PLAN_FIELD, None)
        out.pop(TOOL_CONTRACT_BINDING_FIELD, None)
        if out.get("tools"):
            try:
                from shared.tool_contract import TEMPLATE_VERSION
                plan = compile_tool_plan(
                    out.get("tools"),
                    out.get("tool_choice"),
                    capability=self.backend_capability,
                    cache=self._tool_schema_cache,
                    template_version=self.template_version or TEMPLATE_VERSION,
                )
            except ToolContractError as exc:
                raise AdapterError(
                    "declared tool schema cannot be expressed by the configured backend adapter",
                    code="backend_tool_schema_unsupported",
                    param=exc.param,
                ) from exc
            out["tools"] = plan["backend"]
            out[TOOL_PLAN_FIELD] = public_tool_plan(plan)
        out[TOOL_CONTRACT_BINDING_FIELD] = original_tools_binding(original_tools)
        return out

    @staticmethod
    def normalize_response(payload: Any) -> CanonicalResponse:
        obj = _require_object(payload, "response")
        choices = obj.get("choices")
        if not isinstance(choices, list) or len(choices) != 1:
            raise AdapterError("exactly one response choice is required")
        choice = _require_object(choices[0], "choice")
        response_id = obj.get("id")
        model = obj.get("model")
        if not isinstance(response_id, str) or not response_id:
            raise AdapterError("response id missing")
        if not isinstance(model, str) or not model:
            raise AdapterError("model id missing")
        created = obj.get("created")
        if created is not None and not isinstance(created, int):
            raise AdapterError("created must be integer or null")
        usage = obj.get("usage")
        normalized_usage: dict[str, int] | None = None
        if usage is not None:
            usage_obj = _require_object(usage, "usage")
            normalized_usage = {}
            for key in ("prompt_tokens", "completion_tokens", "total_tokens"):
                value = usage_obj.get(key)
                if value is not None:
                    if not isinstance(value, int) or value < 0:
                        raise AdapterError(f"usage.{key} invalid")
                    normalized_usage[key] = value
        return CanonicalResponse(
            response_id=response_id,
            model=model,
            created=created,
            message=canonical_message(choice.get("message")),
            finish_reason=canonical_finish_reason(choice.get("finish_reason")),
            usage=normalized_usage,
        )

    @staticmethod
    def normalize_stream_event(payload: Any) -> dict[str, Any]:
        obj = _require_object(payload, "stream event")
        choices = obj.get("choices")
        if not isinstance(choices, list) or len(choices) != 1:
            raise AdapterError("exactly one stream choice is required")
        choice = _require_object(choices[0], "stream choice")
        delta = _require_object(choice.get("delta", {}), "stream delta")
        out_delta: dict[str, Any] = {}
        if "role" in delta:
            if delta["role"] != "assistant":
                raise AdapterError("stream role must be assistant")
            out_delta["role"] = "assistant"
        if "content" in delta:
            if delta["content"] is not None and not isinstance(delta["content"], str):
                raise AdapterError("stream content invalid")
            out_delta["content"] = delta["content"]
        reasoning = delta.get("reasoning_content", delta.get("reasoning"))
        if reasoning is not None:
            if not isinstance(reasoning, str):
                raise AdapterError("stream reasoning invalid")
            out_delta["reasoning"] = reasoning
        if "tool_calls" in delta:
            raw_calls = delta["tool_calls"]
            if not isinstance(raw_calls, list):
                raise AdapterError("stream tool_calls must be array")
            normalized_calls = []
            for index, raw in enumerate(raw_calls):
                call = _require_object(raw, "stream tool call")
                function = _require_object(call.get("function", {}), "stream tool function")
                normalized: dict[str, Any] = {"index": int(call.get("index", index))}
                if "id" in call:
                    call_id = call["id"]
                    if not isinstance(call_id, str) or call_id == "":
                        raise AdapterError("stream tool id invalid")
                    try:
                        call_id_bytes = len(call_id.encode("utf-8", "strict"))
                    except UnicodeEncodeError as exc:
                        raise AdapterError("stream tool id is not valid UTF-8") from exc
                    if call_id_bytes > MAX_EXTERNAL_TOOL_ID_BYTES:
                        raise AdapterError(f"stream tool id exceeds {MAX_EXTERNAL_TOOL_ID_BYTES} UTF-8 bytes")
                    normalized["id"] = call_id
                if "type" in call:
                    if call["type"] != "function":
                        raise AdapterError("unsupported stream tool type")
                    normalized["type"] = "function"
                fn: dict[str, Any] = {}
                if "name" in function:
                    if not isinstance(function["name"], str) or not function["name"]:
                        raise AdapterError("stream tool name invalid")
                    fn["name"] = function["name"]
                if "arguments" in function:
                    # Streaming arguments are fragments and must remain verbatim.
                    if not isinstance(function["arguments"], str):
                        raise AdapterError("stream argument fragment must be string")
                    fn["arguments_fragment"] = function["arguments"]
                if fn:
                    normalized["function"] = fn
                normalized_calls.append(normalized)
            out_delta["tool_calls"] = normalized_calls
        return {
            "response_id": obj.get("id"),
            "model": obj.get("model"),
            "created": obj.get("created"),
            "delta": out_delta,
            "finish_reason": canonical_finish_reason(choice.get("finish_reason")),
        }

    @staticmethod
    def _function_specific_choice(canonical_request: dict[str, Any]) -> tuple[str, dict[str, Any]] | None:
        choice = canonical_request.get("tool_choice")
        if not (isinstance(choice, dict) and choice.get("type") == "function"):
            return None
        function = _require_object(choice.get("function"), "tool_choice.function")
        selected = function.get("name")
        if not isinstance(selected, str) or not selected:
            raise AdapterError("tool_choice function name missing")
        tools = canonical_request.get("tools")
        if not isinstance(tools, list) or not tools:
            raise AdapterError("function tool_choice requires declared tools")
        matches: list[dict[str, Any]] = []
        for tool in tools:
            if not isinstance(tool, dict) or tool.get("type") != "function":
                continue
            fn = tool.get("function")
            if isinstance(fn, dict) and fn.get("name") == selected:
                matches.append(tool)
        if len(matches) != 1:
            raise AdapterError("function tool_choice must resolve to exactly one declared tool")
        return selected, copy.deepcopy(matches[0])

    def render_request(self, canonical_request: dict[str, Any]) -> dict[str, Any]:
        """Render an OpenAI-compatible request for the observed llama.cpp backend.

        Function-specific ``tool_choice`` is lowered deterministically to the
        native llama.cpp tool path proven by live capability discovery:

        * expose only the explicitly selected declared function;
        * use ``tool_choice=required``;
        * request llama.cpp tool-call parsing explicitly;
        * preserve Canonical Primary reasoning for forced-tool turns; publication
          privacy is enforced after generation by the existing reasoning fence.

        The only added message is the minimal recovery suggestion. No system
        or developer message is added, and existing history items are not
        rewritten. A second system message would be rejected by the template.
        """
        req = _require_object(canonical_request, "canonical request")
        run_control = req.get(RUN_CONTROL_FIELD)
        if run_control is not None and not isinstance(run_control, dict):
            raise AdapterError("private run control must be an object")
        allowed = {
            "model", "messages", "tools", "tool_choice", "parallel_tool_calls",
            "stream", "temperature", "top_p", "top_k", "min_p", "max_tokens",
            "seed", "stop", "response_format", "frequency_penalty",
            "presence_penalty", "logit_bias", "n", "user", "reasoning_effort",
            "stream_options",
        }
        unknown = sorted(set(req) - allowed - GATEWAY_CONTROL_ONLY_FIELDS)
        if unknown:
            raise AdapterError(f"unsupported request fields: {', '.join(unknown)}")
        stream_options = req.get("stream_options")
        if stream_options is not None:
            if not isinstance(stream_options, dict):
                raise AdapterError("stream_options must be an object")
            unknown_stream_options = sorted(set(stream_options) - {"include_usage"})
            if unknown_stream_options:
                raise AdapterError(f"unsupported stream_options fields: {', '.join(unknown_stream_options)}")
            include_usage = stream_options.get("include_usage")
            if include_usage is not None and not isinstance(include_usage, bool):
                raise AdapterError("stream_options.include_usage must be boolean")
        if not isinstance(req.get("messages"), list):
            raise AdapterError("messages array required")

        # Preserve these fields in ContractBridge.original_body / ExecutionGraph,
        # but do not leak Gateway routing/control metadata into the model-engine
        # protocol. This is a deterministic representation boundary, not a
        # semantic rewrite.
        out = {
            key: copy.deepcopy(value)
            for key, value in req.items()
            if key not in GATEWAY_CONTROL_ONLY_FIELDS
        }

        # ACT has no run-control contract and keeps thinking enabled. Privacy for
        # that path stays on the publication fence. PROTOCOL_REPAIR, REPLAN, and
        # FINALIZE lower the supplied contract below; FINALIZE is typed output.
        reasoning_effort = out.pop("reasoning_effort", None)
        if reasoning_effort is not None:
            if reasoning_effort not in {"xhigh", "medium", "low"}:
                raise AdapterError("unsupported reasoning_effort; expected xhigh, medium, or low")
        template_kwargs: dict[str, Any] = {"enable_thinking": True}
        if reasoning_effort is not None:
            template_kwargs["reasoning_effort"] = reasoning_effort
        out["chat_template_kwargs"] = template_kwargs
        if run_control is not None:
            messages = copy.deepcopy(out.get("messages"))
            if not isinstance(messages, list):
                raise AdapterError("messages array required for private run control")
            mode = str(run_control.get("mode", ""))
            if mode not in {"PROTOCOL_REPAIR", "REPLAN", "FINALIZE"}:
                raise AdapterError("unsupported private run control mode")
            supplied_generation_contract = run_control.get("generation_contract")
            expected_generation_contract = generation_contract(mode)
            if supplied_generation_contract != expected_generation_contract:
                raise AdapterError("private run-control generation contract mismatch")
            if expected_generation_contract["reasoning_mode"] in {"DISABLED", "TYPED_OUTPUT"}:
                # Corrective output and typed FINALIZE both spend the decode
                # budget on the required visible result. The Kernel names the
                # phase; this adapter only lowers that contract.
                template_kwargs = {"enable_thinking": False}
                out["chat_template_kwargs"] = template_kwargs
            # The Kernel object stays off the wire. The default path still
            # appends one suggestion user. The external template path is used
            # only when the trusted profile proves the loaded template and the
            # request is not a trailing-assistant continuation.
            try:
                suggestion = minimal_generation_suggestion(run_control)
            except ValueError as exc:
                raise AdapterError(str(exc)) from exc
            continuation = trailing_assistant_continuation(messages)
            if self.generation_boundary.active and not continuation:
                template_kwargs["gateway_generation_boundary"] = True
                template_kwargs["gateway_generation_advice"] = advice_json(suggestion)
                out["chat_template_kwargs"] = template_kwargs
                out["gateway_template_binding"] = {
                    "version": BINDING_VERSION_V2,
                    "expected_sha256": self.generation_boundary.expected_template_sha256,
                }
                out["messages"] = messages
            else:
                tail = {
                    "role": "user",
                    "content": SUGGESTION_PREFIX + compact_json(suggestion),
                }
                messages.append(tail)
                out["messages"] = messages
        else:
            messages = out.get("messages")
            if (
                self.generation_boundary.active
                and isinstance(messages, list)
                and not trailing_assistant_continuation(messages)
            ):
                template_kwargs["gateway_generation_boundary"] = True
                out["chat_template_kwargs"] = template_kwargs
                out["gateway_template_binding"] = {
                    "version": BINDING_VERSION_V2,
                    "expected_sha256": self.generation_boundary.expected_template_sha256,
                }
        # Structured-output remains a public-content grammar constraint only.
        # It has no authority to disable the Primary reasoning side-channel.
        # OpenAI semantics: tool_choice=none explicitly disables tool use for
        # this turn. Do not expose unusable tool schemas to the physical backend.
        # This is a representation-only lowering: the canonical/signed request and
        # Execution Graph still retain the original tools/tool_choice. It also keeps
        # llama.cpp's single grammar slot available for structured response_format.
        if out.get("tool_choice") == "none":
            out.pop("tools", None)
            out.pop("tool_choice", None)
            out.pop("parallel_tool_calls", None)

        response_format = out.get("response_format")
        structured_output = (
            isinstance(response_format, dict)
            and response_format.get("type") in {"json_object", "json_schema"}
        )
        if structured_output:
            # llama.cpp plain json_object is not sufficient after a tool-result
            # turn: the model may still emit a
            # Markdown-fenced JSON object. At the physical backend boundary only,
            # strengthen an unconstrained json_object request into the equivalent
            # generic object JSON schema. This preserves the public/canonical
            # contract ("any JSON object") while reserving no semantic keys.
            # Existing client-provided schemas are preserved verbatim.
            if response_format.get("type") == "json_object" and "schema" not in response_format:
                out["response_format"] = {
                    "type": "json_object",
                    "schema": {"type": "object", "additionalProperties": True},
                }

        selected = LlamaCppOpenAIAdapter._function_specific_choice(req)
        if selected is not None:
            _selected_name, selected_tool = selected
            # Preserve the client's message sequence byte-for-semantics. The
            # ContractBridge has already coalesced any leading system messages
            # into one backend-compatible system prefix.
            out["tools"] = [selected_tool]
            out["tool_choice"] = "required"
            out["parse_tool_calls"] = True
            # Tool selection changes tool authority only. It must not change the
            # Primary reasoning capability established above.
            return self._project_enabled_tool_keys(self._apply_backend_tool_contract(out, req.get("tools")))

        choice = out.get("tool_choice")
        if choice is not None and choice not in {"auto", "none", "required"}:
            raise AdapterError("unsupported tool_choice value")
        return self._project_enabled_tool_keys(self._apply_backend_tool_contract(out, req.get("tools")))

    def _project_enabled_tool_keys(self, out: dict[str, Any]) -> dict[str, Any]:
        """Match build_request object-key order only on an enabled boundary wire.

        ``build_request`` canonicalizes with ``sort_keys=True``. A fresh ACT
        does not. The measured divergence is object key order inside tools,
        which ``tool | tojson`` renders. Message order, tool order, schema
        meaning, and the default-off wire are unchanged.
        """
        kwargs = out.get("chat_template_kwargs")
        if not isinstance(kwargs, dict) or kwargs.get("gateway_generation_boundary") is not True:
            return out
        tools = out.get("tools")
        if isinstance(tools, list):
            out["tools"] = [_stable_json_object(item) for item in tools]
        return out

    @staticmethod
    def normalize_nonstream_response_wire(payload: Any, canonical_request: dict[str, Any] | None = None) -> dict[str, Any]:
        """Normalize known llama.cpp wire representation differences only.

        Tool identity and arguments come from llama.cpp's native tool parser.
        The adapter only converts known representation differences (notably
        object-valued ``function.arguments``) into OpenAI-compatible wire form.
        It never parses reasoning text or invents a tool call.
        """
        obj = copy.deepcopy(_require_object(payload, "response"))
        choices = obj.get("choices")
        if not isinstance(choices, list):
            return obj
        for choice in choices:
            if not isinstance(choice, dict):
                continue
            message = choice.get("message")
            if not isinstance(message, dict):
                continue
            calls = message.get("tool_calls")
            if not isinstance(calls, list) or not calls:
                continue
            for call in calls:
                if not isinstance(call, dict):
                    continue
                fn = call.get("function")
                if not isinstance(fn, dict):
                    continue
                if isinstance(fn.get("arguments"), dict):
                    fn["arguments"] = compact_json(fn["arguments"])
            if choice.get("finish_reason") in {"tool", "function_call"}:
                choice["finish_reason"] = "tool_calls"
        return obj



def assemble_tool_call_fragments(events: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    """Deterministically assemble already-normalized stream fragments.

    Missing IDs, names, or malformed JSON fail closed. No arguments are added.
    """
    slots: dict[int, dict[str, Any]] = {}
    for event in events:
        for call in event.get("delta", {}).get("tool_calls", []):
            idx = int(call["index"])
            slot = slots.setdefault(idx, {"index": idx, "id": None, "type": "function", "name": None, "parts": []})
            if "id" in call:
                if slot["id"] not in {None, call["id"]}:
                    raise AdapterError("tool call id changed across stream")
                slot["id"] = call["id"]
            fn = call.get("function", {})
            if "name" in fn:
                if slot["name"] not in {None, fn["name"]}:
                    raise AdapterError("tool name changed across stream")
                slot["name"] = fn["name"]
            if "arguments_fragment" in fn:
                slot["parts"].append(fn["arguments_fragment"])
    result = []
    for idx in sorted(slots):
        slot = slots[idx]
        if not slot["id"] or not slot["name"]:
            raise AdapterError("incomplete streamed tool call")
        arguments = "".join(slot["parts"])
        result.append(canonical_tool_call({
            "index": idx,
            "id": slot["id"],
            "type": "function",
            "function": {"name": slot["name"], "arguments": arguments},
        }, idx))
    return result
