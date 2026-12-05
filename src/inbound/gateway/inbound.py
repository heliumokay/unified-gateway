from __future__ import annotations

from dataclasses import dataclass
import json
import os
import re
from typing import Any, Awaitable, Callable, Mapping

from .config import Settings
from .observability import Metrics, stable_hash
from shared.tool_contract import (
    BACKEND_CAPABILITY,
    TEMPLATE_VERSION,
    ToolContractError,
    compile_tool_plan,
    public_tool_plan_binding,
)

ExactCounter = Callable[[dict[str, Any]], Awaitable[int]]

_REASONING_KEYS = {
    "reasoning", "reasoning_content", "thinking", "thinking_content",
    "continuation_token", "reasoning_id", "reasoning_token",
}
_GRAPH_KEYS = {
    "execution_id", "node_id", "parent_node_id", "subagent_id",
    "branch_id", "conversation_branch_id", "agent_id",
}
_RESTRUCTURE_KEYS = {
    "context_restructure", "context_compaction", "compact_context",
    "restructure_context", "gateway_inbound_mode",
}
_BRANCH_KEYS = {"branch_id", "conversation_branch_id"}
_BRANCH_HEADER_NAMES = ("x-cursor-branch-id", "x-cursor-session-id", "x-session-id")
_CURRENT_IDENTITY_RE = re.compile(r"^[A-Za-z0-9._:-]{1,256}$")
_CURRENT_IDENTITY_GROUPS: tuple[tuple[str, tuple[str, ...], tuple[str, ...]], ...] = (
    ("execution", ("execution_id",), ("x-cursor-execution-id", "x-cursor-conversation-id", "x-conversation-id")),
    ("node", ("node_id",), ("x-cursor-node-id",)),
    ("branch", ("branch_id", "conversation_branch_id"), _BRANCH_HEADER_NAMES),
    ("parent_node", ("parent_node_id",), ("x-cursor-parent-node-id",)),
)


@dataclass(frozen=True, slots=True)
class InboundReject(Exception):
    code: str
    message: str
    status_code: int = 400
    param: str | None = None
    category: str | None = None
    phase: str | None = None
    error_type: str | None = None


def gateway_error_from_inbound_reject(exc: InboundReject):
    """Map an inbound reject without collapsing every class onto client messages."""
    from .errors import GatewayError
    if exc.error_type:
        return GatewayError(
            exc.status_code,
            exc.message,
            exc.error_type,
            exc.code,
            exc.param,
            exc.category,
            exc.phase,
        )
    return GatewayError(exc.status_code, exc.message, "invalid_request_error", exc.code, "messages")


class ToolPlanBindingTransportError(Exception):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(frozen=True, slots=True)
class InboundContract:
    mode: str
    contract_hash: str
    request_hash: str
    messages_hash: str
    tools_hash: str
    prompt_tokens: int | None
    token_basis: str
    deep_required: bool
    deep_reasons: tuple[str, ...]
    messages_mutated: bool
    semantic_called: bool
    graph_evidence_level: str
    open_tool_call_ids: tuple[str, ...]
    external_tool_result_count: int = 0
    historical_branch_conflict: bool = False
    token_recount_degraded: bool = False
    token_recount_error: str | None = None
    primary_input_capacity: int | None = None
    materialized_prompt_tokens: int | None = None
    long_context_selected_groups: int = 0
    long_context_selected_messages: int = 0
    tool_plan_binding: dict[str, Any] | None = None

    def safe_dict(self) -> dict[str, Any]:
        return {
            "mode": self.mode,
            "contract_hash": self.contract_hash,
            "request_hash": self.request_hash,
            "messages_hash": self.messages_hash,
            "tools_hash": self.tools_hash,
            "prompt_tokens": self.prompt_tokens,
            "token_basis": self.token_basis,
            "deep_required": self.deep_required,
            "deep_reasons": list(self.deep_reasons),
            "messages_mutated": self.messages_mutated,
            "semantic_called": self.semantic_called,
            "graph_evidence_level": self.graph_evidence_level,
            "open_tool_call_count": len(self.open_tool_call_ids),
            "external_tool_result_count": self.external_tool_result_count,
            "historical_branch_conflict": self.historical_branch_conflict,
            "token_recount_degraded": self.token_recount_degraded,
            "token_recount_error": self.token_recount_error,
            "primary_input_capacity": self.primary_input_capacity,
            "materialized_prompt_tokens": self.materialized_prompt_tokens,
            "long_context_selected_groups": self.long_context_selected_groups,
            "long_context_selected_messages": self.long_context_selected_messages,
        }


def _has_nonempty_key(value: Any, keys: set[str]) -> bool:
    if isinstance(value, dict):
        for key, item in value.items():
            if key in keys and item not in (None, "", [], {}, False):
                return True
            if _has_nonempty_key(item, keys):
                return True
    elif isinstance(value, list):
        return any(_has_nonempty_key(item, keys) for item in value)
    return False


def _collect_values(value: Any, keys: set[str], out: dict[str, set[str]]) -> None:
    if isinstance(value, dict):
        for key, item in value.items():
            if key in keys and isinstance(item, (str, int)) and str(item).strip():
                out.setdefault(key, set()).add(str(item).strip())
            if isinstance(item, (dict, list)):
                _collect_values(item, keys, out)
    elif isinstance(value, list):
        for item in value:
            _collect_values(item, keys, out)


def _scalar_values(value: Any, keys: set[str]) -> set[str]:
    collected: dict[str, set[str]] = {}
    _collect_values(value, keys, collected)
    return {item for values in collected.values() for item in values}


def _identity_value_kind(value: Any) -> str:
    """Classify a *declared* current-identity value.

    Returns "valid" (an acceptable scalar identifier), "empty" (the key is
    present but carries no value), or "invalid" (present with a form the
    identifier contract does not accept).

    The existing contract accepts non-empty ``str`` and ``int`` identifiers.
    ``bool`` is explicitly invalid so a true boolean never coerces into the
    integer ``1``/``0`` and silently signs a value.  ``None`` / ``""`` / ``[]``
    / ``{}`` are "empty"; any other object, array, float, or unsupported type
    is "invalid".
    """
    if value is None:
        return "empty"
    if isinstance(value, bool):
        # bool is a subclass of int in Python; reject explicitly so a boolean
        # is never treated as the integer 1/0 and coerced into an identifier.
        return "invalid"
    if isinstance(value, int):
        return "valid"
    if isinstance(value, str):
        return "valid" if value.strip() else "empty"
    if isinstance(value, (list, tuple, set, frozenset, dict)):
        try:
            return "empty" if len(value) == 0 else "invalid"
        except TypeError:
            return "invalid"
    # float, complex, bytes, bytearray, memoryview, and any other type.
    return "invalid"


def _collect_identity_kinds(value: Any, keys: set[str], kinds: set[str], values: set[str]) -> None:
    """Recursively classify every occurrence of an identity key under ``value``.

    Mirrors the ``_collect_values`` / ``_scalar_values`` traversal so the
    accepted current sources (top-level metadata) are treated identically to
    today, while additionally recording when a key is declared with an empty or
    invalid value.  A malformed declaration is not masked by a nested value:
    once a key is found with a non-valid kind, its subtree is not descended.
    """
    if isinstance(value, dict):
        for key, item in value.items():
            if key in keys:
                kind = _identity_value_kind(item)
                kinds.add(kind)
                if kind == "valid":
                    values.add(str(item).strip())
                else:
                    continue
            if isinstance(item, (dict, list)):
                _collect_identity_kinds(item, keys, kinds, values)
    elif isinstance(value, list):
        for item in value:
            _collect_identity_kinds(item, keys, kinds, values)


def _historical_branch_conflict(
    body: dict[str, Any], messages: list[dict[str, Any]], headers: Mapping[str, str]
) -> bool:
    """Return only a *proven* current-vs-history branch collision.

    Multiple historical branches are a Deep-Path signal, not by themselves a
    hard identity violation: a legitimate multi-branch transcript can contain
    more than one historical branch.  Hard fail is reserved for a request that
    declares one unambiguous current branch while historical branch metadata in
    the same request contradicts it.
    """
    current: set[str] = set()
    for key in _BRANCH_KEYS:
        value = body.get(key)
        if isinstance(value, (str, int)) and str(value).strip():
            current.add(str(value).strip())
    current.update(_scalar_values(body.get("metadata"), _BRANCH_KEYS))
    lower_headers = {str(k).lower(): str(v).strip() for k, v in headers.items()}
    current.update(value for name in _BRANCH_HEADER_NAMES if (value := lower_headers.get(name, "")))

    historical: set[str] = set()
    for message in messages:
        for key in _BRANCH_KEYS:
            value = message.get(key)
            if isinstance(value, (str, int)) and str(value).strip():
                historical.add(str(value).strip())
        historical.update(_scalar_values(message.get("metadata"), _BRANCH_KEYS))

    # Current-request collisions are validated separately by
    # _current_identity_conflict().  With no explicit current branch, multiple
    # historical branches remain a conservative Deep-Path condition only.
    if len(current) != 1 or not historical:
        return False
    current_branch = next(iter(current))
    return any(branch != current_branch for branch in historical)


def _current_identity_conflict(body: dict[str, Any], headers: Mapping[str, str]) -> str | None:
    """Return a deterministic current-request identity collision, if any.

    Historical messages may legitimately describe multiple nodes/branches.  Hard
    fail is reserved for contradictory authority on the *current* identity: body
    fields/body metadata versus canonical Cursor identity headers.
    """
    lower_headers = {str(k).lower(): str(v).strip() for k, v in headers.items()}
    metadata = body.get("metadata")
    for label, body_keys, header_names in _CURRENT_IDENTITY_GROUPS:
        values: set[str] = set()
        for key in body_keys:
            value = body.get(key)
            if isinstance(value, (str, int)) and str(value).strip():
                values.add(str(value).strip())
        values.update(_scalar_values(metadata, set(body_keys)))
        values.update(value for name in header_names if (value := lower_headers.get(name, "")))
        if len(values) > 1:
            return label
    return None


def normalized_current_identity(body: dict[str, Any], headers: Mapping[str, str]) -> dict[str, str]:
    """Return one normalized current identity for the signed Inbound-to-Primary contract.

    External Cursor headers are only input evidence here.  They become explicit
    authority only after Inbound has collision-checked, canonicalized, and HMAC-signed
    this identity into the internal Context Contract envelope.

    A current-identity key that is *present* in the body or metadata but carries
    a malformed value (object, array, bool, null, empty string, float, etc.) is
    rejected before signing.  This prevents a malformed declaration from being
    silently dropped and degrading to a headerless continuation, which would
    allow receipt admission into a foreign domain.
    """
    lower_headers = {str(k).lower(): str(v).strip() for k, v in headers.items()}
    metadata = body.get("metadata")
    out: dict[str, str] = {}
    field_names = {
        "execution": "execution_id",
        "node": "node_id",
        "branch": "branch_id",
        "parent_node": "parent_node_id",
    }
    for label, body_keys, header_names in _CURRENT_IDENTITY_GROUPS:
        kinds: set[str] = set()
        values: set[str] = set()

        # 1. Body top-level keys: each key that is present is a declaration.
        for key in body_keys:
            if key not in body:
                continue
            item = body[key]
            kind = _identity_value_kind(item)
            kinds.add(kind)
            if kind == "valid":
                values.add(str(item).strip())

        # 2. Metadata (recursive traversal, mirrors existing _scalar_values).
        _collect_identity_kinds(metadata, set(body_keys), kinds, values)

        # 3. Canonical headers: a *present* header name is a declaration.
        # An empty or whitespace-only value is an empty declaration, exactly
        # like an empty body/metadata declaration — never treated as absent.
        for name in header_names:
            if name not in lower_headers:
                continue
            header_value = lower_headers[name]
            kind = _identity_value_kind(header_value)
            kinds.add(kind)
            if kind == "valid":
                values.add(header_value)

        # Reject malformed declarations before any effect can be admitted.
        if "invalid" in kinds:
            raise InboundReject(
                "invalid_identity",
                f"current {label} identity is malformed (unsupported type or value)",
            )
        if "empty" in kinds and label != "parent_node":
            raise InboundReject(
                "invalid_identity",
                f"current {label} identity is declared but empty",
            )
        # parent_node empty → root semantics; keep it absent from out.

        if len(values) > 1:
            raise InboundReject(
                "identity_conflict",
                f"current {label} identity conflicts across request authorities",
            )
        if values:
            value = next(iter(values))
            if not _CURRENT_IDENTITY_RE.fullmatch(value):
                raise InboundReject(
                    "invalid_identity",
                    f"current {label} identity is outside the canonical identifier grammar",
                )
            out[field_names[label]] = value
    return out


def _opaque_tool_id(value: Any) -> bool:
    if not isinstance(value, str) or value == "":
        return False
    try:
        return len(value.encode("utf-8", "strict")) <= 4096
    except UnicodeEncodeError:
        return False


def _tool_chain(messages: list[dict[str, Any]]) -> tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...]]:
    calls: dict[str, int] = {}
    results: set[str] = set()
    external_results: set[str] = set()
    issues: list[str] = []
    for index, message in enumerate(messages):
        role = message.get("role")
        if role == "assistant":
            tool_calls = message.get("tool_calls")
            if isinstance(tool_calls, list):
                for position, call in enumerate(tool_calls):
                    if not isinstance(call, dict):
                        issues.append(f"invalid_tool_call_object:{index}:{position}")
                        continue
                    call_id = call.get("id")
                    if not _opaque_tool_id(call_id):
                        issues.append(f"invalid_tool_call_id:{index}:{position}")
                        continue
                    if call_id in calls:
                        issues.append(f"duplicate_tool_call_id:{index}:{position}")
                    else:
                        calls[call_id] = index
        elif role == "tool":
            call_id = message.get("tool_call_id")
            if not _opaque_tool_id(call_id):
                issues.append(f"invalid_tool_result_id:{index}")
            elif call_id not in calls:
                # OpenAI-compatible clients may send the tool result in a later
                # HTTP transaction without echoing the assistant tool-call turn.
                # Primary's persistent graph performs the authoritative lookup.
                external_results.add(call_id)
            elif call_id in results:
                issues.append(f"duplicate_tool_result_id:{index}")
            else:
                results.add(call_id)
    unresolved = tuple(sorted(set(calls) - results))
    return unresolved, tuple(sorted(external_results)), tuple(issues)


class DeterministicInbound:
    def __init__(self, settings: Settings, exact_counter: ExactCounter, metrics: Metrics) -> None:
        self.settings = settings
        self.exact_counter = exact_counter
        self.metrics = metrics

    async def inspect(self, body: dict[str, Any], headers: Mapping[str, str]) -> InboundContract:
        messages = body.get("messages")
        if not isinstance(messages, list):
            raise InboundReject("invalid_messages", "messages must be an array")
        msg_dicts = [item for item in messages if isinstance(item, dict)]
        if len(msg_dicts) != len(messages):
            raise InboundReject("invalid_messages", "every message must be an object")

        request_hash = stable_hash(body)
        messages_hash = stable_hash(messages)
        tools_hash = stable_hash(body.get("tools"))
        deep_reasons: list[str] = []

        current_identity_conflict = _current_identity_conflict(body, headers)
        if current_identity_conflict is not None:
            self.metrics.inbound_reject_total += 1
            raise InboundReject(
                "identity_conflict",
                f"deterministic current {current_identity_conflict} identity conflict",
            )

        historical_branch_conflict = _historical_branch_conflict(body, msg_dicts, headers)
        if historical_branch_conflict:
            self.metrics.inbound_reject_total += 1
            raise InboundReject(
                "identity_conflict",
                "deterministic current/historical branch identity conflict",
            )

        unresolved, external_results, tool_issues = _tool_chain(msg_dicts)
        if tool_issues:
            self.metrics.inbound_reject_total += 1
            raise InboundReject("tool_chain_invalid", "; ".join(tool_issues))
        if unresolved:
            deep_reasons.append("open_tool_chain")
        if external_results:
            deep_reasons.append("tool_result_requires_graph_resolution")

        metadata_scopes: list[Any] = [body.get("metadata")]
        metadata_scopes.extend(message.get("metadata") for message in msg_dicts)
        reasoning_present = any(
            any(message.get(key) not in (None, "", [], {}, False) for key in _REASONING_KEYS)
            or _has_nonempty_key(message.get("metadata"), _REASONING_KEYS)
            for message in msg_dicts
        )
        if reasoning_present:
            deep_reasons.append("reasoning_continuity")

        graph_values: dict[str, set[str]] = {}
        for key in _GRAPH_KEYS:
            direct = body.get(key)
            if isinstance(direct, (str, int)) and str(direct).strip():
                graph_values.setdefault(key, set()).add(str(direct).strip())
        for scope in metadata_scopes:
            _collect_values(scope, _GRAPH_KEYS, graph_values)
        graph_present = bool(graph_values)
        if graph_present:
            deep_reasons.append("explicit_execution_graph")
        if any(len(values) > 1 for values in graph_values.values()):
            deep_reasons.append("multiple_graph_identities")

        lower_headers = {str(k).lower(): str(v) for k, v in headers.items()}
        inbound_mode = lower_headers.get("x-gateway-inbound-mode", "").strip().lower()
        explicit_restructure = inbound_mode in {"deep", "restructure", "compact"} or any(
            _has_nonempty_key(scope, _RESTRUCTURE_KEYS) for scope in metadata_scopes
        )
        if explicit_restructure:
            deep_reasons.append("explicit_context_restructure")

        explicit_requested_output = body.get("max_completion_tokens")
        if not isinstance(explicit_requested_output, int) or explicit_requested_output <= 0:
            explicit_requested_output = body.get("max_tokens")
        if not isinstance(explicit_requested_output, int) or explicit_requested_output <= 0:
            explicit_requested_output = 0
        # P1_REQUEST_AWARE_SAFE_CAPACITY/3. Reserve an explicit request budget
        # when supplied; otherwise use a bounded default. A small input safety
        # margin covers template/terminal variance. These values define the real
        # safe Primary boundary and are never proactive compression thresholds.
        try:
            default_output_reserve = int(os.getenv("P1_DEFAULT_OUTPUT_RESERVE_TOKENS", "8192"))
            input_safety_margin = int(os.getenv("P1_INPUT_SAFETY_MARGIN_TOKENS", "2048"))
        except ValueError as exc:
            raise InboundReject("invalid_p1_capacity_policy", "P1 capacity reserve must be integer") from exc
        if not 256 <= default_output_reserve <= 65536:
            raise InboundReject("invalid_p1_capacity_policy", "P1_DEFAULT_OUTPUT_RESERVE_TOKENS out of range")
        if not 0 <= input_safety_margin <= 32768:
            raise InboundReject("invalid_p1_capacity_policy", "P1_INPUT_SAFETY_MARGIN_TOKENS out of range")
        requested_output = explicit_requested_output or default_output_reserve
        primary_input_capacity = (
            self.settings.context_window_tokens
            - requested_output
            - input_safety_margin
        )
        deep_threshold = primary_input_capacity
        if primary_input_capacity <= 0:
            self.metrics.inbound_reject_total += 1
            raise InboundReject(
                "context_window_exceeded",
                f"requested output budget {requested_output} leaves no input capacity in the "
                f"{self.settings.context_window_tokens}-token context window",
                param=None,
                category="gateway_capacity",
                phase="inbound_capacity",
                error_type="context_window_exceeded",
            )

        compact_payload = {
            "messages": messages,
            "tools": body.get("tools"),
            "tool_choice": body.get("tool_choice"),
        }
        trusted_plan = None
        if getattr(self.settings, "tool_contract_compat_enabled", False) and body.get("tools") is not None:
            # Client-supplied plan/binding fields are not identity.
            work_tools = body.get("tools")
            try:
                trusted_plan = compile_tool_plan(
                    work_tools,
                    body.get("tool_choice"),
                    capability=BACKEND_CAPABILITY,
                    template_version=str(getattr(self.settings, "tool_template_version", None) or TEMPLATE_VERSION),
                )
            except ToolContractError as exc:
                self.metrics.inbound_reject_total += 1
                public = exc.public_error()
                raise InboundReject(
                    str(exc.code or "backend_tool_schema_unsupported"),
                    str(exc.message),
                    param=None if exc.param is None else str(exc.param),
                    category=str(exc.category),
                    phase=str(exc.phase),
                    error_type=str(public.get("type") or exc.category),
                ) from exc
            compact_payload = {
                "messages": messages,
                "tools": trusted_plan["backend"],
                "tool_choice": body.get("tool_choice"),
            }
        serialized = json.dumps(compact_payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        template_overhead = 512 * (len(messages) + 1)
        safe_upper_bound = len(serialized) + template_overhead
        prompt_tokens: int | None
        token_basis: str
        token_recount_degraded = False
        token_recount_error: str | None = None
        if len(serialized) <= self.settings.inbound_safe_bypass_max_bytes and safe_upper_bound < deep_threshold:
            prompt_tokens = None
            token_basis = "deterministic-byte-upper-bound"
            self.metrics.inbound_safe_bound_total += 1
        else:
            count_body = dict(body)
            count_body.pop("_gateway_tool_plan", None)
            count_body.pop("_gateway_tool_contract_binding", None)
            count_body.pop("_unified_gateway_tool_plan_binding", None)
            # Count tokenize uses original O; Primary apply-template recompiles
            # with its trusted config and matches the HMAC binding. Do not send
            # already-compiled B as if it were O.
            try:
                prompt_tokens = await self.exact_counter(count_body)
            except ToolPlanBindingTransportError as exc:
                self.metrics.inbound_reject_total += 1
                raise InboundReject(
                    exc.code,
                    exc.message,
                    param=None,
                    category="tool_plan_binding",
                    phase="inbound_tool_plan_binding",
                    error_type=exc.code,
                ) from exc
            except Exception as exc:
                token_recount_degraded = True
                token_recount_error = type(exc).__name__
                prompt_tokens = None
                token_basis = "exact-recount-unavailable"
                self.metrics.inbound_exact_recount_error_total += 1
                self.metrics.inbound_exact_recount_fallback_total += 1
                if safe_upper_bound >= primary_input_capacity:
                    self.metrics.inbound_reject_total += 1
                    self.metrics.inbound_upper_bound_reject_total += 1
                    raise InboundReject(
                        "context_window_exceeded",
                        f"exact token recount unavailable ({token_recount_error}); conservative byte upper bound "
                        f"{safe_upper_bound} does not fit primary input capacity {primary_input_capacity}",
                        param=None,
                        category="gateway_capacity",
                        phase="inbound_capacity",
                        error_type="context_window_exceeded",
                    ) from exc
                deep_reasons.append("exact_token_recount_unavailable")
            else:
                token_basis = "exact-primary-template-tokenize"
                self.metrics.inbound_exact_recount_total += 1
                if prompt_tokens >= primary_input_capacity:
                    # Overflow is an automatic long-context Deep-Path trigger.
                    # C-05 fail-closed belongs *after* conversation-only
                    # restructuring + exact post-materialization recount.
                    deep_reasons.append("primary_context_overflow")
            # P1_NEAR_THRESHOLD_IS_NOT_SEMANTIC_AUTHORITY/1. A large but
            # still fitting prompt is exact-counted and fast-passed. Only actual
            # Primary safe-capacity overflow authorizes materialization.

        unique_reasons = tuple(dict.fromkeys(deep_reasons))
        deep_required = bool(unique_reasons)
        if deep_required:
            mode = "deep-shadow-pending"
            self.metrics.inbound_deep_required_total += 1
        else:
            mode = "fast-bypass"
            self.metrics.inbound_fast_bypass_total += 1

        contract_material = {
            "version": "context-contract/1",
            "mode": mode,
            "request_hash": request_hash,
            "messages_hash": messages_hash,
            "tools_hash": tools_hash,
            "prompt_tokens": prompt_tokens,
            "token_basis": token_basis,
            "deep_reasons": unique_reasons,
            "open_tool_call_ids": unresolved,
            "external_tool_result_count": len(external_results),
            "historical_branch_conflict": historical_branch_conflict,
            "token_recount_degraded": token_recount_degraded,
            "token_recount_error": token_recount_error,
            "graph_evidence_level": "explicit" if graph_present else "none",
            "messages_mutated": False,
            "semantic_called": False,
            "tool_plan_sha256": None if trusted_plan is None else trusted_plan.get("plan_sha256"),
            "backend_tools_sha256": None if trusted_plan is None else trusted_plan.get("backend_tools_sha256"),
            "tool_template_version": None if trusted_plan is None else trusted_plan.get("template_version"),
        }
        return InboundContract(
            mode=mode,
            contract_hash=stable_hash(contract_material),
            request_hash=request_hash,
            messages_hash=messages_hash,
            tools_hash=tools_hash,
            prompt_tokens=prompt_tokens,
            token_basis=token_basis,
            deep_required=deep_required,
            deep_reasons=unique_reasons,
            messages_mutated=False,
            semantic_called=False,
            graph_evidence_level="explicit" if graph_present else "none",
            open_tool_call_ids=unresolved,
            external_tool_result_count=len(external_results),
            historical_branch_conflict=historical_branch_conflict,
            token_recount_degraded=token_recount_degraded,
            token_recount_error=token_recount_error,
            primary_input_capacity=primary_input_capacity,
            tool_plan_binding=None if trusted_plan is None else public_tool_plan_binding(trusted_plan),
        )
