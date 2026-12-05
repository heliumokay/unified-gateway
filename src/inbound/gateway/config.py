from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path


class ConfigError(RuntimeError):
    pass


def _required(name: str) -> str:
    value = os.getenv(name)
    if value is None:
        raise ConfigError(f"required environment variable is missing: {name}")
    return value


def _bool(name: str) -> bool:
    value = _required(name).strip().lower()
    if value in {"1", "true", "yes", "on"}:
        return True
    if value in {"0", "false", "no", "off"}:
        return False
    raise ConfigError(f"{name} must be boolean, got {value!r}")




def _optional_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    value = raw.strip().lower()
    if value in {"1", "true", "yes", "on"}:
        return True
    if value in {"0", "false", "no", "off"}:
        return False
    raise ConfigError(f"{name} must be boolean, got {value!r}")

def _int(name: str, minimum: int | None = None) -> int:
    raw = _required(name)
    try:
        value = int(raw)
    except ValueError as exc:
        raise ConfigError(f"{name} must be an integer, got {raw!r}") from exc
    if minimum is not None and value < minimum:
        raise ConfigError(f"{name} must be >= {minimum}, got {value}")
    return value


def _float(name: str, minimum: float | None = None) -> float:
    raw = _required(name)
    try:
        value = float(raw)
    except ValueError as exc:
        raise ConfigError(f"{name} must be numeric, got {raw!r}") from exc
    if minimum is not None and value < minimum:
        raise ConfigError(f"{name} must be >= {minimum}, got {value}")
    return value


@dataclass(frozen=True, slots=True)
class Settings:
    upstream_base: str
    public_model_id: str
    proxy_host: str
    proxy_port: int
    max_inflight: int
    expected_slots: int
    context_window_tokens: int
    inbound_context_threshold_tokens: int
    inbound_runtime_margin_tokens: int
    inbound_safe_bypass_max_bytes: int
    inbound_exact_timeout: float
    inbound_deep_mode: str
    inbound_model_base: str
    inbound_endpoint_contracts_path: Path
    inbound_semantic_timeout: float
    inbound_semantic_max_inflight: int
    inbound_semantic_max_pending: int
    inbound_semantic_max_source_bytes: int
    inbound_semantic_max_input_tokens: int
    inbound_semantic_slot_context_tokens: int
    inbound_semantic_context_reserve_tokens: int
    inbound_semantic_expected_slots: int
    inbound_semantic_max_output_tokens: int
    inbound_semantic_recent_metadata: int
    inbound_semantic_protocol_retries: int
    inbound_contract_enabled: bool
    inbound_contract_hmac_file: Path
    inbound_contract_ttl_seconds: int
    inbound_contract_max_bytes: int
    http_connect_timeout: float
    http_read_timeout: float
    http_write_timeout: float
    http_pool_timeout: float
    http_max_connections: int
    http_max_keepalive: int
    http_trust_env: bool
    filter_reasoning: bool
    required_tool_miss_action: str
    tool_choice_policy: str
    repair_tool_arguments_json: bool
    automatic_retries: int
    request_budget_seconds: float
    stream_heartbeat_seconds: float
    semantic_context_enabled: bool
    log_level: str
    intake_facts_enabled: bool
    intake_facts_db_path: Path | None
    intake_facts_queue_max: int
    tool_contract_compat_enabled: bool
    tool_template_version: str

    @classmethod
    def from_env(cls) -> "Settings":
        settings = cls(
            upstream_base=_required("UPSTREAM_BASE").rstrip("/"),
            public_model_id=os.getenv("GATEWAY_PUBLIC_MODEL_ID", "unified-gateway").strip(),
            proxy_host=_required("PROXY_HOST"),
            proxy_port=_int("PROXY_PORT", 1),
            max_inflight=_int("UPSTREAM_MAX_INFLIGHT", 1),
            expected_slots=_int("UPSTREAM_EXPECTED_SLOTS", 1),
            context_window_tokens=_int("CONTEXT_WINDOW_TOKENS", 1),
            inbound_context_threshold_tokens=_int("INBOUND_CONTEXT_THRESHOLD_TOKENS", 1),
            inbound_runtime_margin_tokens=_int("INBOUND_RUNTIME_MARGIN_TOKENS", 0),
            inbound_safe_bypass_max_bytes=_int("INBOUND_SAFE_BYPASS_MAX_BYTES", 1),
            inbound_exact_timeout=_float("INBOUND_EXACT_PREFLIGHT_TIMEOUT", 0.1),
            inbound_deep_mode=_required("INBOUND_DEEP_MODE").strip().lower(),
            inbound_model_base=_required("INBOUND_MODEL_BASE").rstrip("/"),
            inbound_endpoint_contracts_path=Path(_required("GATEWAY_ENDPOINT_CONTRACTS_PATH")),
            inbound_semantic_timeout=_float("INBOUND_SEMANTIC_TIMEOUT", 1.0),
            inbound_semantic_max_inflight=_int("INBOUND_SEMANTIC_MAX_INFLIGHT", 1),
            inbound_semantic_max_pending=_int("INBOUND_SEMANTIC_MAX_PENDING", 1),
            inbound_semantic_max_source_bytes=_int("INBOUND_SEMANTIC_MAX_SOURCE_BYTES", 4096),
            inbound_semantic_max_input_tokens=_int("INBOUND_SEMANTIC_MAX_INPUT_TOKENS", 4096),
            inbound_semantic_slot_context_tokens=_int("INBOUND_SEMANTIC_SLOT_CONTEXT_TOKENS", 4096),
            inbound_semantic_context_reserve_tokens=_int("INBOUND_SEMANTIC_CONTEXT_RESERVE_TOKENS", 1),
            inbound_semantic_expected_slots=_int("INBOUND_SEMANTIC_EXPECTED_SLOTS", 1),
            inbound_semantic_max_output_tokens=_int("INBOUND_SEMANTIC_MAX_OUTPUT_TOKENS", 128),
            inbound_semantic_recent_metadata=_int("INBOUND_SEMANTIC_RECENT_METADATA", 1),
            inbound_semantic_protocol_retries=int(os.getenv("INBOUND_SEMANTIC_PROTOCOL_RETRIES", "1")),
            inbound_contract_enabled=_bool("INBOUND_CONTRACT_ENABLED"),
            inbound_contract_hmac_file=Path(_required("INBOUND_CONTRACT_HMAC_FILE")),
            inbound_contract_ttl_seconds=_int("INBOUND_CONTRACT_TTL_SECONDS", 30),
            inbound_contract_max_bytes=_int("INBOUND_CONTRACT_MAX_BYTES", 4096),
            http_connect_timeout=_float("HTTP_CONNECT_TIMEOUT", 0.1),
            http_read_timeout=_float("HTTP_READ_TIMEOUT", 0.1),
            http_write_timeout=_float("HTTP_WRITE_TIMEOUT", 0.1),
            http_pool_timeout=_float("HTTP_POOL_TIMEOUT", 0.0),
            http_max_connections=_int("HTTP_MAX_CONNECTIONS", 1),
            http_max_keepalive=_int("HTTP_MAX_KEEPALIVE_CONNECTIONS", 0),
            http_trust_env=_bool("HTTP_TRUST_ENV"),
            filter_reasoning=_bool("FILTER_REASONING"),
            required_tool_miss_action=_required("REQUIRED_TOOL_MISS_ACTION").strip().lower(),
            tool_choice_policy=_required("TOOL_CHOICE_POLICY").strip().lower(),
            repair_tool_arguments_json=_bool("REPAIR_TOOL_ARGUMENTS_JSON"),
            automatic_retries=_int("AUTOMATIC_RETRIES", 0),
            request_budget_seconds=float(os.getenv("GATEWAY_REQUEST_BUDGET_SECONDS", "1800")),
            stream_heartbeat_seconds=float(os.getenv("GATEWAY_STREAM_HEARTBEAT_SECONDS", "15")),
            semantic_context_enabled=_optional_bool("SEMANTIC_CONTEXT_ENABLED", True),
            log_level=_required("LOG_LEVEL").strip().upper(),
            intake_facts_enabled=_optional_bool("INTAKE_FACTS_ENABLED", False),
            intake_facts_db_path=(
                Path(os.environ["INTAKE_FACTS_DB_PATH"]) if os.getenv("INTAKE_FACTS_DB_PATH") else None
            ),
            intake_facts_queue_max=int(os.getenv("INTAKE_FACTS_QUEUE_MAX", "4096")),
            tool_contract_compat_enabled=_optional_bool("GATEWAY_TOOL_CONTRACT_COMPAT", False),
            tool_template_version=os.getenv("GATEWAY_TOOL_TEMPLATE_VERSION", "llamacpp-apply-template/e9fa0781").strip() or "llamacpp-apply-template/e9fa0781",
        )
        settings.validate()
        return settings

    def validate(self) -> None:
        if not self.upstream_base.startswith(("http://", "https://")):
            raise ConfigError("UPSTREAM_BASE must be an HTTP(S) URL")
        if not self.public_model_id or len(self.public_model_id.encode("utf-8")) > 256:
            raise ConfigError("GATEWAY_PUBLIC_MODEL_ID must be 1..256 UTF-8 bytes")
        if self.max_inflight != self.expected_slots:
            raise ConfigError("UPSTREAM_MAX_INFLIGHT must equal UPSTREAM_EXPECTED_SLOTS")
        if self.inbound_context_threshold_tokens + self.inbound_runtime_margin_tokens > self.context_window_tokens:
            raise ConfigError(
                "INBOUND_CONTEXT_THRESHOLD_TOKENS + INBOUND_RUNTIME_MARGIN_TOKENS "
                "must not exceed CONTEXT_WINDOW_TOKENS"
            )
        if self.inbound_deep_mode not in {"enforced", "production"}:
            raise ConfigError("INBOUND_DEEP_MODE must be enforced")
        if not self.inbound_model_base.startswith(("http://", "https://")):
            raise ConfigError("INBOUND_MODEL_BASE must be an HTTP(S) URL")
        if not self.inbound_endpoint_contracts_path.is_absolute():
            raise ConfigError("GATEWAY_ENDPOINT_CONTRACTS_PATH must be absolute")
        if not self.inbound_contract_enabled:
            raise ConfigError("INBOUND_CONTRACT_ENABLED must be true (context contracts are mandatory)")
        if not self.inbound_contract_hmac_file.is_absolute():
            raise ConfigError("INBOUND_CONTRACT_HMAC_FILE must be absolute")
        if not 30 <= self.inbound_contract_ttl_seconds <= 300:
            raise ConfigError("INBOUND_CONTRACT_TTL_SECONDS out of range")
        if not 4096 <= self.inbound_contract_max_bytes <= 262144:
            raise ConfigError("INBOUND_CONTRACT_MAX_BYTES out of range")
        if self.inbound_semantic_max_inflight < 1:
            raise ConfigError("INBOUND_SEMANTIC_MAX_INFLIGHT must be >= 1")
        if self.inbound_semantic_max_pending < 0:
            raise ConfigError("INBOUND_SEMANTIC_MAX_PENDING must be >= 0")
        if self.inbound_semantic_max_source_bytes > 1_048_576:
            raise ConfigError("INBOUND_SEMANTIC_MAX_SOURCE_BYTES is unreasonably large")
        if self.inbound_semantic_max_input_tokens + self.inbound_semantic_context_reserve_tokens > self.inbound_semantic_slot_context_tokens:
            raise ConfigError("Semantic input ceiling plus context reserve exceeds per-slot context")
        if self.inbound_semantic_max_output_tokens > self.inbound_semantic_context_reserve_tokens:
            raise ConfigError("Semantic max output tokens exceed the reserved context tail")
        if self.inbound_semantic_max_inflight != self.inbound_semantic_expected_slots:
            raise ConfigError("INBOUND_SEMANTIC_MAX_INFLIGHT must equal INBOUND_SEMANTIC_EXPECTED_SLOTS")
        if self.inbound_semantic_recent_metadata > 64:
            raise ConfigError("INBOUND_SEMANTIC_RECENT_METADATA must be <= 64")
        if not 0 <= self.inbound_semantic_protocol_retries <= 2:
            raise ConfigError("INBOUND_SEMANTIC_PROTOCOL_RETRIES must be between 0 and 2")
        if self.required_tool_miss_action != "fail":
            raise ConfigError("REQUIRED_TOOL_MISS_ACTION must be fail")
        if self.tool_choice_policy != "respect":
            raise ConfigError("TOOL_CHOICE_POLICY must be respect")
        if self.repair_tool_arguments_json:
            raise ConfigError("REPAIR_TOOL_ARGUMENTS_JSON must be disabled")
        if self.automatic_retries != 0:
            raise ConfigError("AUTOMATIC_RETRIES must be 0")
        if not 1.0 <= self.request_budget_seconds <= 3600.0:
            raise ConfigError("GATEWAY_REQUEST_BUDGET_SECONDS out of range")
        if not 5.0 <= self.stream_heartbeat_seconds <= 60.0:
            raise ConfigError("GATEWAY_STREAM_HEARTBEAT_SECONDS must be between 5 and 60 seconds")
        if self.intake_facts_enabled:
            if self.intake_facts_db_path is None or not self.intake_facts_db_path.is_absolute():
                raise ConfigError("INTAKE_FACTS_DB_PATH must be an absolute path when INTAKE_FACTS_ENABLED is true")
        if not 64 <= self.intake_facts_queue_max <= 65536:
            raise ConfigError("INTAKE_FACTS_QUEUE_MAX must be between 64 and 65536")
