from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any


INSTALL_ROOT = Path(os.getenv("UNIFIED_GATEWAY_ROOT", Path(__file__).resolve().parents[1])).resolve()
CONFIG_DIR = Path(os.getenv("UNIFIED_GATEWAY_CONFIG_DIR", INSTALL_ROOT / ".gateway")).resolve()


def parse_env(path: Path) -> dict[str, str]:
    result: dict[str, str] = {}
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        key, separator, value = line.partition("=")
        if not separator or not re.fullmatch(r"[A-Z][A-Z0-9_]*", key) or not value or key in result:
            raise RuntimeError(f"invalid runtime configuration line in {path}")
        result[key] = value
    return result


def _load() -> tuple[dict[str, str], dict[str, Any], dict[str, Any]]:
    site = parse_env(CONFIG_DIR / "gateway.env")
    defaults = json.loads((INSTALL_ROOT / "config/runtime.defaults.json").read_text(encoding="utf-8"))
    contracts = json.loads((CONFIG_DIR / "endpoint-contracts.json").read_text(encoding="utf-8"))
    for role in ("inbound", "primary", "outbound"):
        pinned = _role(contracts, role)
        if pinned.get("url", "").rstrip("/") != site[f"{role.upper()}_LLM_URL"].rstrip("/"):
            raise RuntimeError(f"{role} endpoint changed; refresh endpoint-contracts.json")
        requested = site.get(f"{role.upper()}_MODEL_ID")
        if requested and pinned.get("model_id") != requested:
            raise RuntimeError(f"{role} model changed; refresh endpoint-contracts.json")
    api = defaults["api"]
    api["listen_port"] = _port(site.get("GATEWAY_LISTEN_PORT", api["listen_port"]))
    api["primary_control_port"] = _port(site.get("GATEWAY_PRIMARY_CONTROL_PORT", api["primary_control_port"]))
    api["public_model_id"] = site.get("GATEWAY_PUBLIC_MODEL_ID", api["public_model_id"])
    storage = defaults["storage"]
    for key in storage:
        storage[key] = str((CONFIG_DIR / site.get(key.upper(), storage[key])).resolve())
    return site, defaults, contracts


def _port(value: str | int) -> int:
    port = int(value)
    if not 0 < port <= 65535:
        raise ValueError("listen port must be in 1..65535")
    return port


def _credential(name: str) -> str:
    directory = os.getenv("CREDENTIALS_DIRECTORY", CONFIG_DIR / "credentials")
    path = Path(directory) / name
    if not path.is_file():
        raise RuntimeError(f"missing credential: {name}")
    return str(path)


def _role(contracts: dict[str, Any], name: str) -> dict[str, Any]:
    value = (contracts.get("roles") or {}).get(name)
    if not isinstance(value, dict):
        raise RuntimeError(f"runtime contracts has no {name} role")
    return value


def _runtime_capability(
    contracts: dict[str, Any], defaults: dict[str, Any], role: str, key: str
) -> int:
    discovered = _role(contracts, role).get(key)
    if isinstance(discovered, int) and not isinstance(discovered, bool) and discovered > 0:
        return discovered
    fallback_key = "worker_limit" if key == "max_slots" else "context_ceiling_tokens"
    fallback = int(defaults["execution"][role][fallback_key])
    if fallback <= 0:
        raise RuntimeError(f"invalid fallback capability for {role}.{key}")
    return fallback


def inbound_environment() -> dict[str, str]:
    site, defaults, contracts = _load()
    api = defaults["api"]
    budget = defaults["budget"]
    limits = defaults["limits"]
    inbound_context = _runtime_capability(contracts, defaults, "inbound", "context_window_tokens")
    primary_context = _runtime_capability(contracts, defaults, "primary", "context_window_tokens")
    inbound_workers = _runtime_capability(contracts, defaults, "inbound", "max_slots")
    primary_workers = _runtime_capability(contracts, defaults, "primary", "max_slots")
    reserve = max(1024, min(4096, inbound_context // 8))
    return {
        "P1_INVENTORY_TELEMETRY_PATH": str(Path(defaults["storage"]["inbound_runtime_dir"]) / "context-inventory.jsonl"),
        "PROXY_HOST": site.get("GATEWAY_LISTEN_ADDR", str(api["listen_addr"])),
        "PROXY_PORT": str(api["listen_port"]),
        "UPSTREAM_BASE": f"http://{api['primary_control_addr']}:{api['primary_control_port']}",
        "UPSTREAM_EXPECTED_SLOTS": str(primary_workers),
        "UPSTREAM_MAX_INFLIGHT": str(primary_workers),
        "GATEWAY_PUBLIC_MODEL_ID": str(api["public_model_id"]),
        "INBOUND_MODEL_BASE": site["INBOUND_LLM_URL"],
        "GATEWAY_ENDPOINT_CONTRACTS_PATH": str(CONFIG_DIR / "endpoint-contracts.json"),
        "CONTEXT_WINDOW_TOKENS": str(primary_context),
        "INBOUND_CONTEXT_THRESHOLD_TOKENS": str(max(4096, primary_context * 15 // 32)),
        "INBOUND_RUNTIME_MARGIN_TOKENS": str(max(1024, primary_context // 16)),
        "INBOUND_SAFE_BYPASS_MAX_BYTES": "65536",
        "INBOUND_EXACT_PREFLIGHT_TIMEOUT": "120",
        "INBOUND_DEEP_MODE": "enforced",
        "INBOUND_SEMANTIC_TIMEOUT": str(budget["semantic_phase_max_seconds"]),
        "INBOUND_SEMANTIC_MAX_INFLIGHT": str(inbound_workers),
        "INBOUND_SEMANTIC_MAX_PENDING": str(inbound_workers * int(limits["max_pending_per_worker"])),
        "INBOUND_SEMANTIC_MAX_SOURCE_BYTES": "300000",
        "INBOUND_SEMANTIC_MAX_INPUT_TOKENS": str(inbound_context - reserve),
        "INBOUND_SEMANTIC_SLOT_CONTEXT_TOKENS": str(inbound_context),
        "INBOUND_SEMANTIC_CONTEXT_RESERVE_TOKENS": str(reserve),
        "INBOUND_SEMANTIC_EXPECTED_SLOTS": str(inbound_workers),
        "INBOUND_SEMANTIC_MAX_OUTPUT_TOKENS": str(min(2048, reserve)),
        "INBOUND_SEMANTIC_RECENT_METADATA": "16",
        "INBOUND_SEMANTIC_PROTOCOL_RETRIES": "1",
        "INBOUND_CONTRACT_ENABLED": "true",
        "INBOUND_CONTRACT_HMAC_FILE": _credential("context-contract.key"),
        "INBOUND_CONTRACT_TTL_SECONDS": "120",
        "INBOUND_CONTRACT_MAX_BYTES": "65536",
        "HTTP_CONNECT_TIMEOUT": "15",
        "HTTP_READ_TIMEOUT": str(budget["primary_phase_max_seconds"]),
        "HTTP_WRITE_TIMEOUT": "120",
        "HTTP_POOL_TIMEOUT": "0",
        "HTTP_MAX_CONNECTIONS": str(primary_workers),
        "HTTP_MAX_KEEPALIVE_CONNECTIONS": str(primary_workers),
        "HTTP_TRUST_ENV": "0",
        "FILTER_REASONING": "1",
        "TOOL_CHOICE_POLICY": "respect",
        "REQUIRED_TOOL_MISS_ACTION": "fail",
        "REPAIR_TOOL_ARGUMENTS_JSON": "0",
        "AUTOMATIC_RETRIES": "0",
        "GATEWAY_REQUEST_BUDGET_SECONDS": str(budget["request_seconds"]),
        "GATEWAY_STREAM_HEARTBEAT_SECONDS": str(budget["stream_heartbeat_seconds"]),
        "SEMANTIC_CONTEXT_ENABLED": "true",
        "LOG_LEVEL": "INFO",
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONPATH": str(INSTALL_ROOT / "src"),
    }


def primary_environment() -> dict[str, str]:
    site, defaults, contracts = _load()
    outbound = _role(contracts, "outbound")
    api = defaults["api"]
    budget = defaults["budget"]
    limits = defaults["limits"]
    primary_workers = _runtime_capability(contracts, defaults, "primary", "max_slots")
    primary_context = _runtime_capability(contracts, defaults, "primary", "context_window_tokens")
    outbound_workers = _runtime_capability(contracts, defaults, "outbound", "max_slots")
    outbound_context = _runtime_capability(contracts, defaults, "outbound", "context_window_tokens")
    state = Path(defaults["storage"]["primary_state_dir"])
    runtime = Path(defaults["storage"]["primary_runtime_dir"])
    key = _credential("context-contract.key")
    return {
        "P2_SHADOW_SOCKET": str((CONFIG_DIR / site.get("OUTBOUND_RUNTIME_DIR", "run/outbound")).resolve() / "outbound.sock"),
        "P2_SHADOW_HMAC_KEY_FILE": str(Path(os.getenv("CREDENTIALS_DIRECTORY", CONFIG_DIR / "credentials")) / "p2-shadow-hmac.key"),
        "GATEWAY_PROGRESS_OBSERVER_DB": str(state / "progress-observer.sqlite3"),
        "GATEWAY_PROGRESS_OBSERVER_STATE": str(state / "progress-observer.json"),
        "GATEWAY_PROGRESS_OBSERVER_STATUS": str(runtime / "progress-status.json"),
        "GATEWAY_PROGRESS_OBSERVER_TELEMETRY": str(runtime / "progress-certificates.jsonl"),
        "P3_PROGRESS_OBSERVER_LOCK": str(runtime / "progress-observer.lock"),
        "P3_REVIEW_TELEMETRY": str(runtime / "risk-reviews.jsonl"),
        "P3_REVIEW_TELEMETRY_PATH": str(runtime / "risk-reviews.jsonl"),
        "P3_SEMANTIC_EVENTS": str(runtime / "semantic-events.jsonl"),
        "GATEWAY_PERFORMANCE_ENVELOPE": str(CONFIG_DIR / "performance-envelope.json"),
        "GATEWAY_PERFORMANCE_RECEIPT": str(state / "performance-receipt.json"),
        "CONTROLLER_LISTEN_HOST": str(api["primary_control_addr"]),
        "CONTROLLER_LISTEN_PORT": str(api["primary_control_port"]),
        "FORMAL_UPSTREAM_BASE": site["PRIMARY_LLM_URL"],
        "FORMAL_TIMEOUT_SECONDS": str(budget["primary_phase_max_seconds"]),
        "GATEWAY_PUBLIC_MODEL_ID": str(api["public_model_id"]),
        "MAX_REQUEST_BYTES": str(limits["max_request_bytes"]),
        "GATEWAY_TRANSACTION_CORE_ENABLED": "1",
        "GATEWAY_TRANSACTION_LIVE_ATTACHED": "1",
        "GATEWAY_RUNTIME_DIR": str(defaults["storage"]["primary_runtime_dir"]),
        "GATEWAY_STATE_DIR": str(state),
        "GATEWAY_MODEL_REGISTRY_DIR": str(state / "model-registry"),
        "GATEWAY_TRANSACTION_TIMEOUT_SECONDS": str(budget["transaction_retention_seconds"]),
        "GATEWAY_BRANCH_KV_IDLE_TTL_SECONDS": str(budget["transaction_retention_seconds"]),
        "GATEWAY_MAX_ACTIVE_TRANSACTIONS": str(limits["max_active_transactions"]),
        "GATEWAY_PRIMARY_WORKER_LIMIT": str(primary_workers),
        "GATEWAY_INBOUND_CONTRACT_ENABLED": "1",
        "GATEWAY_INBOUND_CONTRACT_HMAC_FILE": key,
        "GATEWAY_INBOUND_CONTRACT_TTL_SECONDS": "120",
        "GATEWAY_INBOUND_CONTRACT_MAX_BYTES": "65536",
        "GATEWAY_CONTEXT_CONTRACT_REQUIRED": "1",
        "GATEWAY_CONTEXT_CONTRACT_REPLAY_DB": str(state / "context-contract-nonces.sqlite3"),
        "GATEWAY_OUTBOUND_GATE_ENABLED": "1",
        "GATEWAY_OUTBOUND_ENDPOINT": site["OUTBOUND_LLM_URL"],
        "GATEWAY_OUTBOUND_MODEL_ID": str(outbound["model_id"]),
        "GATEWAY_OUTBOUND_PROFILE_ID": "outbound-runtime-discovery",
        "GATEWAY_OUTBOUND_MODEL_GENERATION_ID": "1",
        "GATEWAY_OUTBOUND_STRUCTURED_OUTPUT_MODE": "json_schema",
        "GATEWAY_OUTBOUND_TIMEOUT_SECONDS": str(budget["semantic_phase_max_seconds"]),
        "GATEWAY_OUTBOUND_MAX_REQUEST_BYTES": "16777216",
        "GATEWAY_OUTBOUND_MAX_CANDIDATE_BYTES": str(limits["max_response_bytes"]),
        "GATEWAY_OUTBOUND_REVIEW_POLICY": "always",
        "GATEWAY_PRIVATE_REASONING_MODE": "strip",
        "GATEWAY_CRITIC_PHYSICAL_SLOTS": str(outbound_workers),
        "GATEWAY_CRITIC_MAX_PREPARE": str(min(1, outbound_workers - 1)),
        "GATEWAY_CRITIC_SLOT_CONTEXT_TOKENS": str(outbound_context),
        "GATEWAY_EXECUTION_GRAPH_STATE_DIR": str(state / "execution-graph"),
        "GATEWAY_SEMANTIC_L1_ENABLED": "1",
        "GATEWAY_PROGRESS_STATE_DIR": str(state / "progress-ledger"),
        "GATEWAY_TRANSPORT_CONTROL_REPLAY_DB": str(state / "transport-control-nonces.sqlite3"),
        "GATEWAY_DURABLE_RUN_DB": str(state / "run-ledger.db"),
        "GATEWAY_DURABLE_RUN_SPOOL_DIR": str(state / "authorized-spool"),
        "GATEWAY_DURABLE_RUN_SPOOL_KEY_FILE": key,
        "GATEWAY_REQUEST_BUDGET_SECONDS": str(budget["request_seconds"]),
        "GATEWAY_AGENT_RUN_IDLE_SECONDS": str(budget["agent_run_idle_seconds"]),
        "GATEWAY_AGENT_RUN_RETENTION_SECONDS": str(budget["agent_run_retention_seconds"]),
        "PRIMARY_PHASE_MAX_LEASE_SECONDS": str(budget["primary_phase_max_seconds"]),
        "GATEWAY_MANDATORY_TAIL_RESERVE_SECONDS": str(budget["finalize_reserve_seconds"]),
        "GATEWAY_TRANSPORT_GUARD_SECONDS": str(budget["transport_guard_seconds"]),
        "PRIMARY_CONTEXT_WINDOW_TOKENS": str(primary_context),
        "PRIMARY_UNENVELOPED_DECODE_TPS_FLOOR": "13.5",
        "GATEWAY_ENDPOINT_CONTRACTS_PATH": str(CONFIG_DIR / "endpoint-contracts.json"),
        "GATEWAY_CONFIG_PATH": str(CONFIG_DIR / "control.json"),
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONPATH": os.pathsep.join((str(INSTALL_ROOT / "src"), str(INSTALL_ROOT / "src/primary"))),
    }
