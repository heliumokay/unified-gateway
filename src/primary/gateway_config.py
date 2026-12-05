from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
from typing import Any, Mapping

BUILD_ID = "unified-gateway-gateway-config"
SCHEMA_VERSION = "gateway-control-plane/1"
DEFAULT_PATH = "/etc/unified-gateway/control.json"


class GatewayConfigError(RuntimeError):
    pass


@dataclass(frozen=True, slots=True)
class CanonicalGatewayConfig:
    source_path: str
    policy_generation: int
    binding_authority_enabled: bool
    upstream_binding_registry: Mapping[str, Any]
    binding_admin_hmac_key_file: str | None

    @classmethod
    def load(cls, path: str | Path = DEFAULT_PATH) -> "CanonicalGatewayConfig":
        p = Path(path)
        obj = json.loads(p.read_text(encoding="utf-8"))
        if not isinstance(obj, Mapping):
            raise GatewayConfigError("gateway.json must be an object")
        if obj.get("schema_version") != SCHEMA_VERSION:
            raise GatewayConfigError("unsupported gateway.json schema")
        try:
            policy_generation = int(obj.get("policy_generation") or 0)
        except Exception as exc:
            raise GatewayConfigError("policy_generation must be integer") from exc
        if policy_generation < 1:
            raise GatewayConfigError("policy_generation must be >= 1")
        binding_authority = obj.get("binding_authority_binding_authority")
        if not isinstance(binding_authority, Mapping):
            raise GatewayConfigError("binding_authority_binding_authority is required")
        enabled = binding_authority.get("enabled") is True
        registry = obj.get("upstream_binding_registry")
        if enabled and not isinstance(registry, Mapping):
            raise GatewayConfigError(
                "enabled BINDING_AUTHORITY binding authority requires upstream_binding_registry"
            )
        secret_refs = obj.get("secret_refs")
        if secret_refs is None:
            secret_refs = {}
        if not isinstance(secret_refs, Mapping):
            raise GatewayConfigError("secret_refs must be an object")
        key_file = str(secret_refs.get("binding_admin_hmac_key_file") or "").strip()
        return cls(
            source_path=str(p),
            policy_generation=policy_generation,
            binding_authority_enabled=enabled,
            upstream_binding_registry=dict(registry or {}),
            binding_admin_hmac_key_file=key_file or None,
        )

    def safe_status(self) -> dict[str, Any]:
        return {
            "build_id": BUILD_ID,
            "source_path": self.source_path,
            "schema_version": SCHEMA_VERSION,
            "policy_generation": self.policy_generation,
            "binding_authority_enabled": self.binding_authority_enabled,
            "binding_admin_key_configured": bool(
                self.binding_admin_hmac_key_file
            ),
        }
