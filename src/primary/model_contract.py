from __future__ import annotations

from dataclasses import dataclass
import json
import re
import urllib.error
import urllib.request
from typing import Any, Mapping

BUILD_ID = "unified-gateway-model-contract"
SCHEMA_VERSION = "gateway-model-runtime/1"
PROTOCOL = "openai-chat-sse/1"
DISCOVERY_PATH = "/.well-known/llm-runtime"
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_REASONING = frozenset({"unsupported", "soft", "hard-disable", "hard-toggle"})


class ModelContractError(RuntimeError):
    pass


class ModelContractUnavailable(ModelContractError):
    pass


def _nested(value: Mapping[str, Any], key: str) -> Mapping[str, Any]:
    item = value.get(key)
    return item if isinstance(item, Mapping) else {}


def _first_text(*values: Any) -> str:
    for value in values:
        text = str(value or "").strip()
        if text:
            return text
    return ""


def _baseline_fingerprint(identity: Mapping[str, Any]) -> str:
    safe = _nested(identity, "safe_status")
    active = _nested(identity, "active")
    profile = _nested(identity, "profile")
    cache = _nested(profile, "cache")
    value = _first_text(
        identity.get("fingerprint"),
        identity.get("cache_compatibility_key"),
        safe.get("fingerprint"),
        safe.get("cache_compatibility_key"),
        active.get("cache_compatibility_key"),
        cache.get("compatibility_key"),
    ).lower()
    if value.startswith("sha256:"):
        value = value[7:]
    if not _HEX64.fullmatch(value):
        raise ModelContractError("baseline runtime fingerprint unavailable")
    return value


def _baseline_profile(identity: Mapping[str, Any]) -> str:
    safe = _nested(identity, "safe_status")
    active = _nested(identity, "active")
    profile = _nested(identity, "profile")
    value = _first_text(
        identity.get("profile_id"),
        safe.get("profile_id"),
        active.get("profile_id"),
        profile.get("profile_id"),
    )
    if not value:
        raise ModelContractError("baseline runtime profile unavailable")
    return value


def _baseline_generation(identity: Mapping[str, Any]) -> int:
    safe = _nested(identity, "safe_status")
    active = _nested(identity, "active")
    for raw in (
        identity.get("model_generation_id"),
        safe.get("model_generation_id"),
        active.get("model_generation_id"),
    ):
        try:
            value = int(raw or 0)
        except (TypeError, ValueError):
            continue
        if value >= 1:
            return value
    raise ModelContractError("baseline runtime generation unavailable")


@dataclass(frozen=True, slots=True)
class ModelRuntimeContract:
    runtime_fingerprint: str
    protocol: str
    conformance_receipt_id: str
    capabilities: Mapping[str, Any]
    max_input_tokens: int | None
    max_output_tokens: int | None
    source: str
    baseline_profile_id: str | None = None
    baseline_runtime_generation: int | None = None

    def __post_init__(self) -> None:
        fp = str(self.runtime_fingerprint or "").lower()
        if fp.startswith("sha256:"):
            fp = fp[7:]
        if not _HEX64.fullmatch(fp):
            raise ModelContractError("runtime fingerprint must be sha256")
        object.__setattr__(self, "runtime_fingerprint", fp)
        if self.protocol != PROTOCOL:
            raise ModelContractError("unsupported model content protocol")
        if not str(self.conformance_receipt_id or "").strip():
            raise ModelContractError("conformance receipt id is required")
        rc = str(self.capabilities.get("reasoning_control") or "unsupported")
        if rc not in _REASONING:
            raise ModelContractError("invalid reasoning-control capability")

    @classmethod
    def from_discovery(cls, obj: Any) -> "ModelRuntimeContract":
        if not isinstance(obj, Mapping):
            raise ModelContractError("model runtime discovery must be an object")
        if obj.get("schema_version") != SCHEMA_VERSION:
            raise ModelContractError("unsupported model runtime schema")
        if obj.get("protocol") != PROTOCOL:
            raise ModelContractError("unsupported model runtime protocol")
        caps = obj.get("capabilities")
        context = obj.get("context")
        if not isinstance(caps, Mapping):
            raise ModelContractError("model runtime capabilities are required")
        if caps.get("streaming") is not True:
            raise ModelContractError("streaming capability is required")
        if not isinstance(context, Mapping):
            raise ModelContractError("model runtime context is required")
        return cls(
            runtime_fingerprint=str(obj.get("runtime_fingerprint") or ""),
            protocol=str(obj.get("protocol") or ""),
            conformance_receipt_id=str(obj.get("conformance_receipt_id") or ""),
            capabilities=dict(caps),
            max_input_tokens=int(context.get("max_input_tokens") or 0) or None,
            max_output_tokens=int(context.get("max_output_tokens") or 0) or None,
            source="standard-discovery",
        )

    @classmethod
    def from_baseline_identity(
        cls, identity: Mapping[str, Any], *, role: str
    ) -> "ModelRuntimeContract":
        # Transitional compatibility only.  It intentionally exposes no model
        # path, model basename, engine name, CUDA binding, or host identity.
        return cls(
            runtime_fingerprint=_baseline_fingerprint(identity),
            protocol=PROTOCOL,
            conformance_receipt_id=f"baseline-durable_run-runtime-identity:{role}",
            capabilities={
                "streaming": True,
                "tools": True,
                "reasoning_control": "unsupported",
            },
            max_input_tokens=None,
            max_output_tokens=None,
            source="durable_run-baseline-identity-compatibility",
            baseline_profile_id=_baseline_profile(identity),
            baseline_runtime_generation=_baseline_generation(identity),
        )

    def safe_status(self) -> dict[str, Any]:
        return {
            "schema_version": SCHEMA_VERSION,
            "protocol": self.protocol,
            "runtime_fingerprint": f"sha256:{self.runtime_fingerprint}",
            "conformance_receipt_id": self.conformance_receipt_id,
            "capabilities": dict(self.capabilities),
            "context": {
                "max_input_tokens": self.max_input_tokens,
                "max_output_tokens": self.max_output_tokens,
            },
            "source": self.source,
            "baseline_profile_id": self.baseline_profile_id,
            "baseline_runtime_generation": self.baseline_runtime_generation,
        }


class ModelContractDiscovery:
    def __init__(self, *, timeout_seconds: float = 5.0, allow_baseline: bool = True) -> None:
        self.timeout_seconds = max(0.1, float(timeout_seconds))
        self.allow_baseline = bool(allow_baseline)

    def discover(
        self,
        *,
        content_endpoint: str,
        role: str,
        contract_endpoint: str | None = None,
        baseline_identity: Mapping[str, Any] | None = None,
    ) -> ModelRuntimeContract:
        discovery_origin = (contract_endpoint or content_endpoint).rstrip("/")
        url = discovery_origin + DISCOVERY_PATH
        req = urllib.request.Request(
            url,
            headers={
                "Accept": "application/json",
                "User-Agent": BUILD_ID,
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_seconds) as response:
                if int(getattr(response, "status", 200)) != 200:
                    raise ModelContractUnavailable(
                        f"model runtime discovery status={getattr(response, 'status', 'unknown')}"
                    )
                raw = response.read(1024 * 1024)
                obj = json.loads(raw.decode("utf-8"))
                return ModelRuntimeContract.from_discovery(obj)
        except urllib.error.HTTPError as exc:
            if exc.code not in {404, 405, 501}:
                raise ModelContractUnavailable(
                    f"model runtime discovery HTTP {exc.code}"
                ) from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise ModelContractUnavailable(
                f"model runtime discovery transport unavailable: {type(exc).__name__}"
            ) from exc
        except (UnicodeDecodeError, json.JSONDecodeError, ModelContractError):
            # An endpoint claiming the standard path but returning malformed
            # metadata is a fail-closed contract violation, never a baseline hint.
            raise

        if not self.allow_baseline or baseline_identity is None:
            raise ModelContractUnavailable("standard model runtime discovery unavailable")
        return ModelRuntimeContract.from_baseline_identity(baseline_identity, role=role)

    def probe(
        self, content_endpoint: str, *, contract_endpoint: str | None = None
    ) -> dict[str, Any]:
        """Observational support probe. Never returns model/runtime plaintext."""
        discovery_origin = (contract_endpoint or content_endpoint).rstrip("/")
        url = discovery_origin + DISCOVERY_PATH
        req = urllib.request.Request(
            url,
            headers={"Accept": "application/json", "User-Agent": BUILD_ID},
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_seconds) as response:
                status = int(getattr(response, "status", 200))
                raw = response.read(1024 * 1024)
            if status != 200:
                return {"available": False, "http_status": status}
            contract = ModelRuntimeContract.from_discovery(json.loads(raw.decode("utf-8")))
            return {
                "available": True,
                "http_status": 200,
                "runtime_fingerprint": f"sha256:{contract.runtime_fingerprint}",
                "protocol": contract.protocol,
                "source": contract.source,
            }
        except urllib.error.HTTPError as exc:
            return {"available": False, "http_status": int(exc.code)}
        except Exception as exc:
            return {"available": False, "error_class": type(exc).__name__}
