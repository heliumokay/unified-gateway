from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import re
import urllib.parse
from typing import Any

from model_contract import ModelRuntimeContract

BUILD_ID = "unified-gateway-upstream-binding"
PROTOCOL_OPENAI_CHAT_SSE = "openai-chat-sse/1"

PRIMARY_GENERATION_ROLE = "primary-generation"
SEMANTIC_CRITIC_ROLE = "semantic-critic"
_ALLOWED_ROLES = frozenset({PRIMARY_GENERATION_ROLE, SEMANTIC_CRITIC_ROLE})
_HEX64 = re.compile(r"^[0-9a-f]{64}$")


class UpstreamBindingError(ValueError):
    pass


def _canonical(value: Any) -> bytes:
    return json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str
    ).encode("utf-8")


def _endpoint(value: str) -> str:
    endpoint = str(value or "").strip().rstrip("/")
    parsed = urllib.parse.urlsplit(endpoint)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise UpstreamBindingError("logical upstream endpoint must be an HTTP(S) URL")
    return endpoint


@dataclass(frozen=True, slots=True)
class LogicalUpstreamTarget:
    role: str
    endpoint: str
    contract_endpoint: str
    runtime_fingerprint: str
    conformance_receipt_id: str
    contract_source: str
    protocol: str = PROTOCOL_OPENAI_CHAT_SSE

    def __post_init__(self) -> None:
        if self.role not in _ALLOWED_ROLES:
            raise UpstreamBindingError(f"unsupported logical upstream role: {self.role}")
        object.__setattr__(self, "endpoint", _endpoint(self.endpoint))
        object.__setattr__(self, "contract_endpoint", _endpoint(self.contract_endpoint))
        fp = self.runtime_fingerprint.lower()
        if fp.startswith("sha256:"):
            fp = fp[7:]
        if not _HEX64.fullmatch(fp):
            raise UpstreamBindingError("runtime fingerprint must be 64 lowercase hex characters")
        object.__setattr__(self, "runtime_fingerprint", fp)
        if not str(self.conformance_receipt_id or "").strip():
            raise UpstreamBindingError("conformance receipt id required")
        if self.protocol != PROTOCOL_OPENAI_CHAT_SSE:
            raise UpstreamBindingError("unsupported logical upstream protocol")

    def safe_status(self) -> dict[str, Any]:
        return {
            "role": self.role,
            "endpoint": self.endpoint,
            "contract_endpoint": self.contract_endpoint,
            "protocol": self.protocol,
            "runtime_fingerprint": f"sha256:{self.runtime_fingerprint}",
            "conformance_receipt_id": self.conformance_receipt_id,
            "contract_source": self.contract_source,
        }


@dataclass(frozen=True, slots=True)
class LogicalEgressView:
    """MODEL_CONTRACT logical-role view backed by the Standard Model Contract seam.

    This still does not mint an Upstream Binding Generation.  BINDING_AUTHORITY owns immutable
    generation activation and RunStep pinning.
    """

    primary_generation: LogicalUpstreamTarget
    semantic_critic: LogicalUpstreamTarget
    view_sha256: str

    @classmethod
    def from_contracts(
        cls,
        *,
        primary_endpoint: str,
        primary_contract_endpoint: str,
        primary_contract: ModelRuntimeContract,
        critic_endpoint: str,
        critic_contract_endpoint: str,
        critic_contract: ModelRuntimeContract,
    ) -> "LogicalEgressView":
        primary = LogicalUpstreamTarget(
            role=PRIMARY_GENERATION_ROLE,
            endpoint=primary_endpoint,
            contract_endpoint=primary_contract_endpoint,
            runtime_fingerprint=primary_contract.runtime_fingerprint,
            conformance_receipt_id=primary_contract.conformance_receipt_id,
            contract_source=primary_contract.source,
        )
        critic = LogicalUpstreamTarget(
            role=SEMANTIC_CRITIC_ROLE,
            endpoint=critic_endpoint,
            contract_endpoint=critic_contract_endpoint,
            runtime_fingerprint=critic_contract.runtime_fingerprint,
            conformance_receipt_id=critic_contract.conformance_receipt_id,
            contract_source=critic_contract.source,
        )
        material = {
            "policy": BUILD_ID,
            "authority": "model-contract-logical-egress/1",
            "binding_generation": None,
            "targets": {
                PRIMARY_GENERATION_ROLE: primary.safe_status(),
                SEMANTIC_CRITIC_ROLE: critic.safe_status(),
            },
        }
        return cls(
            primary_generation=primary,
            semantic_critic=critic,
            view_sha256=hashlib.sha256(_canonical(material)).hexdigest(),
        )

    def target(self, role: str) -> LogicalUpstreamTarget:
        if role == PRIMARY_GENERATION_ROLE:
            return self.primary_generation
        if role == SEMANTIC_CRITIC_ROLE:
            return self.semantic_critic
        raise UpstreamBindingError(f"unknown logical upstream role: {role}")

    def safe_status(self) -> dict[str, Any]:
        return {
            "policy": BUILD_ID,
            "mode": "MODEL_CONTRACT_MODEL_CONTRACT_VIEW",
            "authority": "model-contract-logical-egress/1",
            "binding_generation": None,
            "runstep_pinning_active": False,
            "view_sha256": self.view_sha256,
            "targets": {
                PRIMARY_GENERATION_ROLE: self.primary_generation.safe_status(),
                SEMANTIC_CRITIC_ROLE: self.semantic_critic.safe_status(),
            },
        }
