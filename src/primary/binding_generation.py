from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import re
from typing import Any, Mapping, Iterable

BUILD_ID = "unified-gateway-binding-generation"
REGISTRY_SCHEMA = "upstream-binding-registry/1"
GENERATION_SCHEMA = "upstream-binding-generation/1"
PROTOCOL = "openai-chat-sse/1"

_STATES = frozenset({"ACTIVE", "DRAINING", "DECOMMISSIONED"})
_ROLES = frozenset({"primary-generation", "semantic-critic", "context-compute"})
_HEX64 = re.compile(r"^[0-9a-f]{64}$")


class BindingGenerationError(RuntimeError):
    code = "UPSTREAM_BINDING_GENERATION_ERROR"
    task_terminal = False


class BindingGenerationIntegrityError(BindingGenerationError):
    code = "UPSTREAM_BINDING_GENERATION_INTEGRITY"


class BindingGenerationUnavailable(BindingGenerationError):
    code = "UPSTREAM_BINDING_GENERATION_UNAVAILABLE"


class UpstreamGenerationDecommissioned(BindingGenerationError):
    code = "UPSTREAM_GENERATION_DECOMMISSIONED"
    task_terminal = False

    def __init__(self, generation: int, proof: Mapping[str, Any]) -> None:
        super().__init__(f"upstream binding generation {generation} is decommissioned")
        self.generation = int(generation)
        self.proof = dict(proof)


def _canonical(value: Any) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    ).encode("utf-8")


def _sha(value: Any) -> str:
    return hashlib.sha256(_canonical(value)).hexdigest()


def _fingerprint(value: Any) -> str:
    text = str(value or "").strip().lower()
    if text.startswith("sha256:"):
        text = text[7:]
    if not _HEX64.fullmatch(text):
        raise BindingGenerationIntegrityError("runtime fingerprint must be sha256")
    return text


def _positive_int(name: str, value: Any) -> int:
    try:
        parsed = int(value)
    except Exception as exc:
        raise BindingGenerationIntegrityError(f"{name} must be integer") from exc
    if parsed < 1:
        raise BindingGenerationIntegrityError(f"{name} must be >= 1")
    return parsed


@dataclass(frozen=True, slots=True)
class UpstreamTarget:
    role: str
    endpoint: str
    contract_endpoint: str | None
    protocol: str
    runtime_fingerprint: str
    conformance_receipt_id: str

    @classmethod
    def from_dict(cls, role: str, value: Mapping[str, Any]) -> "UpstreamTarget":
        if role not in _ROLES:
            raise BindingGenerationIntegrityError(f"unsupported logical role: {role}")
        endpoint = str(value.get("endpoint") or "").strip().rstrip("/")
        raw_contract_endpoint = value.get("contract_endpoint")
        contract_endpoint = (
            None
            if raw_contract_endpoint in (None, "")
            else str(raw_contract_endpoint).strip().rstrip("/")
        )
        if not endpoint.startswith(("http://", "https://")):
            raise BindingGenerationIntegrityError("content endpoint must be HTTP(S)")
        if contract_endpoint is not None and not contract_endpoint.startswith(
            ("http://", "https://")
        ):
            raise BindingGenerationIntegrityError(
                "contract endpoint must be HTTP(S)"
            )
        protocol = str(value.get("protocol") or "")
        if protocol != PROTOCOL:
            raise BindingGenerationIntegrityError("unsupported content protocol")
        receipt = str(value.get("conformance_receipt_id") or "").strip()
        if not receipt:
            raise BindingGenerationIntegrityError("conformance receipt id required")
        return cls(
            role=role,
            endpoint=endpoint,
            contract_endpoint=contract_endpoint,
            protocol=protocol,
            runtime_fingerprint=_fingerprint(value.get("runtime_fingerprint")),
            conformance_receipt_id=receipt,
        )

    @property
    def runtime_authority_sha256(self) -> str:
        # Physical locations are deliberately excluded.
        return _sha({
            "role": self.role,
            "protocol": self.protocol,
            "runtime_fingerprint": f"sha256:{self.runtime_fingerprint}",
            "conformance_receipt_id": self.conformance_receipt_id,
        })

    def binding_material(self) -> dict[str, Any]:
        return {
            "role": self.role,
            "endpoint": self.endpoint,
            "contract_endpoint": self.contract_endpoint,
            "protocol": self.protocol,
            "runtime_fingerprint": f"sha256:{self.runtime_fingerprint}",
            "conformance_receipt_id": self.conformance_receipt_id,
        }


@dataclass(frozen=True, slots=True)
class BindingGeneration:
    generation: int
    state: str
    targets: Mapping[str, UpstreamTarget]
    binding_sha256: str
    decommission_proof: Mapping[str, Any] | None = None

    @classmethod
    def from_dict(cls, obj: Mapping[str, Any]) -> "BindingGeneration":
        if obj.get("schema_version") != GENERATION_SCHEMA:
            raise BindingGenerationIntegrityError("unsupported generation schema")
        generation = _positive_int("generation", obj.get("generation"))
        state = str(obj.get("state") or "")
        if state not in _STATES:
            raise BindingGenerationIntegrityError("invalid generation state")
        raw = obj.get("upstreams")
        if not isinstance(raw, Mapping) or not raw:
            raise BindingGenerationIntegrityError("upstreams required")
        targets = {str(role): UpstreamTarget.from_dict(str(role), value)
                   for role, value in raw.items() if isinstance(value, Mapping)}
        if len(targets) != len(raw):
            raise BindingGenerationIntegrityError("invalid upstream target")
        proof = obj.get("decommission_proof")
        if state == "DECOMMISSIONED":
            if not isinstance(proof, Mapping):
                raise BindingGenerationIntegrityError("decommission proof required")
            for key in ("proof_id", "authenticated_actor", "recorded_at", "reason"):
                if not str(proof.get(key) or "").strip():
                    raise BindingGenerationIntegrityError(
                        f"decommission proof field required: {key}"
                    )
        elif proof is not None:
            raise BindingGenerationIntegrityError(
                "decommission proof forbidden before decommission"
            )
        material = {
            "schema_version": GENERATION_SCHEMA,
            "generation": generation,
            "upstreams": {
                role: targets[role].binding_material()
                for role in sorted(targets)
            },
        }
        return cls(
            generation=generation,
            state=state,
            targets=targets,
            binding_sha256=_sha(material),
            decommission_proof=dict(proof) if isinstance(proof, Mapping) else None,
        )

    def target(self, role: str) -> UpstreamTarget:
        try:
            return self.targets[role]
        except KeyError as exc:
            raise BindingGenerationUnavailable(
                f"logical role unavailable in generation {self.generation}: {role}"
            ) from exc


class BindingGenerationRegistry:
    def __init__(
        self,
        *,
        generations: Mapping[int, BindingGeneration],
        accepted_receipts: Iterable[tuple[str, str]],
    ) -> None:
        self._generations = dict(generations)
        self._accepted_receipts = frozenset(
            (_fingerprint(fp), str(receipt).strip())
            for fp, receipt in accepted_receipts
        )
        active = [g for g in self._generations.values() if g.state == "ACTIVE"]
        if len(active) != 1:
            raise BindingGenerationIntegrityError(
                "exactly one ACTIVE binding generation is required"
            )
        self._active_generation = active[0].generation
        self._validate_receipt_admission()

    @classmethod
    def from_dict(cls, obj: Mapping[str, Any]) -> "BindingGenerationRegistry":
        if obj.get("schema_version") != REGISTRY_SCHEMA:
            raise BindingGenerationIntegrityError("unsupported registry schema")
        raw_generations = obj.get("generations")
        if not isinstance(raw_generations, list) or not raw_generations:
            raise BindingGenerationIntegrityError("generations required")
        generations: dict[int, BindingGeneration] = {}
        for raw in raw_generations:
            if not isinstance(raw, Mapping):
                raise BindingGenerationIntegrityError("invalid generation")
            generation = BindingGeneration.from_dict(raw)
            if generation.generation in generations:
                raise BindingGenerationIntegrityError("duplicate generation number")
            generations[generation.generation] = generation
        receipts = []
        for item in obj.get("accepted_receipts") or []:
            if not isinstance(item, Mapping):
                raise BindingGenerationIntegrityError("invalid accepted receipt")
            receipts.append((
                str(item.get("runtime_fingerprint") or ""),
                str(item.get("conformance_receipt_id") or ""),
            ))
        return cls(generations=generations, accepted_receipts=receipts)

    def _validate_receipt_admission(self) -> None:
        # Every generation that can still execute must have an accepted
        # fingerprint+receipt pair. This is the BINDING_AUTHORITY fail-closed admission gate.
        for generation in self._generations.values():
            if generation.state not in {"ACTIVE", "DRAINING"}:
                continue
            for target in generation.targets.values():
                pair = (target.runtime_fingerprint, target.conformance_receipt_id)
                if pair not in self._accepted_receipts:
                    raise BindingGenerationIntegrityError(
                        "runtime fingerprint has no accepted conformance receipt"
                    )

    def active(self) -> BindingGeneration:
        return self._generations[self._active_generation]

    def generations_snapshot(self) -> dict[int, BindingGeneration]:
        return dict(self._generations)

    def accepted_receipts_snapshot(self) -> frozenset[tuple[str, str]]:
        return frozenset(self._accepted_receipts)

    def generation(self, generation: int) -> BindingGeneration:
        try:
            return self._generations[int(generation)]
        except (KeyError, ValueError) as exc:
            raise BindingGenerationUnavailable(
                f"binding generation unavailable: {generation}"
            ) from exc

    def resolve_pinned(
        self, generation: int, binding_sha256: str
    ) -> BindingGeneration:
        item = self.generation(generation)
        if item.binding_sha256 != str(binding_sha256 or ""):
            raise BindingGenerationIntegrityError(
                "pinned binding digest does not match immutable generation"
            )
        if item.state == "DECOMMISSIONED":
            assert item.decommission_proof is not None
            raise UpstreamGenerationDecommissioned(
                item.generation, item.decommission_proof
            )
        return item

    def safe_status(self) -> dict[str, Any]:
        return {
            "build_id": BUILD_ID,
            "active_generation": self._active_generation,
            "generations": {
                str(n): {
                    "state": g.state,
                    "binding_sha256": g.binding_sha256,
                    "roles": sorted(g.targets),
                }
                for n, g in sorted(self._generations.items())
            },
        }
