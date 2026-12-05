from __future__ import annotations
from dataclasses import dataclass
import hashlib,json,threading
from pathlib import Path
from typing import Any
from binding_admin import BindingAdminProofVerifier,BindingAdminProofError
from gateway_config import CanonicalGatewayConfig
from binding_generation import BindingGeneration,BindingGenerationRegistry,BindingGenerationIntegrityError

BUILD_ID = "unified-gateway-binding-runtime"
PRIMARY_ROLE="primary-generation"
CRITIC_ROLE="semantic-critic"
_STATE_RANK={"ACTIVE":0,"DRAINING":1,"DECOMMISSIONED":2}

class BindingRuntimeAuthorityError(RuntimeError):
    code="UPSTREAM_BINDING_RUNTIME_AUTHORITY_ERROR"

class BindingRuntimeReloadRejected(BindingRuntimeAuthorityError):
    code="UPSTREAM_BINDING_RELOAD_REJECTED"

@dataclass(frozen=True,slots=True)
class PinnedRunstepRouting:
    generation:int
    binding_sha256:str
    primary_endpoint:str
    primary_contract_endpoint:str
    critic_endpoint:str
    critic_contract_endpoint:str
    primary_runtime_fingerprint:str
    critic_runtime_fingerprint:str
    def safe_status(self)->dict[str,Any]:
        return {"generation":self.generation,"binding_sha256":self.binding_sha256,
          "primary":{"endpoint":self.primary_endpoint,"contract_endpoint":self.primary_contract_endpoint,
                     "runtime_fingerprint":"sha256:"+self.primary_runtime_fingerprint},
          "critic":{"endpoint":self.critic_endpoint,"contract_endpoint":self.critic_contract_endpoint,
                    "runtime_fingerprint":"sha256:"+self.critic_runtime_fingerprint}}

class BindingRuntimeAuthority:
    def __init__(self,*,registry:BindingGenerationRegistry,source_path:str,
      require_production_receipts:bool=True,
      decommission_verifier:BindingAdminProofVerifier|None=None,
      source_sha256:str="")->None:
        self._lock=threading.RLock(); self.registry=registry; self.source_path=str(source_path)
        self.require_production_receipts=bool(require_production_receipts)
        self.decommission_verifier=decommission_verifier
        self._source_sha256=str(source_sha256)
        self._reload_success_total=0; self._reload_rejected_total=0
        if self.require_production_receipts: self._require_nontransitional(registry)
        self._verify_existing_decommissioned(registry)

    @classmethod
    def load(
        cls,
        path: str | Path,
        *,
        require_production_receipts: bool = True,
        decommission_verifier: BindingAdminProofVerifier | None = None,
    ) -> "BindingRuntimeAuthority":
        p = Path(path)
        raw = p.read_bytes()
        config = CanonicalGatewayConfig.load(p)
        if not config.binding_authority_enabled:
            raise BindingRuntimeAuthorityError(
                "BINDING_AUTHORITY binding authority is disabled in gateway.json"
            )
        return cls(
            registry=BindingGenerationRegistry.from_dict(
                config.upstream_binding_registry
            ),
            source_path=str(p),
            require_production_receipts=require_production_receipts,
            decommission_verifier=decommission_verifier,
            source_sha256=hashlib.sha256(raw).hexdigest(),
        )

    def _require_nontransitional(self,registry:BindingGenerationRegistry)->None:
        for g in registry.generations_snapshot().values():
            if g.state not in {"ACTIVE","DRAINING"}: continue
            for t in g.targets.values():
                if str(t.conformance_receipt_id or "").startswith("TRANSITIONAL_"):
                    raise BindingRuntimeAuthorityError("production rejects transitional receipt")

    def _verify_existing_decommissioned(self,registry:BindingGenerationRegistry)->None:
        for g in registry.generations_snapshot().values():
            if g.state!="DECOMMISSIONED": continue
            if self.decommission_verifier is None:
                raise BindingRuntimeAuthorityError("decommissioned generation requires admin verifier")
            assert g.decommission_proof is not None
            self.decommission_verifier.verify(generation=g.generation,
              binding_sha256=g.binding_sha256,proof=g.decommission_proof)

    def _verify_transition(self,g:BindingGeneration)->None:
        if self.decommission_verifier is None:
            raise BindingRuntimeReloadRejected("decommission transition requires admin verifier")
        if g.decommission_proof is None: raise BindingRuntimeReloadRejected("decommission proof missing")
        try:
            self.decommission_verifier.verify(generation=g.generation,
              binding_sha256=g.binding_sha256,proof=g.decommission_proof)
        except BindingAdminProofError as exc:
            raise BindingRuntimeReloadRejected(str(exc)) from exc

    def _merge(self,candidate:BindingGenerationRegistry)->BindingGenerationRegistry:
        old_all=self.registry.generations_snapshot(); new_all=candidate.generations_snapshot()
        if candidate.active().generation <= self.registry.active().generation:
            raise BindingRuntimeReloadRejected(
                "changed accepted config must advance ACTIVE binding generation"
            )
        old_max=max(old_all)
        for gid in new_all:
            if gid not in old_all and gid<=old_max:
                raise BindingRuntimeReloadRejected("new generation number must increase")
        merged={}
        for gid,old in old_all.items():
            new=new_all.get(gid)
            if new is None:
                if old.state!="DECOMMISSIONED":
                    raise BindingRuntimeReloadRejected("ACTIVE/DRAINING generation may not disappear")
                merged[gid]=old; continue
            if new.binding_sha256!=old.binding_sha256:
                raise BindingRuntimeReloadRejected("existing generation binding material is immutable")
            if _STATE_RANK[new.state] < _STATE_RANK[old.state]:
                raise BindingRuntimeReloadRejected("generation state may not move backward")
            if old.state=="DECOMMISSIONED":
                if new.state!="DECOMMISSIONED":
                    raise BindingRuntimeReloadRejected("decommissioned generation may not reactivate")
                if dict(new.decommission_proof or {})!=dict(old.decommission_proof or {}):
                    raise BindingRuntimeReloadRejected("decommission proof is immutable")
                merged[gid]=old; continue
            if new.state=="DECOMMISSIONED": self._verify_transition(new)
            merged[gid]=new
        for gid,new in new_all.items():
            if gid in old_all: continue
            if new.state=="DECOMMISSIONED": self._verify_transition(new)
            merged[gid]=new
        receipts=set(self.registry.accepted_receipts_snapshot())
        receipts.update(candidate.accepted_receipts_snapshot())
        try:
            out=BindingGenerationRegistry(generations=merged,accepted_receipts=receipts)
        except BindingGenerationIntegrityError as exc:
            raise BindingRuntimeReloadRejected(str(exc)) from exc
        if out.active().generation!=candidate.active().generation:
            raise BindingRuntimeReloadRejected("candidate ACTIVE generation not preserved")
        if self.require_production_receipts: self._require_nontransitional(out)
        return out

    def reload_for_new_runstep(self)->bool:
        with self._lock:
            try:
                raw=Path(self.source_path).read_bytes(); digest=hashlib.sha256(raw).hexdigest()
                if digest==self._source_sha256: return False
                config = CanonicalGatewayConfig.load(self.source_path)
                if not config.binding_authority_enabled:
                    raise BindingRuntimeReloadRejected(
                        "changed gateway.json disables BINDING_AUTHORITY binding authority"
                    )
                candidate = BindingGenerationRegistry.from_dict(
                    config.upstream_binding_registry
                )
                merged=self._merge(candidate)
            except BindingRuntimeReloadRejected:
                self._reload_rejected_total+=1; raise
            except Exception as exc:
                self._reload_rejected_total+=1
                raise BindingRuntimeReloadRejected(f"reload rejected: {type(exc).__name__}") from exc
            self.registry=merged; self._source_sha256=digest; self._reload_success_total+=1
            return True

    def active_pin(self)->tuple[int,str]:
        with self._lock:
            a=self.registry.active(); return a.generation,a.binding_sha256

    def resolve_runstep(self,generation:int,binding_sha256:str)->PinnedRunstepRouting:
        with self._lock:
            g=self.registry.resolve_pinned(generation,binding_sha256)
            p=g.target(PRIMARY_ROLE); c=g.target(CRITIC_ROLE)
            return PinnedRunstepRouting(generation=g.generation,binding_sha256=g.binding_sha256,
              primary_endpoint=p.endpoint,primary_contract_endpoint=p.contract_endpoint,
              critic_endpoint=c.endpoint,critic_contract_endpoint=c.contract_endpoint,
              primary_runtime_fingerprint=p.runtime_fingerprint,
              critic_runtime_fingerprint=c.runtime_fingerprint)

    def safe_status(self)->dict[str,Any]:
        with self._lock:
            a=self.registry.active()
            return {"build_id":BUILD_ID,"source_path":self.source_path,
              "source_sha256":self._source_sha256,
              "active_pin":{"generation":a.generation,"binding_sha256":a.binding_sha256},
              "registry":self.registry.safe_status(),"hot_reload_active":True,
              "reload_scope":"NEW_RUNSTEP_ONLY",
              "reload_success_total":self._reload_success_total,
              "reload_rejected_total":self._reload_rejected_total}
