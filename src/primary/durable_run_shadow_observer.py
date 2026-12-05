from __future__ import annotations
import threading
from collections import OrderedDict
from typing import Any, Mapping
BUILD_ID = "unified-gateway-durable-run-shadow-observer"

class DurableRunShadowObserver:
    def __init__(self, max_steps: int=16384, max_runs: int=8192) -> None:
        self._lock=threading.Lock(); self._max_steps=max(64,int(max_steps)); self._max_runs=max(64,int(max_runs))
        self._steps: OrderedDict[str,dict[str,Any]]=OrderedDict(); self._runs: OrderedDict[str,set[str]]=OrderedDict()
        self._observations_total=0; self._identity_errors_total=0; self._would_create_total=0; self._would_reuse_total=0
        self._agent_run_would_create_total=0; self._agent_run_would_reuse_total=0; self._step_evictions_total=0; self._run_evictions_total=0
        self._frontier_step_advance_total=0; self._last=None; self._last_error=None
    def _evict(self)->None:
        while len(self._steps)>self._max_steps:
            step,rec=self._steps.popitem(last=False); run=str(rec.get('agent_run_anchor') or ''); xs=self._runs.get(run)
            if xs is not None: xs.discard(step)
            self._step_evictions_total+=1
        while len(self._runs)>self._max_runs:
            self._runs.popitem(last=False); self._run_evictions_total+=1
    def observe(self, identity: Mapping[str,Any])->dict[str,Any]:
        run=str(identity['agent_run_anchor']); step=str(identity['run_step_key'])
        with self._lock:
            self._observations_total+=1; run_create=run not in self._runs
            if run_create: self._agent_run_would_create_total+=1; self._runs[run]=set()
            else: self._agent_run_would_reuse_total+=1; self._runs.move_to_end(run)
            rec=self._steps.get(step); create=rec is None
            if create:
                self._would_create_total+=1; ordinal=1; prev=self._runs.setdefault(run,set())
                if prev and int(identity.get('verified_tool_frontier_count') or 0)>0: self._frontier_step_advance_total+=1
                prev.add(step); self._steps[step]={'agent_run_anchor':run,'attachments':1}
            else:
                self._would_reuse_total+=1; ordinal=int(rec.get('attachments') or 0)+1; rec['attachments']=ordinal; self._steps.move_to_end(step)
            self._evict()
            ev={'observer_build':BUILD_ID,'agent_run_anchor':run,'run_step_key':step,'agent_run_would_create':run_create,'agent_run_would_reuse':not run_create,
                'would_create':create,'would_reuse':not create,'shadow_attachment_ordinal':ordinal,
                'canonical_input_snapshot_hash':str(identity.get('canonical_input_snapshot_hash') or ''),
                'verified_tool_frontier_digest':str(identity.get('verified_tool_frontier_digest') or ''),
                'verified_tool_frontier_count':int(identity.get('verified_tool_frontier_count') or 0),
                'evidence_generation':int(identity.get('evidence_generation') or 0),
                'canonical_generation_parameters_digest':str(identity.get('canonical_generation_parameters_digest') or ''),
                'model_adapter_compatibility_identity':str(identity.get('model_adapter_compatibility_identity') or ''),
                'latest_real_user_boundary_index':int(identity.get('latest_real_user_boundary_index') or 0)}
            self._last=dict(ev); self._last_error=None; return ev
    def observe_error(self,error_type:str)->None:
        with self._lock: self._identity_errors_total+=1; self._last_error=str(error_type)[:128]
    def safe_status(self)->dict[str,Any]:
        with self._lock:
            return {'build_id':BUILD_ID,'mode':'shadow-identity-only; in-memory; no-execution-ownership','persistence':False,'behavior_authority':False,
                'execution_ownership':False,'detach_continuation':False,'sqlite_run_ledger':False,'observations_total':self._observations_total,
                'identity_errors_total':self._identity_errors_total,'unique_agent_runs_in_memory':len(self._runs),'unique_run_steps_in_memory':len(self._steps),
                'agent_run_would_create_total':self._agent_run_would_create_total,'agent_run_would_reuse_total':self._agent_run_would_reuse_total,
                'would_create_total':self._would_create_total,'would_reuse_total':self._would_reuse_total,'frontier_step_advance_total':self._frontier_step_advance_total,
                'step_evictions_total':self._step_evictions_total,'run_evictions_total':self._run_evictions_total,'last':dict(self._last) if self._last else None,'last_error':self._last_error}
