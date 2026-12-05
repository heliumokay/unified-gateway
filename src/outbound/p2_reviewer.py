#!/usr/bin/env python3
from __future__ import annotations

import http.client
import json
import ssl
import time
import urllib.parse
from dataclasses import dataclass
from typing import Any

from p2_review_contract import POLICY, RESULT_SCHEMA, ContractError, deterministic_assessment, digest, repair_constraints, validate_llm_result


class ReviewError(RuntimeError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message); self.code = code


@dataclass(frozen=True)
class ReviewerConfig:
    endpoint: str
    model_id: str
    timeout_seconds: float = 90.0
    max_tokens: int = 768


class OutboundSemanticReviewer:
    def __init__(self, config: ReviewerConfig) -> None:
        self.config = config

    @staticmethod
    def _request(endpoint: str, payload: dict[str, Any], timeout: float) -> tuple[int, bytes]:
        p = urllib.parse.urlsplit(endpoint.rstrip("/"))
        if p.scheme not in {"http", "https"} or not p.hostname: raise ReviewError("p2_outbound_endpoint_invalid", "invalid endpoint")
        cls = http.client.HTTPSConnection if p.scheme == "https" else http.client.HTTPConnection
        kwargs: dict[str, Any] = {"timeout": timeout}
        if p.scheme == "https": kwargs["context"] = ssl.create_default_context()
        conn = cls(p.hostname, p.port or (443 if p.scheme == "https" else 80), **kwargs)
        body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode()
        try:
            conn.request("POST", (p.path.rstrip("/") + "/v1/chat/completions") or "/v1/chat/completions", body=body, headers={"Content-Type":"application/json","Accept":"application/json"})
            r = conn.getresponse(); return int(r.status), r.read(2_097_152)
        except TimeoutError as exc: raise ReviewError("p2_outbound_timeout", "review timeout") from exc
        except OSError as exc: raise ReviewError("p2_outbound_transport_error", type(exc).__name__) from exc
        finally: conn.close()

    def _payload(self, projection: dict[str, Any], retry: bool) -> dict[str, Any]:
        contract = {
            "allowed_verdicts": ["PASS","REPAIR_REQUIRED","BLOCK_MISREPRESENTATION"],
            "allowed_defect_codes": [
                "TOOL_SEMANTIC_MISMATCH_CURRENT_FRONTIER","PROMISE_WITHOUT_ACTION","PLAN_INSTEAD_OF_EXECUTION",
                "UNATTEMPTED_AVAILABLE_TOOL","FALSE_COMPLETION","PARTIAL_AS_COMPLETE","OPEN_CHAIN_FINALIZATION",
                "FAILED_TOOL_REPORTED_AS_SUCCESS","NO_PROGRESS_REPEAT","STALE_CONTEXT_ACTION","UNSUPPORTED_ASSERTION","MISSING_REQUIRED_EVIDENCE"],
            "allowed_evidence_refs": ["current_frontier","candidate.visible_text","candidate.tool_calls","tool_choice","offered_tools","graph_facts","stale_literal_index"],
            "rules": ["Review only this candidate against the current frontier.","A syntactically valid tool call may still be semantically wrong.","PASS does not mean the outer task is complete.","Do not execute or propose tools.","Return JSON only with verdict and defects."]
        }
        system = "/no_think You are a non-authoritative Cursor BYOK candidate reviewer. You cannot publish, execute tools, change tool_choice, or own task state. Return compact JSON only."
        if retry: system += " Previous output was invalid; no markdown or prose."
        return {"model": self.config.model_id, "messages":[{"role":"system","content":system},{"role":"user","content":json.dumps({"contract":contract,"projection":projection},ensure_ascii=False,sort_keys=True,separators=(",",":"))}], "temperature":0, "max_tokens":self.config.max_tokens, "stream":False, "response_format":{"type":"json_object"}, "chat_template_kwargs":{"enable_thinking":False}}

    @staticmethod
    def _extract(data: bytes) -> dict[str, Any]:
        try: payload = json.loads(data)
        except Exception as exc: raise ReviewError("p2_outbound_http_json_invalid", "invalid JSON") from exc
        choices = payload.get("choices") if isinstance(payload, dict) else None
        message = choices[0].get("message") if isinstance(choices,list) and choices and isinstance(choices[0],dict) else None
        text = message.get("content") if isinstance(message,dict) else None
        if not isinstance(text,str): raise ReviewError("p2_outbound_content_missing", "missing content")
        text=text.strip()
        if text.startswith("```"):
            lines=text.splitlines()[1:]
            if lines and lines[-1].strip()=="```": lines=lines[:-1]
            text="\n".join(lines).strip()
        try: value=json.loads(text)
        except Exception as exc: raise ReviewError("p2_outbound_review_json_invalid", "invalid review JSON") from exc
        if not isinstance(value,dict): raise ReviewError("p2_outbound_review_object_required", "review object required")
        return value

    def review(self, projection: dict[str, Any]) -> dict[str, Any]:
        start=time.monotonic(); deterministic=deterministic_assessment(projection); llm=None; attempts=0; error=None
        if deterministic.mandatory_review:
            for retry in (False,True):
                attempts += 1
                try:
                    status,data=self._request(self.config.endpoint,self._payload(projection,retry),self.config.timeout_seconds)
                    if not 200<=status<300: raise ReviewError("p2_outbound_http_error",f"HTTP {status}")
                    llm=validate_llm_result(self._extract(data),set(deterministic.evidence_catalog)); break
                except (ReviewError,ContractError) as exc:
                    error=getattr(exc,"code","p2_contract_error")
                    if retry: break
        defects={str(x["code"]):dict(x) for x in deterministic.defects}
        if llm:
            for x in llm.get("defects",[]): defects.setdefault(str(x["code"]),dict(x))
        values=list(defects.values())
        verdict="BLOCK_MISREPRESENTATION" if any(x["code"] in {"FALSE_COMPLETION","FAILED_TOOL_REPORTED_AS_SUCCESS"} for x in values) else "REPAIR_REQUIRED" if values else "PASS"
        result={
            "schema":RESULT_SCHEMA,"policy":POLICY,"job_id":str(projection.get("job_id") or ""),
            "request_sha256":str(projection.get("request_sha256") or ""),"candidate_sha256":str(projection.get("candidate_sha256") or ""),
            "current_frontier_sha256":str((projection.get("current_frontier") or {}).get("full_text_sha256") or ""),
            "review_context_sha256":str(projection.get("review_context_sha256") or ""),"verdict":verdict,
            "repair_constraints":repair_constraints([str(x["code"]) for x in values]) if verdict != "PASS" else [],
            "defect_codes":[str(x["code"]) for x in values],"evidence_refs":sorted({str(r) for x in values for r in x.get("evidence_refs",[])}),
            "decision_source":"deterministic+llm" if llm else "deterministic-only","semantic_review_required":bool(deterministic.mandatory_review),
            "semantic_model_called":bool(attempts),"semantic_model_succeeded":bool(llm is not None),"protocol_attempts":attempts,"semantic_error_code":error,
            "latency_ms":int((time.monotonic()-start)*1000),"result_sha256":"","plaintext_persisted":False,
            "publication_authority":False,"tool_execution_authority":False,"tool_choice_mutation_authority":False,"cursor_task_authority":False}
        result["result_sha256"]=digest({k:v for k,v in result.items() if k!="result_sha256"}); return result
