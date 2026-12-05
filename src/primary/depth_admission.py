from __future__ import annotations

import copy
import hashlib
import http.client
import json
import math
import os
import threading
import time
import urllib.parse
from array import array
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from output_budget_policy import OutputBudgetPolicy, OutputBudgetError
from warm_frontier_cache_policy import (
    CacheSlotAffinitySettings,
    shape_cache_request,
)

POLICY = "depth-aware-primary-admission"
TOKEN_SAFETY_PAD = 64
TOOL_OVERHEAD_MULTIPLIER = 2
MAX_HISTORY = 8
CACHE_CONFIDENCE = 0.98


class DepthAdmissionError(RuntimeError):
    def __init__(self, code: str, message: str, telemetry: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.code = str(code)
        self.message = str(message)
        self.telemetry = dict(telemetry or {})


@dataclass(frozen=True, slots=True)
class AdmissionContext:
    token_ids: array
    total_prompt_tokens: int
    tools_covered_by_template: bool
    effective_max_tokens: int
    telemetry: dict[str, Any]
    # Plaintext-free raw-slot identity observed immediately before dispatch.
    preflight_slot_tasks: tuple[tuple[int, int], ...]


@dataclass(slots=True)
class _History:
    token_ids: array
    actual_prompt_context_n: int
    slot_id: int
    slot_task_id: int
    tools_covered_by_template: bool


def _sha_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _lcp(left: array, right: array) -> int:
    limit = min(len(left), len(right))
    i = 0
    while i < limit and left[i] == right[i]:
        i += 1
    return i


class DepthAwareAdmissionPolicy:
    """Pre-compute admission for the accepted raw-model runtime.

    The policy never infers task terminality and never extends the immutable
    RunStep deadline.  It uses llama.cpp's own template/tokenizer endpoints,
    plus exact token-prefix history tied to an unchanged raw slot, to predict
    prompt cost before generation.

    Plaintext prompts are not retained.  Only bounded token-id arrays and
    slot/task identifiers are kept in process memory.
    """

    def __init__(
        self,
        *,
        raw_base_url: str,
        envelope_path: Path,
        accepted_receipt_path: Path,
        endpoint_contracts_path: Path | None = None,
        timeout_seconds: float = 10.0,
    ) -> None:
        self.raw_base_url = str(raw_base_url).rstrip("/")
        self.envelope_path = Path(envelope_path)
        self.accepted_receipt_path = Path(accepted_receipt_path)
        self.endpoint_contracts_path = Path(endpoint_contracts_path) if endpoint_contracts_path is not None else None
        self.timeout_seconds = max(1.0, min(float(timeout_seconds), 30.0))
        self.output_budget = OutputBudgetPolicy()
        self._lock = threading.RLock()
        self.cache_slot_affinity = CacheSlotAffinitySettings.from_env()
        self._history: list[_History] = []
        self._template_sha256: str | None = None
        self._slot_cache_circuit_breakers: dict[int, int] = {}
        self._counters: dict[str, int] = {}
        self._last: dict[str, Any] | None = None

        default_policy = not (self.envelope_path.is_file() and self.accepted_receipt_path.is_file())
        if default_policy:
            if self.endpoint_contracts_path is None or not self.endpoint_contracts_path.is_file():
                raise ValueError("depth admission requires performance evidence or endpoint contracts")
            contracts = json.loads(self.endpoint_contracts_path.read_text(encoding="utf-8"))
            primary = (contracts.get("roles") or {}).get("primary") or {}
            context_tokens = int(os.environ.get("PRIMARY_CONTEXT_WINDOW_TOKENS", "262144"))
            endpoint_contract_sha256 = str(primary.get("endpoint_contract_sha256") or "")
            if context_tokens <= 0 or len(endpoint_contract_sha256) != 64:
                raise ValueError("primary endpoint contract or local context ceiling is incomplete")
            envelope = {
                "status": "LOCAL_DEFAULTS",
                "absolute": {
                    "decode_tps_policy0_min": 13.5,
                    "small_unaccounted_ms_p90_max": 1000,
                    "typed_critic_wall_ms_p90_max": 4000,
                    "deep_context_buckets": [{
                        "max_context_tokens": context_tokens,
                        "tail_prefill_tps_min": 20.0,
                        "tail_wall_ms_max": 1200000,
                    }],
                },
            }
            receipt = {
                "accepted": False,
                "calibration": {
                    "cold_prefill_tps_policy0": 20.0,
                    "measurement_validity": {"valid": True, "source": "conservative-local-floor"},
                },
            }
            self.envelope_sha256 = endpoint_contract_sha256
            self.receipt_sha256 = ""
        else:
            envelope = json.loads(self.envelope_path.read_text(encoding="utf-8"))
            receipt = json.loads(self.accepted_receipt_path.read_text(encoding="utf-8"))
            if envelope.get("status") != "ACCEPTED":
                raise ValueError("depth admission requires ACCEPTED performance envelope")
            if receipt.get("accepted") is not True:
                raise ValueError("depth admission requires accepted conformance receipt")
            if _sha_file(self.envelope_path) != str(receipt.get("performance_envelope_sha256") or ""):
                raise ValueError("depth admission envelope hash does not match accepted receipt")
            self.envelope_sha256 = _sha_file(self.envelope_path)
            self.receipt_sha256 = _sha_file(self.accepted_receipt_path)

        absolute = envelope.get("absolute")
        calibration = receipt.get("calibration")
        if not isinstance(absolute, dict) or not isinstance(calibration, dict):
            raise ValueError("depth admission configuration is incomplete")
        validity = calibration.get("measurement_validity")
        if not isinstance(validity, dict) or validity.get("valid") is not True:
            raise ValueError("accepted receipt lacks valid calibration")

        self.envelope = envelope
        self.receipt = receipt
        self.absolute = absolute
        self.calibration = calibration
        self.default_policy = default_policy

        self.decode_tps_floor = self._positive(absolute.get("decode_tps_policy0_min"), "decode floor")
        self.overhead_guard_ms = self._positive(
            absolute.get("small_unaccounted_ms_p90_max"), "overhead guard"
        )
        self.review_guard_ms = self._positive(
            absolute.get("typed_critic_wall_ms_p90_max"), "critic guard"
        )
        self.cold_prefill_tps_floor = self._positive(
            calibration.get("cold_prefill_tps_policy0"), "cold prefill calibration"
        )
        buckets = absolute.get("deep_context_buckets")
        if not isinstance(buckets, list) or not buckets:
            raise ValueError("depth admission buckets missing")
        self.buckets = sorted(
            [
                {
                    "max_context_tokens": int(b["max_context_tokens"]),
                    "tail_prefill_tps_min": self._positive(
                        b["tail_prefill_tps_min"], "bucket prefill floor"
                    ),
                    "tail_wall_ms_max": self._positive(
                        b["tail_wall_ms_max"], "bucket wall limit"
                    ),
                }
                for b in buckets
            ],
            key=lambda b: b["max_context_tokens"],
        )
        self.max_enveloped_context_tokens = int(self.buckets[-1]["max_context_tokens"])
        self.functional_context_tokens = int(
            os.environ.get("PRIMARY_CONTEXT_WINDOW_TOKENS", "262144")
        )
        if self.functional_context_tokens < self.max_enveloped_context_tokens:
            raise ValueError(
                "PRIMARY_CONTEXT_WINDOW_TOKENS cannot be below accepted performance envelope"
            )
        self.unenveloped_decode_tps_floor = self._positive(
            float(os.environ.get("PRIMARY_UNENVELOPED_DECODE_TPS_FLOOR", "13.5")),
            "unenveloped decode floor",
        )
        self.max_context_tokens = self.functional_context_tokens

    @staticmethod
    def _positive(value: Any, label: str) -> float:
        if not isinstance(value, (int, float)) or isinstance(value, bool) or not math.isfinite(float(value)) or float(value) <= 0:
            raise ValueError(label + " invalid")
        return float(value)

    def _inc(self, key: str, amount: int = 1) -> None:
        with self._lock:
            self._counters[key] = self._counters.get(key, 0) + int(amount)

    def _post_json(self, path: str, payload: dict[str, Any]) -> dict[str, Any]:
        u = urllib.parse.urlsplit(self.raw_base_url)
        if u.scheme not in {"http", "https"} or not u.hostname:
            raise DepthAdmissionError("primary_depth_admission_estimator_unavailable", "invalid raw model endpoint")
        cls = http.client.HTTPSConnection if u.scheme == "https" else http.client.HTTPConnection
        conn = cls(u.hostname, u.port or (443 if u.scheme == "https" else 80), timeout=self.timeout_seconds)
        target = (u.path.rstrip("/") if u.path else "") + path
        body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        try:
            conn.request(
                "POST", target, body=body,
                headers={"Content-Type": "application/json", "Content-Length": str(len(body)), "Connection": "close"},
            )
            response = conn.getresponse()
            raw = response.read()
            if response.status != 200:
                binding_code = None
                try:
                    err = json.loads(raw)
                    error = err.get("error") if isinstance(err, dict) else None
                    code = error.get("binding_code") if isinstance(error, dict) else None
                    if isinstance(code, str) and code.startswith("template_binding_"):
                        binding_code = code
                except Exception:
                    binding_code = None
                if binding_code:
                    raise DepthAdmissionError(
                        "template_binding_rejected",
                        f"template binding rejected by {path}",
                        {"endpoint": path, "status": int(response.status), "binding_code": binding_code},
                    )
                raise DepthAdmissionError(
                    "primary_depth_admission_estimator_unavailable",
                    f"raw model estimator endpoint {path} returned HTTP {response.status}",
                    {"endpoint": path, "status": int(response.status)},
                )
            value = json.loads(raw)
            if not isinstance(value, dict):
                raise ValueError("response must be object")
            return value
        except DepthAdmissionError:
            raise
        except Exception as exc:
            raise DepthAdmissionError(
                "primary_depth_admission_estimator_unavailable",
                f"raw model estimator endpoint {path} failed: {type(exc).__name__}",
                {"endpoint": path, "error": type(exc).__name__},
            ) from exc
        finally:
            conn.close()

    def _get_slots(
        self, timeout_seconds: float | None = None, deadline_monotonic: float | None = None,
    ) -> list[dict[str, Any]]:
        from model_adapter import http_get_bounded

        u = urllib.parse.urlsplit(self.raw_base_url)
        timeout = self.timeout_seconds if timeout_seconds is None else max(0.001, float(timeout_seconds))
        target = (u.path.rstrip("/") if u.path else "") + "/slots"
        try:
            status, raw = http_get_bounded(
                u.hostname, u.port or (443 if u.scheme == "https" else 80), target,
                idle_timeout=timeout, deadline_monotonic=deadline_monotonic,
                use_https=u.scheme == "https",
            )
            if status != 200:
                raise RuntimeError(f"slots HTTP {status}")
            value = json.loads(raw)
            if not isinstance(value, list):
                raise ValueError("slots response must be array")
            return [x for x in value if isinstance(x, dict)]
        except Exception as exc:
            raise DepthAdmissionError(
                "primary_depth_admission_estimator_unavailable",
                f"raw model slot observation failed: {type(exc).__name__}",
                {"endpoint": "/slots", "error": type(exc).__name__},
            ) from exc

    def _observe_slots(
        self, stage: str, timeout_seconds: float | None = None, deadline_monotonic: float | None = None,
    ) -> tuple[list[dict[str, Any]], dict[str, Any]]:
        """Observe optional cache telemetry without making it an availability gate.

        `/slots` is optimization evidence. Template rendering and tokenization
        remain mandatory estimator inputs, but absence of a live slot snapshot
        can only remove cache authority: it must not reject otherwise safe cold
        admission or turn a completed generation into a client-visible error.
        """
        label = str(stage).strip().lower()
        if label not in {"preflight", "dispatch", "postflight"}:
            raise ValueError("slot observation stage must be preflight, dispatch, or postflight")
        try:
            slots = self._get_slots(timeout_seconds, deadline_monotonic=deadline_monotonic)
        except DepthAdmissionError as exc:
            self._inc(f"slot_{label}_unavailable_degraded_total")
            return [], {
                "availability": "UNAVAILABLE_DEGRADED_NO_CACHE_AUTHORITY",
                "stage": label,
                "error": str(exc.telemetry.get("error") or "DepthAdmissionError"),
            }
        self._inc(f"slot_{label}_live_total")
        return slots, {
            "availability": "LIVE",
            "stage": label,
            "slot_count": len(slots),
        }

    @staticmethod
    def _tool_names(tools: Any) -> list[str]:
        names: list[str] = []
        if not isinstance(tools, list):
            return names
        for tool in tools:
            if not isinstance(tool, dict) or tool.get("type") != "function":
                continue
            fn = tool.get("function")
            if isinstance(fn, dict) and isinstance(fn.get("name"), str) and fn["name"]:
                names.append(fn["name"])
        return names

    @staticmethod
    def _estimator_template_body(backend_obj: dict[str, Any]) -> dict[str, Any]:
        """Independent deep copy of the legal wire body for /apply-template.

        llama.cpp parses this endpoint with the same oaicompat_chat_params_parse
        used for generation, then returns only the rendered prompt. Sending the
        legal body lets that parser keep every template input, including false
        and empty values. This is not a second field whitelist and it does not
        grant the estimator scheduling authority. Gateway control objects are
        removed if one leaked onto the object.
        """
        from model_adapter import (
            BINDING_APPLY_PATH_V2,
            BINDING_COUNT_PATH_V2,
            BINDING_VERSION_V2,
            GATEWAY_CONTROL_ONLY_FIELDS,
            backend_wire_binding_version,
        )
        # >>> WIRE_PROJECTION
        body = copy.deepcopy(backend_obj)
        for key in GATEWAY_CONTROL_ONLY_FIELDS:
            body.pop(key, None)
        return body
        # <<< WIRE_PROJECTION
        legacy = {
            "messages": backend_obj.get("messages"),
        }
        if "tool_choice" in backend_obj:
            legacy["tool_choice"] = backend_obj.get("tool_choice")
        if isinstance(backend_obj.get("tools"), list):
            legacy["tools"] = backend_obj.get("tools")
        return legacy

    def _render_tokens(self, backend_obj: dict[str, Any]) -> tuple[array, int, bool, dict[str, Any]]:
        messages = backend_obj.get("messages")
        if not isinstance(messages, list):
            raise DepthAdmissionError("primary_depth_admission_estimator_unavailable", "backend messages missing")
        from model_adapter import BINDING_VERSION_V2, BindingWireError, final_wire_routes
        apply_payload = self._estimator_template_body(backend_obj)
        try:
            routes = final_wire_routes(apply_payload, "/v1/chat/completions")
        except BindingWireError as exc:
            raise DepthAdmissionError(
                "template_binding_rejected",
                exc.code,
                {"binding_code": exc.code, "phase": "estimate"},
            ) from exc
        binding_version = BINDING_VERSION_V2 if routes["constraint"] == "v2" else None
        apply_path = routes["apply"]
        applied = self._post_json(apply_path, apply_payload)
        prompt = applied.get("prompt")
        if not isinstance(prompt, str):
            raise DepthAdmissionError("primary_depth_admission_estimator_unavailable", "apply-template prompt missing")

        endpoint_input_tokens = None
        add_special = False
        if binding_version == BINDING_VERSION_V2:
            counted = self._post_json(routes["count"], apply_payload)
            endpoint_input_tokens = counted.get("input_tokens")
            if not isinstance(endpoint_input_tokens, int) or isinstance(endpoint_input_tokens, bool) or endpoint_input_tokens < 0:
                raise DepthAdmissionError("primary_depth_admission_estimator_unavailable", "binding input_tokens invalid")
            add_special = True
        tok = self._post_json(
            "/tokenize",
            {"content": prompt, "add_special": add_special, "parse_special": True, "with_pieces": False},
        )
        ids = tok.get("tokens")
        if not isinstance(ids, list) or any(not isinstance(x, int) or isinstance(x, bool) for x in ids):
            raise DepthAdmissionError("primary_depth_admission_estimator_unavailable", "tokenize token array invalid")
        token_ids = array("I", (int(x) & 0xFFFFFFFF for x in ids))
        if endpoint_input_tokens is not None and len(token_ids) != int(endpoint_input_tokens):
            raise DepthAdmissionError(
                "primary_depth_admission_estimator_unavailable",
                "binding input_tokens does not match generation tokenization",
                {
                    "endpoint_input_tokens": int(endpoint_input_tokens),
                    "raw_token_count": len(token_ids),
                    "add_special": True,
                    "parse_special": True,
                },
            )

        names = self._tool_names(backend_obj.get("tools"))
        tools_covered = not names or all(name in prompt for name in names)
        tool_overhead = 0
        if names and not tools_covered:
            # Some llama.cpp builds document apply-template primarily in terms of
            # messages.  If tool definitions are not reflected in the returned
            # prompt, disable optimistic cache reuse and conservatively account
            # for serialized tools at 2x tokenizer cost.
            tool_raw = json.dumps(
                backend_obj.get("tools"), ensure_ascii=False, sort_keys=True, separators=(",", ":")
            )
            tool_tok = self._post_json(
                "/tokenize",
                {"content": tool_raw, "add_special": False, "parse_special": True, "with_pieces": False},
            ).get("tokens")
            if not isinstance(tool_tok, list):
                raise DepthAdmissionError("primary_depth_admission_estimator_unavailable", "tool token estimate invalid")
            tool_overhead = len(tool_tok) * TOOL_OVERHEAD_MULTIPLIER

        total = len(token_ids) + int(tool_overhead) + TOKEN_SAFETY_PAD
        token_meta = {
            "template_tokens": len(token_ids),
            "tool_overhead_tokens": int(tool_overhead),
            "token_safety_pad": TOKEN_SAFETY_PAD,
            "tools_covered_by_template": tools_covered,
        }
        if endpoint_input_tokens is not None:
            token_meta.update({
                "raw_token_count": len(token_ids),
                "endpoint_input_tokens": int(endpoint_input_tokens),
                "endpoint_add_special": True,
                "endpoint_parse_special": True,
                "prefill_kv": "NOT_RUN",
            })
        return token_ids, total, tools_covered, token_meta

    def output_decision(self, request, *, mode, soft_seconds, admission,
                        identity='', ticket=None, model_output_cap=None,
                        queue_phase='pre-queue'):
        cache_class = str(admission.get('cache_class') or 'cold')
        authoritative = bool(admission.get('performance_prediction_authoritative'))
        try:
            shaped, decision = self.output_budget.decide(
                request, mode=mode,
                context_tokens=int(admission.get('functional_context_capacity_tokens', self.functional_context_tokens)),
                prompt_tokens=admission.get('estimated_context_tokens'),
                soft_seconds=soft_seconds,
                guard_seconds=(self.overhead_guard_ms + self.review_guard_ms) / 1000.0,
                prefill_seconds=float(admission.get('budget_prefill_charge_ms', 0.0)) / 1000.0,
                identity=identity, ticket=ticket, model_output_cap=model_output_cap)
        except OutputBudgetError as exc:
            telemetry = dict(exc.telemetry or {})
            telemetry.update({
                'cache_class': cache_class,
                'warm_proven': cache_class == 'warm',
                'time_feasibility_proven': authoritative,
                'queue_phase': queue_phase,
                'estimate_source': 'accepted-envelope' if authoritative else 'unproven',
                'cold_cost_charged': authoritative and cache_class != 'warm',
            })
            raise DepthAdmissionError(exc.code, str(exc), telemetry) from exc
        decision = dict(decision)
        decision['cache_class'] = cache_class
        decision['warm_proven'] = cache_class == 'warm'
        decision['queue_phase'] = queue_phase
        decision['estimate_source'] = 'accepted-envelope' if authoritative else 'unproven'
        decision['time_feasibility_proven'] = False
        decision['cold_cost_charged'] = False
        # Local default speeds are not a calibration. Only an accepted envelope
        # may turn prefill, minimum decode, guard, and the already-removed tail
        # into a refusal. Unproven warm stays on the cold label and is not charged.
        if authoritative:
            min_tokens = int(decision.get('minimum_useful_output_tokens') or 0)
            rate = float(self.decode_tps_floor)
            min_decode = (float(min_tokens) / rate) if rate > 0 else float('inf')
            decision['min_decode_seconds'] = min_decode
            decision['cold_prefill_seconds'] = float(admission.get('budget_prefill_charge_ms') or 0.0) / 1000.0
            decision['guard_seconds'] = (self.overhead_guard_ms + self.review_guard_ms) / 1000.0
            decision['tail_already_removed_from_soft_budget'] = True
            decision['cold_cost_charged'] = cache_class != 'warm'
            if float(decision.get('decode_seconds') or 0.0) + 1e-9 < min_decode:
                decision['time_feasibility_proven'] = True
                decision['cold_path_refused'] = cache_class != 'warm'
                raise DepthAdmissionError(
                    'primary_cold_budget_exhausted',
                    'sourced prefill, minimum decode, guard, and tail do not fit the remaining call budget',
                    decision,
                )
            decision['time_feasibility_proven'] = True
        return shaped, decision

    def _admit_without_estimator(
        self,
        backend_obj: dict[str, Any],
        *,
        mode: str,
        soft_budget_seconds: float | None,
        estimator_error: DepthAdmissionError,
        identity: str = "", model_output_cap: int | None = None,
    ) -> tuple[dict[str, Any], None, dict[str, Any]]:
        """Admit a black-box endpoint without granting cache authority.

        Template rendering, tokenization, and slot telemetry are optional model
        optimizations. Their absence removes local context/cache proof, but the
        external model remains the context-capacity authority and the immutable
        RunStep deadline remains the compute authority.
        """

        info: dict[str, Any] = {
            "policy": POLICY,
            "mode": mode,
            "prediction_mode": "ESTIMATOR_UNAVAILABLE_MODEL_AUTHORITY",
            "wall_contract": "RUNSTEP_SOFT_BUDGET_ONLY",
            "estimator_availability": "UNAVAILABLE_DEGRADED",
            "estimator_error": str(estimator_error.telemetry.get("error") or estimator_error.code),
            "cache_authority": False,
            "context_capacity_authority": "external-model-endpoint",
            "pinned_slot_id": None,
            "cache_class": "cold",
            "warm_proven": False,
            "performance_prediction_authoritative": False,
        }
        if soft_budget_seconds is None:
            self._inc("budget_missing_rejected_total")
            with self._lock:
                self._last = {**info, "admitted": False}
            raise DepthAdmissionError(
                "primary_depth_admission_budget_missing",
                "Primary admission requires a finite remaining deadline; an absent soft budget is not unlimited",
                info,
            )

        shaped, decision = self.output_decision(
            backend_obj, mode=mode, soft_seconds=soft_budget_seconds,
            admission=info, identity=identity, model_output_cap=model_output_cap)
        shaped["cache_prompt"] = True
        info.update(decision)
        info['admitted'] = True
        self._inc("estimator_unavailable_degraded_admitted_total")
        self._inc("cold_or_unproven_cache_admitted_total")
        self._inc("admitted_total")
        with self._lock:
            self._last = dict(info)
        return shaped, None, info

    def _bucket(self, context_tokens: int) -> dict[str, Any] | None:
        for bucket in self.buckets:
            if int(context_tokens) <= int(bucket["max_context_tokens"]):
                return dict(bucket)
        return None

    @staticmethod
    def _slot_map(slots: list[dict[str, Any]]) -> dict[int, dict[str, Any]]:
        out: dict[int, dict[str, Any]] = {}
        for slot in slots:
            sid = slot.get("id")
            if isinstance(sid, int) and not isinstance(sid, bool):
                out[int(sid)] = slot
        return out

    @staticmethod
    def _slot_task_snapshot(slots: list[dict[str, Any]]) -> tuple[tuple[int, int], ...]:
        pairs: list[tuple[int, int]] = []
        for slot in slots:
            sid = slot.get("id")
            if not isinstance(sid, int) or isinstance(sid, bool):
                continue
            task = slot.get("id_task")
            task_id = int(task) if isinstance(task, int) and not isinstance(task, bool) else -1
            pairs.append((int(sid), task_id))
        return tuple(sorted(pairs))

    def _stable_cache_estimate(self, current: array, slots: list[dict[str, Any]], tools_covered: bool) -> tuple[int, dict[str, Any] | None]:
        if not tools_covered:
            return 0, None
        slot_map = self._slot_map(slots)
        with self._lock:
            history = list(self._history)
        best_tokens = 0
        best_meta = None
        for item in history:
            if not item.tools_covered_by_template:
                continue
            slot = slot_map.get(item.slot_id)
            if not isinstance(slot, dict) or bool(slot.get("is_processing")):
                continue
            # The raw slot has not served another task since this exact token
            # sequence was committed.  If id_task changed, cache identity is no
            # longer trusted even if n_prompt_tokens happens to be similar.
            if int(slot.get("id_task") or -1) != int(item.slot_task_id):
                continue
            with self._lock:
                breaker_task=self._slot_cache_circuit_breakers.get(int(item.slot_id))
            if breaker_task is not None and int(breaker_task)==int(item.slot_task_id):
                self._inc("stable_cache_circuit_breaker_open_total")
                continue
            lcp = _lcp(current, item.token_ids)
            if lcp <= best_tokens:
                continue
            conservative = max(0, int(math.floor(lcp * CACHE_CONFIDENCE)) - TOKEN_SAFETY_PAD)
            conservative = min(conservative, int(item.actual_prompt_context_n))
            best_tokens = conservative
            best_meta = {
                "slot_id": int(item.slot_id),
                "slot_task_id": int(item.slot_task_id),
                "raw_lcp_tokens": int(lcp),
                "cache_confidence": CACHE_CONFIDENCE,
            }
        return best_tokens, best_meta

    def evaluate(
        self,
        backend_obj: dict[str, Any],
        *,
        run_mode: str,
        soft_budget_seconds: float | None,
        identity: str = "", model_output_cap: int | None = None,
    ) -> tuple[dict[str, Any], AdmissionContext | None, dict[str, Any]]:
        mode = str(run_mode).upper()
        if not isinstance(backend_obj.get("messages"), list):
            raise DepthAdmissionError(
                "primary_depth_admission_input_invalid",
                "backend messages missing",
            )
        try:
            token_ids, total_tokens, tools_covered, token_meta = self._render_tokens(backend_obj)
        except DepthAdmissionError as exc:
            if exc.code != "primary_depth_admission_estimator_unavailable":
                raise
            return self._admit_without_estimator(
                backend_obj,
                mode=mode,
                soft_budget_seconds=soft_budget_seconds,
                estimator_error=exc, identity=identity, model_output_cap=model_output_cap,
            )
        if total_tokens > self.functional_context_tokens:
            info = {
                "policy": POLICY,
                "mode": mode,
                "estimated_context_tokens": total_tokens,
                "functional_context_capacity_tokens": self.functional_context_tokens,
                "max_enveloped_context_tokens": self.max_enveloped_context_tokens,
                **token_meta,
            }
            self._inc("context_capacity_rejected_total")
            with self._lock:
                self._last = {**info, "admitted": False}
            raise DepthAdmissionError(
                "primary_depth_context_capacity_exceeded",
                "Primary prompt exceeds configured functional context capacity",
                info,
            )

        slots, slot_observation = self._observe_slots("preflight")
        cached_tokens, cache_meta = self._stable_cache_estimate(token_ids, slots, tools_covered)
        cached_tokens = min(cached_tokens, total_tokens)
        uncached_tokens = max(0, total_tokens - cached_tokens)
        bucket = self._bucket(total_tokens)
        outside_performance_envelope = bucket is None
        if outside_performance_envelope:
            info = {
                "policy": POLICY,
                "mode": mode,
                "estimated_context_tokens": int(total_tokens),
                "performance_envelope_covered": False,
                "max_enveloped_context_tokens": self.max_enveloped_context_tokens,
                "functional_context_capacity_tokens": self.functional_context_tokens,
                "admission_action": "FAIL_CLOSED_BEFORE_PRIMARY_COMPUTE",
                **token_meta,
            }
            self._inc("outside_performance_envelope_rejected_total")
            with self._lock:
                self._last = {**info, "admitted": False}
            raise DepthAdmissionError(
                "primary_depth_performance_envelope_exceeded",
                "Primary prompt exceeds the accepted performance envelope and must be materialized before compute",
                info,
            )
        if outside_performance_envelope:
            cached_tokens = 0
            cache_meta = None
            uncached_tokens = int(total_tokens)

        cache_candidate_stable = cached_tokens >= 1024 and cache_meta is not None
        cache_stable = False
        cache_demoted = False
        observed_cached_tokens = int(cached_tokens)
        observed_uncached_tokens = int(uncached_tokens)
        observed_cache_meta = dict(cache_meta) if isinstance(cache_meta, dict) else None

        if cache_candidate_stable:
            tail_floor = float(bucket["tail_prefill_tps_min"])
            tail_wall_limit = float(bucket["tail_wall_ms_max"])
            tail_predicted_ms = 1000.0 * float(uncached_tokens) / tail_floor
            if tail_predicted_ms <= tail_wall_limit:
                cache_stable = True
                prefill_floor = tail_floor
                prefill_wall_limit: float | None = tail_wall_limit
                prediction_mode = "STABLE_SLOT_PREFIX_TAIL"
                wall_contract = "DEPTH_TAIL_ENVELOPE"
            else:
                # A small but trustworthy prefix must not make a request less
                # admissible than the same request with no controller cache
                # proof. The deep wall is an incremental-tail conformance
                # contract, not a cold/bootstrap wall contract.
                cache_demoted = True
                cached_tokens = 0
                uncached_tokens = int(total_tokens)
                cache_meta = None
                prefill_floor = float(self.cold_prefill_tps_floor)
                prefill_wall_limit = None
                prediction_mode = "STABLE_CACHE_TAIL_ENVELOPE_MISS_BUDGET_ONLY"
                wall_contract = "RUNSTEP_SOFT_BUDGET_ONLY"
                self._inc("stable_cache_tail_envelope_demoted_total")
        else:
            prefill_floor = float(self.cold_prefill_tps_floor)
            # The accepted deep-context wall limits were calibrated for
            # incremental cached tails. They are NOT a cold/full-prompt wall
            # contract. Reusing the deepest tail wall as a
            # cold limit, making the first call after a Gateway restart
            # impossible for normal ~120k Cursor prompts.
            #
            # With no trustworthy controller-side cache proof, cost the full
            # prompt at the accepted cold policy0 throughput, but gate it against
            # the immutable remaining non-FINALIZE call budget below. This lets
            # llama.cpp attempt its own cache_prompt reuse instead of rejecting
            # before the raw server can reveal actual cache_n.
            prefill_wall_limit = None
            prediction_mode = "COLD_OR_UNPROVEN_CACHE_BUDGET_ONLY"
            wall_contract = "RUNSTEP_SOFT_BUDGET_ONLY"

        if outside_performance_envelope:
            prediction_mode = "OUTSIDE_PERFORMANCE_ENVELOPE_BUDGET_ONLY"
            wall_contract = "RUNSTEP_SOFT_BUDGET_ONLY"
            prefill_wall_limit = None

        predicted_prefill_ms = 1000.0 * float(uncached_tokens) / prefill_floor
        performance_prediction_authoritative = not self.default_policy
        budget_prefill_charge_ms = (
            predicted_prefill_ms if performance_prediction_authoritative else 0.0
        )
        if not performance_prediction_authoritative:
            # Local fallback throughput is deliberately conservative and has no
            # target-hardware measurement receipt. It remains useful telemetry,
            # while exact slot identity may still be used for cache pinning, but
            # it cannot reject compute or consume the immutable Step budget.
            # The external endpoint and the Step deadline are the runtime
            # authorities until an accepted performance pack is installed.
            prefill_wall_limit = None
            prediction_mode = "LOCAL_UNCALIBRATED_PREFILL_OBSERVE_ONLY"
            wall_contract = "RUNSTEP_SOFT_BUDGET_ONLY"
        info: dict[str, Any] = {
            "policy": POLICY,
            "mode": mode,
            "estimated_context_tokens": int(total_tokens),
            "estimated_cached_tokens": int(cached_tokens),
            "estimated_uncached_tokens": int(uncached_tokens),
            "prediction_mode": prediction_mode,
            "prefill_tps_floor": round(prefill_floor, 3),
            "predicted_prefill_ms": round(predicted_prefill_ms, 3),
            "performance_prediction_authoritative": bool(
                performance_prediction_authoritative
            ),
            "budget_prefill_charge_ms": round(budget_prefill_charge_ms, 3),
            "prefill_wall_limit_ms": round(prefill_wall_limit, 3) if prefill_wall_limit is not None else None,
            "wall_contract": wall_contract,
            "depth_bucket": bucket,
            "cache_evidence": cache_meta,
            "cache_demoted_to_budget_only": bool(cache_demoted),
            "observed_stable_cached_tokens": int(observed_cached_tokens),
            "observed_stable_uncached_tokens": int(observed_uncached_tokens),
            "observed_cache_evidence": observed_cache_meta,
            "slot_observation": slot_observation,
            **token_meta,
        }

        info["performance_envelope_covered"] = not outside_performance_envelope
        info["max_enveloped_context_tokens"] = self.max_enveloped_context_tokens
        info["functional_context_capacity_tokens"] = self.functional_context_tokens

        if prefill_wall_limit is not None and predicted_prefill_ms > prefill_wall_limit:
            self._inc("prefill_envelope_rejected_total")
            with self._lock:
                self._last = {**info, "admitted": False}
            raise DepthAdmissionError(
                "primary_depth_prefill_envelope_exceeded",
                "Predicted cached-tail Primary prefill exceeds the accepted depth-aware performance envelope",
                info,
            )

        if soft_budget_seconds is None:
            self._inc("budget_missing_rejected_total")
            with self._lock:
                self._last = {**info, "admitted": False}
            raise DepthAdmissionError(
                "primary_depth_admission_budget_missing",
                "Primary admission requires a finite remaining deadline; an absent soft budget is not unlimited",
                info,
            )

        # One policy calculates every generation limit; prompt cache evidence
        # and performance-envelope checks above retain their original ownership.
        slot_caps = [slot['n_ctx'] for slot in slots
                     if isinstance(slot.get('n_ctx'), int) and slot['n_ctx'] > 0]
        info['functional_context_capacity_tokens'] = min(
            [self.functional_context_tokens] + slot_caps)
        live_slots = str(slot_observation.get('availability') or '') == 'LIVE'
        # LCP, slot id, and id_task are a diagnostic candidate. They do not
        # prove that mixed slot state can be restored, and a later slots read
        # is not an atomic reservation. backend_auto keeps cache_prompt and
        # does not pin. No trusted reuse guarantee is available, so the budget
        # uses the full current input.
        info['cache_candidate'] = bool(cache_stable and live_slots and isinstance(cache_meta, dict))
        info['cache_class'] = 'cold'
        info['warm_proven'] = False
        info['reuse_guarantee'] = 'unavailable'
        info['reuse_guarantee_reason'] = 'rollback_scope_unproven'
        info['restart_identity'] = 'unavailable'
        if info['cache_class'] != 'warm':
            # Unproved slot or prefix evidence is not a cache hit.
            info['estimated_cached_tokens'] = 0
            info['estimated_uncached_tokens'] = int(total_tokens)
            if cache_stable:
                cached_tokens = 0
                uncached_tokens = int(total_tokens)
                prefill_floor = float(self.cold_prefill_tps_floor)
                predicted_prefill_ms = 1000.0 * float(uncached_tokens) / prefill_floor
                info['budget_prefill_charge_ms'] = round(
                    predicted_prefill_ms if performance_prediction_authoritative else 0.0, 3
                )
                info['predicted_prefill_ms'] = round(predicted_prefill_ms, 3)
                info['prefill_tps_floor'] = round(prefill_floor, 3)
                info['prediction_mode'] = 'COLD_UNPROVEN_SLOT'
        budget_shaped, decision = self.output_decision(
            backend_obj, mode=mode, soft_seconds=soft_budget_seconds,
            admission=info, identity=identity, model_output_cap=model_output_cap)
        effective = decision['effective_max_tokens']
        info.update(decision)

        # Keep prompt-cache reuse enabled, but do not treat controller-side
        # token-LCP telemetry as slot-selection authority.  The accepted raw
        # Primary endpoint has demonstrated correct warm fresh-frontier
        # behavior under backend slot arbitration, while forced ``id_slot``
        # produced a semantically wrong warm tool argument.  ``legacy_pin`` is
        # retained only as an explicit rollback mode.
        _stable_slot_id = None
        shaped, _cache_route = shape_cache_request(
            backend_obj,
            settings=self.cache_slot_affinity,
            stable_slot_id=_stable_slot_id,
        )
        info.update(_cache_route)
        if _cache_route["pinned_slot_id"] is not None:
            self._inc("stable_slot_pinned_total")
        elif _cache_route["would_pin_slot_id"] is not None:
            self._inc("stable_slot_pin_suppressed_total")
        else:
            self._inc("cold_unproven_cache_budget_admitted_total")
        if _cache_route["client_id_slot_suppressed"]:
            self._inc("client_id_slot_suppressed_total")
        shaped["max_tokens"] = int(effective)
        shaped.pop("max_completion_tokens", None)
        if shaped != backend_obj:
            self._inc("dynamic_output_shaped_total")
        info["effective_max_tokens"] = int(effective)
        info["admitted"] = True
        self._inc("admitted_total")
        if cache_stable:
            self._inc("stable_cache_admitted_total")
        else:
            self._inc("cold_or_unproven_cache_admitted_total")
        with self._lock:
            self._last = dict(info)

        return shaped, AdmissionContext(
            token_ids=token_ids,
            total_prompt_tokens=int(total_tokens),
            tools_covered_by_template=bool(tools_covered),
            effective_max_tokens=int(effective),
            telemetry=dict(info),
            preflight_slot_tasks=self._slot_task_snapshot(slots),
        ), info

    def _observe_template_identity(
        self, timeout_seconds: float | None = None, deadline_monotonic: float | None = None,
    ) -> dict[str, Any]:
        from model_adapter import observe_loaded_template
        timeout = self.timeout_seconds if timeout_seconds is None else max(0.001, float(timeout_seconds))
        observed = observe_loaded_template(
            self.raw_base_url, timeout=timeout, deadline_monotonic=deadline_monotonic,
        )
        digest = observed.template_sha256 if isinstance(observed.template_sha256, str) else None
        return {"gap": observed.gap, "template_sha256": digest}

    def _drop_history_slot(self, slot_id: int) -> None:
        with self._lock:
            self._history = [item for item in self._history if int(item.slot_id) != int(slot_id)]

    def readmit_before_dispatch(
        self, request, *, mode, soft_seconds, admission, identity='', ticket=None, model_output_cap=None,
        observation_remaining_seconds: float | None = None,
        refresh_budget: Callable[[], float | None] | None = None,
    ):
        """Recheck cache evidence after the compute lease and before send.

        Slot and template probes share the remaining request horizon captured
        at entry. They do not each receive a fresh full timeout. After those
        probes return, refresh_budget re-reads the same deadline and the
        decision uses that later remainder. A missed observation still only
        revokes cache authority.
        """
        started = time.monotonic()
        horizon = None
        if observation_remaining_seconds is not None:
            horizon = started + max(0.0, float(observation_remaining_seconds))

        def _probe_timeout() -> float:
            if horizon is None:
                return self.timeout_seconds
            return min(self.timeout_seconds, horizon - time.monotonic())

        prior_tokens = admission.get("effective_max_tokens")
        reasons: list[str] = []
        slot_timeout = _probe_timeout()
        if slot_timeout <= 0:
            slots, observation = [], {
                "availability": "UNAVAILABLE_DEGRADED_NO_CACHE_AUTHORITY",
                "stage": "dispatch",
                "error": "observation_budget_exhausted",
            }
        else:
            slots, observation = self._observe_slots(
                "dispatch", timeout_seconds=slot_timeout, deadline_monotonic=horizon,
            )
        if observation.get("availability") != "LIVE":
            reasons.append("slots_unobservable")
        elif int(observation.get("slot_count") or 0) == 0:
            reasons.append("slots_empty")
        else:
            evidence = admission.get("observed_cache_evidence")
            slot_id = evidence.get("slot_id") if isinstance(evidence, dict) else None
            task_id = evidence.get("slot_task_id") if isinstance(evidence, dict) else None
            if isinstance(slot_id, int) and not isinstance(slot_id, bool):
                slot = self._slot_map(slots).get(int(slot_id))
                task_now = int(slot.get("id_task") or -1) if isinstance(slot, dict) else None
                if (
                    not isinstance(slot, dict)
                    or bool(slot.get("is_processing"))
                    or task_now != int(task_id or -1)
                ):
                    reasons.append("slot_state_invalid")
                    self._drop_history_slot(int(slot_id))
        template_timeout = _probe_timeout()
        if template_timeout <= 0:
            template = {"gap": "observation_budget_exhausted", "template_sha256": None}
        else:
            template = self._observe_template_identity(
                timeout_seconds=template_timeout, deadline_monotonic=horizon,
            )
        digest = template.get("template_sha256")
        if not isinstance(digest, str) or not digest:
            reasons.append("template_identity_unproven")
        else:
            with self._lock:
                previous = self._template_sha256
            if previous and previous != digest:
                reasons.append("template_identity_changed")
                with self._lock:
                    self._history.clear()
                    self._template_sha256 = digest
            elif not previous:
                with self._lock:
                    self._template_sha256 = digest
            if template.get("gap"):
                reasons.append("backend_instance_unbound")
        reasons.append("rollback_scope_unproven")
        revised = dict(admission)
        total = int(revised.get("estimated_context_tokens") or 0)
        revised["cache_class"] = "cold"
        revised["warm_proven"] = False
        revised["reuse_guarantee"] = "unavailable"
        revised["reuse_guarantee_reason"] = "rollback_scope_unproven"
        revised["restart_identity"] = "unavailable"
        revised["cache_revoke_reasons"] = reasons
        revised["estimated_cached_tokens"] = 0
        revised["estimated_uncached_tokens"] = total
        authoritative = bool(revised.get("performance_prediction_authoritative"))
        if authoritative and total > 0 and float(self.cold_prefill_tps_floor) > 0:
            cold_ms = 1000.0 * float(total) / float(self.cold_prefill_tps_floor)
            revised["budget_prefill_charge_ms"] = cold_ms
            revised["predicted_prefill_ms"] = cold_ms
            revised["prefill_tps_floor"] = float(self.cold_prefill_tps_floor)
            revised["cold_cost_source"] = "accepted-envelope"
        else:
            revised["budget_prefill_charge_ms"] = 0.0
            revised["cold_cost_source"] = "unproven-local-default"
            revised["time_feasibility_proven"] = False
        revised["queue_phase"] = "post-queue"
        observation_elapsed = time.monotonic() - started
        try:
            if refresh_budget is not None:
                refreshed = refresh_budget()
                if (
                    isinstance(soft_seconds, (int, float)) and not isinstance(soft_seconds, bool)
                    and isinstance(refreshed, (int, float)) and not isinstance(refreshed, bool)
                ):
                    soft_seconds = min(float(soft_seconds), float(refreshed))
                else:
                    soft_seconds = refreshed
            shaped, decision = self.output_decision(
                request, mode=mode, soft_seconds=soft_seconds, admission=revised,
                identity=identity, ticket=ticket, model_output_cap=model_output_cap,
                queue_phase="post-queue",
            )
            new_tokens = shaped.get("max_tokens")
            if (
                isinstance(prior_tokens, int) and not isinstance(prior_tokens, bool)
                and isinstance(new_tokens, int) and not isinstance(new_tokens, bool)
                and new_tokens > prior_tokens
            ):
                shaped["max_tokens"] = prior_tokens
                decision["effective_max_tokens"] = prior_tokens
                decision["post_queue_tightened"] = True
            decision["cache_class"] = "cold"
            decision["warm_proven"] = False
            decision["reuse_guarantee"] = "unavailable"
            decision["reuse_guarantee_reason"] = "rollback_scope_unproven"
            decision["restart_identity"] = "unavailable"
            decision["cache_revoke_reasons"] = reasons
            decision["cold_cost_source"] = revised["cold_cost_source"]
            decision["cache_candidate"] = bool(admission.get("cache_candidate"))
            decision["pre_queue_cache_class"] = str(admission.get("cache_class") or "cold")
            decision["observation_elapsed_seconds"] = round(observation_elapsed, 3)
            decision["dispatch_budget_seconds"] = soft_seconds
            return shaped, decision
        except DepthAdmissionError as exc:
            exc.telemetry["observation_elapsed_seconds"] = round(time.monotonic() - started, 3)
            raise

    def commit_success(self, context: AdmissionContext | None, backend_timing: dict[str, Any]) -> dict[str, Any]:
        if context is None:
            return {"committed": False, "reason": "no-context"}
        actual_total = backend_timing.get("prompt_context_n")
        actual_prompt_n = backend_timing.get("prompt_n")
        if not isinstance(actual_total, (int, float)) or not isinstance(actual_prompt_n, (int, float)):
            self._inc("history_commit_missing_timing_total")
            return {"committed": False, "reason": "timing-missing"}
        total = int(actual_total)
        prompt_n = int(actual_prompt_n)
        slots, slot_observation = self._observe_slots("postflight")
        if slot_observation["availability"] != "LIVE":
            return {
                "committed": False,
                "reason": "slot-postflight-unavailable",
                "slot_observation": slot_observation,
            }
        before = {int(sid): int(task) for sid, task in context.preflight_slot_tasks}

        # `/slots.n_prompt_tokens` is slot-state telemetry, not the same
        # counter as OpenAI usage.prompt_tokens in the accepted runtime.
        # Bind the completed request using a request-specific transition proof:
        # idle postflight slot + changed id_task + exact processed prompt count.
        transitioned = []
        for slot in slots:
            sid_obj = slot.get("id")
            task_obj = slot.get("id_task")
            processed_obj = slot.get("n_prompt_tokens_processed")
            if (
                not isinstance(sid_obj, int) or isinstance(sid_obj, bool)
                or not isinstance(task_obj, int) or isinstance(task_obj, bool)
                or not isinstance(processed_obj, (int, float)) or isinstance(processed_obj, bool)
                or bool(slot.get("is_processing"))
            ):
                continue
            sid_i = int(sid_obj)
            task_i = int(task_obj)
            if task_i < 0 or task_i == int(before.get(sid_i, -1)):
                continue
            if int(processed_obj) != prompt_n:
                continue
            transitioned.append(slot)

        exact = transitioned
        match_method = "task-transition+processed-count"
        # Identical prompt counts are not a request identity. Do not attach
        # this completion to another slot that merely reports the same numbers.
        if len(exact) != 1:
            self._inc("history_slot_ambiguous_total")
            return {
                "committed": False,
                "reason": "slot-ambiguous",
                "candidate_slots": len(exact),
                "transitioned_processed_candidates": len(transitioned),
            }

        slot = exact[0]
        sid = int(slot["id"])
        task = int(slot.get("id_task") or -1)
        if task < 0:
            self._inc("history_slot_invalid_total")
            return {"committed": False, "reason": "slot-task-invalid"}

        item = _History(
            token_ids=array("I", context.token_ids),
            actual_prompt_context_n=total,
            slot_id=sid,
            slot_task_id=task,
            tools_covered_by_template=bool(context.tools_covered_by_template),
        )
        predicted_cached=int(context.telemetry.get("estimated_cached_tokens") or 0)
        actual_cached=max(0,total-prompt_n)
        cache_contract_miss=bool(
            predicted_cached>=1024
            and actual_cached < max(1024,int(predicted_cached*0.5))
        )
        with self._lock:
            if cache_contract_miss:
                # Slot telemetry is optimization evidence, not delivery authority.
                # A proven prediction miss opens a one-slot circuit breaker for
                # the newly completed task.  The next request is unpinned so the
                # black-box backend can select its own cache; one observed cache
                # hit closes the breaker again.
                self._history=[h for h in self._history if int(h.slot_id)!=sid]
                self._slot_cache_circuit_breakers[sid]=task
            elif actual_cached>=1024 and context.telemetry.get("pinned_slot_id") is None:
                self._slot_cache_circuit_breakers.pop(sid,None)
            self._history.append(item)
            if len(self._history) > MAX_HISTORY:
                del self._history[:-MAX_HISTORY]
        self._inc("history_committed_total")
        if cache_contract_miss:
            self._inc("stable_cache_contract_miss_total")
        return {
            "committed": True,
            "slot_id": sid,
            "slot_task_id": task,
            "actual_prompt_context_n": total,
            "actual_prompt_processed_n": prompt_n,
            "match_method": match_method,
            "predicted_cached_tokens":predicted_cached,
            "actual_cached_tokens":actual_cached,
            "cache_contract_miss":cache_contract_miss,
            "cache_circuit_breaker_open":bool(cache_contract_miss),
        }

    def safe_status(self) -> dict[str, Any]:
        with self._lock:
            counters = dict(sorted(self._counters.items()))
            last = dict(self._last) if self._last else None
            history = len(self._history)
            open_cache_breakers=len(self._slot_cache_circuit_breakers)
        return {
            "policy": POLICY,
            "output_budget": self.output_budget.status(),
            "enabled": True,
            "calibration_mode": "local-defaults" if self.default_policy else "accepted-envelope",
            "raw_base_url": self.raw_base_url,
            "envelope_id": self.envelope.get("id"),
            "envelope_sha256": self.envelope_sha256,
            "accepted_receipt_sha256": self.receipt_sha256,
            "max_enveloped_context_tokens": self.max_enveloped_context_tokens,
            "functional_context_capacity_tokens": self.functional_context_tokens,
            "functional_context_capacity_env": "PRIMARY_CONTEXT_WINDOW_TOKENS",
            "cold_prefill_tps_floor": round(self.cold_prefill_tps_floor, 3),
            "decode_tps_floor": round(self.decode_tps_floor, 3),
            "unenveloped_decode_tps_floor": round(self.unenveloped_decode_tps_floor, 3),
            "unenveloped_decode_tps_floor_env": "PRIMARY_UNENVELOPED_DECODE_TPS_FLOOR",
            "overhead_guard_ms": round(self.overhead_guard_ms, 3),
            "downstream_review_guard_ms": round(self.review_guard_ms, 3),
            "history_records": history,
            "max_history_records": MAX_HISTORY,
            "open_cache_circuit_breakers":open_cache_breakers,
            "cache_authority": (
                "backend llama.cpp cache arbitration; controller token-LCP/slot observations are telemetry-only"
                if self.cache_slot_affinity.backend_selects_slot
                else "legacy exact-slot pinning inside accepted performance-envelope coverage"
            ),
            "warm_frontier_cache_policy": self.cache_slot_affinity.safe_status(),
            "slot_observation_authority": "optional optimization telemetry; unavailable preflight degrades to cold unpinned admission; unavailable postflight skips cache-history commit",
            "functional_capacity_authority": "PRIMARY_CONTEXT_WINDOW_TOKENS; performance-envelope coverage is not a functional ceiling",
            "cold_unproven_wall_contract": "RUNSTEP_SOFT_BUDGET_ONLY; deep tail wall is not reused as cold wall",
            "performance_prediction_authority": "only an accepted target-hardware envelope and matching receipt may charge predicted prefill or enforce a predicted tail wall; local defaults are observe-only",
            "plaintext_retained": False,
            "counters": counters,
            "last": last,
        }
