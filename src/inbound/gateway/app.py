from __future__ import annotations

from collections.abc import Mapping
from contextlib import asynccontextmanager
import asyncio
import json
import logging
import time
from typing import Any

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response, StreamingResponse
from starlette.requests import ClientDisconnect

from .admission import AdmissionController
from .config import Settings
from .context_contract import reject_external_internal_fields
from .deep_contract import SemanticContextEnhancer, PreparedLongContext
from .disconnect_watch import await_or_disconnect, enter_stream_or_disconnect
from .materialization_jobs import MaterializationDetached, MaterializationJobManager
from .p1_context_policy import P1ContextPolicy
from .edge_transport import edge_transport_bus, edge_transport_tracker
from .edge_transport_status_surface import ROUTE_PATH as EDGE_TRANSPORT_STATUS_ROUTE, edge_transport_counter_snapshot, _CounterSurfaceRoute
from .intake_facts import intake_fact_sink
from .errors import GatewayError, context_error, invalid_request, provider_error
from .inbound import DeterministicInbound, InboundContract, InboundReject, ToolPlanBindingTransportError, gateway_error_from_inbound_reject, normalized_current_identity
from .long_context import LongContextError
from .model_alias import ModelRegistryError, active_model_ids, public_model_payload
from .observability import Metrics, historical_tool_signatures, stable_hash
from .request_context import RequestContextMiddleware, request_id_from_request
from .response_guard import validate_nonstream_response
from .streaming import StreamDeadlineExceeded, normalized_stream, stream_error_event, transport_keepalive_stream
from .upstream import UpstreamClients
from .validation import is_required_tool_choice, validate_chat_request
from shared.deadline_contract import clamp_client_budget_seconds

settings = Settings.from_env()
logging.basicConfig(
    level=getattr(logging, settings.log_level, logging.INFO),
    format="%(asctime)s %(levelname)s %(name)s %(message)s",
)
logger = logging.getLogger("unified-gateway.inbound")
metrics = Metrics()
admission = AdmissionController(settings.max_inflight)
clients: UpstreamClients | None = None
inbound: DeterministicInbound | None = None
contract_agent: SemanticContextEnhancer | None = None
materialization_jobs: MaterializationJobManager[PreparedLongContext] | None = None
p1_context_policy = P1ContextPolicy()


try:
    from shared.lifecycle_observation import Observations
    lifecycle_observations = Observations("inbound")
except Exception:
    lifecycle_observations = None

def _lifecycle_fact(request,kind,details):
    try:
        if lifecycle_observations is not None:
            state=request.scope.get("state", {})
            lifecycle_observations.publish(kind,{"edge_transaction_id":state.get("edge_transaction_id"),"request_id":state.get("request_id")},details)
    except Exception:
        pass


@asynccontextmanager
async def lifespan(_: FastAPI):
    global clients, inbound, contract_agent, materialization_jobs
    lifecycle_export = None
    clients = UpstreamClients(settings)
    inbound = DeterministicInbound(settings, _exact_tokens, metrics)
    contract_agent = SemanticContextEnhancer(settings, metrics, _exact_tokens)
    materialization_jobs = MaterializationJobManager(
        metrics,
        job_budget_seconds=settings.request_budget_seconds,
        max_terminal_retained=(settings.inbound_semantic_max_inflight + settings.inbound_semantic_max_pending),
    )
    await edge_transport_bus.configure(clients.control, settings.inbound_contract_hmac_file)
    if settings.intake_facts_enabled and settings.intake_facts_db_path is not None:
        # Intake observation failures leave the request path available.
        intake_fact_sink.configure(
            db_path=settings.intake_facts_db_path,
            enabled=True,
            max_queue=settings.intake_facts_queue_max,
        )
    try:
        health = await clients.control.get("/health")
        health.raise_for_status()
        slots = await clients.control.get("/slots")
        slots.raise_for_status()
        slot_body = slots.json()
        if not isinstance(slot_body, list) or len(slot_body) != settings.expected_slots:
            raise RuntimeError(
                f"expected {settings.expected_slots} upstream slots, got "
                f"{len(slot_body) if isinstance(slot_body, list) else 'invalid'}"
            )
        if settings.semantic_context_enabled:
            logger.info(
                "Semantic Context Enhancer enabled as an optional request-scoped sidecar; "
                "Semantic health is not an Inbound startup dependency"
            )
        else:
            logger.info("semantic Context Enhancer disabled; Semantic health is not a startup dependency")
        logger.info(
            "P1 context compiler policy=%s",
            json.dumps(p1_context_policy.safe_status(), separators=(",", ":")),
        )
        try:
            from shared.lifecycle_observation_server import start
            lifecycle_export = start(lifecycle_observations)
        except Exception:
            pass
        yield
    finally:
        if lifecycle_export is not None:
            try:
                lifecycle_export.close()
            except Exception:
                pass
        await edge_transport_bus.close()
        intake_fact_sink.close()
        if materialization_jobs is not None:
            await materialization_jobs.close()
        if contract_agent is not None:
            await contract_agent.close()
        if clients is not None:
            await clients.close()


api = FastAPI(
    title="Unified Gateway",
    version="v1",
    lifespan=lifespan,
    openapi_url=None,
    docs_url=None,
    redoc_url=None,
)
# Build 2 smoke counter surface (read-only diagnostic; smoke reconciliation
# enabler only, nothing may depend on it). All methods route to the handler
# so non-GET requests receive the same uniform 404 as denied sources.
api.router.add_api_route(
    EDGE_TRANSPORT_STATUS_ROUTE,
    edge_transport_counter_snapshot,
    methods=["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"],
    include_in_schema=False,
    route_class_override=_CounterSurfaceRoute,
)
app = RequestContextMiddleware(api)


PRIMARY_CONTRACT_RESPONSE_HEADERS = (
    "x-primary-inbound-contract",
    "x-primary-inbound-contract-hash",
    "x-primary-inbound-original-messages-preserved",
    "x-primary-inbound-prompt-augmentation",
    "x-primary-inbound-system-coalesced",
)


def _upstream_headers(
    request_id: str,
    accept: str = "application/json",
    source_headers: Mapping[str, str] | None = None,
) -> dict[str, str]:
    # Cursor identity is deliberately NOT forwarded as raw authority.  It is
    # normalized at Ingress and bound into the signed Context Contract envelope.
    return {
        "X-Request-ID": request_id,
        "Accept": accept,
    }


def _primary_contract_headers(headers: Mapping[str, str]) -> dict[str, str]:
    lower = {str(key).lower(): str(value).strip() for key, value in headers.items()}
    return {name: lower[name] for name in PRIMARY_CONTRACT_RESPONSE_HEADERS if lower.get(name)}


def _bind_primary_transport(request: Request, headers: Mapping[str, str]) -> None:
    lower = {str(key).lower(): str(value).strip() for key, value in headers.items()}
    txid = lower.get("x-primary-transaction-id")
    candidate_sha = lower.get("x-primary-candidate-sha256")
    edge_id = str(request.scope.get("state", {}).get("edge_transaction_id") or "")
    if edge_id and txid:
        edge_transport_tracker.bind_primary(edge_id, txid, candidate_sha or None)
    if edge_id and lower.get("x-durable-run-protocol") == "durable-run/2":
        try:
            epoch = int(lower.get("x-durable-attachment-epoch") or "0")
            if epoch > 0:
                edge_transport_tracker.bind_run_attachment(
                    edge_id,
                    agent_run_id=lower["x-durable-agent-run-id"],
                    run_step_id=lower["x-durable-run-step-id"],
                    run_step_key=lower["x-durable-run-step-key"],
                    attachment_id=lower["x-durable-attachment-id"],
                    attachment_epoch=epoch,
                    reattached=lower.get("x-durable-attachment-reattached", "").lower() == "true",
                    authorized_event_offset=int(lower.get("x-durable-event-offset") or "0"),
                )
        except (KeyError, ValueError):
            metrics.durable_run_attachment_header_error_total += 1


def _inbound_headers(contract: InboundContract, primary_accepted: bool) -> dict[str, str]:
    return {
        "X-Gateway-Inbound-Mode": contract.mode,
        "X-Gateway-Inbound-Contract": contract.contract_hash,
        "X-Gateway-Prompt-Tokens": "" if contract.prompt_tokens is None else str(contract.prompt_tokens),
        "X-Gateway-Token-Basis": contract.token_basis,
        "X-Gateway-Token-Recount-Degraded": "true" if contract.token_recount_degraded else "false",
        "X-Gateway-Messages-Mutated": "true" if contract.messages_mutated else "false",
        "X-Gateway-Original-Messages-Preserved": "false" if contract.messages_mutated else "true",
        "X-Gateway-Materialized-Prompt-Tokens": (
            "" if contract.materialized_prompt_tokens is None else str(contract.materialized_prompt_tokens)
        ),
        "X-Gateway-Long-Context-Selected-Groups": str(contract.long_context_selected_groups),
        "X-Gateway-Long-Context-Selected-Messages": str(contract.long_context_selected_messages),
        "X-Gateway-Inbound-Semantic-Called": "true" if contract.semantic_called else "false",
        "X-Gateway-Inbound-Semantic-Degraded": "true" if contract.mode == "deep-degraded-contract" else "false",
        "X-Gateway-Primary-Contract-Accepted": "true" if primary_accepted else "false",
    }


async def _exact_tokens(body: dict[str, Any]) -> int:
    assert clients is not None
    template_payload: dict[str, Any] = {"messages": body["messages"]}
    tools = body.get("tools")
    if settings.tool_contract_compat_enabled and tools is not None:
        from shared.tool_contract import BACKEND_CAPABILITY, TEMPLATE_VERSION, compile_tool_plan, public_tool_plan_binding
        from .context_contract import (
            TOOL_PLAN_BINDING_FIELD,
            create_tool_plan_binding_envelope,
            load_hmac_key,
        )
        plan = compile_tool_plan(
            tools,
            body.get("tool_choice"),
            capability=BACKEND_CAPABILITY,
            template_version=str(getattr(settings, "tool_template_version", None) or TEMPLATE_VERSION),
        )
        template_payload["tools"] = tools
        template_payload[TOOL_PLAN_BINDING_FIELD] = create_tool_plan_binding_envelope(
            public_tool_plan_binding(plan),
            load_hmac_key(settings.inbound_contract_hmac_file),
        )
    elif tools is not None:
        template_payload["tools"] = tools
    if body.get("tool_choice") is not None:
        template_payload["tool_choice"] = body["tool_choice"]
    template_response = await clients.control.post("/apply-template", json=template_payload)
    if template_response.status_code >= 400:
        code = _apply_template_binding_error(template_response)
        if code:
            raise ToolPlanBindingTransportError(code, "trusted tool plan binding was rejected by Primary")
    template_response.raise_for_status()
    prompt = template_response.json().get("prompt")
    if not isinstance(prompt, str):
        raise ValueError("/apply-template did not return a prompt string")
    token_response = await clients.control.post(
        "/tokenize",
        json={"content": prompt, "add_special": False, "parse_special": True},
    )
    token_response.raise_for_status()
    data = token_response.json()
    tokens = data.get("tokens")
    if isinstance(tokens, list):
        return len(tokens)
    n_tokens = data.get("n_tokens")
    if isinstance(n_tokens, int):
        return n_tokens
    raise ValueError("/tokenize did not return tokens or n_tokens")


def _apply_template_binding_error(response: Any) -> str | None:
    try:
        payload = response.json()
    except Exception:
        return None
    error = payload.get("error") if isinstance(payload, dict) else None
    if not isinstance(error, dict):
        return None
    code = str(error.get("code") or "")
    if code in {"tool_plan_binding_missing", "tool_plan_binding_mismatch"}:
        return code
    return None


@api.exception_handler(GatewayError)
async def handle_gateway_error(request: Request, exc: GatewayError):
    _lifecycle_fact(request,"INTAKE_POLICY_OBSERVED",{"decision":"error_response","reason_code":exc.code,"http_status":exc.status_code})
    return exc.response(request_id_from_request(request))


@api.exception_handler(Exception)
async def handle_unexpected(request: Request, exc: Exception):
    request_id = request_id_from_request(request)
    logger.exception("request_id=%s unhandled_error=%s", request_id, type(exc).__name__)
    return provider_error("Internal Gateway error.", "gateway_internal_error", 500).response(request_id)


@api.get("/healthz")
async def healthz(request: Request):
    snapshot = await admission.snapshot()
    upstream_ready = False
    try:
        assert clients is not None and contract_agent is not None
        primary_response = await clients.control.get("/healthz")
        primary_response.raise_for_status()
        await contract_agent.probe_health()
        upstream_ready = True
    except Exception:
        upstream_ready = False
    payload = {
        "status": "ok" if upstream_ready else "unavailable",
        "role": "unified-gateway",
        "api_version": "v1",
        "ready": upstream_ready and snapshot.active <= snapshot.limit,
        "p1_context_compiler": p1_context_policy.safe_status(),
    }
    return JSONResponse(payload, status_code=200 if payload["ready"] else 503)


@api.get("/health")
async def health(request: Request):
    return await healthz(request)



@api.get("/v1/models")
async def models(request: Request):
    assert clients is not None
    request_id = request_id_from_request(request)
    try:
        response = await clients.control.get("/v1/models", headers=_upstream_headers(request_id))
        response.raise_for_status()
        # Validate that there is exactly one active Primary target, but never
        # disclose its physical path or quantization as a client contract.
        active_model_ids(response.json())
        payload = public_model_payload(settings.public_model_id)
    except (ModelRegistryError, ValueError, json.JSONDecodeError) as exc:
        raise provider_error(
            f"Primary model registry is not uniquely active: {type(exc).__name__}",
            "primary_model_registry_invalid",
            503,
        ) from exc
    except Exception as exc:
        raise provider_error(
            f"Primary model discovery failed: {type(exc).__name__}",
            "primary_model_discovery_failed",
            502,
        ) from exc
    return JSONResponse(payload, headers={"X-Request-ID": request_id})


@api.post("/v1/chat/completions")
async def chat_completions(request: Request):
    request_id = request_id_from_request(request)
    timing_entry_ns = int(
        request.scope.get("state", {}).get("request_entry_mono_ns") or time.monotonic_ns()
    )
    timing_handler_ns = time.monotonic_ns()
    client_budget_seconds = clamp_client_budget_seconds(
        request.headers,
        configured_max_seconds=settings.request_budget_seconds,
    )
    request_deadline = time.monotonic() + client_budget_seconds
    try:
        raw = await request.json()
        timing_json_ns = time.monotonic_ns()
    except Exception as exc:
        raise invalid_request("Request body is not valid JSON.", None, "invalid_json_body") from exc
    if not isinstance(raw, dict):
        raise invalid_request("Request body must be a JSON object.", None, "invalid_json_body")
    try:
        reject_external_internal_fields(raw, request.headers)
    except ValueError as exc:
        metrics.external_internal_field_rejected_total += 1
        raise invalid_request(str(exc), None, "reserved_internal_transport") from exc

    parsed = validate_chat_request(
        raw,
        tool_contract_compat_enabled=settings.tool_contract_compat_enabled,
    )
    timing_validate_ns = time.monotonic_ns()
    assert (
        inbound is not None
        and clients is not None
        and contract_agent is not None
        and materialization_jobs is not None
    )
    metrics.requests_total += 1
    try:
        timing_inspect_start_ns = time.monotonic_ns()
        contract = await inbound.inspect(raw, request.headers)
        timing_inspect_end_ns = time.monotonic_ns()
        execution_identity = normalized_current_identity(raw, request.headers)
        edge_transaction_id = str(request.scope.get("state", {}).get("edge_transaction_id") or "")
        timing_sign_start_ns = time.monotonic_ns()
        # P1_OVERFLOW_ONLY_CONTEXT_INVENTORY/2
        # BYOK context classification always runs. It is diagnostic/protective
        # only and cannot mutate the Cursor request. The Inbound long-context
        # semantic materializer is authorized solely by exact Primary overflow.
        overflow_required = "primary_context_overflow" in contract.deep_reasons
        _lifecycle_fact(request,"INTAKE_POLICY_OBSERVED",{"decision":"allow","route":"context_materialization" if overflow_required else "primary_passthrough","request_hash":contract.request_hash})
        try:
            p1_observation = p1_context_policy.observe(
                body=raw, contract=contract, request_id=request_id
            )
        except Exception as exc:
            p1_context_policy.record_inventory_error(
                request_id=request_id,
                contract=contract,
                exc=exc,
                overflow=overflow_required,
            )
            logger.warning(
                "request_id=%s p1_context_inventory_error_type=%s error_digest=%s",
                request_id,
                type(exc).__name__,
                __import__("hashlib").sha256(
                    str(exc).encode("utf-8", errors="replace")
                ).hexdigest(),
            )
            if overflow_required:
                raise LongContextError("p1_context_inventory_required_for_overflow") from exc
            p1_observation = None

        if p1_observation is not None:
            logger.info(
                "request_id=%s p1_context_inventory=%s p1_context_decision=%s",
                request_id,
                json.dumps(p1_observation.inventory.safe_summary(), separators=(",", ":")),
                json.dumps(p1_observation.safe_dict(), separators=(",", ":")),
            )
            if p1_observation.action == "reject":
                raise LongContextError(f"p1_overflow_policy_reject:{p1_observation.reason}")

        if overflow_required:
            if not settings.semantic_context_enabled:
                raise LongContextError("p1_overflow_requires_semantic_context")
            if p1_observation is None or p1_observation.action != "overflow_materialize":
                raise LongContextError("p1_overflow_materialization_not_authorized")
            if not isinstance(p1_observation.target_tokens, int):
                raise LongContextError("p1_overflow_target_unavailable")
            metrics.inbound_long_context_required_total += 1
            target_override = p1_observation.target_tokens
            purpose = "p1-v1.1.0-overflow-only-conversation"
            job_key = contract_agent.materialization_job_key(
                contract,
                target_prompt_tokens=target_override,
                purpose=purpose,
            )
            creator_request_id = request_id
            lease = await materialization_jobs.attach(
                job_key,
                lambda job_deadline: contract_agent.prepare_long_context(
                    raw,
                    contract,
                    creator_request_id,
                    absolute_deadline_monotonic=job_deadline,
                    target_prompt_tokens=target_override,
                ),
            )
            logger.info(
                "request_id=%s materialization_job_attach=true created=%s key=%s purpose=%s "
                "original_tokens=%s capacity=%s target_tokens=%s deadline_in_ms=%d",
                request_id,
                lease.created,
                job_key[:16],
                purpose,
                contract.prompt_tokens,
                contract.primary_input_capacity,
                target_override,
                max(0, int((lease.deadline_monotonic - time.monotonic()) * 1000)),
            )
            try:
                prepared = await materialization_jobs.await_or_detach(lease, request)
            except MaterializationDetached as exc:
                raise ClientDisconnect() from exc
            except Exception:
                metrics.inbound_long_context_fail_total += 1
                raise
            # Expensive-but-reusable preparation happens pre-slot (bounded by the
            # request deadline); the one-shot seal (HMAC/nonce/issued_at/
            # remaining_budget_ms/deadline_ms) is deferred to seal_dispatch after
            # the admission slot is acquired, so the 120s contract TTL is not
            # consumed by queuing/transport.
            _prepared = await contract_agent.prepare_request(
                raw, contract, request_id,
                absolute_deadline_monotonic=request_deadline,
                prepared_long_context=prepared,
            )
        else:
            # Within safe Primary capacity: no long-context materializer call,
            # no message deletion/replacement/reordering, and no summary insertion.
            # Preparation is fast (passthrough); the one-shot seal is deferred to
            # seal_dispatch after the admission slot is acquired.
            _prepared = await await_or_disconnect(
                contract_agent.prepare_request(
                    raw, contract, request_id,
                    absolute_deadline_monotonic=request_deadline,
                ),
                request,
            )
        _lifecycle_fact(request,"CONTEXT_TRANSFORM_OBSERVED",{"context_mode":"materialized" if overflow_required else "signed_passthrough","request_hash":contract.request_hash})
        timing_sign_end_ns = time.monotonic_ns()
        if edge_transaction_id:
            edge_transport_tracker.bind_request(edge_transaction_id, contract.request_hash)
    except ClientDisconnect:
        logger.info(
            "request_id=%s downstream_disconnected_during_inbound_sidecar=true "
            "materialization_execution_cancelled=false",
            request_id,
        )
        return Response(status_code=499)
    except InboundReject as exc:
        _lifecycle_fact(request,"INTAKE_POLICY_OBSERVED",{"decision":"reject","reason_code":exc.code,"http_status":exc.status_code})
        raise gateway_error_from_inbound_reject(exc) from exc
    except LongContextError as exc:
        logger.warning(
            "request_id=%s long_context_capacity_error=%s",
            request_id,
            str(exc)[:256],
        )
        raise context_error(
            "Conversation context could not be losslessly materialized within the active context capacity."
        ) from exc
    except Exception as exc:
        raise provider_error(
            f"Inbound Context Contract failed: {type(exc).__name__}",
            "inbound_context_contract_failed",
            502,
        ) from exc

    required_tool = is_required_tool_choice(parsed.tool_choice)
    history = historical_tool_signatures(raw.get("messages", []))
    timing_ingress_ns = time.monotonic_ns()
    timing_ms = {
        "entry_to_handler": round((timing_handler_ns - timing_entry_ns) / 1_000_000, 3),
        "handler_to_json": round((timing_json_ns - timing_handler_ns) / 1_000_000, 3),
        "json_to_validate": round((timing_validate_ns - timing_json_ns) / 1_000_000, 3),
        "inspect": round((timing_inspect_end_ns - timing_inspect_start_ns) / 1_000_000, 3),
        "sign_contract": round((timing_sign_end_ns - timing_sign_start_ns) / 1_000_000, 3),
        "entry_to_ingress": round((timing_ingress_ns - timing_entry_ns) / 1_000_000, 3),
    }
    logger.info(
        "request_id=%s ingress_timing=%s",
        request_id,
        json.dumps(timing_ms, separators=(",", ":")),
    )
    logger.info(
        "request_id=%s ingress_hash=%s stream=%s required_tool=%s inbound=%s",
        request_id,
        contract.request_hash[:16],
        parsed.stream,
        required_tool,
        json.dumps(contract.safe_dict(), separators=(",", ":")),
    )

    if parsed.stream:
        slot_cm = admission.slot(
            deadline_monotonic=request_deadline,
            is_disconnected=request.is_disconnected,
        )
        stream_lease = None
        slot_entered = False
        try:
            # Acquire the slot INSIDE the error-mapping scope so a wait-phase
            # deadline (TimeoutError) maps to 504 and a wait-phase client
            # disconnect (ClientDisconnect) maps to 499 — never 500. On either
            # wait-phase failure the slot was not entered (admission.slot
            # released the token before raising), so no __aexit__ is needed.
            await slot_cm.__aenter__()
            slot_entered = True
            # Seal after acquiring the slot: the one-shot HMAC/nonce/issued_at/
            # remaining_budget_ms/deadline_ms are generated now, so the 120s TTL
            # is not consumed by queuing.
            contract, forward_body = contract_agent.seal_dispatch(
                contract, request_id, _prepared,
                absolute_deadline_monotonic=request_deadline,
                execution_identity=execution_identity,
                edge_transaction_id=edge_transaction_id or None,
            )
            stream_lease = clients.stream_lease(
                "POST",
                "/v1/chat/completions",
                json_body=forward_body,
                headers=_upstream_headers(request_id, "text/event-stream", request.headers),
            )
            metrics.generation_stream_lease_opened_total += 1
            remaining = request_deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("gateway request deadline exhausted")
            metrics.upstream_attempts_total += 1  # counted at the real attempt, not on slot acquire
            async with asyncio.timeout(remaining):
                response = await enter_stream_or_disconnect(stream_lease, request)
        except ClientDisconnect:
            metrics.generation_stream_lease_preheader_cancel_total += 1
            if stream_lease is not None:
                await stream_lease.aclose()
                metrics.generation_stream_lease_closed_total += 1
            if slot_entered:
                await slot_cm.__aexit__(None, None, None)
            logger.info(
                "request_id=%s downstream_disconnected_before_upstream_headers=true generation_stream_lease_closed=true",
                request_id,
            )
            return Response(status_code=499)
        except TimeoutError as exc:
            metrics.generation_stream_lease_preheader_error_total += 1
            if stream_lease is not None:
                await stream_lease.aclose()
                metrics.generation_stream_lease_closed_total += 1
            if slot_entered:
                await slot_cm.__aexit__(None, None, None)
            raise provider_error("Gateway request deadline exceeded.", "gateway_deadline_exceeded", 504) from exc
        except BaseException:
            metrics.generation_stream_lease_preheader_error_total += 1
            if stream_lease is not None:
                await stream_lease.aclose()
                metrics.generation_stream_lease_closed_total += 1
            if slot_entered:
                await slot_cm.__aexit__(None, None, None)
            raise

        _bind_primary_transport(request, response.headers)
        primary_headers = _primary_contract_headers(response.headers)
        primary_accepted = primary_headers.get("x-primary-inbound-contract", "").lower() == "accepted"
        if response.status_code < 400 and not primary_accepted:
            await response.aread()
            await stream_lease.aclose()
            metrics.generation_stream_lease_closed_total += 1
            await slot_cm.__aexit__(None, None, None)
            raise provider_error(
                "Primary did not acknowledge the authenticated Context Contract.",
                "primary_context_contract_not_accepted",
                502,
            )
        if response.status_code >= 400:
            content = await response.aread()
            await stream_lease.aclose()
            metrics.generation_stream_lease_closed_total += 1
            await slot_cm.__aexit__(None, None, None)
            return Response(
                content=content,
                status_code=response.status_code,
                media_type=response.headers.get("content-type"),
                headers={**_inbound_headers(contract, False), **primary_headers},
            )

        metrics.inbound_primary_contract_accepted_total += 1
        metrics.stream_open_total += 1

        edge_id = str(request.scope.get("state", {}).get("edge_transaction_id") or "")

        def on_internal_control(control: dict[str, Any]) -> None:
            if not edge_id:
                return
            if control.get("kind") == "candidate-metadata":
                candidate_sha = control.get("candidate_sha256")
                event_offset = control.get("event_offset")
                if not isinstance(event_offset, int) or isinstance(event_offset, bool):
                    event_offset = 0
                if isinstance(candidate_sha, str) and edge_transport_tracker.bind_candidate(edge_id, candidate_sha, event_offset):
                    logger.info("request_id=%s primary_candidate_metadata_bound=true event_offset=%s", request_id, event_offset)

        async def body_iterator():
            try:
                normalized = normalized_stream(
                    response,
                    required_tool=required_tool,
                    historical_signatures=history,
                    metrics=metrics,
                    on_internal_control=on_internal_control,
                )
                async for chunk in transport_keepalive_stream(
                    normalized,
                    interval_seconds=settings.stream_heartbeat_seconds,
                    absolute_deadline_monotonic=request_deadline,
                    metrics=metrics,
                ):
                    yield chunk
            except StreamDeadlineExceeded:
                logger.info(
                    "request_id=%s edge_stream_deadline_exceeded=true heartbeat_seconds=%s",
                    request_id,
                    settings.stream_heartbeat_seconds,
                )
                if edge_id:
                    record = edge_transport_tracker.deadline(edge_id)
                    edge_transport_bus.schedule_detach(record, reason="edge_timeout")
                # Headers are already committed, so a real absolute deadline is
                # represented in-band.  This is not semantic/progress failure.
                yield stream_error_event("Gateway request deadline exceeded.", "gateway_deadline_exceeded")
                yield b"data: [DONE]\n\n"
            finally:
                await stream_lease.aclose()
                metrics.generation_stream_lease_closed_total += 1
                await slot_cm.__aexit__(None, None, None)
                metrics.stream_close_total += 1

        return StreamingResponse(
            body_iterator(),
            status_code=200,
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-cache",
                "Connection": "keep-alive",
                **_inbound_headers(contract, True),
                **primary_headers,
            },
        )

    slot_cm = admission.slot(
        deadline_monotonic=request_deadline,
        is_disconnected=request.is_disconnected,
    )
    slot_entered = False
    try:
        # Acquire the slot INSIDE the error-mapping scope so a wait-phase
        # deadline (TimeoutError) maps to 504 and a wait-phase client
        # disconnect (ClientDisconnect) maps to 499 — never 500.
        await slot_cm.__aenter__()
        slot_entered = True
        # Seal after acquiring the slot.
        contract, forward_body = contract_agent.seal_dispatch(
            contract, request_id, _prepared,
            absolute_deadline_monotonic=request_deadline,
            execution_identity=execution_identity,
            edge_transaction_id=edge_transaction_id or None,
        )
        remaining = request_deadline - time.monotonic()
        if remaining <= 0:
            raise provider_error("Gateway request deadline exhausted before Primary dispatch.", "gateway_deadline_exceeded", 504)
        metrics.upstream_attempts_total += 1  # counted at the real attempt, not on slot acquire
        async with asyncio.timeout(remaining):
            response = await await_or_disconnect(
                clients.generation.post(
                    "/v1/chat/completions",
                    json=forward_body,
                    headers=_upstream_headers(request_id, source_headers=request.headers),
                ),
                request,
            )
    except ClientDisconnect:
        if slot_entered:
            await slot_cm.__aexit__(None, None, None)
        logger.info("request_id=%s downstream_disconnected=true", request_id)
        return Response(status_code=499)
    except TimeoutError as exc:
        if slot_entered:
            await slot_cm.__aexit__(None, None, None)
        raise provider_error("Gateway request deadline exceeded.", "gateway_deadline_exceeded", 504) from exc
    except BaseException:
        if slot_entered:
            await slot_cm.__aexit__(None, None, None)
        raise
    # Success path: explicitly release the slot.
    if slot_entered:
        await slot_cm.__aexit__(None, None, None)
    _bind_primary_transport(request, response.headers)
    primary_headers = _primary_contract_headers(response.headers)
    primary_accepted = primary_headers.get("x-primary-inbound-contract", "").lower() == "accepted"
    if response.status_code < 400 and not primary_accepted:
        raise provider_error(
            "Primary did not acknowledge the authenticated Context Contract.",
            "primary_context_contract_not_accepted",
            502,
        )
    if response.status_code >= 400:
        return Response(
            content=response.content,
            status_code=response.status_code,
            media_type=response.headers.get("content-type"),
            headers={**_inbound_headers(contract, False), **primary_headers},
        )

    metrics.inbound_primary_contract_accepted_total += 1
    try:
        payload = response.json()
    except ValueError as exc:
        raise provider_error("Upstream returned invalid JSON.", "invalid_upstream_response") from exc
    try:
        cleaned = validate_nonstream_response(payload, required_tool, history, metrics)
    except GatewayError as exc:
        return JSONResponse(
            status_code=exc.status_code,
            content=exc.payload(),
            headers={**_inbound_headers(contract, True), **primary_headers},
        )
    logger.info("request_id=%s completion_hash=%s", request_id, stable_hash(cleaned)[:16])
    return JSONResponse(
        content=cleaned,
        headers={**_inbound_headers(contract, True), **primary_headers},
    )
