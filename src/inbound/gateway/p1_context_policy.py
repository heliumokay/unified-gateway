from __future__ import annotations

from dataclasses import dataclass
import fcntl
import hashlib
import json
import logging
import os
from pathlib import Path
import time
from typing import Any

from .long_context import ContextInventoryReport, build_context_inventory
from .p1_context_inventory import POLICY_GENERATION


LOG = logging.getLogger("unified_gateway.p1_context")


def _env_int(name: str, default: int, minimum: int = 0, maximum: int | None = None) -> int:
    raw = os.getenv(name)
    try:
        value = default if raw is None else int(raw)
    except ValueError as exc:
        raise RuntimeError(f"{name} must be an integer") from exc
    if value < minimum or (maximum is not None and value > maximum):
        bound = f">={minimum}" if maximum is None else f"between {minimum} and {maximum}"
        raise RuntimeError(f"{name} must be {bound}")
    return value


def _canonical_json(value: Any) -> bytes:
    return json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str
    ).encode("utf-8")


@dataclass(frozen=True, slots=True)
class P1Observation:
    action: str  # fastpass_unmodified | overflow_materialize | reject
    reason: str
    prompt_tokens: int | None
    primary_input_capacity: int | None
    target_tokens: int | None
    exact_token_basis: bool
    inventory: ContextInventoryReport

    def safe_dict(self) -> dict[str, Any]:
        return {
            "action": self.action,
            "reason": self.reason,
            "prompt_tokens": self.prompt_tokens,
            "primary_input_capacity": self.primary_input_capacity,
            "target_tokens": self.target_tokens,
            "exact_token_basis": self.exact_token_basis,
            "inventory_sha256": self.inventory.inventory_sha256,
        }


class P1ContextPolicy:
    """Always inventory BYOK context; compress only proven Primary overflow.

    This policy is limited to one Gateway inference turn. It does not own the
    Cursor task/session, execute tools, change tool_choice, or claim completion.
    Under capacity it never invokes the long-context semantic materializer and
    never mutates, removes, reorders or inserts messages.
    """

    def __init__(self) -> None:
        mode = os.getenv("P1_CONTEXT_MODE", "overflow_only").strip().lower().replace("-", "_")
        if mode not in {"off", "overflow_only"}:
            raise RuntimeError("P1_CONTEXT_MODE must be off or overflow_only")
        generation = os.getenv("P1_POLICY_GENERATION", POLICY_GENERATION).strip()
        if generation != POLICY_GENERATION:
            raise RuntimeError(f"P1_POLICY_GENERATION must be exactly {POLICY_GENERATION!r}")
        self.mode = mode
        self.policy_generation = generation
        self.post_materialization_margin_tokens = _env_int(
            "P1_POST_MATERIALIZATION_MARGIN_TOKENS", 2048, 1, 32768
        )
        self.inventory_sample_bps = _env_int(
            "P1_INVENTORY_TELEMETRY_SAMPLE_BPS", 10_000, 0, 10_000
        )
        self.inventory_max_bytes = _env_int(
            "P1_INVENTORY_TELEMETRY_MAX_BYTES", 8 * 1024 * 1024, 4096
        )
        self.telemetry_path = Path(
            os.getenv(
                "P1_INVENTORY_TELEMETRY_PATH",
                "/run/unified-gateway/inbound/p1-context-inventory-v110.jsonl",
            ).strip()
        )
        self._classified_total = 0
        self._fastpass_total = 0
        self._overflow_materialize_total = 0
        self._reject_total = 0
        self._telemetry_rows = 0

    def observe(self, *, body: dict[str, Any], contract: Any, request_id: str) -> P1Observation:
        inventory = build_context_inventory(body)
        self._classified_total += 1
        prompt_tokens = getattr(contract, "prompt_tokens", None)
        capacity = getattr(contract, "primary_input_capacity", None)
        token_basis = str(getattr(contract, "token_basis", "") or "")
        exact = token_basis == "exact-primary-template-tokenize"
        reasons = {str(x) for x in (getattr(contract, "deep_reasons", ()) or ())}

        overflow = "primary_context_overflow" in reasons
        if (
            not overflow
            and exact
            and isinstance(prompt_tokens, int)
            and isinstance(capacity, int)
            and prompt_tokens >= capacity
        ):
            overflow = True

        if self.mode == "off":
            observation = P1Observation(
                "fastpass_unmodified", "policy_off", prompt_tokens, capacity, None, exact, inventory
            )
            self._fastpass_total += 1
        elif not overflow:
            observation = P1Observation(
                "fastpass_unmodified", "within_primary_capacity", prompt_tokens, capacity,
                None, exact, inventory,
            )
            self._fastpass_total += 1
        elif not exact or not isinstance(prompt_tokens, int):
            observation = P1Observation(
                "reject", "overflow_requires_exact_primary_template_count", prompt_tokens,
                capacity, None, exact, inventory,
            )
            self._reject_total += 1
        elif not isinstance(capacity, int) or capacity <= self.post_materialization_margin_tokens:
            observation = P1Observation(
                "reject", "primary_input_capacity_unavailable", prompt_tokens, capacity,
                None, exact, inventory,
            )
            self._reject_total += 1
        elif inventory.compressible_groups < 1:
            observation = P1Observation(
                "reject", "no_high_confidence_closed_conversation_groups", prompt_tokens,
                capacity, None, exact, inventory,
            )
            self._reject_total += 1
        else:
            target = capacity - self.post_materialization_margin_tokens
            if target <= 0 or target >= prompt_tokens:
                observation = P1Observation(
                    "reject", "overflow_target_invalid", prompt_tokens, capacity,
                    target, exact, inventory,
                )
                self._reject_total += 1
            else:
                observation = P1Observation(
                    "overflow_materialize", "primary_context_overflow_only", prompt_tokens,
                    capacity, target, exact, inventory,
                )
                self._overflow_materialize_total += 1

        if self._sampled(str(getattr(contract, "request_hash", ""))):
            record = inventory.safe_summary()
            record.update(
                {
                    "created_utc": time.time(),
                    "request_id_sha256": hashlib.sha256(request_id.encode("utf-8", errors="replace")).hexdigest(),
                    "request_hash": str(getattr(contract, "request_hash", "")),
                    "prompt_tokens": prompt_tokens,
                    "token_basis": token_basis,
                    "primary_input_capacity": capacity,
                    "deep_reason_codes": sorted(reasons),
                    "action": observation.action,
                    "reason": observation.reason,
                    "target_tokens": observation.target_tokens,
                    "messages_mutated_at_inventory": False,
                    "semantic_materializer_invoked_below_overflow": False,
                    "plaintext_persisted": False,
                }
            )
            self._append_record(record)
        return observation

    def record_inventory_error(
        self,
        *,
        request_id: str,
        contract: Any,
        exc: BaseException,
        overflow: bool,
    ) -> None:
        """Persist only structural diagnostics; never exception text."""
        raw = str(exc).encode("utf-8", errors="replace")
        self._append_record(
            {
                "schema": "p1-context-inventory-error/1",
                "policy_generation": self.policy_generation,
                "created_utc": time.time(),
                "request_id_sha256": hashlib.sha256(
                    request_id.encode("utf-8", errors="replace")
                ).hexdigest(),
                "request_hash": str(getattr(contract, "request_hash", "")),
                "prompt_tokens": getattr(contract, "prompt_tokens", None),
                "primary_input_capacity": getattr(contract, "primary_input_capacity", None),
                "overflow": bool(overflow),
                "error_type": type(exc).__name__,
                "error_message_bytes": len(raw),
                "error_digest": hashlib.sha256(raw).hexdigest(),
                "messages_mutated_at_inventory": False,
                "semantic_materializer_invoked_below_overflow": False,
                "plaintext_persisted": False,
            }
        )

    def safe_status(self) -> dict[str, Any]:
        return {
            "schema": "p1-context-policy/2",
            "phase": "P1",
            "version": "1.1.0",
            "mode": self.mode,
            "policy_generation": self.policy_generation,
            "classification": "always_on_byok_inventory",
            "compression_trigger": "exact_primary_context_overflow_only",
            "compression_scope": "high_confidence_closed_conversation_groups_only",
            "cursor_summary_policy": "protected_no_resummarization",
            "authority_context_policy": "protected",
            "unknown_context_policy": "protected",
            "semantic_materializer_below_overflow": False,
            "post_materialization_margin_tokens": self.post_materialization_margin_tokens,
            "primary_safe_reserve_authority": "explicit_output_budget_or_P1_DEFAULT_OUTPUT_RESERVE_TOKENS_plus_P1_INPUT_SAFETY_MARGIN_TOKENS",
            "cursor_task_authority": False,
            "tool_execution_authority": False,
            "tool_choice_mutation_authority": False,
            "classified_total": self._classified_total,
            "fastpass_unmodified_total": self._fastpass_total,
            "overflow_materialize_total": self._overflow_materialize_total,
            "reject_total": self._reject_total,
            "inventory_telemetry_rows": self._telemetry_rows,
            "plaintext_persisted": False,
        }

    def _sampled(self, request_hash: str) -> bool:
        if self.inventory_sample_bps <= 0:
            return False
        digest = hashlib.sha256(request_hash.encode("utf-8", errors="replace")).digest()
        return int.from_bytes(digest[:4], "big") % 10_000 < self.inventory_sample_bps

    def _append_record(self, record: dict[str, Any]) -> None:
        try:
            self.telemetry_path.parent.mkdir(parents=True, exist_ok=True)
            line = _canonical_json(record) + b"\n"
            with self.telemetry_path.open("a+b") as f:
                fcntl.flock(f.fileno(), fcntl.LOCK_EX)
                f.seek(0, os.SEEK_END)
                if f.tell() + len(line) > self.inventory_max_bytes:
                    f.seek(0)
                    f.truncate(0)
                f.write(line)
                f.flush()
                os.fsync(f.fileno())
                fcntl.flock(f.fileno(), fcntl.LOCK_UN)
            self._telemetry_rows += 1
        except Exception as exc:
            # Exception text can contain request fragments. Persist only type and digest.
            LOG.warning(
                "p1_inventory_telemetry_write_failed type=%s digest=%s",
                type(exc).__name__,
                hashlib.sha256(str(exc).encode("utf-8", errors="replace")).hexdigest(),
            )


# Backward-compatible alias for tests/operators that used the earlier name.
P1Decision = P1Observation
