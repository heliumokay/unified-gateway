#!/usr/bin/env python3
from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass
from typing import Any

from shared.p2_review_contract import deterministic_assessment

POLICY = "p3-v1.0.0-risk-gated-semantic-repair"
_ALLOWED_MODES = {"off", "observe", "bounded_repair"}


class RiskPolicyError(ValueError):
    pass


def _int(name: str, default: int, lower: int, upper: int) -> int:
    value = int(os.environ.get(name, str(default)))
    if not lower <= value <= upper:
        raise RiskPolicyError(f"{name} out of range")
    return value


@dataclass(frozen=True)
class RiskDecision:
    selected: bool
    mode: str
    risk_class: str
    reason_codes: tuple[str, ...]
    sample_bucket: int
    sample_bps: int

    def safe_dict(self) -> dict[str, Any]:
        return {
            "selected": self.selected,
            "mode": self.mode,
            "risk_class": self.risk_class,
            "reason_codes": list(self.reason_codes),
            "sample_bucket": self.sample_bucket,
            "sample_bps": self.sample_bps,
            "semantic_authority": False,
            "tool_execution_authority": False,
            "tool_choice_mutation_authority": False,
            "cursor_task_authority": False,
            "outer_task_terminality_authority": False,
        }


class P3RiskPolicy:
    def __init__(self, *, mode: str, sample_bps: int) -> None:
        mode = mode.strip().lower()
        if mode not in _ALLOWED_MODES:
            raise RiskPolicyError("P3_REPAIR_MODE must be off, observe, or bounded_repair")
        if not 0 <= sample_bps <= 10000:
            raise RiskPolicyError("P3_RISK_SAMPLE_BPS out of range")
        self.mode = mode
        self.sample_bps = sample_bps

    @classmethod
    def from_environment(cls) -> "P3RiskPolicy":
        return cls(
            mode=os.environ.get("P3_REPAIR_MODE", "off"),
            sample_bps=_int("P3_RISK_SAMPLE_BPS", 0, 0, 10000),
        )

    @staticmethod
    def _bucket(projection: dict[str, Any]) -> int:
        material = (
            str(projection.get("candidate_sha256") or "")
            + ":"
            + str((projection.get("current_frontier") or {}).get("full_text_sha256") or "")
            + ":"
            + str(projection.get("review_context_sha256") or "")
        ).encode("utf-8")
        return int.from_bytes(hashlib.sha256(material).digest()[:8], "big") % 10000

    def decide(self, projection: dict[str, Any]) -> RiskDecision:
        if self.mode == "off" or self.sample_bps <= 0:
            return RiskDecision(False, self.mode, "off", (), self._bucket(projection), self.sample_bps)
        assessment = deterministic_assessment(projection)
        if not assessment.mandatory_review:
            return RiskDecision(False, self.mode, "low_risk", (), self._bucket(projection), self.sample_bps)
        reason_codes = tuple(sorted({str(item.get("code") or "") for item in assessment.defects if item.get("code")}))
        candidate = projection.get("candidate") if isinstance(projection.get("candidate"), dict) else {}
        calls = candidate.get("tool_calls") if isinstance(candidate.get("tool_calls"), list) else []
        choice = projection.get("tool_choice") if isinstance(projection.get("tool_choice"), dict) else {}
        graph = projection.get("graph_facts") if isinstance(projection.get("graph_facts"), dict) else {}
        if calls:
            risk_class = "tool_candidate"
        elif choice.get("type") in {"required", "function"}:
            risk_class = "required_tool_surface"
        elif int(graph.get("failed_tool_result_count") or 0) > 0:
            risk_class = "failed_tool_completion_claim"
        elif int(graph.get("open_tool_chain_count") or 0) > 0:
            risk_class = "open_tool_chain_terminal_claim"
        else:
            risk_class = "action_without_tool_candidate"
        bucket = self._bucket(projection)
        selected = bucket < self.sample_bps
        return RiskDecision(selected, self.mode, risk_class, reason_codes, bucket, self.sample_bps)

    def force_revalidation(self, projection: dict[str, Any]) -> RiskDecision:
        """Select a post-repair candidate for mandatory second review.

        This is legal only in bounded_repair mode.  It is not sampling and it
        does not add semantic authority; it merely enforces the invariant that
        a risk-triggered repair must pass the outbound review again before delivery.
        """
        if self.mode != "bounded_repair":
            raise RiskPolicyError("forced repair revalidation requires bounded_repair mode")
        bucket = self._bucket(projection)
        return RiskDecision(
            True,
            self.mode,
            "post_repair_revalidation",
            ("P3_REPAIR_REVALIDATION",),
            bucket,
            10000,
        )

    def safe_status(self) -> dict[str, Any]:
        return {
            "policy": POLICY,
            "mode": self.mode,
            "sample_bps": self.sample_bps,
            "selection": "deterministic_structural_risk_then_hash_sampling",
            "publication_authority": False,
            "tool_execution_authority": False,
            "tool_choice_mutation_authority": False,
            "cursor_task_authority": False,
            "outer_task_terminality_authority": False,
        }
