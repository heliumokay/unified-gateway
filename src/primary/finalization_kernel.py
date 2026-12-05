from __future__ import annotations

import json
from typing import Any, Iterable, Mapping

from finalize_projection import CatalogEntry, FinalizeProjection

BUILD_ID = "unified-gateway-finalization-kernel"
SCHEMA_VERSION = "FinalizationEnvelope/2"
OUTCOMES = {"COMPLETED", "PARTIAL_WITH_BLOCKER", "BLOCKED_REQUIRES_USER_INPUT"}
FIELDS = {
    "schema",
    "outcome",
    "goal_ref",
    "verified_fact_refs",
    "artifact_refs",
    "blocker_refs",
}

# References are private grounding authority only. Public FINALIZE
# text is selected from this exact closed set and never concatenates projection
# text, tool-result plaintext, incident state, TODO/control data or blockers.
FROZEN_PUBLIC_TEMPLATES = {
    "COMPLETED": "The task completed.",
    "PARTIAL_WITH_BLOCKER": "The task could not be fully completed in this run.",
    "BLOCKED_REQUIRES_USER_INPUT": "The task is blocked and requires additional user input.",
}


def public_template_for_outcome(outcome: str) -> str:
    try:
        return FROZEN_PUBLIC_TEMPLATES[outcome]
    except KeyError as exc:
        raise FinalizationTypedOutputInvalid(FinalizationTypedOutputInvalid.code) from exc


class FinalizationTypedOutputInvalid(ValueError):
    code = "FINALIZE_TYPED_OUTPUT_INVALID"


def schema(projection: FinalizeProjection) -> dict[str, Any]:
    catalog = projection.catalog_map()
    by_kind = {
        kind: sorted(ref for ref, entry in catalog.items() if entry.kind == kind)
        for kind in ("goal", "fact", "artifact", "blocker")
    }

    def ref_schema(kind: str) -> dict[str, Any]:
        refs = by_kind[kind]
        return {"type": "string", "enum": refs} if refs else {"type": "string"}

    def ref_array(kind: str, limit: int) -> dict[str, Any]:
        refs = by_kind[kind]
        return {
            "type": "array",
            "maxItems": min(limit, len(refs)) if not refs else limit,
            "uniqueItems": True,
            "items": ref_schema(kind),
        }

    return {
        "type": "object",
        "additionalProperties": False,
        "required": sorted(FIELDS),
        "properties": {
            "schema": {"type": "string", "const": SCHEMA_VERSION},
            "outcome": {"type": "string", "enum": sorted(OUTCOMES)},
            "goal_ref": ref_schema("goal"),
            "verified_fact_refs": ref_array("fact", 24),
            "artifact_refs": ref_array("artifact", 24),
            "blocker_refs": ref_array("blocker", 16),
        },
    }


def _entry(catalog: Mapping[str, CatalogEntry], ref: str, kind: str) -> CatalogEntry:
    entry = catalog.get(ref)
    if entry is None or entry.kind != kind:
        raise FinalizationTypedOutputInvalid(FinalizationTypedOutputInvalid.code)
    return entry


def validate(value: Mapping[str, Any], projection: FinalizeProjection) -> dict[str, Any]:
    obj = dict(value)
    if set(obj) != FIELDS:
        raise FinalizationTypedOutputInvalid(FinalizationTypedOutputInvalid.code)
    if obj.get("schema") != SCHEMA_VERSION or obj.get("outcome") not in OUTCOMES:
        raise FinalizationTypedOutputInvalid(FinalizationTypedOutputInvalid.code)
    if not isinstance(obj.get("goal_ref"), str):
        raise FinalizationTypedOutputInvalid(FinalizationTypedOutputInvalid.code)

    catalog = projection.catalog_map()
    _entry(catalog, obj["goal_ref"], "goal")
    for key, kind in (
        ("verified_fact_refs", "fact"),
        ("artifact_refs", "artifact"),
        ("blocker_refs", "blocker"),
    ):
        refs = obj.get(key)
        if not isinstance(refs, list) or any(not isinstance(x, str) for x in refs):
            raise FinalizationTypedOutputInvalid(FinalizationTypedOutputInvalid.code)
        if len(refs) != len(set(refs)):
            raise FinalizationTypedOutputInvalid(FinalizationTypedOutputInvalid.code)
        for ref in refs:
            _entry(catalog, ref, kind)

    blockers = [_entry(catalog, ref, "blocker") for ref in obj["blocker_refs"]]
    outcome = obj["outcome"]
    if outcome == "COMPLETED":
        if blockers or projection.unresolved_refs:
            raise FinalizationTypedOutputInvalid(FinalizationTypedOutputInvalid.code)
    elif outcome == "PARTIAL_WITH_BLOCKER":
        if not blockers:
            raise FinalizationTypedOutputInvalid(FinalizationTypedOutputInvalid.code)
    elif outcome == "BLOCKED_REQUIRES_USER_INPUT":
        if not blockers or not any(item.requires_user_input for item in blockers):
            raise FinalizationTypedOutputInvalid(FinalizationTypedOutputInvalid.code)
    return obj


def parse_and_validate(raw: str, projection: FinalizeProjection) -> dict[str, Any]:
    try:
        value = json.loads(raw)
    except Exception as exc:
        raise FinalizationTypedOutputInvalid(FinalizationTypedOutputInvalid.code) from exc
    if not isinstance(value, dict):
        raise FinalizationTypedOutputInvalid(FinalizationTypedOutputInvalid.code)
    return validate(value, projection)


def render(value: Mapping[str, Any], projection: FinalizeProjection) -> str:
    # Validation still proves the selected outcome/refs are grounded in the
    # Kernel-owned private projection. Discard all
    # referenced text at the public rendering boundary.
    env = validate(value, projection)
    return public_template_for_outcome(env["outcome"])


def deterministic_safe_envelope(projection: FinalizeProjection, *, requires_user_input: bool = False) -> dict[str, Any]:
    blockers = list(projection.blocker_refs)
    if not blockers:
        raise FinalizationTypedOutputInvalid("safe finalization requires a Kernel blocker ref")
    catalog = projection.catalog_map()
    if requires_user_input or any(catalog[x].requires_user_input for x in blockers):
        outcome = "BLOCKED_REQUIRES_USER_INPUT"
    else:
        outcome = "PARTIAL_WITH_BLOCKER"
    return {
        "schema": SCHEMA_VERSION,
        "outcome": outcome,
        "goal_ref": projection.latest_user_goal_ref,
        "verified_fact_refs": list(projection.verified_fact_refs),
        "artifact_refs": list(projection.artifact_state_refs),
        "blocker_refs": blockers,
    }
