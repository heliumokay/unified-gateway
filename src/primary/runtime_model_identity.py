from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path
from typing import Any

BUILD_ID = "unified-gateway-runtime-model-identity"


def reconcile_discovered_runtime_identity(
    *, role: str, endpoint_contracts_path: Path, state_path: Path,
    worker_limit: int, context_ceiling_tokens: int,
) -> dict[str, Any]:
    """Build a private identity from the endpoint contract and local limits."""
    contracts = json.loads(Path(endpoint_contracts_path).read_text(encoding="utf-8"))
    roles = contracts.get("roles") if isinstance(contracts, dict) else None
    value = roles.get(role) if isinstance(roles, dict) else None
    if not isinstance(value, dict):
        raise RuntimeError(f"runtime contracts has no {role} role")
    fingerprint = str(value.get("endpoint_contract_sha256") or "").lower()
    model_id = str(value.get("model_id") or "")
    model_identity_sha256 = str(value.get("model_identity_sha256") or "").lower()
    parallel = int(worker_limit)
    per_slot_context = int(context_ceiling_tokens)
    if (
        len(fingerprint) != 64
        or len(model_identity_sha256) != 64
        or not model_id
        or parallel <= 0
        or per_slot_context <= 0
    ):
        raise RuntimeError(f"endpoint contract or local execution limits for {role} are incomplete")
    previous = _read_state(state_path)
    previous_generation = int(previous.get("model_generation_id") or 0)
    changed = str(previous.get("fingerprint") or "") != fingerprint
    generation = max(1, previous_generation + 1 if changed else previous_generation)
    profile_id = f"{role}-runtime-discovery"
    profile = {
        "profile_id": profile_id,
        "model": {
            "model_id": model_id,
            "file_hash": model_identity_sha256,
        },
        "cache": {"compatibility_key": fingerprint},
        "runtime": {
            "parallel": parallel,
            "aggregate_context_window": parallel * per_slot_context,
            "per_slot_context_window": per_slot_context,
        },
        "activation": {"status": "active", "model_generation_id": generation},
        "conformance": {"status": "pass"},
    }
    state = {
        "fingerprint": fingerprint,
        "model_id": model_id,
        "profile_id": profile_id,
        "model_generation_id": generation,
        "changed_on_startup": changed,
    }
    _write_atomic(state_path, state)
    return {
        **state,
        "profile": profile,
        "active": {
            "profile_id": profile_id,
            "model_generation_id": generation,
            "cache_compatibility_key": fingerprint,
        },
        "safe_status": {
            "profile_id": profile_id,
            "model_generation_id": generation,
            "runtime_fingerprint": fingerprint,
            "parallel": parallel,
            "per_slot_context_window": per_slot_context,
            "changed_on_startup": changed,
        },
    }


def _write_atomic(path: Path, obj: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(obj, f, sort_keys=True, separators=(",", ":"))
            f.write("\n")
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    finally:
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass


def _read_state(path: Path) -> dict[str, Any]:
    try:
        obj=json.loads(path.read_text(encoding="utf-8"))
        return obj if isinstance(obj,dict) else {}
    except Exception:
        return {}
