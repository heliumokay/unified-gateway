"""Client-facing model discovery without physical runtime coupling."""
from __future__ import annotations

import time
from typing import Any


class ModelRegistryError(RuntimeError):
    pass


def active_model_ids(payload: Any) -> tuple[str, ...]:
    if not isinstance(payload, dict):
        raise ModelRegistryError("upstream /v1/models must return an object")
    values: list[str] = []
    data = payload.get("data")
    if isinstance(data, list):
        values.extend(
            item["id"] for item in data
            if isinstance(item, dict) and isinstance(item.get("id"), str) and item["id"]
        )
    models = payload.get("models")
    if isinstance(models, list):
        for item in models:
            if not isinstance(item, dict):
                continue
            value = item.get("model") or item.get("name")
            if isinstance(value, str) and value:
                values.append(value)
    unique = tuple(sorted(set(values)))
    if len(unique) != 1:
        raise ModelRegistryError(f"expected exactly one active Primary model, found {len(unique)}")
    return unique


def public_model_payload(public_model_id: str, *, created: int | None = None) -> dict[str, Any]:
    if not isinstance(public_model_id, str) or not public_model_id.strip():
        raise ValueError("public model id must be a non-empty string")
    value = public_model_id.strip()
    if len(value.encode("utf-8")) > 256:
        raise ValueError("public model id exceeds 256 UTF-8 bytes")
    timestamp = int(time.time()) if created is None else int(created)
    # Both common OpenAI and Ollama-shaped collections use the same logical ID.
    # Physical file path, quantization, engine build, and model generation stay
    # server-side and are resolved by the Primary adapter after Contract verify.
    return {
        "object": "list",
        "data": [{
            "id": value,
            "aliases": [value],
            "object": "model",
            "created": timestamp,
            "owned_by": "unified-gateway",
        }],
        "models": [{
            "name": value,
            "model": value,
            "modified_at": "",
            "size": "",
            "digest": "",
            "type": "model",
            "description": "Unified Gateway logical Primary model",
            "tags": [],
            "capabilities": ["completion"],
            "parameters": "",
            "details": {
                "parent_model": "",
                "format": "gateway-adapter",
                "family": "",
                "families": [],
                "parameter_size": "",
                "quantization_level": "",
            },
        }],
    }
