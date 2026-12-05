#!/usr/bin/env python3
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import math
import os
from pathlib import Path
import stat
import tempfile
import urllib.parse
import urllib.request
import urllib.error
from typing import Any

from runtime_config import parse_env


ROLES = {
    "inbound": "INBOUND_LLM_URL",
    "primary": "PRIMARY_LLM_URL",
    "outbound": "OUTBOUND_LLM_URL",
}


class ProbeError(RuntimeError):
    pass


def validate_url(value: str) -> str:
    parsed = urllib.parse.urlsplit(value.rstrip("/"))
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ProbeError("endpoint must be an HTTP(S) URL")
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise ProbeError("endpoint URL must not embed credentials, query, or fragment")
    return urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, parsed.path.rstrip("/"), "", ""))


def get_json(base: str, path: str, timeout: float) -> Any:
    request = urllib.request.Request(
        base + path,
        headers={"Accept": "application/json", "User-Agent": "unified-gateway-preflight"},
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        if response.status != 200:
            raise ProbeError(f"{path} returned HTTP {response.status}")
        limit = 8 * 1024 * 1024
        raw = response.read(limit + 1)
        if len(raw) > limit:
            raise ProbeError(f"{path} exceeded the response limit")
        return json.loads(raw)


def get_optional_json(base: str, path: str, timeout: float) -> Any | None:
    """Read a non-standard capability endpoint without making it mandatory.

    OpenAI compatibility requires model discovery, not llama.cpp's ``/props``
    or ``/slots``.  When either extension is absent or temporarily unavailable,
    deployment remains valid and runtime configuration uses conservative local
    fallbacks.
    """
    try:
        return get_json(base, path, timeout)
    except (ProbeError, OSError, ValueError, urllib.error.URLError):
        return None


def positive_int(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    try:
        result = int(value)
    except (TypeError, ValueError):
        return None
    return result if result > 0 else None


def optional_runtime_capabilities(base: str, timeout: float) -> dict[str, int]:
    props = get_optional_json(base, "/props", timeout)
    slots = get_optional_json(base, "/slots", timeout)
    result: dict[str, int] = {}
    if isinstance(props, dict):
        slot_count = positive_int(props.get("total_slots"))
        settings = props.get("default_generation_settings")
        context = None
        if isinstance(settings, dict):
            context = positive_int(settings.get("n_ctx"))
        context = context or positive_int(props.get("n_ctx"))
        if slot_count is not None:
            result["max_slots"] = slot_count
        if context is not None:
            result["context_window_tokens"] = context
    if isinstance(slots, list) and slots:
        result.setdefault("max_slots", len(slots))
        contexts = [positive_int(item.get("n_ctx")) for item in slots if isinstance(item, dict)]
        contexts = [value for value in contexts if value is not None]
        if contexts and len(contexts) == len(slots):
            result.setdefault("context_window_tokens", min(contexts))
    return result


def model_ids(value: Any) -> list[str]:
    items = value.get("data") if isinstance(value, dict) else None
    if not isinstance(items, list):
        items = value.get("models") if isinstance(value, dict) else None
    if not isinstance(items, list):
        return []
    result = []
    for item in items:
        if isinstance(item, dict) and isinstance(item.get("id"), str) and item["id"]:
            result.append(item["id"])
    return result


def probe_role(role: str, base: str, timeout: float, expected_model: str | None = None) -> tuple[str, dict[str, Any]]:
    models = get_json(base, "/v1/models", timeout)
    discovered_models = model_ids(models)
    if not discovered_models:
        raise ProbeError(f"{role}: /v1/models did not advertise a model")
    if expected_model:
        if expected_model not in discovered_models:
            raise ProbeError(f"{role}: configured model is absent from /v1/models")
        model_id = expected_model
    elif len(set(discovered_models)) == 1:
        model_id = discovered_models[0]
    else:
        raise ProbeError(f"{role}: set {role.upper()}_MODEL_ID to select one advertised model")
    capabilities = optional_runtime_capabilities(base, timeout)
    contract = {
        "url": base,
        "model_id": model_id,
        **capabilities,
    }
    contract_sha256 = hashlib.sha256(
        json.dumps(contract, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    return role, {
        "url": base,
        "model_id": model_id,
        "model_identity_sha256": hashlib.sha256(model_id.encode("utf-8")).hexdigest(),
        "endpoint_contract_sha256": contract_sha256,
        **capabilities,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--expected", type=Path)
    parser.add_argument("--timeout", type=float, default=15.0)
    args = parser.parse_args()
    if not math.isfinite(args.timeout) or args.timeout <= 0:
        parser.error("--timeout must be positive and finite")
    if args.output is None and args.expected is None:
        parser.error("one of --output or --expected is required")
    values = parse_env(args.config)
    endpoints = {}
    for role, key in ROLES.items():
        if key not in values:
            raise SystemExit(f"missing required parameter: {key}")
        endpoints[role] = validate_url(values[key])

    with ThreadPoolExecutor(max_workers=3) as pool:
        futures = [
            pool.submit(probe_role, role, base, args.timeout, values.get(f"{role.upper()}_MODEL_ID"))
            for role, base in endpoints.items()
        ]
        results = dict(future.result() for future in futures)
    output = {
        "schema_version": "1",
        "roles": results,
    }
    if args.expected is not None:
        expected = json.loads(args.expected.read_text(encoding="utf-8"))
        if expected != output:
            raise SystemExit("endpoint contract changed; review endpoint changes and run the probe with --output to record the new contract")
    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        fd, name = tempfile.mkstemp(dir=args.output.parent)
        tmp = Path(name)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                json.dump(output, stream, ensure_ascii=False, sort_keys=True, indent=2)
                stream.write("\n")
                stream.flush()
                try:
                    previous = args.output.lstat()
                except FileNotFoundError:
                    previous = None
                if previous is not None and stat.S_ISREG(previous.st_mode):
                    read_bits = previous.st_mode & stat.S_IROTH
                    if previous.st_gid == os.fstat(fd).st_gid:
                        read_bits |= previous.st_mode & stat.S_IRGRP
                    os.fchmod(fd, 0o600 | read_bits)
                os.fsync(stream.fileno())
            tmp.replace(args.output)
        finally:
            tmp.unlink(missing_ok=True)
    print("ENDPOINT_PREFLIGHT=PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
