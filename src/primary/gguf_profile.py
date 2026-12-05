#!/usr/bin/env python3
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shlex
import struct
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, BinaryIO

from model_registry import compatibility_key, validate_profile

BUILD_ID = "unified-gateway-gguf-profile"
GGUF_TYPES = {
    0: ("uint8", 1, "<B"),
    1: ("int8", 1, "<b"),
    2: ("uint16", 2, "<H"),
    3: ("int16", 2, "<h"),
    4: ("uint32", 4, "<I"),
    5: ("int32", 4, "<i"),
    6: ("float32", 4, "<f"),
    7: ("bool", 1, "<?"),
    8: ("string", None, None),
    9: ("array", None, None),
    10: ("uint64", 8, "<Q"),
    11: ("int64", 8, "<q"),
    12: ("float64", 8, "<d"),
}


class ProfileProbeError(RuntimeError):
    pass


def read_exact(handle: BinaryIO, length: int) -> bytes:
    data = handle.read(length)
    if len(data) != length:
        raise ProfileProbeError("truncated GGUF metadata")
    return data


def read_u32(handle: BinaryIO) -> int:
    return struct.unpack("<I", read_exact(handle, 4))[0]


def read_u64(handle: BinaryIO) -> int:
    return struct.unpack("<Q", read_exact(handle, 8))[0]


def read_string(handle: BinaryIO, digest: hashlib._Hash | None = None, decode: bool = True) -> str:
    length_raw = read_exact(handle, 8)
    length = struct.unpack("<Q", length_raw)[0]
    if length > 1 << 30:
        raise ProfileProbeError("unreasonable GGUF string length")
    data = read_exact(handle, length)
    if digest is not None:
        digest.update(length_raw)
        digest.update(data)
    return data.decode("utf-8", errors="replace") if decode else ""


def consume_value(handle: BinaryIO, value_type: int, digest: hashlib._Hash | None, collect: bool) -> Any:
    if value_type not in GGUF_TYPES:
        raise ProfileProbeError(f"unsupported GGUF metadata type: {value_type}")
    name, size, fmt = GGUF_TYPES[value_type]
    if value_type == 8:
        return read_string(handle, digest, decode=collect)
    if value_type == 9:
        elem_type_raw = read_exact(handle, 4)
        elem_type = struct.unpack("<I", elem_type_raw)[0]
        count_raw = read_exact(handle, 8)
        count = struct.unpack("<Q", count_raw)[0]
        if digest is not None:
            digest.update(elem_type_raw)
            digest.update(count_raw)
        if count > 100_000_000:
            raise ProfileProbeError("unreasonable GGUF array length")
        values = [] if collect and count <= 4096 else None
        for _ in range(count):
            item = consume_value(handle, elem_type, digest, collect=values is not None)
            if values is not None:
                values.append(item)
        return values if values is not None else {"array_type": elem_type, "count": count}
    assert size is not None and fmt is not None
    raw = read_exact(handle, size)
    if digest is not None:
        digest.update(raw)
    return struct.unpack(fmt, raw)[0] if collect else None


def inspect_gguf(path: Path) -> dict[str, Any]:
    selected: dict[str, Any] = {}
    tokenizer_digest = hashlib.sha256()
    chat_digest = hashlib.sha256()
    metadata_digest = hashlib.sha256()
    with path.open("rb") as handle:
        magic = read_exact(handle, 4)
        if magic != b"GGUF":
            raise ProfileProbeError("model is not a GGUF file")
        version_raw = read_exact(handle, 4)
        version = struct.unpack("<I", version_raw)[0]
        if version not in {2, 3}:
            raise ProfileProbeError(f"unsupported GGUF version: {version}")
        tensor_count_raw = read_exact(handle, 8)
        kv_count_raw = read_exact(handle, 8)
        tensor_count = struct.unpack("<Q", tensor_count_raw)[0]
        kv_count = struct.unpack("<Q", kv_count_raw)[0]
        metadata_digest.update(magic + version_raw + tensor_count_raw + kv_count_raw)
        for _ in range(kv_count):
            key_raw_len = read_exact(handle, 8)
            key_len = struct.unpack("<Q", key_raw_len)[0]
            key_raw = read_exact(handle, key_len)
            key = key_raw.decode("utf-8", errors="replace")
            type_raw = read_exact(handle, 4)
            value_type = struct.unpack("<I", type_raw)[0]
            metadata_digest.update(key_raw_len + key_raw + type_raw)
            token_hash = key.startswith("tokenizer.") and key != "tokenizer.chat_template"
            chat_hash = key == "tokenizer.chat_template"
            digest = metadata_digest
            if token_hash:
                tokenizer_digest.update(key_raw_len + key_raw + type_raw)
            if chat_hash:
                chat_digest.update(key_raw_len + key_raw + type_raw)
            # Read selected scalar/string keys into memory; hash all raw values.
            collect = key in {
                "general.architecture", "general.name", "general.file_type",
                "general.quantization_version", "tokenizer.chat_template",
                "tokenizer.ggml.model", "tokenizer.ggml.pre",
            } or key.endswith(".context_length")
            # Hash into multiple digests by reading once into temporary digest bridge.
            value_start = handle.tell()
            value = consume_value(handle, value_type, digest, collect=collect)
            value_end = handle.tell()
            if token_hash or chat_hash:
                handle.seek(value_start)
                target = tokenizer_digest if token_hash else chat_digest
                consume_value(handle, value_type, target, collect=False)
                handle.seek(value_end)
            if collect:
                selected[key] = value
    if not tokenizer_digest.digest_size:
        raise ProfileProbeError("tokenizer digest unavailable")
    if chat_digest.hexdigest() == hashlib.sha256().hexdigest():
        # Missing template is a hard failure for activation.
        raise ProfileProbeError("GGUF chat template metadata missing")
    architecture = str(selected.get("general.architecture", "unknown"))
    context_candidates = [
        int(value) for key, value in selected.items()
        if key.endswith(".context_length") and isinstance(value, int)
    ]
    return {
        "gguf_version": version,
        "tensor_count": tensor_count,
        "metadata_count": kv_count,
        "architecture": architecture,
        "name": str(selected.get("general.name", path.stem)),
        "file_type": selected.get("general.file_type"),
        "quantization_version": selected.get("general.quantization_version"),
        "declared_context_window": max(context_candidates) if context_candidates else None,
        "tokenizer_model": selected.get("tokenizer.ggml.model"),
        "tokenizer_pre": selected.get("tokenizer.ggml.pre"),
        "tokenizer_hash": tokenizer_digest.hexdigest(),
        "chat_template_hash": chat_digest.hexdigest(),
        "metadata_hash": metadata_digest.hexdigest(),
    }


def sha256_file(path: Path, cache_dir: Path | None = None) -> str:
    stat = path.stat()
    cache_path = None
    if cache_dir is not None:
        cache_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        key = hashlib.sha256(str(path).encode()).hexdigest()
        cache_path = cache_dir / f"{key}.json"
        if cache_path.is_file():
            try:
                obj = json.loads(cache_path.read_text(encoding="utf-8"))
                if obj.get("path") == str(path) and obj.get("size") == stat.st_size and obj.get("mtime_ns") == stat.st_mtime_ns:
                    digest = obj.get("sha256")
                    if isinstance(digest, str) and len(digest) == 64:
                        return digest
            except Exception:
                pass
    digest = hashlib.sha256()
    with path.open("rb", buffering=4 * 1024 * 1024) as handle:
        while True:
            chunk = handle.read(16 * 1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
    result = digest.hexdigest()
    if cache_path is not None:
        payload = {"path": str(path), "size": stat.st_size, "mtime_ns": stat.st_mtime_ns, "sha256": result, "computed_at": time.time()}
        temp = cache_path.with_name(f".{cache_path.name}.{os.getpid()}")
        temp.write_text(json.dumps(payload, sort_keys=True, separators=(",", ":")) + "\n", encoding="utf-8")
        os.chmod(temp, 0o600)
        os.replace(temp, cache_path)
    return result


def parse_env_file(path: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        if stripped.startswith("export "):
            stripped = stripped[7:].lstrip()
        key, value = stripped.split("=", 1)
        out[key.strip()] = value.strip().strip('"').strip("'")
    return out


def service_pid(service: str) -> int:
    proc = subprocess.run(["systemctl", "show", "-p", "MainPID", "--value", service], capture_output=True, text=True, check=False)
    try:
        pid = int(proc.stdout.strip())
    except ValueError as exc:
        raise ProfileProbeError(f"cannot determine PID for {service}") from exc
    if pid <= 1:
        raise ProfileProbeError(f"service is not running: {service}")
    return pid


def cmdline_for_pid(pid: int) -> list[str]:
    raw = Path(f"/proc/{pid}/cmdline").read_bytes()
    return [part.decode(errors="replace") for part in raw.split(b"\0") if part]


def extract_arg(args: list[str], *names: str) -> str | None:
    for index, arg in enumerate(args):
        for name in names:
            if arg == name and index + 1 < len(args):
                return args[index + 1]
            if arg.startswith(name + "="):
                return arg.split("=", 1)[1]
    return None


def http_json(url: str, timeout: float = 10.0) -> tuple[int, Any]:
    request = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": BUILD_ID})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            data = response.read(4 * 1024 * 1024)
            status = response.status
    except urllib.error.HTTPError as exc:
        data = exc.read(4 * 1024 * 1024)
        status = exc.code
    try:
        return status, json.loads(data.decode("utf-8"))
    except Exception:
        return status, {"raw_sha256": hashlib.sha256(data).hexdigest()}


def effective_template_hash(args: list[str], gguf_hash: str) -> tuple[str, str]:
    template_file = extract_arg(args, "--chat-template-file")
    if template_file:
        path = Path(template_file)
        if not path.is_file():
            raise ProfileProbeError("configured chat template file missing")
        return sha256_file(path), f"file:{path}"
    template = extract_arg(args, "--chat-template")
    if template:
        return hashlib.sha256(template.encode()).hexdigest(), "command-line"
    return gguf_hash, "gguf-metadata"


def quantization_name(file_type: Any, path: Path) -> str:
    name = path.name.lower()
    for marker in ("q8_0", "q6_k", "q5_k_m", "q5_k_s", "q4_k_m", "q4_k_s", "q4_0", "f16", "bf16"):
        if marker in name:
            return marker.upper()
    return f"GGUF_FILE_TYPE_{file_type}" if file_type is not None else "UNKNOWN"


def build_primary_profile(env_path: Path, service: str, cache_dir: Path, generation: int = 1) -> dict[str, Any]:
    env = parse_env_file(env_path) if env_path.is_file() else {}
    pid = service_pid(service)
    args = cmdline_for_pid(pid)
    # Effective live service argv is authoritative.  Environment values are
    # compatibility fallbacks only, which prevents stale env/profile strings
    # from overriding a successfully replaced model.
    model_path = Path(extract_arg(args, "--model", "-m") or env.get("PRIMARY_MODEL", ""))
    binary_path = Path(args[0] if args else env.get("LLAMA_SERVER_BIN", ""))
    if not model_path.is_file():
        raise ProfileProbeError(f"live Primary model missing: {model_path}")
    if not binary_path.is_file():
        raise ProfileProbeError(f"live llama-server binary missing: {binary_path}")
    host = extract_arg(args, "--host") or env.get("PRIMARY_HOST", "127.0.0.1")
    port = extract_arg(args, "--port") or env.get("PRIMARY_PORT", "8080")
    endpoint = f"http://{host}:{port}"
    health_status, health = http_json(endpoint + "/health")
    if health_status != 200 or not (health.get("ok") is True or health.get("status") == "ok"):
        raise ProfileProbeError(f"model health failed: status={health_status} payload={health}")
    models_status, models = http_json(endpoint + "/v1/models")
    if models_status != 200:
        raise ProfileProbeError("/v1/models unavailable")
    model_ids = []
    if isinstance(models, dict) and isinstance(models.get("data"), list):
        model_ids = [item.get("id") for item in models["data"] if isinstance(item, dict) and isinstance(item.get("id"), str)]
    gguf = inspect_gguf(model_path)
    model_hash = sha256_file(model_path, cache_dir)
    engine_hash = sha256_file(binary_path, cache_dir)
    template_hash, template_source = effective_template_hash(args, gguf["chat_template_hash"])
    aggregate_ctx = int(extract_arg(args, "--ctx-size", "-c") or env.get("PRIMARY_EXPECTED_CTX") or gguf.get("declared_context_window") or 0)
    parallel = int(extract_arg(args, "--parallel", "-np") or env.get("PRIMARY_PARALLEL") or 1)
    if aggregate_ctx < 4096 or parallel < 1 or aggregate_ctx % parallel != 0:
        raise ProfileProbeError("live aggregate/per-slot context shape unavailable")
    configured_ctx = aggregate_ctx // parallel
    max_output = min(32768, max(4096, configured_ctx // 8))
    mmproj_path_text = extract_arg(args, "--mmproj")
    mmproj_path = Path(mmproj_path_text) if mmproj_path_text else None
    if mmproj_path is not None and not mmproj_path.is_file():
        raise ProfileProbeError(f"configured mmproj missing: {mmproj_path}")
    mmproj_hash = sha256_file(mmproj_path, cache_dir) if mmproj_path is not None else None
    cache_k = extract_arg(args, "--cache-type-k") or "runtime-default"
    cache_v = extract_arg(args, "--cache-type-v") or "runtime-default"
    version_proc = subprocess.run([str(binary_path), "--version"], capture_output=True, text=True, check=False, timeout=30)
    version_text = (version_proc.stdout + version_proc.stderr).strip()[:2048]
    compatibility_runtime = {
        "aggregate_context_window": aggregate_ctx,
        "per_slot_context_window": configured_ctx,
        "parallel": parallel,
        "cache_type_k": cache_k,
        "cache_type_v": cache_v,
        "flash_attention": "on" if "--flash-attn" in args and "on" in args else None,
    }
    context_parameters_hash = hashlib.sha256(json.dumps(
        compatibility_runtime, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")).hexdigest()
    rope_runtime_args = [arg for arg in args if any(token in arg.lower() for token in ("rope", "yarn", "ctx-size"))]
    rope_config_hash = hashlib.sha256(json.dumps({
        "architecture": gguf["architecture"],
        "declared_context_window": gguf.get("declared_context_window"),
        "runtime_args": rope_runtime_args,
    }, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
    canonical_prompt_hash = hashlib.sha256(json.dumps({
        "role": "primary",
        "adapter": "llama.cpp-openai-v1",
        "chat_template_hash": template_hash,
    }, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
    profile: dict[str, Any] = {
        "schema_version": "1.1",
        "profile_id": f"primary-{model_path.stem.lower().replace('_', '-')}-observed",
        "role": "primary",
        "engine": {
            "name": "llama.cpp",
            "build_hash": engine_hash,
            "endpoint": endpoint,
            "binary_path": str(binary_path),
            "version_sha256": hashlib.sha256(version_text.encode()).hexdigest(),
        },
        "model": {
            "model_id": model_ids[0] if model_ids else model_path.stem,
            "file_path": str(model_path),
            "file_size": model_path.stat().st_size,
            "file_hash": model_hash,
            "mmproj_hash": mmproj_hash,
            "tokenizer_hash": gguf["tokenizer_hash"],
            "chat_template_hash": template_hash,
            "chat_template_source": template_source,
            "metadata_hash": gguf["metadata_hash"],
            "architecture": gguf["architecture"],
            "quantization": quantization_name(gguf.get("file_type"), model_path),
            "context_window": configured_ctx,
            "aggregate_context_window": aggregate_ctx,
            "declared_context_window": gguf.get("declared_context_window"),
            "max_output_tokens": max_output,
        },
        "context": {
            "parameters_hash": context_parameters_hash,
            "rope_config_hash": rope_config_hash,
        },
        "runtime": {
            "service": service,
            "parallel": parallel,
            "aggregate_context_window": aggregate_ctx,
            "per_slot_context_window": configured_ctx,
            "cache_type_k": cache_k,
            "cache_type_v": cache_v,
            "compatibility_runtime_sha256": hashlib.sha256(
                json.dumps(compatibility_runtime, sort_keys=True, separators=(",", ":")).encode("utf-8")
            ).hexdigest(),
            "health_status": health_status,
            "models_status": models_status,
        },
        "capabilities": {
            "streaming": True,
            "structured_output": True,
            "json_schema": True,
            "reasoning_side_channel": True,
            "tool_calls": True,
            "parallel_tool_calls": False,
            "supported_roles": ["system", "developer", "user", "assistant", "tool"],
            "finish_reasons": ["stop", "length", "tool_calls", "error"],
        },
        "cache": {
            "type": "native_slot",
            "mode": "native_slot",
            "layout_version": "llama.cpp-native-slot-v1",
            "disk_persistence": False,
            "branch_idle_ttl_seconds": 1800,
            "kv_precision": f"k={cache_k};v={cache_v}",
            "canonical_prompt_hash": canonical_prompt_hash,
            "compatibility_key": "0" * 64,
        },
        "activation": {"status": "shadow", "model_generation_id": generation},
        "conformance": {
            "status": "baseline_inherited",
            "probes": ["service-active", "health", "v1-models", "gguf-metadata", "full-file-hash", "adapter-fixtures"],
            "observation": "live-service-derived",
        },
    }
    profile["cache"]["compatibility_key"] = compatibility_key(profile)
    validate_profile(profile)
    return profile


def write_atomic(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, temp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(value, handle, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_name, path)
    finally:
        try:
            os.unlink(temp_name)
        except FileNotFoundError:
            pass


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--env", default="/etc/llama-primary.env")
    parser.add_argument("--service", default="llama-server.service")
    parser.add_argument("--cache-dir", default="/var/lib/unified-gateway/primary/model-hash-cache")
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    try:
        profile = build_primary_profile(Path(args.env), args.service, Path(args.cache_dir))
        write_atomic(Path(args.output), profile)
    except Exception as exc:
        print(json.dumps({"ok": False, "error": type(exc).__name__, "message": str(exc)}, ensure_ascii=False), file=sys.stderr)
        return 1
    print(json.dumps({
        "ok": True,
        "build_id": BUILD_ID,
        "profile_id": profile["profile_id"],
        "model_file_hash": profile["model"]["file_hash"],
        "tokenizer_hash": profile["model"]["tokenizer_hash"],
        "chat_template_hash": profile["model"]["chat_template_hash"],
        "cache_compatibility_key": profile["cache"]["compatibility_key"],
        "output": args.output,
    }, ensure_ascii=False, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
