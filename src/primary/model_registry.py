#!/usr/bin/env python3
from __future__ import annotations

import hashlib
import json
import os
import tempfile
import time
from pathlib import Path
from typing import Any

BUILD_ID = "unified-gateway-model-registry"
ROLES = {"inbound", "primary", "outbound"}
STATUSES = {"off", "shadow", "canary", "active"}
HEX64 = set("0123456789abcdef")


class RegistryError(ValueError):
    pass


def canonical_json(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sha256_json(value: Any) -> str:
    return hashlib.sha256(canonical_json(value)).hexdigest()


def _require_hash(value: Any, label: str) -> str:
    if not isinstance(value, str) or len(value) != 64 or any(ch not in HEX64 for ch in value.lower()):
        raise RegistryError(f"{label} must be a sha256 hex digest")
    return value.lower()


def _compatibility_material_unchecked(profile: dict[str, Any]) -> dict[str, Any]:
    cache = profile["cache"]
    material = {
        "schema_version": profile["schema_version"],
        "engine_name": profile["engine"]["name"],
        "engine_build_hash": profile["engine"]["build_hash"],
        "model_file_hash": profile["model"]["file_hash"],
        "model_arch": profile["model"]["architecture"],
        "model_quantization": profile["model"]["quantization"],
        "tokenizer_hash": profile["model"]["tokenizer_hash"],
        "chat_template_hash": profile["model"]["chat_template_hash"],
        "context_window": profile["model"]["context_window"],
        "context_parameters_hash": profile["context"]["parameters_hash"],
        "rope_config_hash": profile["context"]["rope_config_hash"],
        "cache_type": cache["type"] if "type" in cache else cache["mode"],
        "cache_layout_version": cache["layout_version"],
        "kv_precision": cache["kv_precision"],
        "canonical_prompt_hash": cache["canonical_prompt_hash"],
    }
    # Profiles with projector metadata include it in their fingerprints; older profiles keep
    # their historical canonical material and remain readable/valid.
    if str(profile.get("schema_version")) != "1.0":
        material["mmproj_hash"] = profile["model"].get("mmproj_hash")
        material["aggregate_context_window"] = profile["model"].get("aggregate_context_window")
    return material


def validate_profile(profile: Any, *, verify_compatibility_key: bool = True) -> dict[str, Any]:
    if not isinstance(profile, dict):
        raise RegistryError("profile must be an object")
    required = {"schema_version", "profile_id", "role", "engine", "model", "context", "capabilities", "cache", "activation", "conformance"}
    missing = sorted(required - set(profile))
    if missing:
        raise RegistryError(f"profile missing: {', '.join(missing)}")
    role = profile.get("role")
    if role not in ROLES:
        raise RegistryError("invalid role")
    profile_id = profile.get("profile_id")
    if not isinstance(profile_id, str) or not 3 <= len(profile_id) <= 256:
        raise RegistryError("invalid profile_id")
    engine = profile.get("engine")
    model = profile.get("model")
    caps = profile.get("capabilities")
    context = profile.get("context")
    cache = profile.get("cache")
    activation = profile.get("activation")
    conformance = profile.get("conformance")
    if not isinstance(profile.get("schema_version"), str) or not profile["schema_version"]:
        raise RegistryError("schema_version required")
    for label, value in (("engine", engine), ("model", model), ("context", context), ("capabilities", caps), ("cache", cache), ("activation", activation), ("conformance", conformance)):
        if not isinstance(value, dict):
            raise RegistryError(f"{label} must be object")
    if not isinstance(engine.get("name"), str) or not engine["name"]:
        raise RegistryError("engine.name required")
    _require_hash(engine.get("build_hash"), "engine.build_hash")
    for field in ("file_hash", "tokenizer_hash", "chat_template_hash"):
        _require_hash(model.get(field), f"model.{field}")
    if str(profile.get("schema_version")) != "1.0":
        mmproj_hash = model.get("mmproj_hash")
        if mmproj_hash is not None:
            _require_hash(mmproj_hash, "model.mmproj_hash")
        if not isinstance(model.get("aggregate_context_window"), int) or model["aggregate_context_window"] < model.get("context_window", 0):
            raise RegistryError("model.aggregate_context_window invalid")
    for field in ("architecture", "quantization"):
        if not isinstance(model.get(field), str) or not model[field].strip():
            raise RegistryError(f"model.{field} required")
    if not isinstance(model.get("model_id"), str) or not model["model_id"]:
        raise RegistryError("model.model_id required")
    if not isinstance(model.get("context_window"), int) or isinstance(model.get("context_window"), bool) or model["context_window"] < 4096:
        raise RegistryError("model.context_window invalid")
    if not isinstance(model.get("max_output_tokens"), int) or isinstance(model.get("max_output_tokens"), bool) or model["max_output_tokens"] < 128:
        raise RegistryError("model.max_output_tokens invalid")
    _require_hash(context.get("parameters_hash"), "context.parameters_hash")
    _require_hash(context.get("rope_config_hash"), "context.rope_config_hash")
    for field in ("streaming", "structured_output", "reasoning_side_channel", "tool_calls"):
        if not isinstance(caps.get(field), bool):
            raise RegistryError(f"capabilities.{field} required")
    role_requirements = {
        "inbound": ("structured_output",),
        "primary": ("streaming", "tool_calls"),
        "outbound": ("structured_output",),
    }
    failed = [name for name in role_requirements[role] if caps.get(name) is not True]
    if failed:
        raise RegistryError(f"profile fails {role} role requirements: {', '.join(failed)}")
    cache_type = cache.get("type", cache.get("mode"))
    if cache_type not in {"native_slot", "prefix_only", "disabled"}:
        raise RegistryError("cache.type invalid")
    if cache.get("mode") is not None and cache.get("mode") != cache_type:
        raise RegistryError("cache.mode and cache.type must match")
    if not isinstance(cache.get("layout_version"), str) or not cache["layout_version"].strip():
        raise RegistryError("cache.layout_version required")
    if not isinstance(cache.get("kv_precision"), str) or not cache["kv_precision"].strip():
        raise RegistryError("cache.kv_precision required")
    _require_hash(cache.get("canonical_prompt_hash"), "cache.canonical_prompt_hash")
    if cache.get("disk_persistence") is not False:
        raise RegistryError("cache.disk_persistence must be false")
    declared_key = _require_hash(cache.get("compatibility_key"), "cache.compatibility_key")
    if verify_compatibility_key:
        expected_key = sha256_json(_compatibility_material_unchecked(profile))
        if declared_key != expected_key:
            raise RegistryError("cache.compatibility_key does not match canonical material")
    if activation.get("status") not in STATUSES:
        raise RegistryError("activation.status invalid")
    if not isinstance(activation.get("model_generation_id"), int) or isinstance(activation.get("model_generation_id"), bool) or activation["model_generation_id"] < 1:
        raise RegistryError("activation.model_generation_id invalid")
    if conformance.get("status") not in {"unprobed", "pass", "fail", "baseline_inherited"}:
        raise RegistryError("conformance.status invalid")
    return profile


def compatibility_material(profile: dict[str, Any]) -> dict[str, Any]:
    """Return the exact mandatory canonical cache-key material."""
    validate_profile(profile)
    return _compatibility_material_unchecked(profile)


def compatibility_key(profile: dict[str, Any]) -> str:
    # During profile construction the declared key is a placeholder, so validate
    # every structural field without recursively requiring the final digest.
    validate_profile(profile, verify_compatibility_key=False)
    return sha256_json(_compatibility_material_unchecked(profile))


class ModelRegistry:
    def __init__(self, root: Path, clock=time.time) -> None:
        if not root.is_absolute():
            raise RegistryError("registry root must be absolute")
        self.root = root
        self.profiles_dir = root / "profiles"
        self.state_file = root / "active.json"
        self.history_file = root / "history.jsonl"
        self.clock = clock
        self.profiles_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(self.root, 0o700)
        os.chmod(self.profiles_dir, 0o700)
        if not self.state_file.exists():
            self._write_atomic(self.state_file, canonical_json({"schema_version": "1.0", "roles": {}}), 0o600)

    @staticmethod
    def _write_atomic(path: Path, data: bytes, mode: int) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        fd, temp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
        try:
            os.fchmod(fd, mode)
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temp_name, path)
            dir_fd = os.open(str(path.parent), os.O_DIRECTORY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        finally:
            try:
                os.unlink(temp_name)
            except FileNotFoundError:
                pass

    def _profile_path(self, profile_id: str) -> Path:
        if not profile_id or any(ch not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-" for ch in profile_id):
            raise RegistryError("unsafe profile_id")
        return self.profiles_dir / f"{profile_id}.json"

    def register(self, profile: dict[str, Any], replace: bool = False) -> dict[str, Any]:
        validate_profile(profile)
        path = self._profile_path(profile["profile_id"])
        if path.exists() and not replace:
            current = json.loads(path.read_text(encoding="utf-8"))
            if sha256_json(current) != sha256_json(profile):
                raise RegistryError("profile exists with different content")
            return current
        self._write_atomic(path, canonical_json(profile) + b"\n", 0o600)
        return profile

    def get(self, profile_id: str) -> dict[str, Any]:
        path = self._profile_path(profile_id)
        if not path.is_file():
            raise RegistryError("profile not found")
        return validate_profile(json.loads(path.read_text(encoding="utf-8")))

    def list_profiles(self) -> list[dict[str, Any]]:
        out = []
        for path in sorted(self.profiles_dir.glob("*.json")):
            try:
                profile = validate_profile(json.loads(path.read_text(encoding="utf-8")))
            except Exception:
                continue
            out.append(profile)
        return out

    def _state(self) -> dict[str, Any]:
        obj = json.loads(self.state_file.read_text(encoding="utf-8"))
        if not isinstance(obj, dict) or not isinstance(obj.get("roles", {}), dict):
            raise RegistryError("active state corrupt")
        return obj

    def _append_history(self, event: dict[str, Any]) -> None:
        fd = os.open(self.history_file, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            os.write(fd, canonical_json(event) + b"\n")
            os.fsync(fd)
        finally:
            os.close(fd)

    def activate(self, role: str, profile_id: str, required_conformance: bool = True) -> dict[str, Any]:
        if role not in ROLES:
            raise RegistryError("invalid role")
        profile = self.get(profile_id)
        if profile["role"] != role:
            raise RegistryError("profile role mismatch")
        if required_conformance and profile["conformance"]["status"] not in {"pass", "baseline_inherited"}:
            raise RegistryError("profile conformance has not passed")
        state = self._state()
        previous = state.get("roles", {}).get(role)
        previous_generation = int(previous.get("model_generation_id", 0)) if isinstance(previous, dict) else 0
        generation = previous_generation + 1
        entry = {
            "profile_id": profile_id,
            "profile_sha256": sha256_json(profile),
            "model_generation_id": generation,
            "cache_compatibility_key": profile["cache"]["compatibility_key"],
            "activated_at": self.clock(),
        }
        state.setdefault("roles", {})[role] = entry
        self._write_atomic(self.state_file, canonical_json(state) + b"\n", 0o600)
        self._append_history({"event": "activate", "role": role, "previous": previous, "current": entry, "at": self.clock()})
        return entry

    def rollback(self, role: str) -> dict[str, Any]:
        if role not in ROLES:
            raise RegistryError("invalid role")
        events = []
        if self.history_file.exists():
            for line in self.history_file.read_text(encoding="utf-8").splitlines():
                try:
                    obj = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if obj.get("event") == "activate" and obj.get("role") == role:
                    events.append(obj)
        if not events:
            raise RegistryError("no activation history")
        previous = events[-1].get("previous")
        if not isinstance(previous, dict) or not previous.get("profile_id"):
            raise RegistryError("no previous profile available")
        return self.activate(role, previous["profile_id"], required_conformance=True)

    def active(self, role: str) -> dict[str, Any] | None:
        if role not in ROLES:
            raise RegistryError("invalid role")
        return self._state().get("roles", {}).get(role)

    def safe_status(self) -> dict[str, Any]:
        state = self._state()
        profiles = self.list_profiles()
        return {
            "ok": True,
            "build_id": BUILD_ID,
            "profile_count": len(profiles),
            "profiles": [
                {
                    "profile_id": p["profile_id"],
                    "role": p["role"],
                    "engine": p["engine"]["name"],
                    "model_id": p["model"]["model_id"],
                    "context_window": p["model"]["context_window"],
                    "conformance": p["conformance"]["status"],
                    "profile_sha256": sha256_json(p),
                    "cache_compatibility_key": p["cache"]["compatibility_key"],
                }
                for p in profiles
            ],
            "active_roles": state.get("roles", {}),
        }
