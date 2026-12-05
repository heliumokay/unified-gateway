"""Child process for isolated original-contract jsonschema validation."""
from __future__ import annotations

import json
import os
import sys

MAX_INPUT_BYTES = 6 * 1024 * 1024
MAX_OUTPUT_BYTES = 256 * 1024


def _apply_resource_limits() -> None:
    try:
        import resource

        resource.setrlimit(resource.RLIMIT_AS, (256 * 1024 * 1024, 256 * 1024 * 1024))
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        resource.setrlimit(resource.RLIMIT_NOFILE, (32, 32))
        cpu = max(1, int(os.environ.get("GATEWAY_CONTRACT_CPU_SECONDS") or "3"))
        resource.setrlimit(resource.RLIMIT_CPU, (cpu, cpu))
        try:
            resource.setrlimit(resource.RLIMIT_NPROC, (8, 8))
        except (ValueError, resource.error):
            pass
    except Exception:
        pass
    try:
        import ctypes
        import signal

        libc = ctypes.CDLL(None, use_errno=True)
        libc.prctl(1, signal.SIGKILL)
    except Exception:
        pass


def main() -> int:
    try:
        os.setsid()
    except Exception:
        pass
    _apply_resource_limits()
    raw = sys.stdin.buffer.read(MAX_INPUT_BYTES + 1)
    if len(raw) > MAX_INPUT_BYTES:
        return 2
    try:
        payload = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
        return 3
    os.environ["GATEWAY_CONTRACT_ISOLATED_CHILD"] = "1"
    from shared.tool_contract import validate_jobs_locally

    results = validate_jobs_locally(payload)
    encoded = json.dumps({"status": "ok", "results": results}, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if len(encoded) > MAX_OUTPUT_BYTES:
        return 4
    sys.stdout.buffer.write(encoded)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
