"""Scanner worker configuration, read once from the environment (no secrets here)."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

GIB = 1024**3
MIB = 1024**2


def _int(name: str, default: int, low: int, high: int) -> int:
    raw = os.environ.get(name)
    value = default if raw is None or raw == "" else int(raw)
    if not low <= value <= high:
        raise ValueError(f"{name} out of range [{low}, {high}]")
    return value


@dataclass(frozen=True, slots=True)
class WorkerConfig:
    workspaces: Path = Path("/workspaces")
    # Repository snapshot cap (ARCHITECTURE section 12, NFR-PERF-07).
    workspace_quota_bytes: int = 1 * GIB
    upload_max_bytes: int = 200 * MIB
    upload_ttl_seconds: int = 900
    max_pending_uploads: int = 2
    test_mode: bool = False
    backend_service: str = "backend"
    verifier_path: Path = Path("/run/secrets/worker_secret_sha256")
    # Per tool process (SECURITY section 5.4). The address-space cap keeps a runaway tool far
    # below the container limit, so the worker survives it.
    tool_address_space_bytes: int = 1536 * MIB
    tool_cpu_seconds: int = 3600
    tool_nofile: int = 4096
    tool_max_output_bytes: int = 64 * MIB
    max_findings_per_tool: int = 10_000
    acquisition_timeout_seconds: int = 600
    # Operator-allowlisted host directories, each mounted read-only at <root>/<alias>
    # (SECURITY section 5.3). Nothing else of the host is reachable.
    local_sources_root: Path = Path("/mnt/sources")
    max_request_bytes: int = 32 * MIB


def load_config() -> WorkerConfig:
    return WorkerConfig(
        workspaces=Path(os.environ.get("DSP_WORKSPACES", "/workspaces")),
        workspace_quota_bytes=_int("DSP_WORKSPACE_QUOTA_BYTES", 1 * GIB, MIB, 4 * GIB),
        upload_max_bytes=_int("DSP_UPLOAD_MAX_BYTES", 200 * MIB, 1, 1 * GIB),
        test_mode=os.environ.get("DSP_TEST_MODE", "") == "1",
        backend_service=os.environ.get("DSP_BACKEND_SERVICE", "backend"),
        tool_address_space_bytes=_int(
            "DSP_TOOL_ADDRESS_SPACE_BYTES", 1536 * MIB, 64 * MIB, 8 * GIB
        ),
        tool_max_output_bytes=_int("DSP_TOOL_MAX_OUTPUT_BYTES", 64 * MIB, MIB, GIB),
        acquisition_timeout_seconds=_int("DSP_ACQUISITION_TIMEOUT_SECONDS", 600, 5, 3600),
    )
