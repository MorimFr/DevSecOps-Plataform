"""API contracts shared by the backend and the scanner (ARCHITECTURE section 5, ADR-023).

Canonical analysis states, tool statuses and coverage levels are defined here once. Models
forbid unknown fields so that a contract drift fails loudly instead of being ignored.
"""

from __future__ import annotations

from enum import StrEnum
from typing import Annotated, Final, Literal

from pydantic import BaseModel, ConfigDict, Field

CONTRACT_VERSION: Final = "1"


class AnalysisState(StrEnum):
    QUEUED = "QUEUED"
    ACQUIRING = "ACQUIRING"
    SCANNING = "SCANNING"
    FINALIZING = "FINALIZING"
    COMPLETED = "COMPLETED"
    PARTIAL = "PARTIAL"
    FAILED = "FAILED"
    CANCELLED = "CANCELLED"


ACTIVE_STATES: Final = frozenset(
    {
        AnalysisState.QUEUED,
        AnalysisState.ACQUIRING,
        AnalysisState.SCANNING,
        AnalysisState.FINALIZING,
    }
)
TERMINAL_STATES: Final = frozenset(
    {
        AnalysisState.COMPLETED,
        AnalysisState.PARTIAL,
        AnalysisState.FAILED,
        AnalysisState.CANCELLED,
    }
)
# ADR-021 condition 4: no egress window may be open in these states.
NO_EGRESS_STATES: Final = frozenset({AnalysisState.SCANNING, AnalysisState.FINALIZING})


class ToolStatus(StrEnum):
    NOT_SELECTED = "NOT_SELECTED"
    NOT_APPLICABLE = "NOT_APPLICABLE"
    PENDING = "PENDING"
    RUNNING = "RUNNING"
    SUCCEEDED = "SUCCEEDED"
    LIMITED = "LIMITED"
    FAILED = "FAILED"
    TIMED_OUT = "TIMED_OUT"
    CANCELLED = "CANCELLED"


FINAL_TOOL_STATUSES: Final = frozenset(
    {
        ToolStatus.NOT_SELECTED,
        ToolStatus.NOT_APPLICABLE,
        ToolStatus.SUCCEEDED,
        ToolStatus.LIMITED,
        ToolStatus.FAILED,
        ToolStatus.TIMED_OUT,
        ToolStatus.CANCELLED,
    }
)


class CoverageLevel(StrEnum):
    FULL = "FULL"
    REDUCED = "REDUCED"
    UNAVAILABLE = "UNAVAILABLE"


class Category(StrEnum):
    SAST = "SAST"
    SCA = "SCA"
    SECRETS = "SECRETS"
    IAC = "IAC"
    QUALITY = "QUALITY"


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class JobPhase(StrEnum):
    """Scanner-side job phase. The backend maps it onto ``AnalysisState``."""

    ACQUIRING = "ACQUIRING"
    ACQUIRED = "ACQUIRED"
    SCANNING = "SCANNING"
    DONE = "DONE"
    FAILED = "FAILED"
    CANCELLED = "CANCELLED"


class FakeScenario(StrEnum):
    """Behaviours of the test adapter (Phase 02). Accepted only in test mode."""

    SUCCEED = "succeed"
    FINDINGS = "findings"
    LIMITED = "limited"
    FAIL = "fail"
    INVALID_OUTPUT = "invalid-output"
    TIMEOUT = "timeout"
    SLOW = "slow"
    NOT_APPLICABLE = "not-applicable"
    ORPHAN = "orphan"
    OUTPUT_FLOOD = "output-flood"
    MEMORY_HOG = "memory-hog"
    EGRESS_ATTEMPT = "egress-attempt"
    SECRET_PROBE = "secret-probe"  # noqa: S105 - scenario name, not a secret
    # Phase 02 review (3.3): same-UID isolation attempts from inside a tool process.
    ISOLATION_PROBE = "isolation-probe"
    SYMLINK_OUTPUT = "symlink-output"
    ORPHAN_HANG = "orphan-hang"


ToolId = Annotated[str, Field(pattern=r"^[a-z][a-z0-9-]{1,31}$")]
JobId = Annotated[str, Field(pattern=r"^[0-9a-f]{32}$")]
UploadId = Annotated[str, Field(pattern=r"^[0-9a-f]{32}$")]
# Lower-case DNS name with at least one dot whose last label starts with a letter: rejects IP
# literals, dotless names (``localhost``), ports and whitespace (gateway policy, ADR-021).
_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_TLD = r"[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?"
HOSTNAME_PATTERN: Final = rf"^(?:{_LABEL}\.)+{_TLD}$"
HostName = Annotated[str, Field(min_length=3, max_length=253, pattern=HOSTNAME_PATTERN)]

MAX_SYNTHETIC_FILES: Final = 2000
MAX_SYNTHETIC_FILE_CHARS: Final = 4_000_000


class Contract(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ToolSelection(Contract):
    id: ToolId
    selected: bool = True
    timeout_seconds: int | None = Field(default=None, ge=1, le=7200)
    scenario: FakeScenario | None = None


class SyntheticFile(Contract):
    path: str = Field(min_length=1, max_length=512)
    content: str = Field(default="", max_length=MAX_SYNTHETIC_FILE_CHARS)
    repeat: int = Field(default=1, ge=1, le=4096)


class SourceSpec(Contract):
    """Where the workspace snapshot comes from.

    ``synthetic`` (test mode only) writes generated files; ``upload`` consumes a streamed
    upload (extraction arrives with the ZIP provider in Phase 04). Git and local directories
    are added in Phase 04.
    """

    kind: Literal["synthetic", "upload"]
    files: list[SyntheticFile] = Field(default_factory=list, max_length=MAX_SYNTHETIC_FILES)
    upload_id: UploadId | None = None


class EgressGrant(Contract):
    """Acquisition egress window handed to the scanner (ADR-021)."""

    proxy_host: str = "backend"
    proxy_port: int = 3128
    target_host: HostName
    target_port: int = 443
    token: str = Field(min_length=32, max_length=128)
    # Test mode only: the probe keeps its tunnel open after reporting acquisition done
    # (ST-NET-10, RR-1) and leaves the token in the workspace (ST-NET-02).
    linger: bool = False


class JobRequest(Contract):
    job_id: JobId
    source: SourceSpec
    tools: list[ToolSelection] = Field(min_length=1, max_length=16)
    global_timeout_seconds: int = Field(default=3600, ge=1, le=14400)
    egress: EgressGrant | None = None


class CoverageEntry(Contract):
    subject: str = Field(max_length=64)
    level: CoverageLevel
    reason: str | None = Field(default=None, max_length=500)


class ToolState(Contract):
    id: ToolId
    display_name: str = Field(max_length=64)
    status: ToolStatus
    reason: str | None = Field(default=None, max_length=500)
    started_at: float | None = None
    finished_at: float | None = None
    findings: int = 0
    coverage: list[CoverageEntry] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list, max_length=32)


class JobStatus(Contract):
    job_id: JobId
    phase: JobPhase
    error_code: str | None = None
    tools: list[ToolState]
    instance_id: str
    workspace_bytes: int = 0
    acquisition_notes: list[str] = Field(default_factory=list, max_length=32)
    updated_at: float
    # True once an ended job's workspace is confirmed removed (Phase 02 review, 3.4).
    workspace_wiped: bool = False


class Location(Contract):
    path: str = Field(max_length=1024)
    start_line: int | None = Field(default=None, ge=1)
    end_line: int | None = Field(default=None, ge=1)


class FindingSource(Contract):
    tool: ToolId
    tool_rule_id: str = Field(max_length=256)
    tool_version: str = Field(max_length=64)


class Finding(Contract):
    id: str = Field(max_length=64)
    fingerprint: str = Field(pattern=r"^[0-9a-f]{64}$")
    sources: list[FindingSource] = Field(min_length=1)
    category: Category
    severity: Severity
    title: str = Field(max_length=512)
    description: str = Field(default="", max_length=4096)
    location: Location
    cwe: list[str] = Field(default_factory=list, max_length=16)
    cve: list[str] = Field(default_factory=list, max_length=16)


class JobResults(Contract):
    job_id: JobId
    phase: JobPhase
    tools: list[ToolState]
    findings: list[Finding]
    truncated: bool = False


class AdapterInfo(Contract):
    id: ToolId
    display_name: str
    version: str
    categories: list[Category]
    default_timeout_seconds: int


class WorkerHealth(Contract):
    status: Literal["ok"]
    service: Literal["scanner"]
    instance_id: str
    active_job: JobId | None
    workspaces_mounted: bool
    workspace_free_bytes: int
    test_mode: bool
    # Workspace entries that belong to no live job and could not be removed yet. While > 0
    # the worker refuses new jobs (WORKSPACE_RESIDUAL).
    residual_workspaces: int = 0
    # Landlock ABI used to confine tool processes (0: unavailable; tools then cannot run).
    sandbox_abi: int = 0


# --- Backend public API (browser) -------------------------------------------------------


class CreateAnalysisRequest(Contract):
    source: SourceSpec
    tools: list[ToolSelection] | None = Field(default=None, max_length=16)
    global_timeout_seconds: int | None = Field(default=None, ge=1, le=14400)
    # Test mode only: open an acquisition window for this host and run the egress probe.
    egress_probe_host: HostName | None = None
    egress_probe_linger: bool = False
    # Test mode only: create the ``dsp-<id>`` SonarQube project/token at finalization, so the
    # confirmed cleanup on discard/expiry can be verified end to end (Phase 02 review, 3.1).
    sonar_probe: bool = False


class AnalysisView(Contract):
    id: JobId
    state: AnalysisState
    error_code: str | None = None
    created_at: float
    updated_at: float
    terminal_at: float | None = None
    retention_expires_at: float | None = None
    retention_seconds_left: int | None = None
    tools: list[ToolState]
    findings: int = 0
    timeline: list[str] = Field(default_factory=list)
    version: int = 0


class AnalysisResults(Contract):
    id: JobId
    state: AnalysisState
    tools: list[ToolState]
    findings: list[Finding]
    truncated: bool = False
    notice: str


class UploadAccepted(Contract):
    upload_id: UploadId
    bytes: int


EXPORTED_MODELS: Final[tuple[type[BaseModel], ...]] = (
    JobRequest,
    JobStatus,
    JobResults,
    AdapterInfo,
    WorkerHealth,
    Finding,
    CreateAnalysisRequest,
    AnalysisView,
    AnalysisResults,
    UploadAccepted,
)
