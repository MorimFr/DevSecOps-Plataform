"""API contracts shared by the backend and the scanner (ARCHITECTURE section 5, ADR-023).

Canonical analysis states, tool statuses and coverage levels are defined here once. Models
forbid unknown fields so that a contract drift fails loudly instead of being ignored.
"""

from __future__ import annotations

from enum import StrEnum
from typing import Annotated, Final, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

CONTRACT_VERSION: Final = "2"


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


class FindingKind(StrEnum):
    """What a finding is (Phase 03, section 6). Kinds are never merged with each other: a code
    smell is not a vulnerability, a security hotspot is a point to review, not a confirmed
    vulnerability, and a vulnerable dependency is not a flaw in the analysed code."""

    VULNERABILITY = "VULNERABILITY"
    BUG = "BUG"
    CODE_SMELL = "CODE_SMELL"
    SECURITY_HOTSPOT = "SECURITY_HOTSPOT"
    VULNERABLE_DEPENDENCY = "VULNERABLE_DEPENDENCY"
    MISCONFIGURATION = "MISCONFIGURATION"
    SECRET = "SECRET"  # noqa: S105 - enum label, not a secret
    LICENSE = "LICENSE"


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
    # Serialization-mode schemas (the report export, FR-EXP-01) describe written documents, so
    # a field that always appears, defaults included, is required there. Validation-mode
    # schemas (every other file in shared/schemas) are unaffected.
    model_config = ConfigDict(extra="forbid", json_schema_serialization_defaults_required=True)


class ToolSelection(Contract):
    id: ToolId
    selected: bool = True
    timeout_seconds: int | None = Field(default=None, ge=1, le=7200)
    scenario: FakeScenario | None = None


class SyntheticFile(Contract):
    path: str = Field(min_length=1, max_length=512)
    content: str = Field(default="", max_length=MAX_SYNTHETIC_FILE_CHARS)
    repeat: int = Field(default=1, ge=1, le=4096)


SourceKind = Literal["synthetic", "upload", "git", "github", "azure-devops", "local"]

# Provider names as the APIs return them, validated before any use in a URL (ST-INJ-03).
GITHUB_OWNER_PATTERN: Final = r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$"
GITHUB_REPO_PATTERN: Final = r"^[A-Za-z0-9._-]{1,100}$"  # "." and ".." refused below
ADO_ORG_PATTERN: Final = r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,48}[A-Za-z0-9])?$"
# No leading or trailing space or dot (pydantic patterns have no look-around).
ADO_NAME_PATTERN: Final = r"^[A-Za-z0-9_-](?:[A-Za-z0-9 ._-]{0,62}[A-Za-z0-9_-])?$"
LOCAL_ALIAS_PATTERN: Final = r"^[a-z0-9][a-z0-9_-]{0,31}$"

_SOURCE_FIELDS: Final[dict[str, tuple[frozenset[str], frozenset[str]]]] = {
    # kind: (required fields, optional fields)
    "synthetic": (frozenset(), frozenset({"files"})),
    "upload": (frozenset({"upload_id"}), frozenset()),
    "git": (frozenset({"url"}), frozenset({"ref", "history", "credential"})),
    "github": (frozenset({"owner", "repo"}), frozenset({"ref", "history"})),
    "azure-devops": (
        frozenset({"organization", "project", "repository"}),
        frozenset({"ref", "history"}),
    ),
    "local": (frozenset({"alias"}), frozenset({"path"})),
}


class GitCredential(Contract):
    """Temporary clone credential (Q-03, ADR-009/010): acquisition only.

    Never logged (``repr=False``), never stored after the job is created, never shown. ``basic``
    reaches git through ``GIT_ASKPASS``; ``bearer`` (Entra token, H-11) through an
    ``http.extraHeader`` entry in the git process's configuration environment.
    """

    mode: Literal["basic", "bearer"] = "basic"
    username: str = Field(default="dsp", pattern=r"^[A-Za-z0-9._@-]{1,128}$")
    secret: str = Field(min_length=1, max_length=4096, repr=False)


class SourceSpec(Contract):
    """Where the workspace snapshot comes from (ARCHITECTURE section 4.4).

    * ``synthetic`` (test mode only) writes generated files;
    * ``upload``: a ZIP received by ``POST /api/uploads``, extracted by the safe extractor;
    * ``git``: an HTTPS URL on the operator's Git-host allowlist, optional temporary credential;
    * ``github`` / ``azure-devops``: a repository picked from the provider's listing; the backend
      turns it into a ``git`` source with the session's token (the scanner never sees these);
    * ``local``: a relative path under an operator-allowlisted read-only mount.

    ``history`` asks for the Git history scan (``--depth 500``, Q-02); the default is depth 1.
    """

    kind: SourceKind
    files: list[SyntheticFile] = Field(default_factory=list, max_length=MAX_SYNTHETIC_FILES)
    upload_id: UploadId | None = None
    url: str | None = Field(default=None, min_length=12, max_length=512)
    ref: str | None = Field(default=None, min_length=1, max_length=200)
    history: bool = False
    credential: GitCredential | None = Field(default=None, repr=False)
    owner: str | None = Field(default=None, pattern=GITHUB_OWNER_PATTERN)
    repo: str | None = Field(default=None, pattern=GITHUB_REPO_PATTERN)
    organization: str | None = Field(default=None, pattern=ADO_ORG_PATTERN)
    project: str | None = Field(default=None, pattern=ADO_NAME_PATTERN)
    repository: str | None = Field(default=None, pattern=ADO_NAME_PATTERN)
    alias: str | None = Field(default=None, pattern=LOCAL_ALIAS_PATTERN)
    path: str = Field(default="", max_length=512)

    @model_validator(mode="after")
    def _fields_match_kind(self) -> SourceSpec:
        # Judged on values, not on which keys were sent: the backend sends ``model_dump_json()``
        # (every field, defaults included), so a field of another kind is refused only when it
        # holds something other than its default.
        required, optional = _SOURCE_FIELDS[self.kind]
        missing = {name for name in required if getattr(self, name) is None}
        foreign = {
            name
            for name, info in type(self).model_fields.items()
            if name != "kind"
            and name not in required | optional
            and getattr(self, name) != info.get_default(call_default_factory=True)
        }
        if missing or foreign:
            raise ValueError(f"fields do not match source kind {self.kind!r}")
        if self.repo in (".", ".."):
            raise ValueError("invalid repository name")
        return self


class LocalSourceList(Contract):
    """Aliases of the operator's read-only local-source mounts (SECURITY section 5.3)."""

    aliases: list[Annotated[str, Field(pattern=LOCAL_ALIAS_PATTERN)]] = Field(
        default_factory=list, max_length=64
    )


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


class AnalysisOptions(Contract):
    """Per-analysis options (Phase 03). Everything is off unless the user turns it on."""

    # Trivy licence scanning (Q-06): disabled by default.
    trivy_licenses: bool = False


class JobRequest(Contract):
    job_id: JobId
    source: SourceSpec
    tools: list[ToolSelection] = Field(min_length=1, max_length=16)
    global_timeout_seconds: int = Field(default=3600, ge=1, le=14400)
    egress: EgressGrant | None = None
    options: AnalysisOptions = Field(default_factory=AnalysisOptions)


SonarProjectKey = Annotated[str, Field(pattern=r"^dsp-[0-9a-f]{32}$")]


class SonarTarget(Contract):
    """The temporary SonarQube project of one analysis (ADR-007). The token is a project analysis
    token scoped to ``project_key``; it is passed to SonarScanner in its environment, never in
    argv, and the backend revokes it when the analysis is purged."""

    project_key: SonarProjectKey
    token: str = Field(min_length=16, max_length=256, repr=False)


class ScanRequest(Contract):
    """Body of ``POST /jobs/{id}/scan``: what the scan needs that only exists after acquisition."""

    sonar: SonarTarget | None = None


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
    # Pinned tool version and what the result depends on: rules commit, vulnerability DB
    # version and age, SonarQube Compute Engine task (Phase 03, section 6).
    version: str | None = Field(default=None, max_length=64)
    metadata: dict[str, str] = Field(default_factory=dict, max_length=16)


class InventorySummary(Contract):
    """What acquisition found in the snapshot (counts only, no paths or content)."""

    files: int = 0
    bytes: int = 0
    text_files: int = 0
    languages: dict[str, int] = Field(default_factory=dict, max_length=64)
    ecosystems: dict[str, int] = Field(default_factory=dict, max_length=64)
    iac: dict[str, int] = Field(default_factory=dict, max_length=32)
    # Repository content that steers a tool (inline suppressions, ignore files), counted so the
    # report can show it (ADR-018).
    signals: dict[str, int] = Field(default_factory=dict, max_length=32)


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
    inventory: InventorySummary | None = None


class Location(Contract):
    path: str = Field(max_length=1024)
    start_line: int | None = Field(default=None, ge=1)
    end_line: int | None = Field(default=None, ge=1)


class FindingSource(Contract):
    tool: ToolId
    tool_rule_id: str = Field(max_length=256)
    tool_version: str = Field(max_length=64)
    # The tool's own severity label, kept next to the normalized one (section 6).
    tool_severity: str | None = Field(default=None, max_length=32)
    # Link to the issue in the native SonarQube UI (its own origin, ADR-028).
    url: str | None = Field(default=None, max_length=512)


class PackageRef(Contract):
    """A dependency named by a lockfile or manifest (vulnerable dependencies, licences)."""

    ecosystem: str = Field(max_length=32)
    name: str = Field(max_length=256)
    version: str = Field(default="", max_length=128)
    fixed_version: str | None = Field(default=None, max_length=256)


class Finding(Contract):
    id: str = Field(max_length=64)
    fingerprint: str = Field(pattern=r"^[0-9a-f]{64}$")
    sources: list[FindingSource] = Field(min_length=1)
    category: Category
    kind: FindingKind
    severity: Severity
    title: str = Field(max_length=512)
    # Never source code, matched text or a secret value: descriptions come from rule metadata.
    description: str = Field(default="", max_length=4096)
    location: Location
    cwe: list[str] = Field(default_factory=list, max_length=16)
    cve: list[str] = Field(default_factory=list, max_length=16)
    package: PackageRef | None = None
    references: list[str] = Field(default_factory=list, max_length=8)
    # The repository marks this finding as accepted (nosemgrep, gitleaks:allow, checkov:skip,
    # NOSONAR...). Reported, never hidden (ADR-018).
    suppressed_in_source: bool = False
    # Secret findings: the rule's secret type and a masked hint, never the value.
    secret_hint: str | None = Field(default=None, max_length=64)


class JobResults(Contract):
    job_id: JobId
    phase: JobPhase
    tools: list[ToolState]
    findings: list[Finding]
    truncated: bool = False
    inventory: InventorySummary | None = None


class AdapterInfo(Contract):
    id: ToolId
    display_name: str
    version: str
    categories: list[Category]
    default_timeout_seconds: int


class VulnDbInfo(Contract):
    """The Trivy vulnerability database in the scanner's tool cache (ADR-013)."""

    present: bool
    schema_version: int | None = None
    updated_at: str | None = Field(default=None, max_length=64)
    next_update: str | None = Field(default=None, max_length=64)
    downloaded_at: str | None = Field(default=None, max_length=64)
    age_hours: float | None = None
    stale: bool = True
    digest: str | None = Field(default=None, max_length=80)
    error: str | None = Field(default=None, max_length=200)


class VulnDbUpdateRequest(Contract):
    """Maintenance: fetch the Trivy DB through the gateway's maintenance window (ADR-013/021)."""

    egress: EgressGrant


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
    # Landlock ABI used to confine tool processes (0: unavailable). Below ``sandbox_min_abi``
    # the worker refuses every job (SANDBOX_UNAVAILABLE, ADR-029).
    sandbox_abi: int = 0
    sandbox_min_abi: int = 6
    vulnerability_db: VulnDbInfo | None = None


# --- Backend public API (browser) -------------------------------------------------------


class CreateAnalysisRequest(Contract):
    source: SourceSpec
    tools: list[ToolSelection] | None = Field(default=None, max_length=16)
    global_timeout_seconds: int | None = Field(default=None, ge=1, le=14400)
    options: AnalysisOptions = Field(default_factory=AnalysisOptions)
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


class CoverageRow(Contract):
    """One cell of the effective coverage matrix: a subject (language, ecosystem, IaC type,
    scope) as covered by one tool in this analysis (COVERAGE-MATRIX, ADR-023)."""

    tool: ToolId
    category: Category
    subject: str = Field(max_length=64)
    level: CoverageLevel
    reason: str | None = Field(default=None, max_length=500)


class SonarSummary(Contract):
    """SonarQube's view of the analysis (ADR-007). ``project_url`` opens the native UI on its
    own origin (ADR-028); it exists only while the analysis is retained."""

    project_key: str = Field(max_length=64)
    project_url: str | None = Field(default=None, max_length=512)
    quality_gate: str | None = Field(default=None, max_length=16)
    measures: dict[str, str] = Field(default_factory=dict, max_length=32)
    counts: dict[str, int] = Field(default_factory=dict, max_length=16)


class AnalysisResults(Contract):
    id: JobId
    state: AnalysisState
    tools: list[ToolState]
    findings: list[Finding]
    truncated: bool = False
    notice: str
    # Phase 03: what was analysed and how well (never present a limited analysis as complete).
    coverage: list[CoverageRow] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)
    inventory: InventorySummary | None = None
    summary: dict[str, dict[str, int]] = Field(default_factory=dict)
    sonarqube: SonarSummary | None = None
    vulnerability_db: VulnDbInfo | None = None


class UploadAccepted(Contract):
    upload_id: UploadId
    bytes: int


class ProviderPatRequest(Contract):
    """A personal access token (fallback): kept in the session's memory only, never shown again.

    GitHub: a fine-grained PAT with Contents: read. Azure DevOps: a PAT with Code: read and the
    organization it belongs to.
    """

    token: str = Field(min_length=1, max_length=512, repr=False)
    organization: str | None = Field(default=None, pattern=ADO_ORG_PATTERN)


EXPORTED_MODELS: Final[tuple[type[BaseModel], ...]] = (
    JobRequest,
    ScanRequest,
    JobStatus,
    JobResults,
    AdapterInfo,
    WorkerHealth,
    VulnDbInfo,
    VulnDbUpdateRequest,
    LocalSourceList,
    Finding,
    CreateAnalysisRequest,
    AnalysisView,
    AnalysisResults,
    UploadAccepted,
    ProviderPatRequest,
)
