"""Trivy adapter: vulnerable dependencies from lockfiles, offline (COVERAGE-MATRIX section 5).

* ``trivy fs --scanners vuln`` (``vuln,license`` only when the analysis opts in, Q-06), on the
  snapshot, with ``--skip-db-update --skip-java-db-update --offline-scan``: no network at all
  during the scan (ADR-021); telemetry and version notices off;
* the vulnerability DB is the current version of the tool cache, mounted **read-only** for the
  tool (Landlock); ``--cache-backend memory`` so nothing is written to the cache;
* platform ``--config`` and an empty platform ``--ignorefile``: a repository ``trivy.yaml`` or
  ``.trivyignore`` is never read (ADR-018);
* Java archives are skipped (``--skip-files``): the Java DB is not fetched, so JAR/WAR/EAR are
  ``UNAVAILABLE`` (matrix section 5) instead of failing the run;
* no DB, or an incompatible one: the tool is ``FAILED`` and says how to update; a DB older than
  7 days: ``REDUCED`` coverage with its age.
"""

from __future__ import annotations

import asyncio
from collections.abc import Mapping
from typing import Any, ClassVar, Final

from dsp_common.contracts import (
    Category,
    CoverageEntry,
    FakeScenario,
    Finding,
    FindingKind,
    PackageRef,
    Severity,
    VulnDbInfo,
)
from engine.adapters.base import Applicability, Command, ParsedResult, ToolContext
from engine.adapters.common import (
    CONFIG_DIR,
    FULL,
    GIB,
    REDUCED,
    TOOLS_ROOT,
    UNAVAILABLE,
    Level,
    ToolAdapter,
    coverage_from,
    load_json_output,
    make_finding,
    relative_path,
    severity_of,
)
from engine.inventory import Inventory
from engine.sandbox.runner import RunOutcome, SandboxRunner
from engine.vulndb import STALE_AFTER_HOURS, VulnDbStore

REPORT: Final = "trivy.json"
DB_MISSING_EXIT: Final = 199  # synthetic: the tool was not started (no usable DB)

TABLE: Final[dict[str, Level]] = {
    **dict.fromkeys(
        (
            "npm-lockfile",
            "python-lockfile",
            "python-requirements",
            "java-gradle-lockfile",
            "scala-sbt-lockfile",
            "go-modules",
            "dotnet-lockfile",
            "php-composer",
            "ruby-bundler",
            "rust-cargo",
            "dart-pub",
            "swift-cocoapods",
            "swift-spm",
            "elixir-mix",
            "cpp-conan",
            "julia",
        ),
        (FULL, None),
    ),
    "python-requirements-unpinned": (
        REDUCED,
        "requirements entries without an exact version are not resolved offline",
    ),
    "java-maven-pom": (
        REDUCED,
        "pom.xml dependencies are not resolved offline (no Maven repository access during scans)",
    ),
    "npm-manifest-only": (UNAVAILABLE, "package.json without a lockfile: no resolved versions"),
    "java-gradle-no-lockfile": (UNAVAILABLE, "Gradle build without a lockfile"),
    "dotnet-project-only": (UNAVAILABLE, ".csproj without a lockfile"),
    "java-archives": (
        UNAVAILABLE,
        "JAR/WAR/EAR are skipped: the Java index DB is not fetched (offline scans)",
    ),
}
SEVERITY: Final = {
    "CRITICAL": Severity.CRITICAL,
    "HIGH": Severity.HIGH,
    "MEDIUM": Severity.MEDIUM,
    "LOW": Severity.LOW,
    "UNKNOWN": Severity.INFO,
}


def _str(value: object, limit: int) -> str:
    return value[:limit] if isinstance(value, str) else ""


class TrivyAdapter(ToolAdapter):
    id: ClassVar[str] = "trivy"
    display_name: ClassVar[str] = "Trivy"
    categories: ClassVar[frozenset[Category]] = frozenset({Category.SCA})
    default_timeout_seconds: ClassVar[int] = 900
    version_key: ClassVar[str] = "trivy"
    # Go runtime plus the memory-mapped DB (~2 GB).
    address_space_bytes: ClassVar[int | None] = 8 * GIB

    def __init__(self, store: VulnDbStore | None = None) -> None:
        self.store = store or VulnDbStore()

    def applicability(self, inv: Inventory, scenario: FakeScenario | None) -> Applicability:
        if any(TABLE.get(s) for s in inv.ecosystems):
            # Also with only unsupported dependency files: the run reports what it cannot do.
            return Applicability(True)
        return Applicability(False, "no dependency manifest or lockfile in the snapshot")

    def coverage_plan(self, inv: Inventory, scenario: FakeScenario | None) -> list[CoverageEntry]:
        return coverage_from(inv.ecosystems, TABLE) + self._db_entry(self.store.info())

    @staticmethod
    def _db_entry(info: VulnDbInfo) -> list[CoverageEntry]:
        if info.present and info.stale:
            age = f"{info.age_hours / 24:.0f} days" if info.age_hours is not None else "unknown"
            return [
                CoverageEntry(
                    subject="vulnerability-db",
                    level=REDUCED,
                    reason=f"vulnerability DB is stale (age {age}, limit "
                    f"{STALE_AFTER_HOURS // 24} days): recent advisories may be missing",
                )
            ]
        return []

    def extra_read_only(self, ctx: ToolContext) -> tuple[str, ...]:
        db_dir = ctx.scratch.get("db_dir")
        return (db_dir,) if db_dir else ()

    def build_command(self, ctx: ToolContext) -> Command:
        scanners = "vuln,license" if ctx.options.trivy_licenses else "vuln"
        return Command(
            argv=[
                str(TOOLS_ROOT / "bin" / "trivy"),
                "fs",
                "--cache-dir",
                ctx.scratch["db_dir"],
                "--cache-backend",
                "memory",
                "--skip-db-update",
                "--skip-java-db-update",
                "--offline-scan",
                "--disable-telemetry",
                "--skip-version-check",
                "--no-progress",
                "--quiet",
                "--scanners",
                scanners,
                "--skip-files",
                "**/*.jar,**/*.war,**/*.ear",
                "--config",
                str(CONFIG_DIR / "trivy.yaml"),
                "--ignorefile",
                str(CONFIG_DIR / "trivyignore"),
                "--format",
                "json",
                "--output",
                str(ctx.out_dir / REPORT),
                "--",
                str(ctx.src),
            ]
        )

    async def run(
        self, ctx: ToolContext, runner: SandboxRunner, env: Mapping[str, str], cancel: asyncio.Event
    ) -> RunOutcome:
        location = self.store.current()
        if location is None:
            info = self.store.info()
            ctx.scratch["db_error"] = info.error or "vulnerability DB unavailable"
            return RunOutcome(DB_MISSING_EXIT, False, False, 0.0, 0)
        ctx.scratch["db_dir"] = str(location.cache_dir)
        ctx.scratch["db_updated_at"] = location.info.updated_at or "unknown"
        ctx.scratch["db_age_hours"] = str(location.info.age_hours)
        ctx.scratch["db_stale"] = "1" if location.info.stale else ""
        return await super().run(ctx, runner, env, cancel)

    def parse(self, ctx: ToolContext, outcome: RunOutcome, max_findings: int) -> ParsedResult:
        if outcome.returncode == DB_MISSING_EXIT and "db_dir" not in ctx.scratch:
            return ParsedResult(
                valid=False,
                reason=f"{ctx.scratch.get('db_error', 'vulnerability DB unavailable')}: an "
                "administrator must run the vulnerability DB update (maintenance)",
            )
        failure = self.exit_failure(outcome)
        if failure is not None:
            return failure
        data, error = load_json_output(ctx.out_dir / REPORT)
        if error is not None:
            return ParsedResult(valid=False, reason=error)
        if not isinstance(data, dict):
            return ParsedResult(valid=False, reason="invalid output")
        results = data.get("Results") or []
        if not isinstance(results, list):
            return ParsedResult(valid=False, reason="invalid output")
        findings: list[Finding] = []
        for result in results:
            if not isinstance(result, dict):
                return ParsedResult(valid=False, reason="invalid result in output")
            findings.extend(self._result_findings(ctx, result))
        findings, truncated = self.cap(findings, max_findings)
        coverage = coverage_from(ctx.inventory.ecosystems, TABLE)
        if ctx.scratch.get("db_stale"):
            coverage += self._db_entry(
                VulnDbInfo(
                    present=True, stale=True, age_hours=_float(ctx.scratch.get("db_age_hours"))
                )
            )
        if ctx.options.trivy_licenses:
            coverage.append(CoverageEntry(subject="licenses", level=FULL))
        return ParsedResult(
            valid=True,
            findings=findings,
            coverage=coverage,
            truncated=truncated,
            metadata={
                "vulnerability_db_updated_at": ctx.scratch.get("db_updated_at", "unknown")[:64],
                "vulnerability_db_age_hours": ctx.scratch.get("db_age_hours", "unknown")[:16],
                "licenses": "on" if ctx.options.trivy_licenses else "off",
            },
        )

    def _result_findings(self, ctx: ToolContext, result: dict[str, Any]) -> list[Finding]:
        target = relative_path(result.get("Target", ""), ctx.src)
        ecosystem = _str(result.get("Type"), 32) or "unknown"
        found: list[Finding] = []
        for vuln in result.get("Vulnerabilities") or []:
            if isinstance(vuln, dict):
                found.append(self._vulnerability(target, ecosystem, vuln))
        for lic in result.get("Licenses") or []:
            if isinstance(lic, dict) and ctx.options.trivy_licenses:
                found.append(self._license(target, ecosystem, lic))
        return found

    def _vulnerability(self, target: str, ecosystem: str, vuln: dict[str, Any]) -> Finding:
        vuln_id = _str(vuln.get("VulnerabilityID"), 64) or "unknown"
        name = _str(vuln.get("PkgName"), 256) or "unknown"
        installed = _str(vuln.get("InstalledVersion"), 128)
        fixed = _str(vuln.get("FixedVersion"), 256) or None
        title = _str(vuln.get("Title"), 400) or f"{vuln_id} in {name}"
        cwe = [c for c in vuln.get("CweIDs") or [] if isinstance(c, str)]
        references = [vuln.get("PrimaryURL"), *(vuln.get("References") or [])]
        return make_finding(
            tool=self.id,
            version=self.version,
            rule=vuln_id,
            category=Category.SCA,
            kind=FindingKind.VULNERABLE_DEPENDENCY,
            severity=severity_of(_str(vuln.get("Severity"), 16), SEVERITY, Severity.INFO),
            tool_severity=_str(vuln.get("Severity"), 16),
            title=f"{vuln_id}: {title}",
            description=_str(vuln.get("Description"), 4096),
            path=target,
            cwe=cwe,
            cve=[vuln_id] if vuln_id.startswith("CVE-") else [],
            package=PackageRef(
                ecosystem=ecosystem, name=name, version=installed, fixed_version=fixed
            ),
            references=references,
        )

    def _license(self, target: str, ecosystem: str, lic: dict[str, Any]) -> Finding:
        name = _str(lic.get("Name"), 128) or "unknown"
        package = _str(lic.get("PkgName"), 256)
        category = _str(lic.get("Category"), 32) or "unknown"
        return make_finding(
            tool=self.id,
            version=self.version,
            rule=f"license:{name}",
            category=Category.SCA,
            kind=FindingKind.LICENSE,
            severity=severity_of(_str(lic.get("Severity"), 16), SEVERITY, Severity.INFO),
            tool_severity=_str(lic.get("Severity"), 16),
            title=f"License {name} ({category})" + (f" in {package}" if package else ""),
            description="Licence classification by Trivy; review it against your policy.",
            path=target,
            package=PackageRef(ecosystem=ecosystem, name=package or name),
            references=[lic.get("Link")],
        )


def _float(raw: str | None) -> float | None:
    try:
        return float(raw) if raw not in (None, "", "None") else None
    except ValueError:
        return None
