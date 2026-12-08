"""SonarQube adapter: SonarScanner CLI against the platform's SonarQube (ADR-007, ADR-023).

The backend creates the temporary project ``dsp-<analysisId>`` and a *project analysis token*
before the scan and hands them over in ``ScanRequest``; the scanner never holds an admin
credential. The token is passed in the environment (``SONAR_TOKEN``), never in argv.

* platform settings only: ``-Dproject.settings=`` points at the platform file, so a repository
  ``sonar-project.properties`` (host URL, exclusions, project key...) is never read (ADR-018);
* the tool may connect to TCP port 9000 only (Landlock): SonarQube on the internal network;
* no build, no bytecode: Java files are excluded (no ``sonar.java.binaries`` workaround,
  ADR-023) and reported ``UNAVAILABLE``;
* the bundled JRE is used (no JRE provisioning) and no Node.js is provisioned: SonarJS needs a
  Node.js bridge *listening* on a TCP port, and tool sandboxes deny ``bind`` (ADR-029). JS, TS
  and CSS are therefore excluded through their suffix settings and reported ``UNAVAILABLE``
  (ADR-030, proposed, describes a confined bridge on one fixed port);
* secrets are Gitleaks' domain (COVERAGE-MATRIX section 2): SonarQube's secret findings are
  reported, but no ``secrets`` coverage is claimed. Outside a Git working tree its secret
  sensor reads only files of the languages it detected (scanner warning, Phase 03): that is an
  edition limitation listed with every result (backend ``coverage/matrix.py``);
* the scanner only uploads the report: the backend follows the Compute Engine task (its id comes
  from ``report-task.txt``) and fetches issues, measures and the quality gate.
"""

from __future__ import annotations

import asyncio
import os
import re
from collections.abc import Mapping
from typing import ClassVar, Final

from dsp_common.contracts import Category, CoverageEntry, FakeScenario
from engine.adapters.base import (
    Applicability,
    Command,
    ParsedResult,
    ToolContext,
    read_regular_file,
)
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
    tool_versions,
)
from engine.inventory import Inventory
from engine.sandbox.runner import RunOutcome, SandboxRunner

SCANNER_HOME: Final = TOOLS_ROOT / "sonar-scanner"
SONAR_URL: Final = os.environ.get("DSP_SONAR_SCANNER_URL", "http://sonarqube:9000/sonarqube")
SONAR_PORT: Final = 9000
REPORT_TASK: Final = "report-task.txt"
NO_TARGET_EXIT: Final = 198  # synthetic: SonarQube was not available for this analysis
MAX_REPORT_TASK_BYTES: Final = 16 * 1024
_TASK_ID: Final = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
JVM_OPTS: Final = (
    "-Xmx1024m", "-Xss4m", "-XX:+UseSerialGC", "-XX:-UsePerfData",
    "-XX:CompressedClassSpaceSize=128m", "-XX:ReservedCodeCacheSize=128m",
    "-XX:MaxMetaspaceSize=384m",
)  # fmt: skip
_SONARJS: Final = (
    "SonarJS needs a Node.js bridge server listening on a TCP port; tool sandboxes deny bind "
    "(ADR-029, ADR-030 proposed)"
)
# SonarJS file suffixes set to values no file has: the JavaScript/TypeScript/CSS sensor finds no
# input and never starts Node.js (Phase 03 trial). Includes JS embedded in HTML and YAML.
SONARJS_OFF: Final = (
    "-Dsonar.javascript.file.suffixes=.dsp-off-js",
    "-Dsonar.typescript.file.suffixes=.dsp-off-ts",
    "-Dsonar.css.file.suffixes=.dsp-off-css",
    "-Dsonar.javascript.css.additional.file.suffixes=.dsp-off-css2",
    "-Dsonar.javascript.html.file.suffixes=.dsp-off-html",
    "-Dsonar.javascript.yaml.file.suffixes=.dsp-off-yaml",
)
EXCLUSIONS: Final = "**/*.java,**/*.jar,**/*.class,**/*.war,**/*.ear"

TABLE: Final[dict[str, Level]] = {
    **dict.fromkeys(("python", "go", "php", "html", "xml", "flex"), (FULL, None)),
    "kotlin": (
        REDUCED,
        "dependency binaries (sonar.java.libraries) are not available without a build",
    ),
    "java": (UNAVAILABLE, "compiled classes are required (no build, ADR-023); Java files excluded"),
    "csharp": (UNAVAILABLE, "needs SonarScanner for .NET (not the CLI)"),
    "vbnet": (UNAVAILABLE, "needs SonarScanner for .NET (not the CLI)"),
    "javascript": (UNAVAILABLE, _SONARJS),
    "typescript": (UNAVAILABLE, _SONARJS),
    "css": (UNAVAILABLE, _SONARJS),
}
IAC_TABLE: Final[dict[str, Level]] = dict.fromkeys(
    ("terraform", "cloudformation", "kubernetes", "dockerfile", "arm"), (FULL, None)
)


class SonarQubeAdapter(ToolAdapter):
    id: ClassVar[str] = "sonarqube"
    display_name: ClassVar[str] = "SonarQube Community Build"
    categories: ClassVar[frozenset[Category]] = frozenset(
        {Category.SAST, Category.QUALITY, Category.IAC, Category.SECRETS}
    )
    default_timeout_seconds: ClassVar[int] = 1800
    version_key: ClassVar[str] = "sonar-scanner"
    # Two JVMs (launcher and scanner engine) reserve code cache, metaspace and heap.
    address_space_bytes: ClassVar[int | None] = 8 * GIB
    # SonarScanner downloads the analyzers it needs into the job's home (tmpfs). The pinned
    # SonarJS plugin is 128.5 MB and is fetched whenever YAML or HTML is present, even with the
    # JavaScript sensor off (ADR-030): the 64 MiB default stopped it (Phase 03, ADR-032).
    file_size_bytes: ClassVar[int | None] = 256 * 1024**2

    def applicability(self, inv: Inventory, scenario: FakeScenario | None) -> Applicability:
        if any(TABLE.get(s) for s in inv.languages) or any(IAC_TABLE.get(s) for s in inv.iac):
            return Applicability(True)
        return Applicability(False, "no language or IaC type SonarQube Community Build analyses")

    def coverage_plan(self, inv: Inventory, scenario: FakeScenario | None) -> list[CoverageEntry]:
        entries = coverage_from(inv.languages, TABLE) + coverage_from(inv.iac, IAC_TABLE)
        suppressed = inv.signals.get("nosonar", 0)
        if suppressed:
            entries.append(
                CoverageEntry(
                    subject="inline-suppressions",
                    level=REDUCED,
                    reason=f"{suppressed} NOSONAR marker(s) in the repository: SonarQube does "
                    "not raise issues on those lines",
                )
            )
        return entries

    def build_command(self, ctx: ToolContext) -> Command:
        assert ctx.sonar is not None
        java = str(SCANNER_HOME / "jre" / "bin" / "java")
        jar = f"sonar-scanner-cli-{self.version}.jar"
        engine_opts = " ".join((*JVM_OPTS, f"-Djava.io.tmpdir={ctx.tmp}"))
        key = ctx.sonar.project_key
        return Command(
            argv=[
                java,
                *JVM_OPTS,
                f"-Djava.io.tmpdir={ctx.tmp}",
                f"-Duser.home={ctx.home}",
                f"-Dscanner.home={SCANNER_HOME}",
                "-cp",
                str(SCANNER_HOME / "lib" / jar),
                "org.sonarsource.scanner.cli.Main",
                f"-Dsonar.host.url={SONAR_URL}",
                f"-Dsonar.projectKey={key}",
                f"-Dsonar.projectName={key}",
                f"-Dsonar.projectBaseDir={ctx.src}",
                "-Dsonar.sources=.",
                f"-Dsonar.working.directory={ctx.work_dir / 'scannerwork'}",
                f"-Dproject.settings={CONFIG_DIR / 'sonar-project.properties'}",
                f"-Dsonar.userHome={ctx.home / 'sonar'}",
                "-Dsonar.scanner.skipJreProvisioning=true",
                f"-Dsonar.scanner.javaExePath={java}",
                f"-Dsonar.scanner.javaOpts={engine_opts}",
                "-Dsonar.scanner.skipNodeProvisioning=true",
                f"-Dsonar.scanner.metadataFilePath={ctx.out_dir / REPORT_TASK}",
                "-Dsonar.scm.disabled=true",
                "-Dsonar.qualitygate.wait=false",
                f"-Dsonar.exclusions={EXCLUSIONS}",
                *SONARJS_OFF,
            ],
            env_extra={"SONAR_TOKEN": ctx.sonar.token, "MALLOC_ARENA_MAX": "2"},
            connect_ports=(SONAR_PORT,),
        )

    async def run(
        self, ctx: ToolContext, runner: SandboxRunner, env: Mapping[str, str], cancel: asyncio.Event
    ) -> RunOutcome:
        if ctx.sonar is None:
            return RunOutcome(NO_TARGET_EXIT, False, False, 0.0, 0)
        return await super().run(ctx, runner, env, cancel)

    def parse(self, ctx: ToolContext, outcome: RunOutcome, max_findings: int) -> ParsedResult:
        if ctx.sonar is None:
            return ParsedResult(
                valid=False, reason="SonarQube was unavailable for this analysis: not run"
            )
        failure = self.exit_failure(outcome)
        if failure is not None:
            return failure
        task_id = self._task_id(ctx)
        if task_id is None:
            return ParsedResult(valid=False, reason="no Compute Engine task in the scanner report")
        return ParsedResult(
            valid=True,
            coverage=self.coverage_plan(ctx.inventory, None),
            metadata={
                "ce_task": task_id,
                "project_key": ctx.sonar.project_key,
                "scanner": f"sonar-scanner-cli {tool_versions().get('sonar-scanner', '?')}",
            },
        )

    @staticmethod
    def _task_id(ctx: ToolContext) -> str | None:
        raw = read_regular_file(ctx.out_dir / REPORT_TASK, MAX_REPORT_TASK_BYTES)
        if raw is None or len(raw) > MAX_REPORT_TASK_BYTES:
            return None
        for line in raw.decode("utf-8", "replace").splitlines():
            key, _, value = line.partition("=")
            if key.strip() == "ceTaskId" and _TASK_ID.match(value.strip()):
                return value.strip()
        return None
