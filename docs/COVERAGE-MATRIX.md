# Coverage Matrix

> Status: **Phase 04 revision (2026-12-08)** (§6: Git history, submodules, LFS and local links per source). Supersedes the Phase 00 final-review revision. This matrix describes the
> coverage the platform *does* provide under its constraints: **no builds, no execution of repository code, no network
> during scanning**. It mirrors the adapters' coverage tables (`scanner/engine/adapters/*.py`), which feed the coverage
> report returned with every result (ADR-023). Hypotheses H-16, H-16b and H-17 were checked in Phase 03. The outcomes
> are recorded in the cells, with the evidence in
> [reviews/PHASE-03-IMPLEMENTATION-REPORT.md](reviews/PHASE-03-IMPLEMENTATION-REPORT.md).

## 1. Legend

| Value | Meaning | Effect on the tool's status |
|---|---|---|
| **FULL** | The tool analyses this content with the capability its pinned edition is designed to provide. | — |
| **REDUCED** | The tool analyses it, but with documented loss caused by the platform constraints (missing lockfile, no dependency binaries, offline resolution, few vendored rules or policies, experimental language support, files skipped or not parsed). | `LIMITED` |
| **UNAVAILABLE** | The content is in the tool's domain but cannot be analysed here (e.g. needs a build or a renderer). | `LIMITED` |
| **—** | Outside the tool's domain. The tool is not responsible for this content (it may still report findings there). | none |

A tool whose domain contains no detected content is `NOT_APPLICABLE`. Any `REDUCED`/`UNAVAILABLE` entry for detected
content makes the tool `LIMITED`, so the analysis can be at best `PARTIAL` (ARCHITECTURE §5.1). A tool that did not
finish turns all its planned subjects into `UNAVAILABLE`. Content in no tool's coverage becomes a **Gap** line.

**Edition limitations** apply to every analysis, whatever the content. They are listed in the result's `limitations`
for every tool that ran (`backend/app/coverage/matrix.py`, Phase 03), but they do **not** change a tool's status:
- Semgrep CE analyses each file on its own: no cross-file (inter-file) dataflow, a commercial feature.
- SonarQube Community Build analyses the main branch only. Outside a Git working tree its secret detection reads only
  files of the languages it analysed (scanner warning observed in Phase 03); secrets are Gitleaks' domain (§2), so
  SonarQube claims no `secrets` coverage. Since 26.11 it ships no Ruby/Rust/Scala analyzers and no advanced
  Java/Python reliability rules; it never covered C/C++/Objective-C/Swift and other commercial-only languages.
- Trivy only reports what its vulnerability database knows at the DB date shown with the results.
- Automated scanning is not a security certification. A `COMPLETED` result means "all selected tools ran with full
  coverage", not "no vulnerabilities". Every result carries that notice.

## 2. Responsibility model

| Category | Coverage sentinel (domain owner) | Rationale |
|---|---|---|
| SAST, all programming languages | **Semgrep CE** | Broadest language list. Any detected programming language Semgrep cannot analyse is recorded as a gap here. |
| Code quality + SAST, Community Build languages | **SonarQube** | Domain = languages Community Build supports, including those that need a build here. |
| Dependencies (SCA) | **Trivy** | Domain = recognized manifests and lockfiles. |
| Infrastructure as Code | **Checkov** | Domain = IaC file types. |
| Secrets | **Gitleaks** | Domain = every text file (and history when enabled). |

## 3. Programming languages (SAST / quality)

Semgrep levels follow the **pinned rule pack** (`semgrep-rules@a5ad1714f00c`): the rule count per language at that
commit is the H-16 evidence. A language with no rule is `UNAVAILABLE` for Semgrep, whatever its parser supports.

| Language | SonarQube CB (CLI, no build) | Semgrep CE (vendored rules) | Notes |
|---|---|---|---|
| Python | FULL | FULL (337 rules) | |
| JavaScript / TypeScript / JSX / Vue | **UNAVAILABLE**: SonarJS needs a Node.js bridge server listening on a TCP port; tool sandboxes deny `bind` (ADR-029; ADR-030 approved as option C) | FULL (173 JS + 32 TS rules) | Not a SAST gap (Semgrep), but SonarQube's quality rules are missing: such analyses are at best `PARTIAL`. |
| CSS / SCSS / Less | **UNAVAILABLE** (SonarJS, as above) | — | |
| Go | FULL | FULL (78) | |
| PHP | FULL | FULL (65) | |
| Kotlin | **REDUCED**: dependency binaries (`sonar.java.libraries`) are not available without a build | FULL (14) | |
| Java | **UNAVAILABLE**: compiled classes are required (`sonar.java.binaries`); Java files are excluded via `sonar.exclusions` | FULL (124) | No empty-directory workaround (ADR-023). |
| C# | **UNAVAILABLE**: needs SonarScanner for .NET; the CLI does not support C# | FULL (52) | |
| VB.NET | **UNAVAILABLE**: needs SonarScanner for .NET | **UNAVAILABLE** (not supported by Semgrep) | No SAST coverage at all: gap. |
| C | — (commercial editions only) | FULL (16) | Verified on a synthetic `.c` file (H-16). |
| C++ | — (commercial editions only) | **UNAVAILABLE**: no C++ rule in the pinned pack; the C rules do not apply to C++ files | Verified on a synthetic `.cpp` file (H-16): gap. |
| Ruby, Rust, Scala | — (removed in 26.11) | FULL (94, 10, 27) | |
| Swift | — (commercial only) | **REDUCED**: 4 vendored rules | H-16. |
| Solidity, OCaml, Bash, Clojure, HTML | — (HTML: see below) | **REDUCED**: experimental language support (50, 24, 6, 5, 6 rules) | |
| Lua, XML | — (XML: see below) | **REDUCED**: one vendored rule | |
| Elixir, Apex | — | **UNAVAILABLE**: Semgrep CE cannot parse them (Pro engine only) | Gap. |
| Dart, R, Julia | — | **UNAVAILABLE**: no rule in the pinned pack | Gap. |
| HTML / XML | FULL | REDUCED (as above) | JavaScript embedded in HTML is SonarJS (off). |
| Flex | FULL | **UNAVAILABLE** (not supported by Semgrep) | |
| Any other file type | — | — | Not counted as a programming language by the inventory. |

Files Semgrep skips (over 5 MB) or only partly analyses (syntax error, 30 s per-file timeout, memory) add a `REDUCED`
`large-files` or `parse-errors` row. `nosemgrep` comments do not hide findings (`--disable-nosem`): the findings are
marked `suppressed_in_source`. `NOSONAR` markers are counted and reported as `REDUCED` `inline-suppressions` for
SonarQube.

## 4. Infrastructure as Code

| Content | Checkov 3.4.11 | SonarQube CB | Semgrep CE | Notes |
|---|---|---|---|---|
| Terraform (HCL) | FULL. Remote modules are **not downloaded**: `REDUCED` `terraform-remote-module` when remote `module` sources are detected | FULL | FULL (364 rules) | |
| CloudFormation | FULL | FULL | — | |
| Kubernetes manifests | FULL | FULL | — | Semgrep's YAML rules still report findings; no coverage is claimed. |
| Helm charts (`Chart.yaml`) | **UNAVAILABLE**: needs the `helm` binary, which renders templates and fetches remote dependencies; not installed | — (not claimed) | — | Gap. H-17 evidence for SonarQube in the Phase 03 report. |
| Kustomize (`kustomization.yaml`) | **UNAVAILABLE**: needs the `kustomize` binary; not installed | — | — | Gap. |
| Dockerfile | FULL | FULL | — | Semgrep's Dockerfile rules still report findings. |
| ARM templates | FULL | FULL | — | |
| Bicep | FULL | — | — | |
| Serverless framework | FULL | — | — | |
| AWS CDK (`cdk.json`) | **UNAVAILABLE**: needs synthesis (execution of repository code) | — | — | Gap. |
| GitHub Actions workflows | FULL (7 built-in policies) | — | — | |
| Azure Pipelines (`azure-pipelines.yml`) | **REDUCED**: 4 built-in policies, on jobs and stages only (top-level `steps` are not checked) | — | — | H-17: verified with a container job using `:latest`. |
| GitLab CI (`.gitlab-ci.yml`) | **REDUCED**: 3 built-in policies | — | — | |
| Bitbucket Pipelines | **REDUCED**: 1 built-in policy | — | — | |
| Ansible playbooks | FULL (8 built-in policies) | — (not claimed) | — | H-17: verified, Checkov reports on a synthetic playbook. |
| Terraform plan JSON | — (the `terraform_plan` framework is not enabled; plans are never generated) | — | — | Not detected by the inventory: a documented limitation, not reported per analysis. |

Repository Checkov configuration (`.checkov.yaml`) is never loaded (ADR-018). `#checkov:skip` comments are honoured
by Checkov, and the skipped checks are reported as findings with `suppressed_in_source`. Files Checkov cannot parse
add a `REDUCED` `parse-errors` row.

## 5. Dependencies (SCA) — Trivy `fs`, offline scan

| Ecosystem | File(s) | Coverage | Notes |
|---|---|---|---|
| Node.js | `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `bun.lock` | FULL | |
| Node.js | `package.json` only | **UNAVAILABLE** | Trivy `fs` does not use `package.json`. A lockfile is needed. |
| Python | `poetry.lock`, `Pipfile.lock`, `uv.lock` | FULL | |
| Python | `requirements.txt` | FULL when every entry is pinned (`==`). **REDUCED** when an entry is not pinned | Conservative: unpinned entries are not resolved offline. Trivy's own behaviour for them was not measured (H-16b open). |
| Java | `*gradle.lockfile`, `*.sbt.lock` | FULL | Resolved locally. |
| Java | `pom.xml` | **REDUCED** | Dependencies are not resolved offline (no Maven repository access during scans; a `pom.xml` can name arbitrary repositories). |
| Java | `build.gradle` without lockfile | **UNAVAILABLE** | |
| Java archives | `*.jar`, `*.war`, `*.ear` | **UNAVAILABLE** | Skipped: the Java index DB is not fetched (ADR-031). |
| Go | `go.mod` | FULL | |
| .NET | `packages.lock.json`, `packages.config`, `*.deps.json`, `*Packages.props` | FULL | |
| .NET | `*.csproj` only | **UNAVAILABLE** | |
| PHP | `composer.lock` | FULL | |
| Ruby | `Gemfile.lock` | FULL | |
| Rust | `Cargo.lock` | FULL | |
| Dart / Swift / Elixir / C++ (conan) / Julia | `pubspec.lock` / `Podfile.lock`, `Package.resolved` / `mix.lock` / `conan.lock` / `Manifest.toml` | FULL | |
| Vulnerability DB | — | **REDUCED** `vulnerability-db` when the DB is older than 7 days (with its age) | Without a usable DB Trivy does not run: `FAILED` with "vulnerability DB update needed". Repository `.trivyignore` and `trivy.yaml` are never loaded (ADR-018). |
| Licences | (Trivy licence scanner) | Off by default (Q-06). When enabled per analysis, a `licenses` row is added. | |
| Other vendored binaries (Go binaries) | — | — | Not covered by `fs` mode. |

## 6. Secrets — Gitleaks

| Scope | Coverage | Notes |
|---|---|---|
| Working tree (all files) | FULL | Platform rules and allowlist only: repository `.gitleaks.toml` and `.gitleaksignore` are never loaded (ADR-018). Values are redacted at the source. |
| Files over 50 MB | **REDUCED** `oversized-files` (count) | Skipped with `--max-target-megabytes`. |
| `gitleaks:allow` markers | **REDUCED** `inline-suppressions` (count) | Gitleaks has no option to ignore them, so the lines they mark are not scanned; the count is always reported. |
| Git history (git sources, opt-in) | FULL up to 500 commits. **REDUCED** when the history is longer than the cap | *Implemented (Phase 04):* `--depth 500` when the history scan is requested, depth 1 otherwise (Q-02). Repository `.gitattributes` cannot hide files from the history diff (ADR-033 item 8). History is not available for ZIP or local sources. |
| Submodules | **UNAVAILABLE** | Never fetched (SECURITY §5.2). *Phase 04:* when a root `.gitmodules` declares submodules, the analysis lists "Git submodules declared (n): their content was not fetched and was not analysed" in its limitations. |
| Git LFS objects | **UNAVAILABLE** | git-lfs is not installed and smudge is disabled; pointer files are scanned as the small text files they are. *Phase 04:* LFS pointer files are counted and listed in the limitations ("the stored objects were not fetched and were not analysed"). |
| Local-directory links and special files | Not copied | Skipped by the local copy (never followed) and counted in the analysis timeline (`skipped_links`, `skipped_special`). |

Semgrep's secret rules and SonarQube's secret detection also report findings (kind `SECRET`, value never stored);
duplicates on the same line are merged by the conservative correlation pass (ADR-032).

## 7. Classification examples

Every row is a test (FT-CLS-02, Phase 03): `scanner/tests/test_coverage_examples.py` writes the content, runs the
inventory and each adapter's applicability and coverage plan, and checks the statuses below;
`backend/tests/test_classification.py` (`test_coverage_matrix_examples`) checks the resulting analysis state. The
clean, vulnerable and SonarQube-down rows also run with the real tools (`make test-tools`). The Java Maven row was
corrected by that test: Semgrep is `LIMITED` there, because `pom.xml` is XML.

| Repository content | Selected | Statuses | Result |
|---|---|---|---|
| Python app with `poetry.lock`, Dockerfile | all | Gitleaks S, Semgrep S, Trivy S, Checkov S, SonarQube S | **COMPLETED** |
| Python-only code, no IaC, no dependency file (Phase 03 clean fixture) | all | Gitleaks S, Semgrep S, SonarQube S, Trivy and Checkov N/A | **COMPLETED** (edition limitations listed) |
| Python + JavaScript app with lockfiles, Terraform, Kubernetes (Phase 03 vulnerable fixture) | all | SonarQube **L** (JavaScript unavailable), others S | **PARTIAL** |
| Java Maven app (`pom.xml`) | all | Semgrep **L** (`pom.xml` is XML: one vendored rule), Trivy **L** (pom.xml offline), SonarQube **L** (Java unavailable), Gitleaks S, Checkov N/A | **PARTIAL** |
| Node app with `package.json` only, no IaC | all | Trivy **L** (no lockfile), SonarQube **L** (JavaScript unavailable), others S, Checkov N/A | **PARTIAL** |
| Go service, SonarQube container down | all | SonarQube **F**, others S | **PARTIAL** |
| Terraform only | Checkov only | Checkov S, others NOT_SELECTED | **COMPLETED** |
| Images only (no text content any tool covers) | all | all NOT_APPLICABLE | **FAILED** (no applicable scanner) |
| Clone fails (401) | all | — | **FAILED** |

S = SUCCEEDED, L = LIMITED, F = FAILED, N/A = NOT_APPLICABLE.
