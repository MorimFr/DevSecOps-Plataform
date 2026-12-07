# Coverage Matrix

> Status: **Phase 00 — final review revision (2026-12-07)**. This matrix describes the coverage the platform
> *can* provide under its constraints: **no builds, no execution of repository code, no network during scanning**.
> It is the source of truth for adapter `coverage_plan()` declarations and for the coverage report shown in the UI and
> in every export (ADR-023). Cells marked [H-xx] are hypotheses to confirm in Phase 03.

## 1. Legend

| Value | Meaning | Effect on the tool's status |
|---|---|---|
| **FULL** | The tool analyses this content with the capability its pinned edition is designed to provide. | — |
| **REDUCED** | The tool analyses it, but with documented loss caused by the platform constraints (missing lockfile, no dependency binaries, offline resolution, truncated history, experimental language support). | `LIMITED` |
| **UNAVAILABLE** | The content is in the tool's domain but cannot be analysed here (e.g. needs a build). | `LIMITED` |
| **—** | Outside the tool's domain. The tool is not responsible for this content. | none |

A tool whose domain contains no detected content is `NOT_APPLICABLE`. Any `REDUCED`/`UNAVAILABLE` entry for detected
content makes the tool `LIMITED`, so the analysis can be at best `PARTIAL` (ARCHITECTURE §5.1).

**Edition limitations** apply to every analysis, whatever the content. They are always listed in the report's
"Limitations" section, but they do **not** by themselves change a tool's status:
- Semgrep CE performs single-file (intra-file) analysis. Cross-file dataflow is a commercial feature.
- SonarQube Community Build has no branch analysis. Since 26.11 it ships no Ruby/Rust/Scala analyzers and no advanced
  Java/Python reliability rules. It never covered C/C++/Objective-C/Swift and other commercial-only languages.
- Trivy only reports what its vulnerability database knows at the DB timestamp shown in the report.
- Automated scanning is not a security certification. A `COMPLETED` result means "all selected tools ran with full
  coverage", not "no vulnerabilities".

## 2. Responsibility model

| Category | Coverage sentinel (domain owner) | Rationale |
|---|---|---|
| SAST, all programming languages | **Semgrep CE** | Broadest language list. Any detected programming language Semgrep cannot analyse is recorded as a gap here. |
| Code quality + SAST, Community Build languages | **SonarQube** | Domain = languages Community Build supports, including those that need a build here. |
| Dependencies (SCA) | **Trivy** | Domain = recognized manifests and lockfiles. |
| Infrastructure as Code | **Checkov** | Domain = IaC file types. |
| Secrets | **Gitleaks** | Domain = every text file (and history when enabled). |

## 3. Programming languages (SAST / quality)

| Language | SonarQube CB (CLI, no build) | Semgrep CE (vendored rules) | Notes |
|---|---|---|---|
| Python | FULL | FULL | |
| JavaScript / TypeScript / JSX | FULL (embedded Node.js on linux-x64/arm64) | FULL | |
| Go | FULL | FULL | |
| PHP | FULL | FULL | |
| Kotlin | **REDUCED**: dependency binaries (`sonar.java.libraries`) are strongly recommended and not available without a build | FULL | |
| Java | **UNAVAILABLE**: compiled classes are required (`sonar.java.binaries`); Java files are excluded via `sonar.exclusions` | FULL | No empty-directory workaround (ADR-023). |
| C# | **UNAVAILABLE**: needs SonarScanner for .NET; the CLI does not support C# | FULL | |
| VB.NET | **UNAVAILABLE**: needs SonarScanner for .NET | **UNAVAILABLE** (not in Semgrep's list) | No SAST coverage at all. |
| C / C++ | — (commercial editions only) | FULL | Edition limitation for SonarQube. |
| Ruby, Rust, Scala, Swift | — (removed in 26.11 / commercial only) | FULL | |
| Apex | — | REDUCED (beta) | |
| Dart, Lua, OCaml, Solidity, Bash, R, Julia, Clojure and other experimental languages | — | REDUCED (experimental) | |
| HTML / CSS / XML | FULL | REDUCED (experimental: HTML, XML) or — | |
| Flex | FULL | UNAVAILABLE | |
| Any other detected programming language | — | UNAVAILABLE | Recorded as a SAST gap. |

Semgrep's GA/beta/experimental labels come from its official supported-languages page, which describes Semgrep Code.
Their exact applicability to the Community Edition and the vendored rule pack is **[H-16]**.

## 4. Infrastructure as Code

| Content | Checkov | SonarQube CB | Semgrep CE | Notes |
|---|---|---|---|---|
| Terraform (HCL) | FULL. Remote modules are **not downloaded**, so they are REDUCED when remote `module` sources are detected | FULL | FULL | |
| Terraform plan JSON | FULL | — | — | Only if present in the source. A plan is never generated. |
| CloudFormation | FULL | FULL | — | |
| Kubernetes manifests | FULL | FULL | REDUCED (YAML experimental) | |
| Helm charts (`Chart.yaml`) | **UNAVAILABLE**: needs the `helm` binary and fetches remote dependencies by default; not installed | Kubernetes/Helm listed as supported, behaviour without a renderer **[H-17]** | — | |
| Kustomize (`kustomization.yaml`) | **UNAVAILABLE**: needs the `kustomize` binary and fetches remote resources by default; not installed | — | — | |
| Dockerfile | FULL | FULL | REDUCED (experimental) | |
| ARM templates | FULL | FULL | — | |
| Bicep | FULL | — | — | |
| Serverless framework | FULL | — | — | |
| AWS CDK | **UNAVAILABLE**: needs synthesis (execution) | — | — | |
| GitHub Actions / GitLab CI / Bitbucket / Azure Pipelines YAML | FULL (GitHub Actions, GitLab CI, Bitbucket); Azure Pipelines — | — | — | |
| Ansible | — (framework not listed in the Checkov CLI reference consulted) | Conflicting docs (IaC list vs edition table) **[H-17]** | — | Recorded as an IaC gap if detected. |

## 5. Dependencies (SCA) — Trivy `fs`, offline scan

| Ecosystem | File(s) | Coverage | Notes |
|---|---|---|---|
| Node.js | `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `bun.lock` | FULL | |
| Node.js | `package.json` only | **UNAVAILABLE** | Trivy `fs` does not use `package.json`. A lockfile is needed. |
| Python | `poetry.lock`, `Pipfile.lock`, `uv.lock` | FULL | |
| Python | `requirements.txt` | FULL for pinned entries. **REDUCED** if unpinned/transitive entries exist | Behaviour for unpinned entries **[H-16b]**. |
| Java | `*gradle.lockfile`, `*.sbt.lock` | FULL | Resolved locally. |
| Java | `pom.xml` | **REDUCED** | Needs Maven repository access to resolve dependencies; with `--offline-scan` some dependencies may be skipped. No network is allowed during scans (by design: a `pom.xml` can name arbitrary repositories). |
| Java | `build.gradle` without lockfile | **UNAVAILABLE** | |
| Go | `go.mod` | FULL | |
| .NET | `packages.lock.json`, `packages.config`, `*.deps.json`, `*Packages.props` | FULL | |
| .NET | `*.csproj` only | **UNAVAILABLE** | |
| PHP | `composer.lock` | FULL | |
| Ruby | `Gemfile.lock` | FULL | |
| Rust | `Cargo.lock` | FULL | |
| Dart / Swift / Elixir / C++ (conan) / Julia | `pubspec.lock` / `Podfile.lock`, `Package.resolved` / `mix.lock` / `conan.lock` / `Manifest.toml` | FULL | |
| Licences | (Trivy licence scanner) | Off by default (Q-06). When enabled, coverage follows the rows above. | |
| Vendored binaries (JAR/WAR, Go binaries) | — | **UNAVAILABLE** | Not covered by `fs` mode for these formats, and the Java DB is not consulted for JARs in offline scans. |

## 6. Secrets — Gitleaks

| Scope | Coverage | Notes |
|---|---|---|
| Working tree (all sources) | FULL | Text files. Binary and oversized files are skipped per Gitleaks defaults, which the adapter reports. |
| Git history (git sources, opt-in) | FULL up to 500 commits. **REDUCED** when the history is longer than the cap | Shallow clone by default (Q-02). History is not available for ZIP or local sources. |
| Submodules | **UNAVAILABLE** | Submodules are never fetched. |
| Git LFS objects | **UNAVAILABLE** | LFS smudge disabled. |

## 7. Classification examples

| Repository content | Selected | Statuses | Result |
|---|---|---|---|
| Python app with `poetry.lock`, Dockerfile | all | Gitleaks S, Semgrep S, Trivy S, Checkov S, SonarQube S | **COMPLETED** |
| Java Maven app (`pom.xml`) | all | Semgrep S, Trivy **L** (pom.xml offline), SonarQube **L** (Java unavailable), Gitleaks S, Checkov N/A | **PARTIAL** |
| Node app with `package.json` only, no IaC | all | Trivy **L** (no lockfile), others S, Checkov N/A | **PARTIAL** |
| Go service, SonarQube container down | all | SonarQube **F**, others S | **PARTIAL** |
| Terraform only | Checkov only | Checkov S, others NOT_SELECTED | **COMPLETED** |
| Images only (no text content any tool covers) | all | all NOT_APPLICABLE except Gitleaks (no text files → NOT_APPLICABLE) | **FAILED** (no applicable scanner) |
| Clone fails (401) | all | — | **FAILED** |

S = SUCCEEDED, L = LIMITED, F = FAILED.
