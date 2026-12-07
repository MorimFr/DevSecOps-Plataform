# Testing Strategy

> Status: **Draft — Phase 00**. Defines how every phase is verified. Phase-specific test lists are in
> [IMPLEMENTATION-PLAN.md](IMPLEMENTATION-PLAN.md).

## 1. Principles

- **Security behaviour is tested like functionality.** Every control in SECURITY.md has at least one automated
  negative test.
- **Deterministic by default.** Unit and contract tests never touch the network or real tools. They use recorded
  tool outputs (golden files) and fakes. Real tools run only in integration/E2E suites.
- **Test fixtures are ours.** Vulnerable sample projects and malicious archives live in `tests/fixtures/`, are
  created by us, and are never fetched at test time.
- **Fake clock** for anything time-based (retention, token expiry, timeouts).
- **The pyramid:** many unit tests, solid contract tests per adapter, fewer integration tests, a small set of E2E
  journeys.

## 2. Test levels

| Level | Scope | Tooling | Runs |
|---|---|---|---|
| Static | Lint, format, types, Dockerfile lint, secret scan of our repo | Ruff, mypy, ESLint, Prettier, `tsc --noEmit`, Hadolint, Gitleaks (dogfood) | Every change |
| Unit (backend/scanner) | Pure logic: validation, masking, fingerprinting, dedup, state machine, retention, redaction, URL/IP checks, ZIP extractor | pytest, hypothesis | Every change |
| Unit (frontend) | Components, hooks, i18n completeness, theme persistence | Vitest, Testing Library | Every change |
| Adapter contract | Each `ScannerAdapter`: command construction (argv snapshot), applicability, parsing of recorded outputs → normalized findings, error classification | pytest + golden files per tool version | Every change. Golden files regenerated on tool upgrades |
| Provider contract | GitHub/ADO API clients against recorded HTTP fixtures (respx); OAuth flow state/PKCE handling | pytest, respx | Every change |
| Integration | Real scanner image with real tools on fixture repos; backend ↔ scanner worker API; SonarQube bootstrap/project lifecycle | pytest + Docker Compose test profile | Per PR / before phase gate |
| E2E | Browser journeys over the full stack | Playwright | Before phase gate / release |
| Security | Malicious-input corpus, SSRF matrix, header checks, container hardening assertions, canary-secret leakage, egress audit | pytest, Playwright, scripted `docker inspect`, OWASP ZAP baseline (free) | Before phase gate / release |
| Performance | Footprint and duration budgets (REQUIREMENTS NFR-PERF) | Scripted runs with `docker stats` sampling | Phase 08 / release |
| Accessibility | axe checks in both themes, keyboard navigation | @axe-core/playwright | Phase 06+, release |

## 3. Coverage targets

| Package | Line coverage | Notes |
|---|---|---|
| `backend/findings`, `backend/sessions`, `backend/analyses`, `scanner/acquisition`, `scanner/sandbox` | ≥ 90 % | Security-critical. Branch coverage reported. |
| Other backend/scanner packages | ≥ 80 % | |
| Frontend | ≥ 70 % | Logic-heavy hooks and utilities ≥ 85 %. |

Coverage is a floor, not a goal. Mutation testing (mutmut) is optional for `findings/` and `acquisition/`.

## 4. Fixtures

| Fixture | Content | Used by |
|---|---|---|
| `fixtures/repos/polyglot-vuln` | Small project (Python, JS/TS, Java sources, Dockerfile, Terraform, K8s YAML, lockfiles with known-vulnerable versions, fake secrets with known patterns) | Integration, E2E, dedup |
| `fixtures/repos/clean` | Small project with no expected findings | False-positive baseline |
| `fixtures/repos/hostile-config` | `sonar-project.properties` with an external `sonar.host.url`, permissive `.gitleaks.toml`, `.checkov.yaml` skipping everything, `.trivyignore`, `.semgrepignore` | T-07 tests |
| `fixtures/repos/symlinks` | Symlinks to `/etc/passwd`, `/proc/self/environ`, `/run/secrets/*`, `../..` | T-06 tests |
| `fixtures/repos/hooks` | Repository with hooks, LFS pointers, submodules, `.gitattributes` filters | T-08 tests (served by a local test git HTTP server) |
| `fixtures/archives/*` | Zip Slip (`../`, absolute, drive-letter, backslash), symlink entries, hardlinks, high-ratio bomb, nested bomb, 200k tiny entries, encrypted entries, truncated/corrupt, non-ZIP with a `.zip` name | T-01, T-02 |
| `fixtures/tool-outputs/<tool>/<version>/*.json` | Recorded raw outputs (incl. empty, error, huge, unicode/HTML-injection strings) | Adapter contract tests |
| `fixtures/http/github`, `fixtures/http/ado` | Recorded API responses (pagination, rate limit, 401/403/404) | Provider contract tests |

Fake secrets use obviously fake but pattern-valid values and are allowlisted in our own Gitleaks config by path.

## 5. Security test catalogue

### 5.1 Input handling
- **ZIP:** each archive in the corpus is rejected or safely extracted. Nothing is written outside the destination
  (assert via a sentinel directory and a filesystem diff). Limits trigger at the documented thresholds. Extraction
  memory stays below the cap.
- **Git:** refs like `--upload-pack=x`, `-b`, `a..b`, `a b`, `refs/heads/../x`, unicode control characters are
  rejected. Hooks never run (a hook writes a sentinel file; assert it is absent). The symlink fixture checks out
  symlinks as plain files. LFS smudge is not executed. Submodules are not fetched.
- **Local dir:** traversal payloads (`..`, encoded `%2e%2e`, absolute, symlink escape, Windows-style separators)
  rejected.
- **Argument injection:** property-based tests (hypothesis) on the argv builders. No user value ever becomes an
  option.

### 5.2 SSRF matrix
URLs resolving to: `127.0.0.1`, `::1`, `0.0.0.0`, `10/8`, `172.16/12`, `192.168/16`, `169.254.169.254`,
`100.64/10`, `fc00::/7`, `::ffff:127.0.0.1`, decimal/octal/hex IP encodings, Docker service names (`sonarqube`,
`postgres`, `backend`), a DNS name that rebinds between resolution and connect (test DNS server), HTTP→internal
redirects, `file://`, `ssh://`, `git://`, `ext::`, userinfo URLs, non-443 ports. All must be rejected, and the
rebinding case must connect only to the pinned IP.

### 5.3 Web
- Host header not in the allowlist → 400 (nginx and backend).
- State-changing request without the custom header, with a cross-site `Origin` or `Sec-Fetch-Site: cross-site`
  → 403.
- No `Access-Control-Allow-*` headers on any response.
- CSP and security headers present on every HTML response.
- XSS payload corpus in finding fields renders inert in the UI (Playwright: no dialog, no script execution) and in
  HTML/PDF exports (assert escaped output, no `<script>`, no external URLs, no `javascript:`).
- The WeasyPrint fetcher blocks `http(s)://`, `file://` and `data:` beyond inline images.

### 5.4 Secrets and logging
- **Canary secrets:** generate unique tokens per test run and inject them as the OAuth access token, a PAT, the Sonar
  token, a clone credential, and a secret inside a scanned file. Run full flows including failure paths (clone 401,
  tool crash, timeout, cancel). Assert the canaries never appear in container logs, exported reports (except masked
  forms), HTTP responses, the workspace after purge, or `/proc/*/cmdline` snapshots taken during tool execution.
- Masking: secret findings in UI/API/exports show only the masked form.

### 5.5 Container hardening assertions
A scripted check (`docker inspect` + `docker compose config`) asserts per service: non-root user, `CapDrop` contains
`ALL` with no `CapAdd`, `no-new-privileges`, read-only rootfs where specified, memory/CPU/PID limits set, no Docker
socket mount, no privileged mode, published ports only `127.0.0.1:3000`, and network membership exactly as in
ARCHITECTURE §3.2. It fails the build on drift.

### 5.6 Egress audit (Phase 08)
Run a full analysis with packet capture/DNS logging on the `egress` network. The allowed destinations are the Git
host of the analysed repository, provider APIs, and (only during "Update databases") the Trivy DB registry. Anything
else fails the audit or must be documented as residual.

### 5.7 Retention and purge
With a fake clock: the result is available at 59:59 and gone at 60:00 + purge latency. Discard purges immediately.
Purge is idempotent. A purge failure is retried. After a forced kill of backend/scanner, the startup sweep removes
workspaces, `intake/` and `dsp-*` Sonar projects (verified via the Sonar Web API and a filesystem listing).

## 6. Scanner adapter test protocol

For each adapter and each pinned tool version:
1. **Command snapshot:** argv/env/cwd for representative contexts (asserts telemetry flags, explicit config, cwd
   outside the repository).
2. **Parsing:** golden raw outputs → expected normalized findings (severity mapping, paths relative and POSIX,
   masking applied).
3. **Error classification:** exit codes and stderr samples → `failed`/`timed_out`/`succeeded with findings`.
4. **Applicability:** fixture trees → `skipped` with a reason where expected.
5. **Integration:** a real run on `polyglot-vuln` produces at least the expected finding set (by rule ID/location), a
   tolerance list for tool-version drift.
6. **Cancellation:** cancel mid-run → the process group is gone within 10 s, and no orphan processes remain
   (`ps` check).

## 7. Frontend tests

- i18n: a script fails if any key exists in `en` but not in `pt-BR` (or vice versa), and no hard-coded user-facing
  string is allowed (ESLint rule).
- Theme/language persistence: localStorage contains only `theme` and `language`.
- SSE progress rendering, the PARTIAL banner, the retention countdown, discard confirmation, the cancel flow.
- Responsive snapshots at 360, 768, 1280 and 1920 px (Playwright screenshots, reviewed manually on changes).

## 8. E2E journeys (Playwright)

1. ZIP upload → all tools → consolidated + per-tool views → export JSON/HTML/PDF → discard.
2. Git URL (local test git server in the test profile) → cancel during Semgrep → CANCELLED, workspace purged.
3. Local directory → Sonar unavailable (stopped) → PARTIAL with Sonar failed and the other tools succeeded.
4. Settings: switch to pt-BR + light mode, reload, preferences persist.
5. GitHub and Azure DevOps: provider contract tests use recorded fixtures. A **manual** acceptance checklist runs
   against real test accounts (real OAuth cannot be automated safely without storing credentials).

## 9. Quality gates

| Gate | Required |
|---|---|
| Every change | Static + unit + contract tests green, coverage floors held |
| Phase gate | All of the above + integration + the phase's security tests + the phase acceptance criteria in IMPLEMENTATION-PLAN.md + owner approval |
| Release v1.0.0 | Everything + E2E + egress audit + hardening assertions + performance budgets + accessibility checks + dogfood scan of our own images with zero unreviewed High/Critical findings |

## 10. Test commands (planned)

```
make lint        # ruff, mypy, eslint, tsc, hadolint
make test        # unit + contract (no network)
make test-int    # compose test profile, real tools
make test-e2e    # playwright against the compose stack
make test-sec    # security suites + hardening assertions
make check       # lint + test (pre-commit gate)
```
