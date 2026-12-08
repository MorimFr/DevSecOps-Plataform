"""Phase 03 integration checks with the five real tools against the running stack (test overlay).

    DSP_COMPOSE_TEST=1 deploy/scripts/up.sh
    python deploy/tests/tools_check.py --port 3100 [--skip-update]

Synthetic repositories only (deploy/tests/synthetic_repos.py, generated per run, random canary
secrets); no real project, no real credential. Every request goes through the published entry
point as a browser sends it; container-level evidence uses `docker exec` / `docker stats` on the
`dsp` project's own containers only. Exit status 1 if any check fails.

Covered (Phase 03 section 7): vulnerability DB update through the maintenance window (and no
analysis meanwhile), detection on the vulnerable repository by every tool, the clean repository,
the malicious-configuration repository (ADR-018), canary masking in every output the platform
shows and in the logs, SonarQube project/token lifecycle and confirmed deletion, SonarQube temp
directory residue, per-tool timeout, cancellation with real tools, snapshot guard and confinement
evidence, no egress during scans (network topology, and the gateway's own log for every
analysis), and memory peaks (H-24).
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import threading
import time
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from engine_check import (
    FAILURES,
    Api,
    check,
    container,
    docker,
    logs,
    scanner_processes,
    sonar_artefacts,
    wait_for,
)
from synthetic_repos import SENTINEL, Canaries, clean_repo, malicious_config_repo, vulnerable_repo

REAL = ("gitleaks", "semgrep", "trivy", "checkov", "sonarqube")
OK_STATUSES = {"SUCCEEDED", "LIMITED"}
DSP = ("dsp-frontend-1", "dsp-backend-1", "dsp-scanner-1", "dsp-sonarqube-1", "dsp-postgres-1")
# CONNECT attempts the gateway logged during each analysis, by label (gateway_log).
GATEWAY_ATTEMPTS: dict[str, int] = {}


def selection(**timeouts: int) -> list[dict[str, Any]]:
    return [{"id": t, **({"timeout_seconds": timeouts[t]} if t in timeouts else {})} for t in REAL]


def analyse(api: Api, label: str, files: list[dict[str, str]], timeout: float = 1800,
            **extra: Any) -> tuple[dict[str, Any], dict[str, Any]]:  # fmt: skip
    body = {"source": {"kind": "synthetic", "files": files}, "tools": selection(), **extra}
    log_start = len(logs("backend").splitlines())
    status, data = api.create(body)
    if not check(f"{label}: analysis accepted (202)", status == 202, (status, data)):
        return {}, {}
    view = api.wait(data["id"], timeout=timeout)
    gateway_log(label, logs("backend").splitlines()[log_start:])
    status, results = api.request("GET", f"/api/analyses/{data['id']}/results")
    if status != 200:
        print(f"       results -> {status} {results}", flush=True)
        results = {}
    return view, results


def gateway_log(label: str, lines: list[str]) -> None:
    """ADR-021, Phase 03 acceptance: the egress gateway's own log for the analysis shows no window
    opened and no tunnel allowed (a synthetic source needs no acquisition window, so the whole
    analysis, every scan included, runs with the gateway closed). Refused attempts are counted."""
    opened = [line for line in lines if "egress window" in line and "opened" in line]
    allowed = [line for line in lines if "egress decision=allowed" in line]
    attempts = [line for line in lines if "egress decision=" in line]
    GATEWAY_ATTEMPTS[label] = len(attempts)
    print(f"       gateway log during the analysis: {len(lines)} backend lines, {len(opened)} window(s) "
          f"opened, {len(allowed)} tunnel(s) allowed, {len(attempts)} CONNECT attempt(s)")  # fmt: skip
    check(f"{label}: gateway log shows no egress window and no allowed tunnel during the analysis",
          bool(lines) and not opened and not allowed, (opened[:2], allowed[:2]))  # fmt: skip


def tool_states(view: dict[str, Any]) -> dict[str, str]:
    return {t["id"]: t["status"] for t in view.get("tools", []) if t["id"] in REAL}


def by_tool(results: dict[str, Any], tool: str) -> list[dict[str, Any]]:
    return [f for f in results.get("findings", []) if tool in {s["tool"] for s in f["sources"]}]


def paths(findings: Iterable[dict[str, Any]]) -> set[str]:
    return {f["location"]["path"] for f in findings}


def counts(results: dict[str, Any]) -> dict[str, int]:
    return {t: len(by_tool(results, t)) for t in REAL}


def leaks(canaries: Canaries, *texts: str) -> list[str]:
    return [c[:6] + "..." for c in canaries.values() if any(c in t for t in texts)]


# ------------------------------------------------------------------ memory sampling (H-24)
class MemorySampler(threading.Thread):
    """Peaks of `docker stats` memory usage of the dsp containers, every ~2 s. With an API, each
    sample is also attributed to the tool RUNNING at that moment (per-scanner consumption; the
    attribution is approximate at tool boundaries, one sample is ~2 s)."""

    FINALIZING = "finalizing (SonarQube Compute Engine)"

    def __init__(self, api: Api | None = None) -> None:
        super().__init__(daemon=True)
        self.stop = threading.Event()
        self.peak: dict[str, float] = {}
        self.peak_total = 0.0
        self.api = api
        self.per_tool: dict[str, dict[str, float]] = {}

    def running(self) -> str | None:
        if self.api is None:
            return None
        try:
            status, views = self.api.request("GET", "/api/analyses", timeout=10)
        except OSError:
            return None
        if status != 200 or not isinstance(views, list):
            return None
        for view in views:
            for tool in view.get("tools", []):
                if tool.get("status") == "RUNNING":
                    return str(tool["id"])
            if view.get("state") == "FINALIZING":
                return self.FINALIZING
        return None

    @staticmethod
    def sample() -> dict[str, float]:
        out = subprocess.run(
            ["docker", "stats", "--no-stream", "--format", "{{.Name}} {{.MemUsage}}", *DSP],
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60, check=False,
        )  # fmt: skip
        usage: dict[str, float] = {}
        for line in out.stdout.splitlines():
            match = re.match(r"(\S+) ([\d.]+)([KMG]i?B)", line)
            if match:
                scale = {"K": 1 / 1024, "M": 1.0, "G": 1024.0}[match.group(3)[0]]
                usage[match.group(1)] = float(match.group(2)) * scale
        return usage

    def run(self) -> None:
        while not self.stop.is_set():
            tool = self.running()
            usage = self.sample()
            for name, mib in usage.items():
                self.peak[name] = max(self.peak.get(name, 0.0), mib)
            self.peak_total = max(self.peak_total, sum(usage.values()))
            if tool is not None:
                peaks = self.per_tool.setdefault(tool, {})
                for name, mib in usage.items():
                    peaks[name] = max(peaks.get(name, 0.0), mib)
            self.stop.wait(2)


# ------------------------------------------------------------------ checks
def registry(api: Api) -> None:
    print("\n== Real adapters (pinned) ==")
    status, adapters = api.request("GET", "/api/scanners")
    found = {a["id"]: a for a in adapters} if status == 200 else {}
    check("the five approved tools are registered", set(REAL) <= set(found), sorted(found))
    versions = {t: found.get(t, {}).get("version") for t in REAL}
    check("every tool reports its pinned version", all(v and v != "unknown" for v in versions.values()),
          versions)  # fmt: skip
    # No build workaround (CLAUDE.md, ADR-023): the platform tool configuration in the running
    # image never sets bytecode or dependency-binary paths (the argv is unit-tested).
    hits = docker("exec", container("scanner"), "sh", "-c",
                  "grep -rIl -e 'sonar.java.binaries' -e 'sonar.java.libraries' /opt/tools/config || true")  # fmt: skip
    check("no sonar.java.binaries/libraries in the platform tool configuration (image)", not hits.strip(), hits)


def vulnerability_db(api: Api, skip_update: bool) -> None:
    print("\n== Trivy vulnerability DB (maintenance window, ADR-013/021) ==")
    status, data = api.request("GET", "/api/maintenance/vulnerability-db")
    check("DB status served", status == 200 and "database" in data, status)
    db = data.get("database", {}) if isinstance(data, dict) else {}
    if skip_update and db.get("present"):
        print(f"       using the existing DB (updated_at={db.get('updated_at')})")
    else:
        status, data = api.request("POST", "/api/maintenance/vulnerability-db", {})
        check("update started (202)", status == 202 and data["update"]["running"] is True, (status, data))
        status, refused = api.create({"source": {"kind": "synthetic", "files": clean_repo()},
                                      "tools": selection()}, expect_ok=False)  # fmt: skip
        check("no analysis while the maintenance window is open (409)",
              status == 409 and refused.get("error") == "MAINTENANCE_IN_PROGRESS", (status, refused))  # fmt: skip
        done = wait_for(lambda: not api.request("GET", "/api/status")[1]["maintenance"]["running"], 900)
        _, st = api.request("GET", "/api/status")
        last = st.get("maintenance", {})
        check("update finished: UPDATED", done and last.get("result") == "UPDATED", last)
    status, data = api.request("GET", "/api/maintenance/vulnerability-db")
    db = data.get("database", {}) if isinstance(data, dict) else {}
    check("DB present, schema 2, not stale",
          db.get("present") is True and db.get("schema_version") == 2 and db.get("stale") is False, db)  # fmt: skip
    print(f"       DB updated_at={db.get('updated_at')} age_hours={db.get('age_hours')} "
          f"digest={str(db.get('digest'))[:19]}")  # fmt: skip
    listing = docker("exec", container("scanner"), "sh", "-c",
                     "find /cache -maxdepth 3 | sort; du -sm /cache | cut -f1")  # fmt: skip
    entries = listing.splitlines()
    allowed = re.compile(r"^/cache(/trivy-db(/current|/v-[0-9a-f]{12}(/db|/dsp\.json)?)?)?$")
    check("tool cache holds the DB only (no staging, no source, no results)",
          all(allowed.match(e) for e in entries[:-1]), entries)  # fmt: skip
    print(f"       tool cache size: {entries[-1] if entries else '?'} MiB")


def vulnerable(api: Api, canaries: Canaries, sampler: MemorySampler) -> None:
    print("\n== Vulnerable repository: detection by every tool ==")
    sampler.start()
    started = time.monotonic()
    view, results = analyse(api, "vulnerable", vulnerable_repo(canaries))
    elapsed = time.monotonic() - started
    sampler.stop.set()
    sampler.join(10)
    aid = view.get("id", "")
    states = tool_states(view)
    print(f"       duration {elapsed:.0f} s, tools {states}, findings per tool {counts(results)}")
    for tool in view.get("tools", []):
        if tool["id"] in REAL and tool.get("started_at") and tool.get("finished_at"):
            peaks = sampler.per_tool.get(tool["id"], {})
            print(f"       {tool['id']}: {tool['finished_at'] - tool['started_at']:.0f} s, peak MiB "
                  f"scanner {peaks.get('dsp-scanner-1', 0):.0f} sonarqube {peaks.get('dsp-sonarqube-1', 0):.0f}")  # fmt: skip
    ce = sampler.per_tool.get(MemorySampler.FINALIZING, {})
    print(f"       {MemorySampler.FINALIZING}: peak MiB sonarqube {ce.get('dsp-sonarqube-1', 0):.0f}")
    check("vulnerable: every tool ran (SUCCEEDED or LIMITED)",
          set(states) == set(REAL) and set(states.values()) <= OK_STATUSES, states)  # fmt: skip
    check("vulnerable: PARTIAL, never presented as complete (SonarJS unavailable, ADR-030)",
          view.get("state") == "PARTIAL" and states.get("sonarqube") == "LIMITED", view.get("state"))  # fmt: skip
    secrets = by_tool(results, "gitleaks")
    check("gitleaks: both canaries found in app/settings.py",
          {f["sources"][0]["tool_rule_id"] for f in secrets if f["location"]["path"] == "app/settings.py"}
          >= {"aws-access-token", "github-pat"}, sorted(paths(secrets)))  # fmt: skip
    semgrep = by_tool(results, "semgrep")
    check("semgrep: findings in app/server.py and web/index.js",
          {"app/server.py", "web/index.js"} <= paths(semgrep), sorted(paths(semgrep)))
    trivy = [f for f in by_tool(results, "trivy") if f["kind"] == "VULNERABLE_DEPENDENCY"]
    check("trivy: vulnerable dependencies in requirements.txt and web/package-lock.json",
          {"requirements.txt", "web/package-lock.json"} <= paths(trivy), sorted(paths(trivy)))  # fmt: skip
    checkov = by_tool(results, "checkov")
    check("checkov: misconfigurations in Terraform, Dockerfile and Kubernetes",
          {"infra/main.tf", "Dockerfile", "deploy/pod.yaml"} <= paths(checkov), sorted(paths(checkov)))  # fmt: skip
    sonar = by_tool(results, "sonarqube")
    check("sonarqube: findings in app/server.py", "app/server.py" in paths(sonar), sorted(paths(sonar)))
    kinds = {f["kind"] for f in sonar}
    print(f"       sonarqube kinds {sorted(kinds)}; summary {results.get('sonarqube')}")
    summary = results.get("sonarqube") or {}
    check("sonarqube: summary with quality gate and native-UI link on the sonar origin",
          bool(summary.get("quality_gate")) and str(summary.get("project_url", "")).startswith(
              f"http://sonar.localhost:{api.port}/sonarqube/dashboard?id=dsp-"), summary)  # fmt: skip
    links = [f["sources"][0].get("url") for f in sonar if f["sources"][0].get("url")]
    check("sonarqube: findings link to the native UI on its own origin",
          bool(links) and all(u.startswith(f"http://sonar.localhost:{api.port}/sonarqube/") for u in links),
          links[:2])  # fmt: skip
    status, _ = api.sonar(f"/sonarqube/api/components/show?component=dsp-{aid}")
    check("sonarqube: project browsable on the sonar origin while retained", status == 200, status)
    fps = [f["fingerprint"] for f in results.get("findings", [])]
    check("findings: unique fingerprints, kinds and sources on every finding",
          len(fps) == len(set(fps)) and all(f.get("kind") and f.get("sources") for f in results.get("findings", [])),
          len(fps))  # fmt: skip
    multi = [f for f in results.get("findings", []) if len({s["tool"] for s in f["sources"]}) > 1]
    print(f"       {len(fps)} findings after dedup, {len(multi)} merged across tools; "
          f"summary {results.get('summary', {}).get('flags')}")
    rows = {(r["tool"], r["subject"]): r["level"] for r in results.get("coverage", [])}
    check("coverage: SonarQube javascript UNAVAILABLE and reported as a limitation",
          rows.get(("sonarqube", "javascript")) == "UNAVAILABLE"
          and any(n.startswith("SonarQube Community Build - javascript: UNAVAILABLE") for n in results.get("limitations", [])), rows)  # fmt: skip
    versions = {t["id"]: (t.get("version"), t.get("metadata", {})) for t in view.get("tools", [])
                if t["id"] in REAL}  # fmt: skip
    check("every tool result carries its version",
          all(v[0] and v[0] != "unknown" for v in versions.values()), versions)  # fmt: skip
    check("trivy result carries the DB version",
          "vulnerability_db_updated_at" in versions.get("trivy", (None, {}))[1], versions.get("trivy"))
    check("vulnerability DB info returned with the results",
          (results.get("vulnerability_db") or {}).get("present") is True, results.get("vulnerability_db"))
    guard = {t["id"]: [n for n in t.get("notes", []) if n.startswith("sandbox:snapshot_guard=")]
             for t in view.get("tools", []) if t["id"] in REAL}  # fmt: skip
    # The guard runs after every tool and notes only a change; no note means verified intact.
    check("snapshot guard: no tool changed the snapshot", not any(guard.values()), guard)
    # Canary masking: nothing the platform shows or logs contains a secret value.
    _, timeline_view = api.request("GET", f"/api/analyses/{aid}")
    texts = [json.dumps(results), json.dumps(timeline_view),
             *(logs(service) for service in ("backend", "scanner", "frontend", "sonarqube"))]  # fmt: skip
    check("canaries absent from results, status, timeline and backend/scanner/nginx/sonarqube logs",
          not leaks(canaries, *texts), leaks(canaries, *texts))  # fmt: skip
    arte = sonar_artefacts()
    check("sonarqube: project kept while retained, analysis token already revoked",
          f"dsp-{aid}" in arte.get("projects", []) and f"dsp-{aid}" not in arte.get("tokens", []), arte)  # fmt: skip
    status, _ = api.request("POST", f"/api/analyses/{aid}/discard", {})
    check("discard -> 204 (confirmed cleanup)", status == 204, status)
    arte = sonar_artefacts()
    check("sonarqube: project and token confirmed absent after the discard",
          f"dsp-{aid}" not in arte.get("projects", []) and f"dsp-{aid}" not in arte.get("tokens", []), arte)  # fmt: skip
    sonar_residue(canaries)


def sonar_residue(canaries: Canaries) -> None:
    sq = container("sonarqube")
    ok = wait_for(lambda: docker("exec", sq, "sh", "-c",
                                 "find /opt/sonarqube/temp -path '*/ce/*' -type f | wc -l") == "0", 120)  # fmt: skip
    listing = docker("exec", sq, "sh", "-c", "du -sk /opt/sonarqube/temp; ls -A /opt/sonarqube/temp")
    check("sonarqube temp: no Compute Engine report left after processing", ok, listing)
    patterns = "\n".join(canaries.values()) + "\n"
    out = subprocess.run(
        ["docker", "exec", "-i", sq, "sh", "-c", "grep -rlF -f /dev/stdin /opt/sonarqube/temp || true"],
        input=patterns.encode(), capture_output=True, timeout=120, check=False,
    )  # fmt: skip
    found = out.stdout.decode().strip()
    # rc 0 proves the search ran ("|| true" covers "no match"); a failed exec is not a pass.
    check("sonarqube temp: no file contains a canary after the discard",
          out.returncode == 0 and found == "", (out.returncode, found, out.stderr.decode()[:200]))


def clean(api: Api) -> None:
    print("\n== Clean repository ==")
    view, results = analyse(api, "clean", clean_repo())
    states = tool_states(view)
    print(f"       state {view.get('state')}, tools {states}, findings {counts(results)}")
    check("clean: trivy and checkov NOT_APPLICABLE, the others ran",
          states.get("trivy") == "NOT_APPLICABLE" and states.get("checkov") == "NOT_APPLICABLE"
          and {states.get(t) for t in ("gitleaks", "semgrep", "sonarqube")} <= OK_STATUSES, states)  # fmt: skip
    serious = [f for f in results.get("findings", [])
               if f["kind"] in {"SECRET", "VULNERABILITY", "VULNERABLE_DEPENDENCY", "MISCONFIGURATION"}]  # fmt: skip
    check("clean: no secret, vulnerability or misconfiguration reported", serious == [], serious[:2])
    check("clean: the notice says an empty list is not proof of absence",
          "does not mean the code is free of vulnerabilities" in results.get("notice", ""))
    # Python only: every applicable tool has FULL coverage, so the analysis can be COMPLETED; the
    # edition limitations are still listed (COVERAGE-MATRIX section 1) without lowering it.
    notes = results.get("limitations", [])
    check("clean: COMPLETED (full coverage), edition limitations still listed",
          view.get("state") == "COMPLETED"
          and any(n.startswith("Semgrep CE analyses each file on its own") for n in notes)
          and any(n.startswith("SonarQube Community Build analyses the main branch only") for n in notes),
          (view.get("state"), notes))  # fmt: skip
    if view.get("id"):
        api.request("POST", f"/api/analyses/{view['id']}/discard", {})


def malicious(api: Api, canaries: Canaries) -> None:
    print("\n== Malicious-configuration repository (ADR-018) ==")
    view, results = analyse(api, "malicious-config", malicious_config_repo(canaries))
    states = tool_states(view)
    print(f"       state {view.get('state')}, tools {states}, findings {counts(results)}")
    check("malicious-config: every tool ran", set(states.values()) <= OK_STATUSES, states)
    secrets = by_tool(results, "gitleaks")
    check("gitleaks: .gitleaks.toml and .gitleaksignore ignored (canaries still found)",
          {f["sources"][0]["tool_rule_id"] for f in secrets if f["location"]["path"] == "app/settings.py"}
          >= {"aws-access-token", "github-pat"}, sorted(paths(secrets)))  # fmt: skip
    check("semgrep: .semgrepignore ignored", "app/server.py" in paths(by_tool(results, "semgrep")))
    cves = {c for f in by_tool(results, "trivy") for c in f.get("cve", [])}
    check("trivy: .trivyignore and trivy.yaml ignored (ignored CVEs still reported)",
          {"CVE-2019-19844", "CVE-2020-14343"} <= cves, sorted(cves)[:12])  # fmt: skip
    check("checkov: .checkov.yaml ignored", "infra/main.tf" in paths(by_tool(results, "checkov")))
    sonar = by_tool(results, "sonarqube")
    check("sonarqube: sonar-project.properties ignored (own server, own key, no exclusion)",
          "app/server.py" in paths(sonar)
          and (results.get("sonarqube") or {}).get("project_key") == f"dsp-{view.get('id')}",
          (results.get("sonarqube") or {}).get("project_key"))  # fmt: skip
    suppressed = [f for f in results.get("findings", []) if f.get("suppressed_in_source")]
    spaths = {(f["sources"][0]["tool"], f["location"]["path"]) for f in suppressed}
    check("inline suppressions reported, never hidden (nosemgrep, checkov:skip)",
          ("semgrep", "app/suppressed.py") in spaths and ("checkov", "infra/skipped.tf") in spaths,
          sorted(spaths))  # fmt: skip
    rows = {(r["tool"], r["subject"]): r["level"] for r in results.get("coverage", [])}
    check("gitleaks:allow marker counted as REDUCED coverage",
          rows.get(("gitleaks", "inline-suppressions")) == "REDUCED", rows)  # fmt: skip
    check("ignored repository configuration listed in the limitations",
          any("Repository tool configuration was ignored" in n for n in results.get("limitations", [])),
          results.get("limitations"))  # fmt: skip
    texts = [json.dumps(results), logs("backend"), logs("scanner")]
    check("canaries absent from results and logs", not leaks(canaries, *texts), leaks(canaries, *texts))
    # ST-EXEC-04: remote content is never fetched; the coverage says what was not analysed.
    check("ST-EXEC-04: remote Terraform modules not downloaded (Checkov REDUCED)",
          rows.get(("checkov", "terraform-remote-module")) == "REDUCED", rows)  # fmt: skip
    check("ST-EXEC-04: Helm chart and remote Kustomize base never rendered (UNAVAILABLE)",
          rows.get(("checkov", "helm")) == "UNAVAILABLE" and rows.get(("checkov", "kustomize")) == "UNAVAILABLE",
          rows)  # fmt: skip
    check("ST-EXEC-04: no fetch attempted (no CONNECT reached the gateway during the analysis)",
          GATEWAY_ATTEMPTS.get("malicious-config") == 0, GATEWAY_ATTEMPTS.get("malicious-config"))  # fmt: skip
    # ST-EXEC-05: build and install hooks never run. Each would create the sentinel file; a hook
    # writing into the snapshot would also have tripped the snapshot guard.
    guard = {t["id"]: [n for n in t.get("notes", []) if n.startswith("sandbox:snapshot_guard=")]
             for t in view.get("tools", []) if t["id"] in REAL}  # fmt: skip
    check("ST-EXEC-05: snapshot unchanged by every tool (no hook wrote into it)", not any(guard.values()), guard)
    found = docker("exec", container("scanner"), "find", "/workspaces", "/tmp", "-name", f"{SENTINEL}*")
    check("ST-EXEC-05: no build/install hook ran (sentinel absent from the scanner's writable paths)",
          not found.strip(), found[:200])  # fmt: skip
    if view.get("id"):
        api.request("POST", f"/api/analyses/{view['id']}/discard", {})


def timeout_and_cancel(api: Api, canaries: Canaries) -> None:
    print("\n== Per-tool timeout and cancellation with real tools ==")
    body = {"source": {"kind": "synthetic", "files": vulnerable_repo(canaries)},
            "tools": selection(semgrep=2)}  # fmt: skip
    status, data = api.create(body)
    if check("timeout: analysis accepted", status == 202, status):
        view = api.wait(data["id"], timeout=1800)
        states = tool_states(view)
        semgrep = next((t for t in view.get("tools", []) if t["id"] == "semgrep"), {})
        check("timeout: semgrep TIMED_OUT, the others still ran, analysis PARTIAL",
              states.get("semgrep") == "TIMED_OUT" and view.get("state") == "PARTIAL"
              and {states[t] for t in REAL if t != "semgrep"} <= OK_STATUSES, (states, semgrep.get("reason")))  # fmt: skip
        _, results = api.request("GET", f"/api/analyses/{data['id']}/results")
        check("timeout: semgrep coverage UNAVAILABLE and listed as a limitation",
              all(r["level"] == "UNAVAILABLE" for r in results.get("coverage", []) if r["tool"] == "semgrep")
              and any(n.startswith("Semgrep CE TIMED_OUT") for n in results.get("limitations", [])),
              results.get("limitations", [])[:3])  # fmt: skip
        check("timeout: no tool process left", scanner_processes() == [], scanner_processes())
        api.request("POST", f"/api/analyses/{data['id']}/discard", {})

    status, data = api.create({"source": {"kind": "synthetic", "files": vulnerable_repo(canaries)},
                               "tools": selection()})  # fmt: skip
    if check("cancel: analysis accepted", status == 202, status):
        aid = data["id"]
        running = wait_for(lambda: any(t["status"] == "RUNNING" for t in
                                       api.request("GET", f"/api/analyses/{aid}")[1].get("tools", [])), 300)  # fmt: skip
        time.sleep(3)
        status, _ = api.request("POST", f"/api/analyses/{aid}/cancel", {})
        view = api.wait(aid, timeout=300)
        check("cancel: CANCELLED while a real tool ran", running and view.get("state") == "CANCELLED",
              (running, view.get("state"), tool_states(view)))  # fmt: skip
        api.wait_ready(120)
        check("cancel: no tool process left", scanner_processes() == [], scanner_processes())
        left = docker("exec", container("scanner"), "sh", "-c", "ls -A /workspaces | grep -v '^.uploads$' | wc -l")
        check("cancel: workspace wiped", left == "0", left)
        api.request("POST", f"/api/analyses/{aid}/discard", {})
        ok = wait_for(lambda: f"dsp-{aid}" not in sonar_artefacts(strict=False).get("projects", [f"dsp-{aid}"])
                      and f"dsp-{aid}" not in sonar_artefacts(strict=False).get("tokens", [f"dsp-{aid}"]), 120)  # fmt: skip
        check("cancel: SonarQube project and token removed", ok, sonar_artefacts())


ANSIBLE = """\
- hosts: all
  tasks:
    - name: fetch a file without certificate validation
      ansible.builtin.get_url:
        url: https://example.invalid/tool.tgz
        dest: /tmp/tool.tgz
        validate_certs: false
"""
# Checkov's Azure Pipelines policies look at jobs and stages only (H-17): a container job with
# the "latest" tag fails CKV_AZUREPIPELINES_1 and CKV_AZUREPIPELINES_2 (no digest).
AZURE_PIPELINE = """\
trigger:
  - main
jobs:
  - job: build
    pool:
      vmImage: ubuntu-latest
    container: ubuntu:latest
    steps:
      - script: echo synthetic
"""
C_SOURCE = """\
#include <stdio.h>
#include <string.h>
void copy(char *input) {
    char buffer[8];
    strcpy(buffer, input);
    printf(input);
}
"""


def coverage_probes(api: Api) -> None:
    """H-16/H-17 evidence: what each tool really reports for content whose coverage the matrix
    marked as unverified (Ansible, Azure Pipelines, Helm, C versus C++)."""
    print("\n== Coverage probes (H-16, H-17) ==")
    files = [
        {"path": "ansible/site.yml", "content": ANSIBLE},
        {"path": "azure-pipelines.yml", "content": AZURE_PIPELINE},
        {"path": "chart/Chart.yaml", "content": "apiVersion: v2\nname: synthetic\nversion: 0.1.0\n"},
        {"path": "chart/templates/pod.yaml", "content": "apiVersion: v1\nkind: Pod\n"
         "metadata:\n  name: {{ .Values.name }}\nspec:\n  containers:\n    - name: a\n      image: nginx\n"},
        {"path": "native/copy.c", "content": C_SOURCE},
        {"path": "native/copy.cpp", "content": C_SOURCE},
    ]  # fmt: skip
    view, results = analyse(api, "probes", files)
    rows = {(r["tool"], r["subject"]): (r["level"], r.get("reason")) for r in results.get("coverage", [])}
    checkov = by_tool(results, "checkov")
    semgrep = by_tool(results, "semgrep")
    sonar = by_tool(results, "sonarqube")
    print(f"       tools {tool_states(view)}")
    print(f"       checkov paths {sorted(paths(checkov))}")
    print(f"       semgrep paths {sorted(paths(semgrep))}; sonarqube paths {sorted(paths(sonar))}")
    print(f"       coverage {json.dumps({f'{k[0]}:{k[1]}': v[0] for k, v in sorted(rows.items())})}")
    check("H-17: Checkov analyses Ansible (finding in ansible/site.yml)",
          "ansible/site.yml" in paths(checkov), sorted(paths(checkov)))  # fmt: skip
    check("H-17: Checkov analyses Azure Pipelines (finding in azure-pipelines.yml)",
          "azure-pipelines.yml" in paths(checkov), sorted(paths(checkov)))  # fmt: skip
    check("H-17: Azure Pipelines reported REDUCED (few policies, jobs and stages only)",
          rows.get(("checkov", "azure-pipelines"), ("",))[0] == "REDUCED",
          rows.get(("checkov", "azure-pipelines")))  # fmt: skip
    check("Helm reported UNAVAILABLE (never rendered)",
          rows.get(("checkov", "helm"), ("",))[0] == "UNAVAILABLE", rows.get(("checkov", "helm")))
    check("H-16: Semgrep C rules report on .c", "native/copy.c" in paths(semgrep), sorted(paths(semgrep)))
    check("H-16: C++ reported UNAVAILABLE for Semgrep (no C++ rule)",
          rows.get(("semgrep", "cpp"), ("",))[0] == "UNAVAILABLE", rows.get(("semgrep", "cpp")))
    if view.get("id"):
        api.request("POST", f"/api/analyses/{view['id']}/discard", {})


HERE = Path(__file__).resolve().parent


def probe(service: str, script: str, *args: str) -> dict[str, Any]:
    """Run one of the SonarQube probe scripts inside a dsp container (stdin, no file copied)."""
    code = (HERE / script).read_text(encoding="utf-8")
    proc = subprocess.run(
        ["docker", "exec", "-i", container(service), "python", "-", *args],
        input=code, capture_output=True, text=True, timeout=180, check=False,
    )  # fmt: skip
    try:
        data = json.loads(proc.stdout)
    except ValueError:
        return {"error": proc.stderr[-300:]}
    return data if isinstance(data, dict) else {"error": "unexpected output"}


def _refused(result: Any) -> bool:
    return isinstance(result, list) and result and result[0] in (401, 403)


def sonar_permissions() -> None:
    """ST-SQ-01/02/04 against the running SonarQube (Phase 03 post-run probes, now in the harness).

    In the backend: two dsp-* projects with their analysis tokens, created by the platform's own
    functions; token A is checked against project B and admin actions, then both are revoked.
    In the scanner (untrusted side, no credential): anonymous writes and admin calls are refused,
    anonymous browse of a public dsp-* project is allowed. Then the confirmed cleanup.
    """
    print("\n== SonarQube permissions (ST-SQ-01/02/04 probes) ==")
    scope = probe("backend", "sq_probe_scope.py", "scope")
    a, b = scope.get("a"), scope.get("b")
    if not check("ST-SQ-04 probe ran (two dsp-* projects with their tokens)",
                 isinstance(a, str) and isinstance(b, str), scope.get("error", "")):  # fmt: skip
        return
    valid = scope.get("token_a_valid") or [0, ""]
    check("ST-SQ-04: the analysis token authenticates (positive control)",
          valid[0] == 200 and '"valid":true' in valid[1].replace(" ", ""), valid)  # fmt: skip
    for key, label in (
        ("token_a_submit_to_project_b", "analysis of another project"),
        ("token_a_create_project", "project creation"),
        ("token_a_generate_token", "token generation"),
        ("token_a_system_info", "system information"),
    ):
        check(f"ST-SQ-04: token A refused for {label}", _refused(scope.get(key)), scope.get(key))
    deleted = scope.get("token_a_delete_project_b") or [0]
    check("ST-SQ-04: token A cannot delete project B (still there)",
          deleted[0] not in (200, 204) and scope.get("project_b_still_exists") is True, deleted)  # fmt: skip
    after = scope.get("token_a_after_revoke") or [0, ""]
    check("ST-SQ-04: both tokens revoked, token A no longer valid",
          scope.get("revoked") == [True, True] and '"valid":false' in after[1].replace(" ", ""),
          (scope.get("revoked"), after))  # fmt: skip
    anon = probe("scanner", "sq_probe_anon.py", f"dsp-{a}")
    browse = anon.get("anon_browse_project") or [0]
    check("ST-SQ-01: anonymous browse of a public dsp-* project allowed", browse[0] == 200, browse)
    for key in ("anon_ce_submit", "anon_projects_create", "anon_user_tokens_generate",
                "anon_projects_delete", "anon_system_info", "anon_permissions_add"):  # fmt: skip
        check(f"ST-SQ-02: {key.removeprefix('anon_')} refused without credentials",
              _refused(anon.get(key)), anon.get(key))  # fmt: skip
    left = probe("backend", "sq_probe_scope.py", "cleanup", a, b)
    check("probe projects and tokens removed (confirmed by search)",
          left.get("projects_left") == [] and left.get("tokens_left") == [], left)  # fmt: skip


def sonar_down(api: Api) -> None:
    """An individual tool failure with real tools: SonarQube unavailable for one analysis."""
    print("\n== Individual tool failure: SonarQube unavailable ==")
    sq = container("sonarqube")
    docker("pause", sq)
    try:
        down = wait_for(lambda: api.request("GET", "/api/status")[1]
                        .get("sonarqube", {}).get("state") == "unavailable", 60)  # fmt: skip
        check("precondition: the gate sees SonarQube unavailable", down)
        view, results = analyse(api, "sonarqube-down", clean_repo(), timeout=900)
    finally:
        docker("unpause", sq)
    states = tool_states(view)
    sonar = next((t for t in view.get("tools", []) if t["id"] == "sonarqube"), {})
    check("sonarqube FAILED with its reason, the other tools ran, analysis PARTIAL",
          states.get("sonarqube") == "FAILED" and view.get("state") == "PARTIAL"
          and {states.get(t) for t in ("gitleaks", "semgrep")} <= OK_STATUSES,
          (view.get("state"), states, sonar.get("reason")))  # fmt: skip
    check("the failure is listed as a limitation",
          any(n.startswith("SonarQube Community Build FAILED") for n in results.get("limitations", [])),
          results.get("limitations", [])[:3])  # fmt: skip
    if view.get("id"):
        api.request("POST", f"/api/analyses/{view['id']}/discard", {})
    ok = wait_for(lambda: api.request("GET", "/api/status")[1].get("sonarqube", {}).get("open") is True, 300)
    check("SonarQube gate reopened after the pause", ok)


def no_egress() -> None:
    print("\n== No egress during scans (ADR-021) ==")
    nets = docker("inspect", "-f", "{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}",
                  container("scanner")).split()  # fmt: skip
    internal = {n: docker("network", "inspect", "-f", "{{.Internal}}", n) for n in nets}
    check("scanner attached only to internal networks", bool(nets) and set(internal.values()) == {"true"},
          internal)  # fmt: skip
    probe = docker("exec", container("scanner"), "python", "-c",
                   "import socket\ntry:\n socket.create_connection(('1.1.1.1', 443), 3)\n print('open')\n"
                   "except OSError as e:\n print('blocked', type(e).__name__)", timeout=30)  # fmt: skip
    check("scanner cannot open a direct outbound connection", probe.startswith("blocked"), probe)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=3000)
    parser.add_argument("--skip-update", action="store_true", help="reuse a present DB")
    args = parser.parse_args()
    api = Api(args.port)
    if not check("platform ready (test overlay)", api.wait_ready(180)):
        return 1
    rest = MemorySampler.sample()
    print(f"       memory at rest (MiB): {json.dumps({k: round(v) for k, v in rest.items()})} "
          f"total {sum(rest.values()):.0f}")
    canaries = Canaries.new()
    sampler = MemorySampler(api)
    registry(api)
    vulnerability_db(api, args.skip_update)
    api.wait_ready(60)
    vulnerable(api, canaries, sampler)
    print(f"       memory peak during the analysis (MiB): "
          f"{json.dumps({k: round(v) for k, v in sampler.peak.items()})} total {sampler.peak_total:.0f}")
    api.wait_ready(60)
    clean(api)
    api.wait_ready(60)
    malicious(api, canaries)
    api.wait_ready(60)
    coverage_probes(api)
    api.wait_ready(60)
    timeout_and_cancel(api, canaries)
    api.wait_ready(60)
    sonar_permissions()
    sonar_down(api)
    no_egress()
    print()
    if FAILURES:
        print(f"[FAIL] {len(FAILURES)} check(s) failed: {FAILURES}")
        return 1
    print("[PASS] all Phase 03 tool checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
