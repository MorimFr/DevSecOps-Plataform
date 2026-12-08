"""PT-02 and PT-03 (TESTING-STRATEGY section 5, H-24): memory peaks of the whole stack during
analyses with the five real tools, through the published entry point (test overlay).

    DSP_COMPOSE_TEST=1 deploy/scripts/up.sh
    python deploy/tests/perf_check.py --port 3100

Generated synthetic repositories only (test mode). `repeat` keeps each request under the 1 MiB
JSON body limit while the snapshot is written in full on the scanner's tmpfs:

* PT-02b, reference repository: ~50k lines of Python and JavaScript (250 files) plus Terraform,
  Kubernetes manifests and lockfiles (PT-02a, the polyglot vulnerable fixture, is measured by
  tools_check.py);
* PT-03, worst case: a ~1 GiB snapshot (under the 1 GiB workspace quota): four ~248 MiB text
  data files plus ~300 source files (~270k lines) and the same IaC and lockfiles.

Pass: every tool ends with a status that states what happened (a tool stopped by a limit is
FAILED or TIMED_OUT with its reason, never SUCCEEDED), no OOM kill in any dsp container, stack
peak <= 6 GiB. A tool stopped by a limit on the 1 GiB snapshot is reported as a WARN (H-24: the
deviation goes to the owner), not hidden.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from typing import Any

from engine_check import FAILURES, Api, check, container, docker
from tools_check import DSP, REAL, MemorySampler, selection, tool_states

MIB = 1024 * 1024
STACK_LIMIT_MIB = 6 * 1024
TERMINAL_OK = {"SUCCEEDED", "LIMITED"}
STOPPED = {"FAILED", "TIMED_OUT"}

PY = '''"""Synthetic service module {i}-{j} (generated for a performance test)."""
import json
import logging

log = logging.getLogger(__name__)


class Store{i}x{j}:
    def __init__(self, limit: int = 100) -> None:
        self.limit = limit
        self.items: dict[str, int] = {{}}

    def put(self, key: str, value: int) -> None:
        if len(self.items) >= self.limit:
            raise ValueError("store full")
        self.items[key] = value

    def total(self) -> int:
        return sum(self.items.values())


def handle_{i}_{j}(payload: str) -> dict[str, int]:
    data = json.loads(payload)
    store = Store{i}x{j}()
    for key, value in data.items():
        if isinstance(value, int):
            store.put(str(key), value)
    log.info("handled %d items", len(store.items))
    return {{"total": store.total(), "count": len(store.items)}}


def ratio_{i}_{j}(a: int, b: int) -> float:
    if b == 0:
        return 0.0
    return a / b
'''

JS = '''// Synthetic module {i}-{j} (generated for a performance test).
"use strict";

class Queue{i}x{j} {{
  constructor(limit) {{
    this.limit = limit || 100;
    this.items = [];
  }}

  push(item) {{
    if (this.items.length >= this.limit) {{
      throw new Error("queue full");
    }}
    this.items.push(item);
  }}

  drain(fn) {{
    while (this.items.length > 0) {{
      fn(this.items.shift());
    }}
  }}
}}

function handle{i}x{j}(payload) {{
  const data = JSON.parse(payload);
  const queue = new Queue{i}x{j}(50);
  Object.keys(data).forEach((key) => queue.push({{ key, value: data[key] }}));
  let total = 0;
  queue.drain((entry) => {{ total += Number(entry.value) || 0; }});
  return {{ total, count: Object.keys(data).length }};
}}

module.exports = {{ Queue{i}x{j}, handle{i}x{j} }};
'''

TF = '''resource "aws_s3_bucket" "data_{i}" {{
  bucket = "dsp-synthetic-perf-{i}"
}}

resource "aws_security_group" "web_{i}" {{
  name = "perf-{i}"
  ingress {{
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }}
}}
'''

K8S = '''apiVersion: v1
kind: Pod
metadata:
  name: perf-{i}
spec:
  containers:
    - name: app
      image: nginx:1.27
      securityContext:
        privileged: true
'''

LOCK = json.dumps({
    "name": "perf", "version": "1.0.0", "lockfileVersion": 3, "requires": True,
    "packages": {"": {"name": "perf", "version": "1.0.0", "dependencies": {"lodash": "4.17.15"}},
                 "node_modules/lodash": {"version": "4.17.15",
                                         "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.15.tgz"}},
}, indent=2) + "\n"  # fmt: skip


def csv_block(n: int, size: int) -> str:
    """Low-entropy telemetry rows (no secret-like strings), about `size` characters."""
    rows, i = [], 0
    while sum(len(r) for r in rows) < size:
        rows.append(f"2026-12-{1 + i % 28:02d},sensor-{n:02d}-{i % 1000:04d},{(i * 7) % 400 / 10:.1f},ok\n")
        i += 1
    return "".join(rows)


def common_files(count: int) -> list[dict[str, Any]]:
    files: list[dict[str, Any]] = []
    for i in range(count):
        files.append({"path": f"infra/stack{i:02d}/main.tf", "content": TF.format(i=i)})
        files.append({"path": f"deploy/pod{i:02d}.yaml", "content": K8S.format(i=i)})
    files += [
        {"path": "Dockerfile", "content": "FROM python:3.13-slim\nCOPY . /app\nCMD [\"python\", \"-m\", \"app\"]\n"},
        {"path": "requirements.txt", "content": "requests==2.19.1\nflask==1.0\n"},
        {"path": "web/package-lock.json", "content": LOCK},
        {"path": "web/package.json", "content": '{"name": "perf", "version": "1.0.0"}\n'},
    ]  # fmt: skip
    return files


def sources(count: int, repeat: int) -> list[dict[str, Any]]:
    files: list[dict[str, Any]] = []
    for i in range(count):
        files.append({"path": f"services/py{i:03d}/module.py", "content": PY.format(i=i, j=0), "repeat": repeat})
        files.append({"path": f"web/src/m{i:03d}.js", "content": JS.format(i=i, j=0), "repeat": repeat})
    return files


def reference_repo() -> list[dict[str, Any]]:
    """PT-02b: ~50k lines (125 Python + 125 JavaScript files of ~200 lines) plus IaC."""
    return sources(125, 6) + common_files(10)


def worst_case_repo() -> list[dict[str, Any]]:
    """PT-03: ~1 GiB: 4 x ~248 MiB data files + 300 source files (~270k lines) + IaC."""
    block = csv_block(0, 62 * 1024)
    data = [{"path": f"data/telemetry-{n}.csv", "content": block.replace("sensor-00", f"sensor-{n:02d}"),
             "repeat": 4096} for n in range(4)]  # fmt: skip
    return data + sources(150, 16) + common_files(10)


def snapshot_bytes(files: list[dict[str, Any]]) -> int:
    return sum(len(f["content"].encode()) * f.get("repeat", 1) for f in files)


def oom_state() -> dict[str, str]:
    """OOM-kill evidence: Docker's OOMKilled flag and restart count per dsp container, plus the
    scanner cgroup's oom_kill counter (a tool killed inside the cgroup does not stop the container)."""
    state = {name: docker("inspect", "-f", "{{.State.OOMKilled}} {{.RestartCount}}", name) for name in DSP}
    events = docker("exec", container("scanner"), "cat", "/sys/fs/cgroup/memory.events")
    state["scanner-cgroup-oom_kill"] = next(
        (line.split()[1] for line in events.splitlines() if line.startswith("oom_kill ")), "?")
    return state


def measure(api: Api, label: str, files: list[dict[str, Any]], timeout: float) -> None:
    size = snapshot_bytes(files)
    body = {"source": {"kind": "synthetic", "files": files}, "tools": selection()}
    request_bytes = len(json.dumps(body).encode())
    print(f"\n== {label}: snapshot {size / MIB:.0f} MiB in {len(files)} files, request {request_bytes / 1024:.0f} KiB ==")
    before = oom_state()
    sampler = MemorySampler(api)
    sampler.start()
    started = time.monotonic()
    status, data = api.create(body)
    if not check(f"{label}: analysis accepted (202)", status == 202, (status, data)):
        sampler.stop.set()
        return
    view = api.wait(data["id"], timeout=timeout)
    elapsed = time.monotonic() - started
    sampler.stop.set()
    sampler.join(10)
    after = oom_state()
    _, results = api.request("GET", f"/api/analyses/{data['id']}/results")
    results = results if isinstance(results, dict) else {}
    states = tool_states(view)
    reasons = {t["id"]: t.get("reason") for t in view.get("tools", []) if t["id"] in REAL}
    print(f"       state {view.get('state')} in {elapsed:.0f} s, tools {states}")
    print(f"       findings {results.get('summary', {}).get('flags', {}).get('total', len(results.get('findings', [])))}")
    for tool in view.get("tools", []):
        if tool["id"] in REAL and tool.get("started_at") and tool.get("finished_at"):
            peaks = sampler.per_tool.get(tool["id"], {})
            print(f"       {tool['id']}: {tool['status']} {tool['finished_at'] - tool['started_at']:.0f} s, peak MiB "
                  f"scanner {peaks.get('dsp-scanner-1', 0):.0f} sonarqube {peaks.get('dsp-sonarqube-1', 0):.0f}"
                  + (f" ({tool.get('reason')})" if tool["status"] not in TERMINAL_OK else ""))  # fmt: skip
    ce = sampler.per_tool.get(MemorySampler.FINALIZING, {})
    print(f"       {MemorySampler.FINALIZING}: peak MiB sonarqube {ce.get('dsp-sonarqube-1', 0):.0f}")
    print(f"       peak MiB per container {json.dumps({k: round(v) for k, v in sampler.peak.items()})} "
          f"stack {sampler.peak_total:.0f}")
    coverage = {(r["tool"], r["subject"]): r["level"] for r in results.get("coverage", [])}
    print(f"       coverage {json.dumps({f'{k[0]}:{k[1]}': v for k, v in sorted(coverage.items())})}")
    terminal = view.get("state") in {"COMPLETED", "PARTIAL", "FAILED"}
    check(f"{label}: analysis ended with a classified state", terminal, view.get("state"))
    explained = all(s in TERMINAL_OK or (s in STOPPED and reasons.get(t)) for t, s in states.items())
    check(f"{label}: every tool status states what happened (stopped tools carry their reason)",
          set(states) == set(REAL) and explained, (states, reasons))  # fmt: skip
    check(f"{label}: never presented as complete while a tool was limited or stopped",
          view.get("state") != "COMPLETED" or set(states.values()) == {"SUCCEEDED"}, view.get("state"))  # fmt: skip
    check(f"{label}: no OOM kill (Docker flag, restarts, scanner cgroup)", before == after, (before, after))
    check(f"{label}: stack peak <= 6 GiB", 0 < sampler.peak_total <= STACK_LIMIT_MIB, f"{sampler.peak_total:.0f} MiB")
    stopped = {t: reasons.get(t) for t, s in states.items() if s in STOPPED}
    if stopped:
        print(f"[WARN] {label}: tools stopped by a limit (H-24 deviation, owner decision): {stopped}")
    api.request("POST", f"/api/analyses/{data['id']}/discard", {})


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=3000)
    parser.add_argument("--only", choices=["pt02", "pt03"], default=None)
    args = parser.parse_args()
    api = Api(args.port)
    if not check("platform ready (test overlay)", api.wait_ready(180)):
        return 1
    rest = MemorySampler.sample()
    print(f"       memory at rest (MiB): {json.dumps({k: round(v) for k, v in rest.items()})} total {sum(rest.values()):.0f}")
    if args.only in (None, "pt02"):
        api.wait_ready(60)
        measure(api, "PT-02b reference ~50k LOC", reference_repo(), timeout=3600)
    if args.only in (None, "pt03"):
        api.wait_ready(120)
        measure(api, "PT-03 worst case ~1 GiB", worst_case_repo(), timeout=5400)
    print()
    if FAILURES:
        print(f"[FAIL] {len(FAILURES)} check(s) failed: {FAILURES}")
        return 1
    print("[PASS] all performance checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
