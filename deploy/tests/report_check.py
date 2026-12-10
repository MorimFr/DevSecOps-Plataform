"""Phase 05 integration checks: result queries and report exports against the running stack.

    DSP_COMPOSE_TEST=1 make up        (or deploy/scripts/up.sh with the overlay)
    python deploy/tests/report_check.py --port 3100 [--findings 10000]

Standard library only. Each stage uses a fresh synthetic analysis whose single fake tool reports
``--findings`` findings (one marker per line): the test overlay retains an analysis for 60 s
only, so no stage depends on the previous one's analysis. Everything goes through the published
entry point exactly as a browser would:

1. queries: summary, filtered and sorted pages, the per-tool result, the report schema; JSON and
   HTML (en, pt-BR) exports: headers (attachment, no-store, schema version), content, totals;
2. PDF: complete file, time (target <= 60 s, FR-EXP-03), the backend's memory (cgroup peak, no
   OOM kill), no file written by any export (backend and nginx tmpfs, read-only root
   filesystems, FR-EXP-05), retention not extended;
3. a client that leaves during the PDF layout: no PDF child left within 10 s, then a JSON export
   is served;
4. a discard during a PDF export: the transfer is not delivered complete, no child survives,
   later exports answer 404;
5. the retention expiring during a PDF export: the same, but a later export answers 404 or 410.
   The render starts ahead of the expiry by a lead derived from the stage-2 render time, and the
   backend log shows whether the purge found the export in progress. An attempt where the
   retention pass (every 5 s) landed outside the layout is repeated, up to three attempts, only
   when the timing explains it: the render ended first and the analysis was gone within one pass
   + 2 s of the expiry, or the pass came before the PDF child was seen, found the export in
   progress and the export was not delivered complete. A repeated attempt never counts as a
   pass, and the last attempt is checked as it is.

Exit status 1 if any check fails.
"""

from __future__ import annotations

import argparse
import html.parser
import http.client
import json
import socket
import sys
import threading
import time
from typing import Any

from engine_check import FAILURES, Api, check, container, docker, logs

MARKER = "DSP-FAKE-FINDING"
PDF_TARGET_SECONDS = 60.0
BACKEND_LIMIT = 512 * 1024 * 1024
SCHEMA_ID = "urn:dsp:schema:report:v1"
EXPIRY_MIN_FINDINGS = 5000
RETENTION_PASS_SECONDS = 5.0  # AnalysisManager.maintenance_loop: sleep 5 s, then one pass
EXPIRY_LEAD_MIN = 1.5  # the print HTML and the spawn come before the child lays out
EXPIRY_LEAD_MAX = 6.0
EXPIRY_ATTEMPTS = 3
EXPIRY_PASS_SLACK = 2.0  # a pass's own work (SonarQube cleanup) and the harness's polling

# Count the PDF children in the backend (the probe's own command line must not match itself).
PDF_CHILDREN = (
    "import os\n"
    "needle = 'app.reporting.' + 'pdf_child'\n"
    "n = 0\n"
    "for p in os.listdir('/proc'):\n"
    "    if not p.isdigit() or int(p) == os.getpid(): continue\n"
    "    try: n += needle in open('/proc/'+p+'/cmdline','rb').read().replace(b'\\0',b' ').decode()\n"
    "    except OSError: pass\n"
    "print(n)\n"
)


class HtmlFacts(html.parser.HTMLParser):
    """What a browser would see: the root language, the CSP meta (attribute values decoded),
    script elements and finding elements."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.lang: str | None = None
        self.csp: list[str] = []
        self.scripts = 0
        self.details = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        a = {k.lower(): v or "" for k, v in attrs}
        if tag == "html":
            self.lang = a.get("lang")
        elif tag == "meta" and a.get("http-equiv", "").lower() == "content-security-policy":
            self.csp.append(a.get("content", ""))
        elif tag == "script":
            self.scripts += 1
        elif tag == "details":
            self.details += 1


def html_facts(text: str) -> HtmlFacts:
    facts = HtmlFacts()
    facts.feed(text)
    facts.close()
    return facts


def backend(*cmd: str) -> str:
    return docker("exec", container("backend"), *cmd)


def pdf_children() -> int:
    out = backend("python", "-c", PDF_CHILDREN)
    return int(out) if out.isdigit() else -1


def files_under(service: str, path: str) -> int:
    out = docker("exec", container(service), "sh", "-c", f"find {path} -type f 2>/dev/null | wc -l")
    return int(out) if out.strip().isdigit() else -1


def read_only_root(service: str) -> bool:
    return docker("inspect", "-f", "{{.HostConfig.ReadonlyRootfs}}", container(service)) == "true"


def cgroup(name: str) -> str:
    return backend("cat", f"/sys/fs/cgroup/{name}")


def oom_kills() -> int:
    for line in cgroup("memory.events").splitlines():
        key, _, value = line.partition(" ")
        if key == "oom_kill":
            return int(value)
    return -1


def wait_children(running: bool, timeout: float) -> bool:
    """Wait until a PDF child runs (``running``) or until none is left."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if (pdf_children() > 0) == running:
            return True
        time.sleep(0.2)
    return False


def headers_for(api: Api) -> dict[str, str]:
    headers = {"Origin": api.origin, "Sec-Fetch-Site": "same-origin"}
    if api.cookie:
        headers["Cookie"] = f"dsp_session={api.cookie}"
    return headers


def raw_get(api: Api, path: str, timeout: float) -> tuple[int, dict[str, str], bytes]:
    conn = http.client.HTTPConnection("127.0.0.1", api.port, timeout=timeout)
    try:
        conn.request("GET", path, headers=headers_for(api))
        resp = conn.getresponse()
        return resp.status, {k.lower(): v for k, v in resp.getheaders()}, resp.read()
    finally:
        conn.close()


def export_path(aid: str, fmt: str, lang: str = "en") -> str:
    return f"/api/analyses/{aid}/export/{fmt}?lang={lang}"


def export(api: Api, aid: str, fmt: str, lang: str = "en") -> tuple[int, dict[str, str], bytes]:
    for _ in range(20):  # the "exports" rate limit is real: wait for a token
        status, headers, body = raw_get(api, export_path(aid, fmt, lang), 180)
        if status != 429:
            break
        time.sleep(3)
    return status, headers, body


def complete_pdf(body: bytes) -> bool:
    return body.startswith(b"%PDF-") and b"%%EOF" in body[-1024:]


def create(api: Api, label: str, count: int) -> str | None:
    content = "".join(f"x = 1  # {MARKER} {i}\n" for i in range(count))
    status, data = api.create({
        "source": {"kind": "synthetic", "files": [{"path": "app/many.py", "content": content}]},
        "tools": [{"id": "fake-alpha", "scenario": "findings"},
                  {"id": "fake-beta", "selected": False}, {"id": "fake-gamma", "selected": False}],
    })  # fmt: skip
    if not check(f"{label}: analysis accepted (202)", status == 202, status):
        return None
    view = api.wait(data["id"], timeout=300)
    if not check(f"{label}: analysis finished", view.get("state") in {"COMPLETED", "PARTIAL"},
                 view.get("state")):  # fmt: skip
        return None
    return str(data["id"])


def retention_left(api: Api, aid: str) -> float:
    status, view = api.request("GET", f"/api/analyses/{aid}")
    if status != 200 or not isinstance(view, dict):
        return -1.0
    return float(view.get("retention_seconds_left") or 0)


# ------------------------------------------------------------------ 1. queries, JSON and HTML
def queries_json_html(api: Api, count: int) -> None:
    print(f"\n== 1. Queries, JSON and HTML exports ({count} findings) ==")
    aid = create(api, "queries", count)
    if aid is None:
        return
    status, s = api.request("GET", f"/api/analyses/{aid}/summary")
    check("summary 200", status == 200, status)
    total = s.get("summary", {}).get("total") if isinstance(s, dict) else None
    check(f"summary counts {count} findings", total == count, total)
    check("summary carries classification, notice, limitations, tools and coverage",
          isinstance(s, dict) and s.get("analysis", {}).get("state") in {"COMPLETED", "PARTIAL"}
          and bool(s.get("notice")) and "limitations" in s and bool(s.get("tools"))
          and "coverage" in s, sorted(s) if isinstance(s, dict) else s)  # fmt: skip
    status, page = api.request("GET", f"/api/analyses/{aid}/findings?limit=500&sort=path&order=asc")
    ok = status == 200 and isinstance(page, dict)
    check("findings page: first 500 items of the full total", ok
          and len(page.get("items", [])) == min(500, count)
          and page.get("total") == count, (status, page.get("total") if ok else "-"))  # fmt: skip
    status, last = api.request("GET", f"/api/analyses/{aid}/findings?limit=500&offset={count - 10}")
    check("last page holds the remainder", status == 200 and isinstance(last, dict)
          and len(last.get("items", [])) == min(10, count), status)  # fmt: skip
    status, page = api.request("GET", f"/api/analyses/{aid}/findings?severity=low&limit=10")
    check("severity filter: no low finding (all are high)",
          status == 200 and isinstance(page, dict) and page.get("total") == 0, status)  # fmt: skip
    status, _ = api.request("GET", f"/api/analyses/{aid}/findings?limit=501")
    check("page size above 500 -> 422", status == 422, status)
    status, _ = api.request("GET", f"/api/analyses/{aid}/findings?tool=..%2Fx")
    check("invalid tool filter -> 422", status == 422, status)
    status, tool = api.request("GET", f"/api/analyses/{aid}/tools/fake-alpha")
    check("per-tool result 200", status == 200 and isinstance(tool, dict)
          and tool.get("summary", {}).get("total") == count, status)  # fmt: skip
    status, schema = api.request("GET", "/api/report-schema/v1")
    check("report schema v1 served", status == 200 and isinstance(schema, dict)
          and schema.get("$id") == SCHEMA_ID, status)  # fmt: skip

    started = time.monotonic()
    status, headers, body = export(api, aid, "json")
    check("JSON export 200", status == 200, status)
    check("JSON export: attachment, no-store, schema version 1",
          headers.get("content-disposition", "").startswith("attachment")
          and "no-store" in headers.get("cache-control", "")
          and headers.get("x-dsp-report-schema") == "1", headers)  # fmt: skip
    try:
        report = json.loads(body)
    except ValueError:
        report = {}
    check("JSON export: schema_version 1", report.get("schema_version") == "1")
    n = len(report.get("findings", []))
    check(f"JSON export: {count} findings, not truncated",
          n == count and report.get("truncated") is False, n)  # fmt: skip
    check("JSON export: no SonarQube link kept",
          report.get("sonarqube") is None or "url" not in json.dumps(report.get("sonarqube")))
    print(f"       JSON {len(body) / 1024**2:.1f} MiB in {time.monotonic() - started:.1f} s")
    for lang in ("en", "pt-BR"):
        started = time.monotonic()
        status, headers, body = export(api, aid, "html", lang)
        facts = html_facts(body.decode("utf-8", "replace"))
        check(f"HTML export ({lang}) 200, no-store, attachment", status == 200
              and "no-store" in headers.get("cache-control", "")
              and headers.get("content-disposition", "").startswith("attachment"), status)  # fmt: skip
        check(f"HTML export ({lang}): lang, one CSP meta with default-src 'none', no script",
              facts.lang == lang and len(facts.csp) == 1
              and facts.csp[0].startswith("default-src 'none'") and facts.scripts == 0,
              (facts.lang, facts.csp, facts.scripts))  # fmt: skip
        check(f"HTML export ({lang}) lists every finding", facts.details == count, facts.details)
        print(f"       HTML {lang} {len(body) / 1024**2:.1f} MiB in {time.monotonic() - started:.1f} s")
    check("stage 1 finished within the retention", retention_left(api, aid) > 0)


# ------------------------------------------------------------------ 2. PDF time and memory
def pdf_time_memory(api: Api, count: int) -> float | None:
    """Stage 2; returns the render time of a complete PDF export (stage 5 times its start on it)."""
    print(f"\n== 2. PDF export of {count} findings: time, memory, no file ==")
    aid = create(api, "pdf", count)
    if aid is None:
        return None
    status, view = api.request("GET", f"/api/analyses/{aid}")
    expires = view.get("retention_expires_at") if isinstance(view, dict) else None
    before = {"backend": files_under("backend", "/tmp"), "frontend": files_under("frontend", "/tmp")}
    kills = oom_kills()
    started = time.monotonic()
    status, headers, body = export(api, aid, "pdf")
    elapsed = time.monotonic() - started
    check("PDF export 200, application/pdf, no-store, attachment", status == 200
          and headers.get("content-type") == "application/pdf"
          and "no-store" in headers.get("cache-control", "")
          and headers.get("content-disposition", "").startswith("attachment"), status)  # fmt: skip
    check("PDF export is a complete PDF", complete_pdf(body), f"{len(body)} bytes")
    check(f"PDF export of {count} findings within {PDF_TARGET_SECONDS:.0f} s",
          elapsed <= PDF_TARGET_SECONDS, f"{elapsed:.1f} s")  # fmt: skip
    peak = cgroup("memory.peak")
    peak_mib = int(peak) / 1024**2 if peak.isdigit() else -1.0
    check("backend: no OOM kill during the export", oom_kills() == kills, (kills, oom_kills()))
    check("backend: memory peak below its 512 MiB limit",
          0 < peak_mib * 1024**2 < BACKEND_LIMIT, f"{peak_mib:.0f} MiB")  # fmt: skip
    check("no PDF child left running", wait_children(False, 5))
    after = {"backend": files_under("backend", "/tmp"), "frontend": files_under("frontend", "/tmp")}
    check("no file left by the exports in the backend or nginx tmpfs", after == before,
          (before, after))  # fmt: skip
    check("backend and nginx root filesystems are read-only",
          read_only_root("backend") and read_only_root("frontend"))  # fmt: skip
    status, view = api.request("GET", f"/api/analyses/{aid}")
    check("the export did not extend the retention", status == 200 and isinstance(view, dict)
          and view.get("retention_expires_at") == expires, status)  # fmt: skip
    api.request("POST", f"/api/analyses/{aid}/discard", {})
    return elapsed if complete_pdf(body) else None


# ------------------------------------------------------------------ 3-5. lifecycle races
class PdfDownload:
    """A PDF export in a thread, as a browser download would run."""

    def __init__(self, api: Api, aid: str) -> None:
        self.api, self.aid = api, aid
        self.outcome: dict[str, Any] = {}
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def _run(self) -> None:
        conn = http.client.HTTPConnection("127.0.0.1", self.api.port, timeout=180)
        try:
            conn.request("GET", export_path(self.aid, "pdf"), headers=headers_for(self.api))
            resp = conn.getresponse()
            self.outcome["status"] = resp.status
            self.outcome["body"] = resp.read()
        except (OSError, http.client.HTTPException) as exc:
            self.outcome["error"] = type(exc).__name__
        finally:
            conn.close()

    def delivered_complete(self) -> bool:
        self.thread.join(90)
        return self.outcome.get("status") == 200 and complete_pdf(self.outcome.get("body", b""))

    def summary(self) -> dict[str, object]:
        return {k: (len(v) if isinstance(v, bytes) else v) for k, v in self.outcome.items()}


def client_gone(api: Api, count: int) -> None:
    print("\n== 3. Client gone during the PDF layout ==")
    aid = create(api, "client gone", count)
    if aid is None:
        return
    sock = socket.create_connection(("127.0.0.1", api.port), timeout=10)
    cookie = f"Cookie: dsp_session={api.cookie}\r\n" if api.cookie else ""
    request = (f"GET {export_path(aid, 'pdf')} HTTP/1.1\r\nHost: 127.0.0.1:{api.port}\r\n"
               f"Origin: {api.origin}\r\nSec-Fetch-Site: same-origin\r\n{cookie}\r\n")  # fmt: skip
    sock.sendall(request.encode())
    check("PDF child running for the request", wait_children(True, 30))
    sock.close()
    started = time.monotonic()
    freed = wait_children(False, 10)
    check("client gone: the PDF child is killed within seconds", freed,
          f"{time.monotonic() - started:.1f} s")  # fmt: skip
    status, _, _ = export(api, aid, "json")
    check("client gone: a JSON export is served", status == 200, status)
    api.request("POST", f"/api/analyses/{aid}/discard", {})


def discard_during_pdf(api: Api, count: int) -> None:
    print("\n== 4. Discard during a PDF export ==")
    aid = create(api, "discard", count)
    if aid is None:
        return
    download = PdfDownload(api, aid)
    check("PDF child running before the discard", wait_children(True, 30))
    status, _ = api.request("POST", f"/api/analyses/{aid}/discard", {})
    check("discard during the export -> 204", status == 204, status)
    check("discard: the interrupted export is not delivered as a complete PDF",
          not download.delivered_complete(), download.summary())  # fmt: skip
    check("discard: no PDF child survives", wait_children(False, 10))
    status, _, _ = raw_get(api, export_path(aid, "json"), 30)
    check("discard: a later export -> 404", status == 404, status)


def expiry_lead(render: float | None) -> float:
    """Seconds before the expiry at which the stage-5 render starts.

    The purge lands at the first retention pass after the expiry, so between ``lead`` and
    ``lead + RETENTION_PASS_SECONDS`` after the start. It must land after the child started (the
    print HTML comes first) and before the render ends: the lead sits halfway between, using the
    stage-2 render time of the same stack, within [EXPIRY_LEAD_MIN, EXPIRY_LEAD_MAX]."""
    if render is None:
        return EXPIRY_LEAD_MAX
    return min(max((render - RETENTION_PASS_SECONDS) / 2, EXPIRY_LEAD_MIN), EXPIRY_LEAD_MAX)


def start_before_expiry(api: Api, aid: str, lead: float) -> float:
    """Return when about ``lead`` seconds of retention are left, with the expected expiry on the
    harness's monotonic clock. The API reports whole seconds, truncated: wait until the reading
    drops to ``int(lead)`` (just under ``int(lead) + 1`` s left), then sleep the fraction."""
    whole = int(lead)
    while (left := retention_left(api, aid)) > whole:
        time.sleep(0.1 if left <= whole + 1 else min(left - whole - 1, 2))
    time.sleep(whole + 1 - lead)
    return time.monotonic() + lead


def wait_purged(api: Api, aid: str, timeout: float) -> float | None:
    """When (monotonic) the API first answered 404 or 410 for ``aid``; None if not within
    ``timeout``."""
    deadline = time.monotonic() + timeout
    while api.request("GET", f"/api/analyses/{aid}")[0] not in (404, 410):
        if time.monotonic() > deadline:
            return None
        time.sleep(0.2)
    return time.monotonic()


def purge_found_export(aid: str, timeout: float = 15) -> bool | None:
    """Whether the expiry purge of ``aid`` found an export in progress, from the backend log:
    ``AnalysisManager.purge`` logs "analysis <id>: N export(s) in progress cancelled by the
    purge" before its first await, and ends with a ``_settle_discard`` line naming the reason
    ("analysis <id> purged (expired)" or "analysis <id> (expired): cleanup ..."). Both go
    through the same stream, so once the second is in the log the first would be too. The whole
    log is read (the id is a random 128-bit value), not a ``--since`` window cut on this host's
    clock. None if the log never shows the end of the purge."""
    deadline = time.monotonic() + timeout
    while True:
        lines = [line for line in logs("backend").splitlines() if f"analysis {aid}" in line]
        if any("(expired)" in line for line in lines):
            return any("cancelled by the purge" in line for line in lines)
        if time.monotonic() > deadline:
            return None
        time.sleep(0.5)


def expiry_during_pdf(api: Api, count: int, render: float | None) -> None:
    print("\n== 5. Retention expiring during a PDF export ==")
    if count < EXPIRY_MIN_FINDINGS:
        # The retention pass runs every 5 s: a short render ends before the purge lands.
        print(f"       skipped: needs >= {EXPIRY_MIN_FINDINGS} findings to outlast the retention pass")
        return
    lead = expiry_lead(render)
    for attempt in range(1, EXPIRY_ATTEMPTS + 1):
        if attempt > 1:
            # Each attempt starts about one fixed delay after the previous purge pass, so its
            # expiry would meet the pass at the same phase: shift it by a third of a period.
            time.sleep((attempt - 1) * RETENTION_PASS_SECONDS / 3)
        aid = create(api, "expiry", count)
        if aid is None:
            return
        # Start the render ``lead`` s before the expiry, so the purge lands while the child is
        # still laying out the document.
        expiry = start_before_expiry(api, aid, lead)
        download = PdfDownload(api, aid)
        running = wait_children(True, 30)
        complete = download.delivered_complete()
        gone = wait_purged(api, aid, lead + RETENTION_PASS_SECONDS + 30)
        found = purge_found_export(aid) if gone is not None else None
        late = None if gone is None else gone - expiry
        # The retention pass runs at its own pace: an attempt where it landed outside the layout
        # did not reach the case under test. It is repeated, never counted as a pass, and only
        # when the timing explains it: a complete export with a purge later than one pass + 2 s
        # after the expiry (an export that kept the analysis) goes to the checks below and fails.
        within_pass = late is not None and late <= RETENTION_PASS_SECONDS + EXPIRY_PASS_SLACK
        if found is False and complete and within_pass and attempt < EXPIRY_ATTEMPTS:
            print(f"       attempt {attempt}: the render ended before the retention pass (lead "
                  f"{lead:.1f} s, gone {late:.1f} s after the expiry); repeated")  # fmt: skip
            lead = max(lead - 1.5, EXPIRY_LEAD_MIN)
            continue
        if found and not running and not complete and attempt < EXPIRY_ATTEMPTS:
            print(f"       attempt {attempt}: the retention pass landed before the PDF child "
                  f"started (lead {lead:.1f} s); repeated with a longer lead")  # fmt: skip
            lead = min(lead + 1.5, EXPIRY_LEAD_MAX)
            continue
        gone_by = "-" if late is None else f"{late:.1f}"
        print(f"       attempt {attempt}: render started {lead:.1f} s before the expiry; the API "
              f"answered 404/410 by {gone_by} s after it")  # fmt: skip
        check("PDF child running before the expiry", running)
        check("expiry: the retention pass found the export in progress", found is True, found)
        check("expiry: the interrupted export is not delivered as a complete PDF",
              not complete, download.summary())  # fmt: skip
        check("expiry: no PDF child survives", wait_children(False, 10))
        status, _, _ = raw_get(api, export_path(aid, "json"), 30)
        check("expiry: a later export -> 404 or 410", status in (404, 410), status)
        return


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=3000)
    parser.add_argument("--findings", type=int, default=10_000)
    args = parser.parse_args()
    api = Api(args.port)
    if not check("platform ready (test overlay)", api.wait_ready(180)):
        return 1
    queries_json_html(api, args.findings)
    render = pdf_time_memory(api, args.findings)
    client_gone(api, args.findings)
    discard_during_pdf(api, args.findings)
    expiry_during_pdf(api, args.findings, render)
    if FAILURES:
        print(f"\n{len(FAILURES)} check(s) failed: {FAILURES}")
        return 1
    print("\n[PASS] all report checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
