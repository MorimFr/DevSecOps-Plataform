"""ADR-028 option C in real browsers: H-29 (sonar.localhost) and H-27 (origin separation).

    python deploy/tests/browser_check.py --port 3100 [--browser edge|firefox|all]

Drives the browsers already installed on the host, headless, each with a throw-away profile in a
temporary directory (deleted afterwards): Chromium-based Edge/Chrome over the DevTools protocol,
Firefox over WebDriver BiDi. Standard library only (a minimal WebSocket client is included). No
extension, no download, nothing installed. Only the local platform is visited.

For each browser:
  H-29   http://sonar.localhost:<port>/ resolves to the loopback and the SonarQube UI renders
         with zero CSP violations; the platform's /sonarqube/ redirects there.
  H-27   the two origins are separate: cookies and localStorage are not shared; a script on the
         SonarQube origin cannot read the platform API (CSP + CORS) and vice versa; the SonarQube
         origin cannot be framed (frame-ancestors 'none'); a window opened from the platform
         loses its opener (COOP same-origin); the platform's SPA links the SonarQube origin.
Exit status 1 if any check fails, 2 if no supported browser is installed.
"""

from __future__ import annotations

import argparse
import base64
import contextlib
import http.server
import json
import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

FAILURES: list[str] = []
CANDIDATES = {
    "edge": [
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
        "/usr/bin/microsoft-edge",
        "/usr/bin/chromium",
        "/usr/bin/google-chrome",
    ],
    "firefox": [
        r"C:\Program Files\Mozilla Firefox\firefox.exe",
        r"C:\Program Files (x86)\Mozilla Firefox\firefox.exe",
        "/usr/bin/firefox",
    ],
}
CSP_HOOK = (
    "window.__csp = window.__csp || [];"
    "document.addEventListener('securitypolicyviolation', e =>"
    " window.__csp.push(e.violatedDirective + ' ' + e.blockedURI));"
)


def check(browser: str, name: str, condition: bool, detail: object = "") -> None:
    tag = "PASS" if condition else "FAIL"
    suffix = f" ({detail})" if detail != "" else ""
    print(f"[{tag}] {browser}: {name}{suffix}", flush=True)
    if not condition:
        FAILURES.append(f"{browser}: {name}")


# ---------------------------------------------------------------- minimal WebSocket (RFC 6455)
class WebSocket:
    def __init__(self, host: str, port: int, path: str, timeout: float = 60) -> None:
        self.sock = socket.create_connection((host, port), timeout=timeout)
        key = base64.b64encode(os.urandom(16)).decode()
        request = (
            f"GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\nUpgrade: websocket\r\n"
            f"Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
        )
        self.sock.sendall(request.encode())
        head = b""
        while b"\r\n\r\n" not in head:
            chunk = self.sock.recv(1)
            if not chunk:
                raise OSError("websocket handshake: connection closed")
            head += chunk
        if b" 101 " not in head.split(b"\r\n", 1)[0]:
            raise OSError(f"websocket handshake refused: {head[:80]!r}")

    def send(self, text: str) -> None:
        data = text.encode()
        header = bytes([0x81])
        n = len(data)
        if n < 126:
            header += bytes([0x80 | n])
        elif n < 65536:
            header += bytes([0x80 | 126]) + struct.pack("!H", n)
        else:
            header += bytes([0x80 | 127]) + struct.pack("!Q", n)
        mask = os.urandom(4)
        self.sock.sendall(header + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(data)))

    def _exact(self, n: int) -> bytes:
        buf = b""
        while len(buf) < n:
            chunk = self.sock.recv(n - len(buf))
            if not chunk:
                raise OSError("websocket closed")
            buf += chunk
        return buf

    def recv(self) -> str:
        message = b""
        while True:
            b1, b2 = self._exact(2)
            opcode, n = b1 & 0x0F, b2 & 0x7F
            if n == 126:
                n = struct.unpack("!H", self._exact(2))[0]
            elif n == 127:
                n = struct.unpack("!Q", self._exact(8))[0]
            payload = self._exact(n)
            if opcode == 0x8:
                raise OSError("websocket closed by peer")
            if opcode == 0x9:  # ping -> pong
                self.sock.sendall(bytes([0x8A, 0x80 | len(payload)]) + b"\0\0\0\0" + payload)
                continue
            if opcode in (0x1, 0x0):
                message += payload
                if b1 & 0x80:
                    return message.decode()

    def close(self) -> None:
        with contextlib.suppress(OSError):
            self.sock.close()


class Rpc:
    """JSON messages with ids; events are kept aside."""

    def __init__(self, ws: WebSocket) -> None:
        self.ws = ws
        self.next_id = 0
        self.events: list[dict[str, Any]] = []

    def call(self, method: str, params: dict[str, Any], **extra: Any) -> dict[str, Any]:
        self.next_id += 1
        self.ws.send(json.dumps({"id": self.next_id, "method": method, "params": params, **extra}))
        while True:
            msg = json.loads(self.ws.recv())
            if msg.get("id") == self.next_id:
                if "error" in msg and msg["error"]:
                    raise RuntimeError(f"{method}: {msg['error']} {msg.get('message', '')}")
                return dict(msg.get("result") or {})
            self.events.append(msg)


# ---------------------------------------------------------------- browser drivers
class Driver:
    name = ""

    def goto(self, url: str) -> None:
        raise NotImplementedError

    def js(self, expression: str, gesture: bool = False) -> str:
        raise NotImplementedError

    def child_documents(self) -> list[str]:
        """The URL of the document each child frame actually committed (error pages included)."""
        raise NotImplementedError

    def wait(self, expression: str, timeout: float = 30) -> bool:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            with contextlib.suppress(RuntimeError, OSError):
                if self.js(f"String(!!({expression}))") == "true":
                    return True
            time.sleep(0.5)
        return False


class Chromium(Driver):
    def __init__(self, exe: str, profile: Path) -> None:
        self.name = Path(exe).stem
        args = [
            exe, "--headless=new", "--remote-debugging-port=0", f"--user-data-dir={profile}",
            "--no-first-run", "--no-default-browser-check", "--disable-extensions",
            "--disable-sync", "--disable-background-networking", "--disable-component-update",
            "--disable-domain-reliability", "--no-pings", "--metrics-recording-only",
            "--disable-features=msEdgeSidebarV2,EdgeCollections,Translate,OptimizationHints",
            "about:blank",
        ]  # fmt: skip
        self.proc = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        port_file = profile / "DevToolsActivePort"
        words: list[str] = []
        for _ in range(150):
            # On Windows the browser holds the file open while it writes it: reading it then raises
            # PermissionError, which only means "not ready yet", like a missing or partial file.
            try:
                words = port_file.read_text().split()
            except OSError:
                words = []
            if len(words) >= 2:
                break
            time.sleep(0.2)
        if len(words) < 2:
            raise RuntimeError("the browser did not publish its DevTools port within 30 s")
        port, path = words[:2]
        self.rpc = Rpc(WebSocket("127.0.0.1", int(port), path))
        target = self.rpc.call("Target.createTarget", {"url": "about:blank"})["targetId"]
        self.session = self.rpc.call(
            "Target.attachToTarget", {"targetId": target, "flatten": True}
        )["sessionId"]
        self._s("Page.enable", {})
        self._s("Runtime.enable", {})
        self._s("Audits.enable", {})  # CSP refusals (frame-ancestors) are reported as issues
        self._s("Page.addScriptToEvaluateOnNewDocument", {"source": CSP_HOOK})

    def _s(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        return self.rpc.call(method, params, sessionId=self.session)

    def goto(self, url: str) -> None:
        self._s("Page.navigate", {"url": url})
        time.sleep(0.5)
        self.wait("document.readyState === 'complete' && location.href !== 'about:blank'", 30)

    def js(self, expression: str, gesture: bool = False) -> str:
        result = self._s(
            "Runtime.evaluate",
            {"expression": expression, "awaitPromise": True, "returnByValue": True,
             "userGesture": gesture},
        )  # fmt: skip
        if "exceptionDetails" in result:
            raise RuntimeError(str(result["exceptionDetails"].get("text")))
        return str(result.get("result", {}).get("value"))

    def child_documents(self) -> list[str]:
        remote = {
            info["targetId"]: info
            for info in self.rpc.call("Target.getTargets", {})["targetInfos"]
            if info["type"] == "iframe"
        }
        docs = []
        tree = self._s("Page.getFrameTree", {})["frameTree"]
        frame_ids = [child["frame"]["id"] for child in tree.get("childFrames", [])]
        # A cross-site frame that committed an error page may be missing from the parent's tree.
        frame_ids += [target for target in remote if target not in frame_ids]
        for frame_id in frame_ids:
            if frame_id in remote:
                # Out-of-process (cross-site) frame: its own target; the target id is the frame id.
                sid = self.rpc.call("Target.attachToTarget", {"targetId": frame_id, "flatten": True})[
                    "sessionId"
                ]
                result = self.rpc.call("Runtime.evaluate", {"expression": "document.URL", "returnByValue": True},
                                       sessionId=sid)  # fmt: skip
            else:
                world = self._s("Page.createIsolatedWorld", {"frameId": frame_id})
                result = self._s("Runtime.evaluate", {"expression": "document.URL", "returnByValue": True,
                                                      "contextId": world["executionContextId"]})  # fmt: skip
            url = str(result.get("result", {}).get("value"))
            if url.startswith("chrome-error:") and self._frame_ancestors_refused():
                url += " (CSP frame-ancestors)"
            docs.append(url)
        return docs

    def _frame_ancestors_refused(self) -> bool:
        for event in self.rpc.events:
            if event.get("method") != "Audits.issueAdded":
                continue
            details = event["params"]["issue"].get("details", {}).get("contentSecurityPolicyIssueDetails", {})
            if details.get("violatedDirective") == "frame-ancestors" and not details.get("isReportOnly"):
                return True
        return False

    def close(self) -> None:
        with contextlib.suppress(RuntimeError, OSError):
            self.rpc.call("Browser.close", {})
        self.rpc.ws.close()
        with contextlib.suppress(subprocess.TimeoutExpired):
            self.proc.wait(10)
        if self.proc.poll() is None:
            self.proc.kill()


FIREFOX_PREFS = """
user_pref("browser.shell.checkDefaultBrowser", false);
user_pref("browser.startup.homepage_override.mstone", "ignore");
user_pref("datareporting.policy.dataSubmissionEnabled", false);
user_pref("datareporting.healthreport.uploadEnabled", false);
user_pref("toolkit.telemetry.enabled", false);
user_pref("toolkit.telemetry.unified", false);
user_pref("app.update.disabledForTesting", true);
user_pref("app.normandy.enabled", false);
user_pref("browser.safebrowsing.malware.enabled", false);
user_pref("browser.safebrowsing.phishing.enabled", false);
user_pref("network.captive-portal-service.enabled", false);
user_pref("network.connectivity-service.enabled", false);
user_pref("extensions.update.enabled", false);
user_pref("dom.disable_open_during_load", false);
user_pref("remote.prefs.recommended", true);
"""


class Firefox(Driver):
    name = "firefox"

    def __init__(self, exe: str, profile: Path) -> None:
        (profile / "user.js").write_text(FIREFOX_PREFS, encoding="utf-8")
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        args = [exe, "--headless", "--no-remote", "--profile", str(profile),
                f"--remote-debugging-port={port}", "about:blank"]  # fmt: skip
        self.proc = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        ws = None
        for _ in range(150):
            try:
                ws = WebSocket("127.0.0.1", port, "/session")
                break
            except OSError:
                time.sleep(0.2)
        if ws is None:
            raise OSError("firefox: WebDriver BiDi endpoint not reachable")
        self.rpc = Rpc(ws)
        self.rpc.call("session.new", {"capabilities": {}})
        self.context = self.rpc.call("browsingContext.create", {"type": "tab"})["context"]
        self.rpc.call(
            "script.addPreloadScript", {"functionDeclaration": f"() => {{ {CSP_HOOK} }}"}
        )

    def goto(self, url: str) -> None:
        with contextlib.suppress(RuntimeError):
            self.rpc.call(
                "browsingContext.navigate", {"context": self.context, "url": url, "wait": "complete"}
            )

    def js(self, expression: str, gesture: bool = False) -> str:
        result = self.rpc.call(
            "script.evaluate",
            {"expression": expression, "target": {"context": self.context},
             "awaitPromise": True, "userActivation": gesture, "resultOwnership": "none"},
        )  # fmt: skip
        if result.get("type") != "success":
            raise RuntimeError(str(result.get("exceptionDetails", {}).get("text")))
        return str(result.get("result", {}).get("value"))

    def child_documents(self) -> list[str]:
        tree = self.rpc.call("browsingContext.getTree", {"root": self.context})
        docs = []
        for ctx in tree.get("contexts", []):
            for child in ctx.get("children") or []:
                result = self.rpc.call(
                    "script.evaluate",
                    {"expression": "document.documentURI", "target": {"context": child["context"]},
                     "awaitPromise": False, "resultOwnership": "none"},
                )  # fmt: skip
                docs.append(str(result.get("result", {}).get("value")))
        return docs

    def close(self) -> None:
        with contextlib.suppress(RuntimeError, OSError):
            self.rpc.call("browser.close", {})
        self.rpc.ws.close()
        with contextlib.suppress(subprocess.TimeoutExpired):
            self.proc.wait(10)
        if self.proc.poll() is None:
            self.proc.kill()


@contextlib.contextmanager
def launched(kind: str, exe: str) -> Iterator[Driver]:
    profile = Path(tempfile.mkdtemp(prefix="dsp-browser-"))
    driver: Chromium | Firefox | None = None
    try:
        driver = Chromium(exe, profile) if kind == "edge" else Firefox(exe, profile)
        yield driver
    finally:
        if driver is not None:
            driver.close()
        time.sleep(1)
        shutil.rmtree(profile, ignore_errors=True)


@contextlib.contextmanager
def framer(target: str) -> Iterator[str]:
    """A throw-away loopback page (no CSP) framing ``target`` next to a frameable control.

    A loopback origin, so Chromium's local-network-access rules allow both frames to be requested:
    the control proves framing works from this page, so a blocked target is blocked by its own
    ``frame-ancestors``.
    """

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802 - http.server API
            if self.path == "/frameable":
                body = b"<!doctype html><title>control</title><p>frameable control</p>"
            elif self.path == "/":
                body = (
                    "<!doctype html><title>framer</title>"
                    "<iframe src='/frameable'></iframe>"
                    f"<iframe src='{target}'></iframe>"
                ).encode()
            else:
                self.send_error(404)
                return
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args: object) -> None:
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}/"
    finally:
        server.shutdown()
        server.server_close()


# ---------------------------------------------------------------- the checks
FETCH = (
    "fetch({url!r}, {{credentials: 'include'}})"
    ".then(r => 'status:' + r.status, e => 'blocked:' + e.name)"
)


def scenario(d: Driver, port: int) -> None:
    b = d.name
    platform = f"http://127.0.0.1:{port}"
    sonar = f"http://sonar.localhost:{port}"

    # H-29: the name resolves to the loopback in the browser and the UI renders.
    d.goto(f"{sonar}/sonarqube/")
    # The SPA replaces its "Loading..." placeholder only once its start-up API calls succeed.
    rendered = d.wait("document.querySelector('nav') && document.body.innerText.length > 100", 60)
    time.sleep(3)  # let the SPA finish its API calls
    origin = d.js("location.origin")
    check(b, "H-29: sonar.localhost reached and the SonarQube UI rendered",
          rendered and origin == sonar, (origin, d.js("document.body.innerText.slice(0, 60)")))  # fmt: skip
    csp = d.js("JSON.stringify(window.__csp || [])")
    check(b, "H-29: zero CSP violations while SonarQube renders", csp == "[]", csp[:300])
    check(b, "H-27: the SonarQube origin carries no cookie", d.js("document.cookie") == "",
          d.js("document.cookie"))  # fmt: skip
    d.js("document.cookie = 'dsp_sq_probe=1; path=/'; localStorage.setItem('dsp_sq_probe', '1'); 'ok'")
    api = d.js(FETCH.format(url=f"{platform}/api/status"))
    check(b, "H-27: SonarQube origin script cannot read the platform API", api.startswith("blocked:"), api)
    same = d.js(FETCH.format(url="/api/status"))
    check(b, "H-27: the SonarQube origin serves no platform API (404)", same == "status:404", same)

    # The platform origin.
    d.goto(f"{platform}/")
    linked = d.wait(f"document.querySelector('a[href^=\"{sonar}/sonarqube/\"]')", 20)
    check(b, "SPA links the SonarQube origin from /api/config", linked)
    cookies = d.js("document.cookie")
    storage = d.js("String(localStorage.getItem('dsp_sq_probe'))")
    check(b, "H-27: SonarQube cookie and localStorage not visible on the platform",
          "dsp_sq_probe" not in cookies and storage == "null", (cookies, storage))  # fmt: skip
    d.js("document.cookie = 'dsp_platform_probe=1; path=/';"
         " localStorage.setItem('dsp_platform_probe', '1'); 'ok'")  # fmt: skip
    reverse = d.js(FETCH.format(url=f"{sonar}/sonarqube/api/system/status"))
    check(b, "H-27: platform script cannot read the SonarQube origin", reverse.startswith("blocked:"), reverse)
    csp = d.js("JSON.stringify((window.__csp || []).filter(v => !v.includes('sonar.localhost')))")
    check(b, "platform renders with zero unexpected CSP violations", csp == "[]", csp[:300])
    target = json.dumps(sonar + "/sonarqube/")
    opener = d.js(
        "new Promise(res => { const w = window.open(" + target + ");"
        " if (!w) return res('popup-blocked');"
        " let n = 0; const t = setInterval(() => { n += 1; if (w.closed || n >= 30) { clearInterval(t);"
        " const c = w.closed; try { w.close(); } catch (e) {} res(String(c)); } }, 500); })",
        gesture=True,
    )
    check(b, "H-27: COOP severs the opener of a SonarQube window (closed=true)", opener == "true", opener)

    d.goto(f"{sonar}/sonarqube/")
    d.wait("document.readyState === 'complete'", 20)
    cookies = d.js("document.cookie")
    storage = d.js("String(localStorage.getItem('dsp_platform_probe'))")
    check(b, "H-27: platform cookie and localStorage not visible on the SonarQube origin",
          "dsp_platform_probe" not in cookies and storage == "null", (cookies, storage))  # fmt: skip

    # Old platform links land on the SonarQube origin.
    d.goto(f"{platform}/sonarqube/")
    d.wait(f"location.origin === {sonar!r}", 20)
    check(b, "platform /sonarqube/ lands on the SonarQube origin", d.js("location.origin") == sonar,
          d.js("location.href"))  # fmt: skip

    # frame-ancestors 'none': a loopback page without CSP frames a control and SonarQube.
    with framer(f"{sonar}/sonarqube/") as page:
        d.goto(page)
        time.sleep(6)
        docs = d.child_documents()
    control = [u for u in docs if u == page + "frameable"]
    loaded = [u for u in docs if u.startswith(sonar)]
    # The refusal must be the CSP one: Chromium reports a frame-ancestors issue, Firefox a cspBlocked page.
    blocked = [u for u in docs if u.endswith("(CSP frame-ancestors)") or u.startswith("about:neterror?e=cspBlocked")]
    check(b, "H-27: the SonarQube origin cannot be framed (frame-ancestors 'none'; control frame loads)",
          len(docs) == 2 and len(control) == 1 and not loaded and len(blocked) == 1, docs)  # fmt: skip


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=3000)
    parser.add_argument("--browser", choices=["edge", "firefox", "all"], default="all")
    args = parser.parse_args()
    kinds = ["edge", "firefox"] if args.browser == "all" else [args.browser]
    ran = 0
    for kind in kinds:
        exe = next((c for c in CANDIDATES[kind] if Path(c).is_file()), None)
        if exe is None:
            print(f"[SKIP] {kind}: not installed")
            continue
        ran += 1
        print(f"\n== {kind}: {exe} ==", flush=True)
        try:
            with launched(kind, exe) as driver:
                version = ""
                with contextlib.suppress(RuntimeError, OSError):
                    version = driver.js("navigator.userAgent")
                print(f"       user agent: {version}")
                scenario(driver, args.port)
        except (OSError, RuntimeError) as exc:
            check(kind, "browser session", False, f"{type(exc).__name__}: {exc}")
    print()
    if ran == 0:
        print("[FAIL] no supported browser installed")
        return 2
    if FAILURES:
        print(f"[FAIL] {len(FAILURES)} browser check(s) failed: {FAILURES}")
        return 1
    print("[PASS] all browser checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
