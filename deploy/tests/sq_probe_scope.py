"""ST-SQ-04 probe (deploy/tests/tools_check.py): run inside the dsp backend container (stdin), with the
platform's own SonarQube functions. Token values stay in memory and are never printed.

Mode "scope": create dsp-<a> and dsp-<b> with their project analysis tokens, check what token A
may do, revoke both tokens, print the project keys. Mode "cleanup <a> <b>": the platform's
confirmed cleanup for both analyses, then what is left.
"""
import base64
import json
import secrets
import sys
import urllib.error
import urllib.parse
import urllib.request

from app.core.config import read_secret
from app.sonar.admin import cleanup_analysis, platform_projects, platform_tokens, revoke_token
from app.sonar.analysis import create_project
from app.sonar.bootstrap import SonarClient

BASE = "http://sonarqube:9000/sonarqube"


def call(method, path, token=None, fields=None, report=False):
    headers = {"Accept": "application/json"}
    data = None
    if report:
        boundary = "dspprobe" + secrets.token_hex(8)
        parts = []
        for k, v in (fields or {}).items():
            parts.append(f'--{boundary}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n'.encode())
        parts.append(
            f'--{boundary}\r\nContent-Disposition: form-data; name="report"; filename="r.zip"\r\n'
            "Content-Type: application/zip\r\n\r\n".encode() + b"PK\x05\x06" + b"\x00" * 18 + b"\r\n"
        )
        parts.append(f"--{boundary}--\r\n".encode())
        data = b"".join(parts)
        headers["Content-Type"] = f"multipart/form-data; boundary={boundary}"
    elif fields:
        data = urllib.parse.urlencode(fields).encode()
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    if token:
        headers["Authorization"] = "Basic " + base64.b64encode(f"{token}:".encode()).decode()
    req = urllib.request.Request(f"{BASE}/{path}", data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            body = resp.read()
            return resp.status, body[:160].decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()[:160].decode("utf-8", "replace")


client = SonarClient(BASE)
password = read_secret("sonarqube_admin_password")
mode = sys.argv[1] if len(sys.argv) > 1 else "scope"
if mode == "scope":
    a, b = secrets.token_hex(16), secrets.token_hex(16)
    token_a = create_project(client, password, a)
    token_b = create_project(client, password, b)
    out = {
        "projects": [f"dsp-{a}", f"dsp-{b}"],
        "token_a_valid": call("GET", "api/authentication/validate", token_a),
        "token_a_submit_to_project_b": call("POST", "api/ce/submit", token_a, {"projectKey": f"dsp-{b}"}, report=True),
        "token_a_create_project": call("POST", "api/projects/create", token_a, {"project": "dsp-probe-x", "name": "x"}),
        "token_a_generate_token": call("POST", "api/user_tokens/generate", token_a, {"name": "dsp-probe-x"}),
        "token_a_system_info": call("GET", "api/system/info", token_a),
        "token_a_delete_project_b": call("POST", "api/projects/delete", token_a, {"project": f"dsp-{b}"}),
        "project_b_still_exists": f"dsp-{b}" in platform_projects(client, password),
    }
    out["revoked"] = [revoke_token(client, password, f"dsp-{a}"), revoke_token(client, password, f"dsp-{b}")]
    out["token_a_after_revoke"] = call("GET", "api/authentication/validate", token_a)
    del token_a, token_b
    print(json.dumps({"a": a, "b": b, **out}, indent=1))
else:
    a, b = sys.argv[2], sys.argv[3]
    for analysis in (a, b):
        cleanup_analysis(client, password, analysis)
    left_p = {p for p in platform_projects(client, password) if p in (f"dsp-{a}", f"dsp-{b}")}
    left_t = {t for t in platform_tokens(client, password) if t in (f"dsp-{a}", f"dsp-{b}")}
    print(json.dumps({"projects_left": sorted(left_p), "tokens_left": sorted(left_t)}))
