"""ST-SQ-01/02 probe (deploy/tests/tools_check.py): run inside the dsp scanner container, the untrusted
side on the `core` network, with no credential at all. argv[1] = an existing public dsp-* project key.

Prints one JSON object: (HTTP status, start of the body) per call. Standard library only.
"""
import json
import secrets
import sys
import urllib.error
import urllib.parse
import urllib.request

BASE = "http://sonarqube:9000/sonarqube"
key = sys.argv[1]


def call(method, path, fields=None, report=False):
    headers = {"Accept": "application/json"}
    data = None
    if report:
        boundary = "dspprobe" + secrets.token_hex(8)
        body = f'--{boundary}\r\nContent-Disposition: form-data; name="projectKey"\r\n\r\n{key}\r\n'.encode()
        body += (f'--{boundary}\r\nContent-Disposition: form-data; name="report"; filename="r.zip"\r\n'
                 "Content-Type: application/zip\r\n\r\n").encode() + b"PK\x05\x06" + b"\x00" * 18 + b"\r\n"
        data = body + f"--{boundary}--\r\n".encode()
        headers["Content-Type"] = f"multipart/form-data; boundary={boundary}"
    elif fields:
        data = urllib.parse.urlencode(fields).encode()
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    url = f"{BASE}/{path}"
    if method == "GET" and fields:
        url, data = f"{url}?{urllib.parse.urlencode(fields)}", None
        headers.pop("Content-Type", None)
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            return resp.status, resp.read()[:120].decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()[:120].decode("utf-8", "replace")


print(json.dumps({
    "anon_browse_project": call("GET", "api/components/show", {"component": key}),
    "anon_ce_submit": call("POST", "api/ce/submit", report=True),
    "anon_projects_create": call("POST", "api/projects/create", {"project": "dsp-anon-x", "name": "x"}),
    "anon_user_tokens_generate": call("POST", "api/user_tokens/generate", {"name": "dsp-anon-x"}),
    "anon_projects_delete": call("POST", "api/projects/delete", {"project": key}),
    "anon_system_info": call("GET", "api/system/info"),
    "anon_permissions_add": call("POST", "api/permissions/add_user", {"login": "admin", "permission": "admin"}),
}, indent=1))
