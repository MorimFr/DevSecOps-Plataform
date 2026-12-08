"""Scanner worker API client (ARCHITECTURE section 3.1, ADR-027).

The backend authenticates with ``Authorization: Bearer <worker secret>``; the scanner holds only
the SHA-256 verifier and also checks that the connection comes from the backend's address.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from typing import Any, Final

from app.internal.http import HttpResponse, InternalHttpClient
from dsp_common.contracts import (
    AdapterInfo,
    JobRequest,
    JobResults,
    JobStatus,
    LocalSourceList,
    ScanRequest,
    VulnDbInfo,
    VulnDbUpdateRequest,
    WorkerHealth,
)

VULNDB_UPDATE_TIMEOUT: Final = 900.0

JSON: Final = {"Content-Type": "application/json", "Accept": "application/json"}


class ScannerError(Exception):
    def __init__(self, status: int, code: str) -> None:
        super().__init__(f"scanner returned {status} {code}")
        self.status = status
        self.code = code


def _error(resp: HttpResponse) -> ScannerError:
    code = "SCANNER_ERROR"
    try:
        body: Any = resp.json()
        if isinstance(body, dict) and isinstance(body.get("error"), str):
            code = body["error"][:64]
    except ValueError:
        pass
    return ScannerError(resp.status, code)


class ScannerClient:
    def __init__(self, http: InternalHttpClient, secret: str) -> None:
        self.http = http
        self._auth = {"Authorization": f"Bearer {secret}"}

    async def _call(
        self,
        method: str,
        path: str,
        *,
        json_body: bytes | None = None,
        expect: tuple[int, ...] = (200,),
        timeout: float | None = None,
    ) -> HttpResponse:
        headers = {
            **self._auth,
            **(JSON if json_body is not None else {"Accept": "application/json"}),
        }
        resp = await self.http.request(
            method, path, headers=headers, body=json_body, timeout=timeout
        )
        if resp.status not in expect:
            raise _error(resp)
        return resp

    async def health(self) -> WorkerHealth:
        return WorkerHealth.model_validate((await self._call("GET", "/health", timeout=5)).json())

    async def adapters(self) -> list[AdapterInfo]:
        data = (await self._call("GET", "/adapters", timeout=5)).json()
        return [AdapterInfo.model_validate(item) for item in data]

    async def local_sources(self) -> LocalSourceList:
        """Aliases of the operator's read-only local-source mounts (never host paths)."""
        data = (await self._call("GET", "/local-sources", timeout=5)).json()
        return LocalSourceList.model_validate(data)

    async def create_job(self, request: JobRequest) -> JobStatus:
        body = request.model_dump_json().encode()
        resp = await self._call("POST", "/jobs", json_body=body, expect=(202,))
        return JobStatus.model_validate(resp.json())

    async def status(self, job_id: str) -> JobStatus:
        return JobStatus.model_validate((await self._call("GET", f"/jobs/{job_id}")).json())

    async def scan(self, job_id: str, request: ScanRequest | None = None) -> JobStatus:
        # The body carries the SonarQube analysis token: never logged (InternalHttpClient logs
        # no bodies) and dropped by the scanner when the job ends.
        body = (request or ScanRequest()).model_dump_json().encode()
        resp = await self._call("POST", f"/jobs/{job_id}/scan", json_body=body, expect=(202,))
        return JobStatus.model_validate(resp.json())

    async def vulndb_info(self) -> VulnDbInfo:
        return VulnDbInfo.model_validate((await self._call("GET", "/vulndb", timeout=10)).json())

    async def vulndb_update(self, request: VulnDbUpdateRequest) -> VulnDbInfo:
        body = request.model_dump_json().encode()
        resp = await self._call(
            "POST", "/vulndb/update", json_body=body, timeout=VULNDB_UPDATE_TIMEOUT
        )
        return VulnDbInfo.model_validate(resp.json())

    async def cancel(self, job_id: str) -> JobStatus:
        resp = await self._call("POST", f"/jobs/{job_id}/cancel", timeout=20)
        return JobStatus.model_validate(resp.json())

    async def results(self, job_id: str) -> JobResults:
        resp = await self._call("GET", f"/jobs/{job_id}/results", timeout=60)
        return JobResults.model_validate(resp.json())

    async def purge(self, job_id: str) -> None:
        await self._call("POST", f"/jobs/{job_id}/purge", expect=(204,), timeout=30)

    async def purge_all(self) -> int:
        resp = await self._call("POST", "/purge-all", timeout=60)
        return int(resp.json()["purged"])

    async def put_upload(self, upload_id: str, chunks: AsyncIterator[bytes]) -> int:
        headers = {**self._auth, "Content-Type": "application/octet-stream"}
        resp = await self.http.request(
            "PUT", f"/uploads/{upload_id}", headers=headers, body=chunks, timeout=600
        )
        if resp.status != 201:
            raise _error(resp)
        return int(resp.json()["bytes"])

    async def delete_upload(self, upload_id: str) -> None:
        await self._call("DELETE", f"/uploads/{upload_id}", expect=(204,))
