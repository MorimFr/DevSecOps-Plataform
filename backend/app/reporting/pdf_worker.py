"""PDF renderer of the child process: print HTML on stdin, PDF on stdout (see
:mod:`app.reporting.pdf`).

The child runs it only through :mod:`app.reporting.pdf_child`, which confines the process before
this module (and WeasyPrint with it) is imported; this module has no entry point of its own.

WeasyPrint gets a URL fetcher that refuses every URL and stops the rendering
(``FatalURLFetchingError``): no HTTP request, no ``file:`` read, no ``data:`` decoding. The
platform's templates reference no resource at all, so a fetch attempt can only come from
injected markup, and it fails the export instead of being served.
"""

from __future__ import annotations

import sys
from typing import Any
from urllib import request

from weasyprint import HTML
from weasyprint.urls import FatalURLFetchingError, URLFetcher

MAX_INPUT = 256 * 1024 * 1024


class DenyAllFetcher(URLFetcher):  # type: ignore[misc]  # WeasyPrint ships no type information
    """Refuses every resource. ``attempts`` counts the refusals (tests)."""

    def __init__(self) -> None:
        # No urllib handler at all (not even file: or data:); WeasyPrint's own state only.
        request.OpenerDirector.__init__(self)
        self._timeout = 0
        self._http_headers: dict[str, str] = {}
        self._allowed_protocols: frozenset[str] = frozenset()
        self._fail_on_errors = True
        self._request = None
        self.attempts = 0

    def fetch(self, url: str, headers: Any = None) -> Any:
        self.attempts += 1
        raise FatalURLFetchingError("resource fetching is disabled for reports")

    def __call__(self, url: str, headers: Any = None) -> Any:
        return self.fetch(url, headers)


def render_pdf(html: str, fetcher: DenyAllFetcher | None = None) -> bytes:
    document = HTML(string=html, base_url=None, url_fetcher=fetcher or DenyAllFetcher())
    pdf: bytes = document.write_pdf()
    return pdf


def main() -> int:
    """Called by :func:`app.reporting.pdf_child.main` once the process is confined."""
    data = sys.stdin.buffer.read(MAX_INPUT + 1)
    if len(data) > MAX_INPUT:
        return 3
    pdf = render_pdf(data.decode("utf-8"))
    sys.stdout.buffer.write(pdf)
    sys.stdout.buffer.flush()
    return 0
