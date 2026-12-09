"""ST-XSS-02..04 and the PDF's no-fetch guarantee (Phase 05, T-11).

* HTML export: every payload of the corpus is escaped text; the document has no script, no
  event handler, no URL-bearing attribute and no fetchable CSS (ST-XSS-02);
* PDF: the deny-all fetcher is never asked for anything while the hostile report renders, and
  any markup that would fetch makes the rendering fail instead (ST-XSS-03); no socket is opened;
* references: only ``https:`` links survive, and they are printed as text (ST-XSS-04).
"""

from __future__ import annotations

import socket
from typing import Any

import pytest
from weasyprint import HTML
from weasyprint.urls import FatalURLFetchingError

from app.analyses.manager import AnalysisManager
from app.reporting.build import build_report
from app.reporting.html import render_text
from app.reporting.pdf_worker import DenyAllFetcher, render_pdf
from dsp_common.report import Report
from tests.conftest import FakeClock, FakeScanner, settings
from tests.report_fixtures import HOSTILE, make_findings, retained
from tests.test_reporting import parse

ALLOWED_TAGS = {
    "html", "head", "meta", "title", "style", "body", "header", "h1", "h2", "h3", "dl", "dt",
    "dd", "section", "div", "p", "strong", "span", "ul", "li", "table", "thead", "tbody", "tr",
    "th", "td", "br", "details", "summary", "footer", "b",
}  # fmt: skip


@pytest.fixture
def hostile_report(scanner: FakeScanner, clock: FakeClock) -> Report:
    manager = AnalysisManager(settings(), scanner, None, clock)  # type: ignore[arg-type]
    a = retained(manager, findings=make_findings(len(HOSTILE) * 5, hostile=True))
    a.tools[1].reason = HOSTILE[0]
    a.tools[0].notes = [HOSTILE[1]]
    a.tools[0].metadata = {"rules": HOSTILE[2]}
    report = build_report(a, manager.results(a.id), clock.now())
    return report.model_copy(update={"limitations": [*report.limitations, *HOSTILE]})


@pytest.mark.parametrize("language", ["en", "pt-BR"])
@pytest.mark.parametrize("print_mode", [False, True])
def test_hostile_text_is_escaped_text(
    hostile_report: Report, language: str, print_mode: bool
) -> None:  # ST-XSS-02
    html = render_text(hostile_report, language, print_mode=print_mode)
    s = parse(html)
    assert set(s.tags) <= ALLOWED_TAGS, set(s.tags) - ALLOWED_TAGS
    for name, value in s.attrs:
        assert name in {"lang", "class", "id", "charset", "http-equiv", "content", "name"}, name
        assert not name.startswith("on")
        assert "javascript:" not in (value or "") and "://" not in (value or "")
    lowered = html.lower()
    assert "<script" not in lowered and "<img" not in lowered and "<iframe" not in lowered
    assert "<svg" not in lowered and "<link" not in lowered and "<object" not in lowered
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert "{{ 7*7 }} {% raw %} ${7*7}" in "".join(s.text)  # data, never template syntax
    assert "url(" not in "".join(s.style) and "@import" not in "".join(s.style)


def test_hostile_report_renders_to_pdf_without_any_fetch(
    hostile_report: Report, monkeypatch: pytest.MonkeyPatch
) -> None:  # ST-XSS-03
    connects: list[Any] = []

    def refuse(self: socket.socket, address: Any) -> None:
        connects.append(address)
        raise OSError("network disabled in this test")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    fetcher = DenyAllFetcher()
    pdf = render_pdf(render_text(hostile_report, "en", print_mode=True), fetcher)
    assert pdf.startswith(b"%PDF-") and len(pdf) > 1000
    assert fetcher.attempts == 0 and connects == []
    # No active content in the file: no link annotations, actions or scripts.
    for marker in (b"/URI", b"/Launch", b"/JavaScript", b"/JS ", b"/SubmitForm", b"/GoToR"):
        assert marker not in pdf


@pytest.mark.parametrize(
    "markup",
    [
        '<img src="http://attacker.invalid/x.png">',
        '<link rel="stylesheet" href="file:///etc/passwd">',
        "<style>@import url(http://attacker.invalid/a.css);</style>",
        "<style>@font-face{font-family:x;src:url(http://attacker.invalid/f.woff)}"
        "p{font-family:x}</style><p>x</p>",
        '<p style="background:url(data:image/png;base64,iVBORw0KGgo=)">x</p>',
        '<object data="file:///etc/hostname"></object>',
    ],
)
def test_any_resource_reference_aborts_the_pdf(markup: str) -> None:  # ST-XSS-03 fail closed
    fetcher = DenyAllFetcher()
    with pytest.raises(FatalURLFetchingError):
        render_pdf(f"<!DOCTYPE html><html><body>{markup}</body></html>", fetcher)
    assert fetcher.attempts >= 1


def test_pdf_layout_puts_classification_before_findings(hostile_report: Report) -> None:
    """FT-COV-03 (PDF): read the laid-out text in page order."""
    document = HTML(
        string=render_text(hostile_report, "en", print_mode=True), url_fetcher=DenyAllFetcher()
    ).render()
    words: list[str] = []

    def walk(box: Any) -> None:
        text = getattr(box, "text", None)
        if isinstance(text, str):
            words.append(text)
        for child in getattr(box, "children", ()) or ():
            walk(child)

    for page in document.pages:
        walk(page._page_box)
    flat = " ".join(words)
    assert flat.index("PARTIAL") < flat.index("Limitations") < flat.index("Coverage report")
    assert flat.index("Coverage report") < flat.index("Synthetic finding")
    assert len(document.pages) >= 2
