"""HTML report (FR-EXP-02, ST-XSS-02) and the print HTML the PDF is made from (FR-EXP-03).

* Jinja2 with autoescape on every template and ``StrictUndefined``: every value from a finding,
  a tool or a source is escaped text, never markup. The template puts untrusted values only in
  element content, never in an attribute, a URL, a style or a script.
* One self-contained file: the stylesheet is inline; there is no script, no link, no image, no
  font and no URL to fetch. References are printed as text, not as links.
* A ``Content-Security-Policy`` meta element (``default-src 'none'``, the stylesheet allowed by
  its SHA-256 hash, no ``unsafe-inline``) keeps a browser that opens the saved file from running
  or fetching anything, even if escaping ever failed.
* The output is streamed (``Template.generate``) in chunks: a 10,000-finding report is never
  held as one string.
"""

from __future__ import annotations

import base64
import hashlib
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Final

from jinja2 import Environment, FileSystemLoader, StrictUndefined
from markupsafe import Markup

from app.reporting.i18n import MESSAGES, translator
from dsp_common.report import SEVERITY_ORDER, Report

TEMPLATES: Final = Path(__file__).parent / "templates"
CHUNK_CHARS: Final = 64 * 1024
# PDF: rule descriptions are listed once per rule, shortened, and capped (the layout cost grows
# with every line); the HTML and JSON exports carry every description in full.
PDF_DESCRIPTION_CHARS: Final = 600
PDF_MAX_RULES: Final = 300


def _stylesheet() -> str:
    widths = "".join(f".w{n}{{width:{n}%}}" for n in range(101))
    return (TEMPLATES / "report.css").read_text(encoding="utf-8").strip() + "\n" + widths


CSS: Final = _stylesheet()
CSP: Final = (
    "default-src 'none'; "
    f"style-src 'sha256-{base64.b64encode(hashlib.sha256(CSS.encode()).digest()).decode()}'; "
    "img-src 'none'; font-src 'none'; connect-src 'none'; form-action 'none'; base-uri 'none'"
)

_ENV: Final = Environment(
    loader=FileSystemLoader(TEMPLATES),
    autoescape=True,
    undefined=StrictUndefined,
    trim_blocks=True,
    lstrip_blocks=True,
    keep_trailing_newline=True,
)


def _when(value: datetime) -> str:
    return value.astimezone(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")


def _when_epoch(value: float) -> str:
    return _when(datetime.fromtimestamp(value, tz=UTC))


def _pct(part: int, total: int) -> int:
    if total <= 0 or part <= 0:
        return 0
    return max(1, min(100, round(part * 100 / total)))


def _rules(report: Report) -> tuple[list[dict[str, str]], int]:
    """Unique (tool, rule) descriptions for the PDF appendix, shortened and capped."""
    seen: dict[tuple[str, str], str] = {}
    for f in report.findings:
        if not f.description:
            continue
        for s in f.sources:
            key = (s.tool, s.tool_rule_id)
            if key not in seen:
                seen[key] = f.description
    items = sorted(seen.items())
    shown = [
        {"tool": tool, "rule": rule, "text": _shorten(text, PDF_DESCRIPTION_CHARS)}
        for (tool, rule), text in items[:PDF_MAX_RULES]
    ]
    return shown, max(len(items) - PDF_MAX_RULES, 0)


def _shorten(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[: limit - 1].rstrip() + "…"


def render(report: Report, language: str, *, print_mode: bool = False) -> Iterator[str]:
    """Yield the document in chunks of about ``CHUNK_CHARS`` characters."""
    if language not in MESSAGES:
        raise ValueError("unsupported language")
    rules, more = _rules(report) if print_mode else ([], 0)
    stream = _ENV.get_template("report.html.j2").generate(
        r=report,
        t=translator(language),
        lang=language,
        print=print_mode,
        css=Markup(CSS),  # noqa: S704 - the platform's own static stylesheet, no input in it
        csp=CSP,
        when=_when,
        when_epoch=_when_epoch,
        pct=_pct,
        severities=[s.value for s in SEVERITY_ORDER],
        rules=rules,
        rules_more=more,
    )
    buffer: list[str] = []
    size = 0
    for piece in stream:
        buffer.append(piece)
        size += len(piece)
        if size >= CHUNK_CHARS:
            yield "".join(buffer)
            buffer, size = [], 0
    if buffer:
        yield "".join(buffer)


def render_text(report: Report, language: str, *, print_mode: bool = False) -> str:
    return "".join(render(report, language, print_mode=print_mode))
