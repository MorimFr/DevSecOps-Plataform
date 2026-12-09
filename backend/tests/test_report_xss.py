"""ST-XSS-02..04 and the PDF's no-fetch, no-active-content guarantees (Phase 05, T-11).

* HTML export: every payload of the corpus is escaped text; the document has no script, no
  event handler, no URL-bearing attribute and no fetchable CSS (ST-XSS-02);
* PDF: the deny-all fetcher is never asked for anything while the hostile report renders, and
  any markup that would fetch makes the rendering fail instead (ST-XSS-03); no socket is opened;
  the file holds no annotation, action or script, checked by :func:`inspect_pdf` in the file
  and in every inflated stream (WeasyPrint writes dictionaries into Flate object streams, so a
  search of the raw bytes alone can never find a link), including the bytes a Flate stream
  hides after the end of its zlib data; the inspector decodes every PDF string (pydyf writes any
  string with a non-ASCII character as ``<FEFF...>``, which no raw-bytes search can read); it
  is proven by positive controls rendered by the real WeasyPrint and by hand-written PDFs;
* references: only ``https:`` links survive, and they are printed as text (ST-XSS-04); no URL
  of the corpus becomes a link box, a ``/URI`` action or any other PDF string;
* bare URL words (``http://``, ``https://``, ``www.``, ``mailto:``) in tool text stay text in
  both exports: no autolinking turns them into an ``<a>`` element or a PDF link.
"""

from __future__ import annotations

import codecs
import re
import socket
import zlib
from dataclasses import dataclass, field
from typing import Any, Final

import pytest
from markupsafe import escape
from weasyprint import HTML
from weasyprint.urls import FatalURLFetchingError

from app.analyses.manager import AnalysisManager
from app.reporting.build import build_report
from app.reporting.html import render_text
from app.reporting.i18n import translator
from app.reporting.pdf_worker import DenyAllFetcher, render_pdf
from dsp_common.contracts import VulnDbInfo
from dsp_common.report import Report
from tests.conftest import FakeClock, FakeScanner, settings
from tests.report_fixtures import HOSTILE, make_findings, retained
from tests.test_reporting import parse

ALLOWED_TAGS = {
    "html", "head", "meta", "title", "style", "body", "header", "h1", "h2", "h3", "dl", "dt",
    "dd", "section", "div", "p", "strong", "span", "ul", "li", "table", "thead", "tbody", "tr",
    "th", "td", "br", "details", "summary", "footer", "b",
}  # fmt: skip

# --- PDF inspection (standard library only) ------------------------------------------------
# PDF names that make a file act when it is opened or clicked: link, launch and remote go-to
# actions, scripts, form submission and import, attachments, rich media, additional and open
# actions, XFA forms (ISO 32000-1, 12.6 and 12.7; embedded file streams 7.11.4; RichMedia
# from ISO 32000-2).
ACTIVE_CONTENT = frozenset({
    "URI", "Launch", "JavaScript", "JS", "SubmitForm", "ImportData", "GoToR", "GoToE",
    "EmbeddedFile", "RichMedia", "AA", "OpenAction", "XFA",
})  # fmt: skip
# Annotations of any kind: a link is a /Link annotation listed in a page's /Annots.
ANNOTATIONS = frozenset({"Annots", "Annot", "Link"})

_STREAM = re.compile(rb"(?<![A-Za-z])stream(?:\r\n|\n)")
_LENGTH = re.compile(rb"/Length\s+(\d+)(?!\s+\d+\s+R)")
_FLATE_ONLY = re.compile(rb"/Filter\s*(?:/FlateDecode|\[\s*/FlateDecode\s*\])")
_NAME = re.compile(rb"/([^\x00\t\n\x0c\r ()<>\[\]{}/%]*)")  # ends at whitespace or delimiter
_NAME_ESCAPE = re.compile(rb"#([0-9A-Fa-f]{2})")
_URI_ACTION = re.compile(rb"/URI\s*(\((?:\\.|[^\\)])*\)|<[0-9A-Fa-f\s]*>)", re.DOTALL)
# PDF strings (ISO 32000-1, 7.3.4): hexadecimal ``<...>`` (whitespace between digits ignored)
# and literal ``(...)``, which may nest balanced parentheses and use backslash escapes.
_HEX_STRING = re.compile(rb"<([0-9A-Fa-f\x00\t\n\x0c\r ]*)>")
_NOT_HEX_DIGIT = re.compile(rb"[^0-9A-Fa-f]")
_PARENTHESIS = re.compile(rb"\\.|[()]", re.DOTALL)  # an escaped byte never opens or closes
_LITERAL_ESCAPE = re.compile(rb"\\([0-7]{1,3}|\r\n|.)|\r\n?", re.DOTALL)
_ESCAPES: Final = {b"n": b"\n", b"r": b"\r", b"t": b"\t", b"b": b"\b", b"f": b"\f"}
_PDF_WHITESPACE: Final = b"\x00\t\n\x0c\r "


@dataclass
class PdfView:
    """A PDF as a reader sees it: the bytes outside stream data, then every stream's content."""

    parts: list[tuple[str, bytes]] = field(default_factory=list)
    opaque: list[str] = field(default_factory=list)  # content the inspector cannot vouch for

    def names(self) -> dict[str, list[str]]:
        """Every PDF name (``#xx`` escapes decoded) and the parts it appears in."""
        found: dict[str, list[str]] = {}
        for where, data in self.parts:
            for raw in _NAME.findall(data):
                name = _NAME_ESCAPE.sub(lambda m: bytes([int(m[1], 16)]), raw)
                found.setdefault(name.decode("latin-1"), []).append(where)
        return found

    def markers(self, wanted: frozenset[str]) -> dict[str, list[str]]:
        return {name: where for name, where in self.names().items() if name in wanted}

    def uri_targets(self) -> list[str]:
        """The target of every ``/URI`` entry, literal or hexadecimal string, decoded."""
        return [_pdf_string(m[1]) for _, data in self.parts for m in _URI_ACTION.finditer(data)]

    def strings(self) -> list[tuple[str, str]]:
        """Every literal and hexadecimal string of every part, decoded, with its part."""
        return [(where, text) for where, data in self.parts for text in pdf_strings(data)]

    def find_bytes(self, text: str) -> list[str]:
        """The parts whose bytes hold ``text`` (case ignored) as ASCII, as raw UTF-16BE or as
        ASCII hexadecimal digits: what a search of the undecoded bytes can see."""
        needle = text.lower()
        forms = (needle.encode(), needle.encode("utf-16-be"), needle.encode().hex().encode())
        found = []
        for where, data in self.parts:
            lowered = data.lower()
            if any(f in lowered for f in forms):
                found.append(where)
        return found

    def find(self, text: str) -> list[str]:
        """The parts that hold ``text`` (case ignored) in their bytes (:meth:`find_bytes`) or in
        any of their strings once decoded: escapes, hexadecimal digits, UTF-16BE or UTF-8 behind
        a byte order mark, PDFDocEncoding read as Latin-1. pydyf writes every string that holds
        a non-ASCII character as ``<FEFF...>``, hexadecimal UTF-16BE, which only decoding reads.
        """
        needle, in_bytes = text.lower(), set(self.find_bytes(text))
        return [
            where
            for where, data in self.parts
            if where in in_bytes or any(needle in s.lower() for s in pdf_strings(data))
        ]


def _hex_bytes(digits: bytes) -> bytes:
    """A hexadecimal string's bytes: whitespace ignored, an odd last digit followed by 0."""
    clean = _NOT_HEX_DIGIT.sub(b"", digits)
    return bytes.fromhex((clean + b"0" * (len(clean) % 2)).decode())


def _unescape(m: re.Match[bytes]) -> bytes:
    escaped = m[1]
    if escaped is None:  # an unescaped end of line (CR or CR LF) is read as one LF
        return b"\n"
    if escaped[0] in b"01234567":  # \ddd, one to three octal digits
        return bytes([int(escaped, 8) & 0xFF])
    if escaped in (b"\r\n", b"\r", b"\n"):  # a backslash at the end of a line continues it
        return b""
    return _ESCAPES.get(escaped, escaped)  # \( \) \\ and any other: the backslash is dropped


def _literal_bytes(body: bytes) -> bytes:
    return _LITERAL_ESCAPE.sub(_unescape, body)


def _text_string(raw: bytes) -> str:
    """String bytes as text (ISO 32000-2, 7.9.2.2): UTF-16BE or UTF-8 behind its byte order
    mark, otherwise PDFDocEncoding, read as Latin-1 (identical for every printable ASCII)."""
    if raw.startswith(codecs.BOM_UTF16_BE):
        return raw[2:].decode("utf-16-be", "replace")
    if raw.startswith(codecs.BOM_UTF8):
        return raw[3:].decode("utf-8", "replace")
    return raw.decode("latin-1")


def _pdf_string(token: bytes) -> str:
    """One string token, ``<...>`` or ``(...)``, decoded."""
    if token.startswith(b"<"):
        return _text_string(_hex_bytes(token[1:-1]))
    return _text_string(_literal_bytes(token[1:-1]))


def pdf_strings(data: bytes) -> list[str]:
    """Every hexadecimal and literal string in ``data``, decoded.

    Each pair of matching parentheses is decoded, the nested ones too, so a literal string with
    balanced parentheses inside is read whole, and an unbalanced one (in a font program, say)
    never hides the strings after it. Binary data yields some meaningless strings as well; the
    callers only search them.
    """
    found = [_text_string(_hex_bytes(m[1])) for m in _HEX_STRING.finditer(data)]
    opened: list[int] = []
    for m in _PARENTHESIS.finditer(data):
        if m[0] == b"(":
            opened.append(m.end())
        elif m[0] == b")" and opened:
            found.append(_text_string(_literal_bytes(data[opened.pop() : m.start()])))
    return found


def inspect_pdf(pdf: bytes) -> PdfView:
    """Split ``pdf`` into the bytes outside stream data and the content of every stream.

    Every ``/FlateDecode`` stream (object streams, content streams, fonts, cross-reference
    streams) is inflated with zlib; a stream without a filter is kept as it is; a stream with
    any other filter, or whose data does not inflate completely, is kept as it is and listed in
    ``opaque`` (the inspector cannot read it, so a caller can refuse to trust the result).
    Bytes inside a Flate stream's /Length but after the end of its zlib data (other than
    whitespace) are a part of their own, searched like any other, and listed in ``opaque`` too:
    no Flate decoder returns them, so what a reader makes of them is undefined.
    """
    view, outside, pos = PdfView(), [], 0
    while (m := _STREAM.search(pdf, pos)) is not None:
        header = pdf[max(pos, pdf.rfind(b"obj", 0, m.start())) : m.start()]
        outside.append(pdf[pos : m.end()])
        length = _LENGTH.search(header)
        end = m.end() + int(length[1]) if length else pdf.find(b"endstream", m.end())
        end = len(pdf) if end < m.end() else end
        data, where = pdf[m.end() : end], f"stream at byte {m.end()}"
        trailing = b""
        if _FLATE_ONLY.search(header):
            inflater = zlib.decompressobj()
            try:
                inflated = inflater.decompress(data)
            except zlib.error:
                inflated = None
            if inflated is not None and inflater.eof:
                data, where = inflated, f"{where} (inflated)"
                trailing = inflater.unused_data
            else:
                view.opaque.append(where)
        elif b"/Filter" in header:
            view.opaque.append(where)
        view.parts.append((where, data))
        if trailing.strip(_PDF_WHITESPACE):
            view.parts.append((f"{where}: bytes after the zlib end", trailing))
            view.opaque.append(f"{where}: bytes after the zlib end")
        pos = end
    outside.append(pdf[pos:])
    view.parts.insert(0, ("outside stream data", b"".join(outside)))
    return view


def hand_written_pdf(*objects: bytes) -> bytes:
    """A PDF from object bodies numbered 1..n (object 1 is the catalog), with its xref table."""
    out, offsets = bytearray(b"%PDF-1.7\n"), []
    for number, body in enumerate(objects, 1):
        offsets.append(len(out))
        out += b"%d 0 obj\n%s\nendobj\n" % (number, body)
    xref, size = len(out), len(objects) + 1
    out += b"xref\n0 %d\n0000000000 65535 f \n" % size
    out += b"".join(b"%010d 00000 n \n" % offset for offset in offsets)
    out += b"trailer\n<</Size %d/Root 1 0 R>>\nstartxref\n%d\n%%%%EOF\n" % (size, xref)
    return bytes(out)


def pdf_stream(data: bytes, entries: bytes = b"") -> bytes:
    return b"<<%s/Length %d>>\nstream\n%s\nendstream" % (entries, len(data), data)


def object_stream(*objects: tuple[int, bytes]) -> bytes:
    """A Flate-compressed object stream (/Type /ObjStm) holding ``objects``."""
    pairs, bodies, at = [], [], 0
    for number, body in objects:
        pairs.append(b"%d %d" % (number, at))
        bodies.append(body)
        at += len(body) + 1
    head = b" ".join(pairs) + b"\n"
    entries = b"/Type/ObjStm/N %d/First %d/Filter/FlateDecode" % (len(objects), len(head))
    return pdf_stream(zlib.compress(head + b"\n".join(bodies)), entries)


def laid_out_text(document: Any) -> list[str]:
    """The text boxes of a rendered WeasyPrint document, in page order."""
    words: list[str] = []

    def walk(box: Any) -> None:
        text = getattr(box, "text", None)
        if isinstance(text, str):
            words.append(text)
        for child in getattr(box, "children", ()) or ():
            walk(child)

    for page in document.pages:
        walk(page._page_box)
    return words


CATALOG = b"<</Type/Catalog/Pages 2 0 R%s>>"
PAGES = b"<</Type/Pages/Kids[3 0 R]/Count 1>>"
PAGE = b"<</Type/Page/Parent 2 0 R/MediaBox[0 0 10 10]%s>>"
SCRIPT = rb"<</S/JavaScript/JS(app.alert\(1\))>>"

# Bare URL words, written the way an autolinking filter (Jinja's urlize, say) recognises them.
BARE_URLS: Final = (
    "http://bare-http.invalid/p",
    "https://bare-https.invalid/p",
    "www.bare-www.invalid",
    "mailto:bare@mail.invalid",
)
BARE: Final = " ".join(BARE_URLS)
# Tool-derived vulnerability DB values (FR-RES-07), printed by the report's DB block. Each one
# holds characters that escaping changes (``<``, ``>``, ``&``, quotes), so finding its escaped
# form proves it was escaped, not merely printed. ``updated_at`` holds all five (62 characters,
# within the contract's 64).
DB_UPDATED: Final = f'{HOSTILE[3]}"{HOSTILE[2]}&amp;'
DB_DOWNLOADED: Final = HOSTILE[0]
DB_DIGEST: Final = f"{HOSTILE[1]} {BARE_URLS[2]}"


def section(html: str, name: str) -> str:
    """The markup of the report's ``<section id=name>``."""
    start = html.index(f'<section id="{name}">')
    return html[start : html.index("</section>", start)]


@pytest.fixture
def hostile_report(scanner: FakeScanner, clock: FakeClock) -> Report:
    """The hostile corpus in tool-derived fields; :data:`BARE` in the limitations, a tool's
    reason, notes and metadata and every finding's description (so every rule description of
    the PDF appendix); hostile vulnerability DB values."""
    manager = AnalysisManager(settings(), scanner, None, clock)  # type: ignore[arg-type]
    findings = [
        f.model_copy(update={"description": f"{BARE} {f.description}"})
        for f in make_findings(len(HOSTILE) * 5, hostile=True)
    ]
    a = retained(manager, findings=findings)
    a.tools[1].reason = f"{HOSTILE[0]} {BARE}"
    a.tools[0].notes = [HOSTILE[1], BARE]
    a.tools[0].metadata = {"rules": HOSTILE[2], "homepage": BARE}
    a.vulnerability_db = VulnDbInfo(
        present=True,
        schema_version=2,
        updated_at=DB_UPDATED,
        downloaded_at=DB_DOWNLOADED,
        age_hours=20.0,
        stale=False,
        digest=DB_DIGEST,
    )
    report = build_report(a, manager.results(a.id), clock.now())
    return report.model_copy(update={"limitations": [*report.limitations, *HOSTILE, BARE]})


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
    # Bare URL words are not autolinked: no <a> element, and every occurrence of each word in
    # the document is element text (an autolink would also put it in an href). Each field that
    # carries them prints them: limitations, the tool's reason, notes and metadata (three in
    # the tools table), the descriptions (HTML) or the rule appendix (print HTML).
    text = "".join(s.text)
    assert "a" not in s.tags
    for word in BARE_URLS:
        assert html.count(word) == text.count(word), word
        assert word in section(html, "limitations"), word
        assert section(html, "tools").count(word) == 3, word
        assert word in section(html, "findings"), word
    # The vulnerability DB block (FR-RES-07): tool-derived values are escaped element text. Every
    # value differs from its escaped form, and its raw form is nowhere in the document.
    analysis = section(html, "analysis")
    assert set("<>&\"'") <= set(DB_UPDATED)
    for value in (DB_UPDATED, DB_DOWNLOADED, DB_DIGEST):
        assert escape(value) != value and value not in html, value
    assert f"<dd>{escape(DB_UPDATED)}</dd>" in analysis
    assert f"<dd>{escape(DB_DOWNLOADED)}</dd>" in analysis
    assert f'<dd class="mono">{escape(DB_DIGEST)}</dd>' in analysis


def test_pdf_inspector_finds_the_link_weasyprint_writes() -> None:
    """Positive control on the real producer (``render_pdf``, deny-all fetcher).

    An ``<a href>`` needs no fetch, so the fetcher does not stop it: WeasyPrint lays out a link
    box and writes a /Link annotation with a /URI action, which it packs into a Flate object
    stream. The inspector finds the annotation, the action and its exact target, and reads
    every stream of the file; only the template keeps such links out of a report.
    """
    html = (
        '<!DOCTYPE html><html><body><p><a href="https://example.invalid/x">link</a></p>'
        "</body></html>"
    )
    fetcher = DenyAllFetcher()
    view = inspect_pdf(render_pdf(html, fetcher))
    assert fetcher.attempts == 0
    assert view.opaque == []
    assert set(view.markers(ACTIVE_CONTENT)) == {"URI"}
    assert {"Annots", "Link"} <= set(view.markers(ANNOTATIONS))
    assert view.uri_targets() == ["https://example.invalid/x"]
    assert view.find("example.invalid") != []
    document = HTML(string=html, base_url=None, url_fetcher=DenyAllFetcher()).render()
    links = [link[:2] for page in document.pages for link in page.links]
    assert links == [("external", "https://example.invalid/x")]


@pytest.mark.parametrize(
    ("objects", "expected"),
    [
        pytest.param(  # no space between tokens ("/JS("), which a b"/JS " search misses
            (CATALOG % b"/OpenAction 4 0 R", PAGES, PAGE % b"", SCRIPT),
            {"OpenAction", "JavaScript", "JS"},
            id="uncompressed-script",
        ),
        pytest.param(  # #xx escapes in names: /Java#53cript is /JavaScript, /J#53 is /JS
            (CATALOG % b"/OpenAction 4 0 R", PAGES, PAGE % b"",
             rb"<</S/Java#53cript/J#53(app.alert\(1\))>>"),
            {"OpenAction", "JavaScript", "JS"},
            id="escaped-names",
        ),
        pytest.param(  # the layout WeasyPrint uses: dictionaries in a Flate object stream
            (CATALOG % b"", PAGES, PAGE % b"/Annots[5 0 R]",
             object_stream((5, b"<</Type/Annot/Subtype/Link/Rect[0 0 1 1]"
                               b"/A<</S/Launch/F(calc.exe)>>/AA<</O " + SCRIPT + b">>>>"))),
            {"Launch", "AA", "JavaScript", "JS"},
            id="object-stream",
        ),
    ],
)  # fmt: skip
def test_pdf_inspector_finds_hand_written_active_content(
    objects: tuple[bytes, ...], expected: set[str]
) -> None:
    """Positive control: each hand-written PDF is found to hold exactly ``expected``."""
    pdf = hand_written_pdf(*objects)
    view = inspect_pdf(pdf)
    assert view.opaque == []
    assert set(view.markers(ACTIVE_CONTENT)) == expected
    if b"/ObjStm" in pdf:  # the old raw-bytes search could not see any of it
        assert all(b"/" + m.encode() not in pdf for m in expected)
        assert set(view.markers(ANNOTATIONS)) == {"Annots", "Annot", "Link"}


def test_pdf_inspector_knows_every_active_content_marker() -> None:
    """The 13 markers are spelled here independently of ``ACTIVE_CONTENT`` (names written back
    to back, as PDF allows): each one is found, so none is missing or misspelt in the list."""
    spelled = (
        b"/URI/Launch/JavaScript/JS/SubmitForm/ImportData/GoToR/GoToE/EmbeddedFile/RichMedia"
        b"/AA/OpenAction/XFA"
    )
    view = inspect_pdf(hand_written_pdf(CATALOG % b"", PAGES, PAGE % b"", b"[%s]" % spelled))
    assert set(view.markers(ACTIVE_CONTENT)) == ACTIVE_CONTENT
    assert len(ACTIVE_CONTENT) == spelled.count(b"/") == 13


def test_pdf_inspector_lists_the_streams_it_cannot_read() -> None:
    """A stream with another filter, or Flate data that does not inflate, is not an error: the
    inspector keeps its bytes and lists it in ``opaque`` (callers then refuse the result)."""
    hidden = b"<</S/JavaScript/JS(x)>>".hex().encode() + b">"
    pdf = hand_written_pdf(
        CATALOG % b"",
        PAGES,
        PAGE % b"/Contents 4 0 R",
        pdf_stream(hidden, b"/Filter/ASCIIHexDecode"),
        pdf_stream(b"\x78\x9cnot deflate data", b"/Filter/FlateDecode"),
        pdf_stream(zlib.compress(b"BT ET")[:-3], b"/Filter/FlateDecode"),  # truncated
        pdf_stream(b"BT ET"),
        pdf_stream(zlib.compress(b"q Q"), b"/Filter[/FlateDecode]"),
    )
    view = inspect_pdf(pdf)
    assert len(view.opaque) == 3
    assert [data for _, data in view.parts[-2:]] == [b"BT ET", b"q Q"]
    assert view.markers(ACTIVE_CONTENT) == {}


# The six PDF whitespace bytes (ISO 32000-1, 7.2.2), mixed and repeated past 64 KiB.
LONG_WHITESPACE: Final = (b"\x0c \r\n\t\x00" * 11_000)[: 64 * 1024 + 7]


@pytest.mark.parametrize(
    ("before", "after"),
    [
        pytest.param(b"", b"", id="right-after"),
        pytest.param(b"\r\n", b"", id="crlf"),
        pytest.param(b"\n", b"", id="lf"),
        pytest.param(b"\r", b"", id="cr"),
        pytest.param(b" ", b"", id="space"),
        pytest.param(b"\r\n\x00\t\x0c \n", b"", id="every-whitespace-byte"),
        pytest.param(b" " * 4096, b"", id="4-KiB-of-spaces"),
        pytest.param(LONG_WHITESPACE, b"", id="over-64-KiB-of-every-whitespace-byte"),
        pytest.param(  # the action in the middle: no head or tail of at most 64 KiB holds it
            LONG_WHITESPACE, LONG_WHITESPACE, id="between-two-over-64-KiB-runs"
        ),
    ],
)
def test_pdf_inspector_reads_the_bytes_after_the_zlib_end(before: bytes, after: bytes) -> None:
    """Positive control: an action hidden inside a Flate stream's /Length, after the end of its
    zlib data, is neither in the inflated output nor outside stream data. The inspector searches
    those bytes as a part of their own (marker, decoded /URI target, text) and lists them as
    opaque, also when whitespace (``before``: an end of line, a space, 4096 spaces, a run of
    every whitespace byte longer than 64 KiB) comes first, so a check of only the first trailing
    bytes (any prefix of at most 64 KiB) would miss the action, and also when a run longer than
    64 KiB comes both before and after it (``after``), so a check of only a bounded head and a
    bounded tail of those bytes (each of at most 64 KiB) would miss it too; whitespace alone
    counted in /Length (an end of line, or ``before`` and ``after``) is neither a part nor
    opaque."""
    # spelled apart from _PDF_WHITESPACE
    assert (before + after).strip(b"\x00\t\n\x0c\r ") == b""
    hidden = rb"<</S/URI/URI(\150ttps://hidden.invalid/after)>>"  # \150 is "h"
    flate = b"/Filter/FlateDecode"
    pdf = hand_written_pdf(
        CATALOG % b"",
        PAGES,
        PAGE % b"/Contents 4 0 R",
        pdf_stream(zlib.compress(b"BT ET") + before + hidden + after, flate),
    )
    view = inspect_pdf(pdf)
    assert [data for _, data in view.parts[1:]] == [b"BT ET", before + hidden + after]
    (stream, _), (rest, _) = view.parts[1:]
    assert view.opaque == [rest] and rest.startswith(stream)
    assert view.markers(ACTIVE_CONTENT) == {"URI": [rest, rest]}  # /S/URI and /URI(...)
    assert view.uri_targets() == ["https://hidden.invalid/after"]
    assert view.find("hidden.invalid") == [rest]
    for whitespace in (b"\r\n", before + after):
        plain = inspect_pdf(
            hand_written_pdf(
                CATALOG % b"",
                PAGES,
                PAGE % b"",
                pdf_stream(zlib.compress(b"BT ET") + whitespace, flate),
            )
        )
        assert plain.opaque == [] and [data for _, data in plain.parts[1:]] == [b"BT ET"]


NEEDLE: Final = "attacker.invalid"
NON_ASCII_URL: Final = "é (https://attacker.invalid/x)"


def literal(raw: bytes, keep: bytes = b"") -> bytes:
    """``raw`` as a PDF literal string: each byte an octal escape, except the bytes in ``keep``."""
    return b"(" + b"".join(bytes([c]) if c in keep else b"\\%03o" % c for c in raw) + b")"


UTF16: Final = codecs.BOM_UTF16_BE + NON_ASCII_URL.encode("utf-16-be")


@pytest.mark.parametrize("packed", [False, True], ids=["plain", "object-stream"])
@pytest.mark.parametrize(
    ("token", "decoded"),
    [
        pytest.param(  # what pydyf writes for any non-ASCII string (here in upper case)
            b"<%s>" % UTF16.hex().upper().encode(), NON_ASCII_URL, id="hex-utf16"
        ),
        pytest.param(  # whitespace between the digits, and an odd last digit (read as 70)
            b"<687474703a2f2f 617474 61636b65722e 696e76616c6964 2f7>",
            "http://attacker.invalid/p",
            id="hex-spaced",
        ),
        pytest.param(literal(UTF16), NON_ASCII_URL, id="literal-utf16-octal"),
        pytest.param(  # unescaped balanced parentheses: the string nests, read whole
            literal(UTF16, keep=b"()"), NON_ASCII_URL, id="literal-utf16-nested"
        ),
        pytest.param(
            literal(codecs.BOM_UTF8 + NON_ASCII_URL.encode()), NON_ASCII_URL, id="literal-utf8"
        ),
        pytest.param(  # \/ (backslash dropped), \ddd, a line continuation, \( \) \\ \n, CR LF
            rb"(https:\/\/att\141cker.inv" + b"\\\n" + rb"alid/x \(1\) \\ \n" + b"\r\nend)",
            "https://attacker.invalid/x (1) \\ \n\nend",
            id="literal-escapes",
        ),
    ],
)
def test_pdf_inspector_decodes_pdf_strings(token: bytes, decoded: str, packed: bool) -> None:
    """Positive control for :meth:`PdfView.find`: a URL inside an encoded PDF string is in none
    of the forms a search of the bytes knows (:meth:`PdfView.find_bytes`), outside streams or in
    an inflated object stream; the string decodes exactly, and ``find`` reports its part."""
    info = b"<</Title %s/Producer (dsp)>>" % token
    pages = (CATALOG % b"", PAGES, PAGE % b"")
    view = inspect_pdf(hand_written_pdf(*pages, object_stream((5, info)) if packed else info))
    assert view.opaque == []
    assert view.find_bytes(NEEDLE) == []
    assert decoded in [text for _, text in view.strings()]
    assert view.find(NEEDLE) == [view.parts[-1 if packed else 0][0]]
    assert view.find(NEEDLE.upper()) == view.find(NEEDLE)  # case ignored


def test_pdf_inspector_decodes_the_strings_weasyprint_writes() -> None:
    """Positive control on the real producer (``render_pdf``, deny-all fetcher): a heading
    becomes a bookmark, and pydyf writes its /Title as ``<FEFF...>`` (hexadecimal UTF-16BE)
    because of one non-ASCII character, in an object stream. The URL next to it is in no raw
    form anywhere in the file; ``find`` reads it in the decoded title, and only there. A
    bookmark is not a link: no annotation, no action."""
    heading = "é https://attacker.invalid/outline"
    fetcher = DenyAllFetcher()
    view = inspect_pdf(
        render_pdf(f"<!DOCTYPE html><html><body><h2>{heading}</h2></body></html>", fetcher)
    )
    assert fetcher.attempts == 0 and view.opaque == []
    assert "Outlines" in view.names()
    assert view.find_bytes(NEEDLE) == []
    assert [text for _, text in view.strings() if NEEDLE in text] == [heading]
    found = view.find(NEEDLE)
    assert len(found) == 1 and found[0].endswith("(inflated)")
    hexa = b"<%s>" % (codecs.BOM_UTF16_BE + heading.encode("utf-16-be")).hex().encode()
    assert [where for where, data in view.parts if hexa in data.lower()] == found
    assert view.markers(ACTIVE_CONTENT) == {} and view.markers(ANNOTATIONS) == {}


def test_hostile_report_renders_to_pdf_without_any_fetch(
    hostile_report: Report, monkeypatch: pytest.MonkeyPatch
) -> None:  # ST-XSS-03
    """No fetch, no socket, and no active content anywhere in the file.

    The inspector reads every stream of the PDF (none is opaque) and sees the catalog, page and
    font dictionaries that WeasyPrint packs into object streams, so finding no annotation, no
    action, no script and no /URI target is a statement about the whole file.
    """
    connects: list[Any] = []

    def refuse(self: socket.socket, address: Any) -> None:
        connects.append(address)
        raise OSError("network disabled in this test")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    fetcher = DenyAllFetcher()
    pdf = render_pdf(render_text(hostile_report, "en", print_mode=True), fetcher)
    assert pdf.startswith(b"%PDF-") and len(pdf) > 1000
    assert fetcher.attempts == 0 and connects == []
    # No active content in the file: no link annotations, actions or scripts, in the bytes
    # outside streams or in any inflated stream (object streams included).
    view = inspect_pdf(pdf)
    assert view.opaque == []
    assert {"Catalog", "Pages", "Page", "Font", "ObjStm"} <= set(view.names())
    assert view.markers(ACTIVE_CONTENT) == {}
    assert view.markers(ANNOTATIONS) == {}
    assert view.uri_targets() == []


@pytest.mark.parametrize("language", ["en", "pt-BR"])
def test_hostile_urls_are_printed_as_text_never_as_links(
    hostile_report: Report, language: str
) -> None:  # ST-XSS-03, ST-XSS-04
    """The source URL, the URLs of the hostile corpus and the bare URL words are in the
    laid-out text, yet no page has a link box and the PDF holds none of them, nor any finding
    reference, as a string (no /URI target, file specification, bookmark or metadata): text
    never turns into an action. ``find`` decodes this very file's strings: the document title,
    which pydyf writes as hexadecimal UTF-16BE in pt-BR (bytes alone cannot read it), is found.
    """
    html = render_text(hostile_report, language, print_mode=True)
    document = HTML(string=html, base_url=None, url_fetcher=DenyAllFetcher()).render()
    text = "".join(laid_out_text(document))
    for printed in (
        "https://github.com/octo/repo.git",
        "http://attacker.invalid",
        "javascript:",
        *BARE_URLS,
    ):
        assert printed in text, printed
    assert [page.links for page in document.pages if page.links] == []
    view = inspect_pdf(document.write_pdf())
    assert view.opaque == [] and view.uri_targets() == []
    assert view.markers(ACTIVE_CONTENT) == {} and view.markers(ANNOTATIONS) == {}
    title = translator(language)("title")
    assert view.find(title) != []
    assert (view.find_bytes(title) == []) is (language == "pt-BR")
    for fragment in (
        "github.com/octo",
        "attacker.invalid",
        "javascript:",
        "file:",
        "cwe.mitre.org",  # the kept https reference
        "insecure.invalid",  # the dropped http reference
        "bare-http.invalid",
        "bare-https.invalid",
        "bare-www.invalid",
        "bare@mail.invalid",
    ):
        assert view.find(fragment) == [], fragment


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
    flat = " ".join(laid_out_text(document))
    assert flat.index("PARTIAL") < flat.index("Limitations") < flat.index("Coverage report")
    assert flat.index("Coverage report") < flat.index("Synthetic finding")
    assert len(document.pages) >= 2
