"""Entry point of the PDF child process: ``python -P -m app.reporting.pdf_child``.

:class:`app.reporting.pdf.PdfJob` starts it through ``choom`` and ``prlimit``, so its OOM score
and rlimits already apply when Python starts. It sets them again (:func:`app.reporting.pdf.confine`)
before any third-party code runs, so it is confined however it is started: until then it has
loaded only the standard library and the platform's ``app.reporting.pdf`` (``app`` and
``dsp_common`` are bare packages). WeasyPrint, Pango and fontconfig, whose import already does
work (fontconfig loads its configuration and cache, ``ctypes`` looks for libraries), are imported
only afterwards, and the print HTML is read only after that
(:func:`app.reporting.pdf_worker.main`). A failure to confine ends the process before it imports
or reads anything (fail closed).
"""

from __future__ import annotations

import sys

from app.reporting.pdf import confine


def main() -> int:
    confine()
    from app.reporting import pdf_worker  # imported only once confined

    return pdf_worker.main()


if __name__ == "__main__":  # pragma: no cover - exercised through the child process
    sys.exit(main())
