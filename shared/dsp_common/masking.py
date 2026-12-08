"""Secret masking for text that tools put in results (Phase 03, section 6).

Tool messages may interpolate what they matched (a Semgrep metavariable, a URL with credentials).
Results are shown in the UI and kept in memory, so every tool text passes through :func:`scrub`
before it becomes part of a finding:

* credentials in URLs (``scheme://user:password@host``) are replaced;
* long high-entropy tokens (API keys, tokens, hashes) are replaced.

Secret findings never carry the value at all: :func:`secret_hint` describes it by length only.
These are best-effort filters for free text; the primary control is that adapters never copy a
matched value, a snippet or a line of code into a finding.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from typing import Final

REDACTED: Final = "[REDACTED]"
_URL_CREDENTIALS: Final = re.compile(
    r"(?i)\b([a-z][a-z0-9+.-]{1,15}://)[^\s/@:]{1,256}:[^\s/@]{1,256}@"
)
_TOKEN: Final = re.compile(r"[A-Za-z0-9+/=_\-.~]{20,}")
MIN_ENTROPY: Final = 3.0


def entropy(token: str) -> float:
    """Shannon entropy in bits per character."""
    if not token:
        return 0.0
    counts = Counter(token)
    total = len(token)
    return -sum(n / total * math.log2(n / total) for n in counts.values())


def _looks_secret(token: str) -> bool:
    has_digit = any(c.isdigit() for c in token)
    has_alpha = any(c.isalpha() for c in token)
    if not (has_digit and has_alpha):
        return False
    return entropy(token) >= MIN_ENTROPY


def scrub(text: str, max_len: int = 4096) -> str:
    """Remove URL credentials and high-entropy tokens from a tool message, then cap its length."""
    text = _URL_CREDENTIALS.sub(lambda m: f"{m.group(1)}{REDACTED}@", text)
    text = _TOKEN.sub(lambda m: REDACTED if _looks_secret(m.group(0)) else m.group(0), text)
    return text[:max_len]


def secret_hint(length: int | None) -> str:
    """What a secret finding may say about the value: its length, nothing of the value."""
    if length is None or length <= 0:
        return "value withheld"
    return f"{length} characters, value withheld"
