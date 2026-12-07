"""Workspace inventory used for applicability and the coverage plan.

Phase 02 keeps it minimal (file counts per extension and per coarse subject). The language,
ecosystem and IaC detection of COVERAGE-MATRIX arrives with the real adapters in Phase 03.
"""

from __future__ import annotations

import os
import stat
from dataclasses import dataclass, field
from pathlib import Path
from typing import Final

SUBJECTS: Final = {
    ".py": "python",
    ".js": "javascript",
    ".ts": "typescript",
    ".java": "java",
    ".cs": "csharp",
    ".go": "go",
    ".tf": "terraform",
    ".yaml": "yaml",
    ".yml": "yaml",
    ".json": "json",
    ".txt": "text",
}


@dataclass(slots=True)
class Inventory:
    files: int = 0
    bytes: int = 0
    extensions: dict[str, int] = field(default_factory=dict)
    subjects: dict[str, int] = field(default_factory=dict)

    def has_extension(self, extensions: frozenset[str]) -> bool:
        return any(ext in self.extensions for ext in extensions)


def build_inventory(src: Path) -> Inventory:
    inv = Inventory()
    for dirpath, dirnames, filenames in os.walk(src, followlinks=False):
        dirnames[:] = [d for d in dirnames if not os.path.islink(os.path.join(dirpath, d))]
        for name in filenames:
            info = os.lstat(os.path.join(dirpath, name))
            if not stat.S_ISREG(info.st_mode):
                continue
            inv.files += 1
            inv.bytes += info.st_size
            ext = os.path.splitext(name)[1].lower()
            inv.extensions[ext] = inv.extensions.get(ext, 0) + 1
            subject = SUBJECTS.get(ext, "other")
            inv.subjects[subject] = inv.subjects.get(subject, 0) + 1
    return inv
