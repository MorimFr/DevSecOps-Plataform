"""Export the contract models as JSON Schema files: ``python -m dsp_common.export_schemas DIR``.

The files in ``shared/schemas/`` are generated, never edited by hand. A contract test fails when
they differ from the models.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

from dsp_common.contracts import CONTRACT_VERSION, EXPORTED_MODELS


def render() -> dict[str, str]:
    files: dict[str, str] = {}
    for model in EXPORTED_MODELS:
        schema = model.model_json_schema()
        schema["$comment"] = f"Generated from dsp_common.contracts, contract v{CONTRACT_VERSION}"
        files[f"{model.__name__}.schema.json"] = json.dumps(schema, indent=2, sort_keys=True) + "\n"
    return files


def main(argv: list[str]) -> int:
    if len(argv) != 1:
        print("usage: python -m dsp_common.export_schemas <directory>", file=sys.stderr)
        return 2
    target = Path(argv[0])
    target.mkdir(parents=True, exist_ok=True)
    for name, content in render().items():
        (target / name).write_text(content, encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
