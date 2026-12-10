"""Export the contract models as JSON Schema files: ``python -m dsp_common.export_schemas DIR``.

The files in ``shared/schemas/`` are generated, never edited by hand. A contract test fails when
they differ from the models.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

from pydantic import BaseModel

from dsp_common.contracts import CONTRACT_VERSION, EXPORTED_MODELS
from dsp_common.report import (
    REPORT_SCHEMA_FILE,
    REPORT_SCHEMA_ID,
    REPORT_SCHEMA_VERSION,
    FindingPage,
    Report,
    ResultSummary,
    ToolResult,
)

JSON_SCHEMA_DIALECT = "https://json-schema.org/draft/2020-12/schema"


def report_schema() -> dict[str, Any]:
    """The published report schema v1 (FR-EXP-01): identified, versioned, draft 2020-12.

    It describes the documents the platform writes (serialization mode): every field an export
    always carries, defaults included, is required.
    """
    schema = Report.model_json_schema(mode="serialization")
    schema["$schema"] = JSON_SCHEMA_DIALECT
    schema["$id"] = REPORT_SCHEMA_ID
    schema["title"] = f"DevSecOps Platform analysis report, schema v{REPORT_SCHEMA_VERSION}"
    schema["$comment"] = "Generated from dsp_common.report.Report"
    return schema


def _dump(schema: dict[str, Any]) -> str:
    return json.dumps(schema, indent=2, sort_keys=True) + "\n"


def render() -> dict[str, str]:
    files: dict[str, str] = {}
    models: tuple[type[BaseModel], ...] = (*EXPORTED_MODELS, FindingPage, ResultSummary, ToolResult)
    for model in models:
        schema = model.model_json_schema()
        schema["$comment"] = f"Generated from {model.__module__}, contract v{CONTRACT_VERSION}"
        files[f"{model.__name__}.schema.json"] = _dump(schema)
    files[REPORT_SCHEMA_FILE] = _dump(report_schema())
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
