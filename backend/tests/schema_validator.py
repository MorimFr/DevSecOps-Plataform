"""A small JSON Schema (draft 2020-12) validator for the tests: the keywords the published report
schema uses, and nothing else.

It exists so that the exported JSON is checked against the *published file*, independently of
the Pydantic model that produced both (no new dependency, Phase 05). It fails closed: a keyword
it does not implement raises ``UnsupportedKeywordError`` instead of being skipped, so the schema
can never silently grow beyond what the tests verify.
"""

from __future__ import annotations

import re
from datetime import datetime
from typing import Any, Final

ANNOTATIONS: Final = frozenset(
    {"title", "description", "default", "$comment", "$schema", "$id", "$defs", "examples"}
)
ASSERTIONS: Final = frozenset(
    {
        "$ref", "type", "enum", "const", "properties", "required", "additionalProperties",
        "patternProperties", "propertyNames", "maxProperties", "items", "minItems", "maxItems",
        "minLength", "maxLength", "pattern", "minimum", "maximum", "anyOf", "format",
    }
)  # fmt: skip
TYPES: Final = {
    "object": dict,
    "array": list,
    "string": str,
    "boolean": bool,
    "null": type(None),
}


class SchemaValidationError(ValueError):
    pass


class UnsupportedKeywordError(RuntimeError):
    pass


def _is_type(value: Any, name: str) -> bool:
    if name == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if name == "number":
        return isinstance(value, int | float) and not isinstance(value, bool)
    return isinstance(value, TYPES[name])


class Validator:
    def __init__(self, root: dict[str, Any]) -> None:
        self.root = root

    def validate(self, value: Any) -> None:
        self._check(value, self.root, "$")

    def _resolve(self, ref: str) -> dict[str, Any]:
        if not ref.startswith("#/"):
            raise UnsupportedKeywordError(f"non-local $ref {ref}")
        node: Any = self.root
        for part in ref[2:].split("/"):
            node = node[part]
        assert isinstance(node, dict)
        return node

    def _fail(self, where: str, why: str) -> None:
        raise SchemaValidationError(f"{where}: {why}")

    def _check(self, value: Any, schema: dict[str, Any], where: str) -> None:
        unknown = set(schema) - ANNOTATIONS - ASSERTIONS
        if unknown:
            raise UnsupportedKeywordError(f"{where}: {sorted(unknown)}")
        if "$ref" in schema:
            self._check(value, self._resolve(schema["$ref"]), where)
        if "anyOf" in schema:
            errors = []
            for option in schema["anyOf"]:
                try:
                    self._check(value, option, where)
                    break
                except SchemaValidationError as exc:
                    errors.append(str(exc))
            else:
                self._fail(where, f"matches no anyOf option ({errors})")
        if "type" in schema:
            names = schema["type"] if isinstance(schema["type"], list) else [schema["type"]]
            if not any(_is_type(value, n) for n in names):
                self._fail(where, f"type {type(value).__name__} is not {names}")
        if "const" in schema and value != schema["const"]:
            self._fail(where, f"{value!r} != const {schema['const']!r}")
        if "enum" in schema and value not in schema["enum"]:
            self._fail(where, f"{value!r} not in enum")
        if isinstance(value, str):
            self._string(value, schema, where)
        if isinstance(value, int | float) and not isinstance(value, bool):
            if "minimum" in schema and value < schema["minimum"]:
                self._fail(where, f"{value} < minimum")
            if "maximum" in schema and value > schema["maximum"]:
                self._fail(where, f"{value} > maximum")
        if isinstance(value, list):
            if "minItems" in schema and len(value) < schema["minItems"]:
                self._fail(where, "too few items")
            if "maxItems" in schema and len(value) > schema["maxItems"]:
                self._fail(where, "too many items")
            if "items" in schema:
                for i, item in enumerate(value):
                    self._check(item, schema["items"], f"{where}[{i}]")
        if isinstance(value, dict):
            self._object(value, schema, where)

    def _string(self, value: str, schema: dict[str, Any], where: str) -> None:
        if "minLength" in schema and len(value) < schema["minLength"]:
            self._fail(where, "string too short")
        if "maxLength" in schema and len(value) > schema["maxLength"]:
            self._fail(where, "string too long")
        if "pattern" in schema and re.search(schema["pattern"], value) is None:
            self._fail(where, f"{value!r} does not match {schema['pattern']}")
        fmt = schema.get("format")
        if fmt == "date-time":
            try:
                parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
            except ValueError:
                self._fail(where, f"{value!r} is not a date-time")
            else:
                if parsed.tzinfo is None:
                    self._fail(where, "date-time without a time zone")
        elif fmt is not None:
            raise UnsupportedKeywordError(f"{where}: format {fmt}")

    def _object(self, value: dict[str, Any], schema: dict[str, Any], where: str) -> None:
        for name in schema.get("required", []):
            if name not in value:
                self._fail(where, f"missing required {name!r}")
        if "maxProperties" in schema and len(value) > schema["maxProperties"]:
            self._fail(where, "too many properties")
        props = schema.get("properties", {})
        patterns = schema.get("patternProperties", {})
        for key, item in value.items():
            if "propertyNames" in schema:
                self._check(key, schema["propertyNames"], f"{where}.<{key}>")
            matched = False
            if key in props:
                self._check(item, props[key], f"{where}.{key}")
                matched = True
            for pattern, sub in patterns.items():
                if re.search(pattern, key):
                    self._check(item, sub, f"{where}.{key}")
                    matched = True
            if not matched:
                extra = schema.get("additionalProperties", True)
                if extra is False:
                    self._fail(where, f"unexpected property {key!r}")
                if isinstance(extra, dict):
                    self._check(item, extra, f"{where}.{key}")
