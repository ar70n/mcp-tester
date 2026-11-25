"""Validation helpers: message shapes against the official MCP JSON Schema
(bundled, see ``schemas/NOTICE.md``) and validity of tool JSON Schemas."""

from __future__ import annotations

import json
from functools import lru_cache
from importlib import resources
from typing import Any

import jsonschema
from jsonschema import Draft202012Validator
from jsonschema.validators import validator_for
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT202012

from . import spec

ERA_SCHEMA = {"modern": spec.MODERN_VERSION, "legacy": spec.LEGACY_VERSION}


@lru_cache(maxsize=None)
def _schema_doc(version: str) -> dict:
    text = resources.files("mcp_tester.schemas").joinpath(f"{version}.json").read_text("utf-8")
    return json.loads(text)


@lru_cache(maxsize=None)
def _validator(version: str, definition: str) -> Draft202012Validator:
    doc = _schema_doc(version)
    uri = f"urn:mcp-schema:{version}"
    registry = Registry().with_resource(uri, Resource.from_contents(doc, default_specification=DRAFT202012))
    if definition not in doc["$defs"]:
        raise KeyError(f"{definition} not in schema {version}")
    return Draft202012Validator({"$ref": f"{uri}#/$defs/{definition}"}, registry=registry)


def has_definition(era: str, definition: str) -> bool:
    return definition in _schema_doc(ERA_SCHEMA[era])["$defs"]


def schema_errors(era: str, definition: str, instance: Any, limit: int = 5) -> list[str]:
    """Validate ``instance`` against ``#/$defs/<definition>`` of the era's
    official schema. Returns human-readable error strings (empty = valid)."""
    v = _validator(ERA_SCHEMA[era], definition)
    out = []
    for err in sorted(v.iter_errors(instance), key=lambda e: list(e.absolute_path)):
        path = "/".join(str(p) for p in err.absolute_path) or "(root)"
        msg = err.message
        if len(msg) > 300:
            msg = msg[:300] + "..."
        out.append(f"{path}: {msg}")
        if len(out) >= limit:
            break
    return out


KNOWN_DIALECTS = {
    "https://json-schema.org/draft/2020-12/schema",
    "http://json-schema.org/draft-07/schema#",
    "http://json-schema.org/draft-07/schema",
    "https://json-schema.org/draft/2019-09/schema",
    "http://json-schema.org/draft-06/schema#",
    "http://json-schema.org/draft-04/schema#",
}


def json_schema_problems(schema: Any) -> list[str]:
    """Is ``schema`` a valid JSON Schema under its declared (or the default
    2020-12) dialect? (MCP basic/index#json-schema-usage)"""
    if not isinstance(schema, (dict, bool)):
        return [f"schema is not an object (got {type(schema).__name__})"]
    if isinstance(schema, bool):
        return []
    cls = validator_for(schema, default=Draft202012Validator)
    try:
        cls.check_schema(schema)
    except jsonschema.exceptions.SchemaError as e:
        path = "/".join(str(p) for p in e.absolute_path) or "(root)"
        return [f"{path}: {e.message[:300]}"]
    except Exception as e:  # pragma: no cover - defensive
        return [f"schema could not be checked: {e}"]
    return []


def make_validator(schema: Any):
    """A validator for instances of ``schema``; never fetches remote $refs."""
    cls = validator_for(schema, default=Draft202012Validator) if isinstance(schema, dict) else Draft202012Validator

    def _no_remote(uri: str):
        # MCP basic/index#ref-resolution: MUST NOT dereference network $refs.
        raise LookupError(f"remote $ref not allowed: {uri}")

    return cls(schema, registry=Registry(retrieve=_no_remote))


def is_valid_instance(validator, instance: Any) -> bool | None:
    """True/False, or None when the schema cannot be evaluated (bad $ref...)."""
    try:
        return validator.is_valid(instance)
    except Exception:
        return None
