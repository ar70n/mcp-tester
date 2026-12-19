"""Fake API answers generated from an OpenAPI description.

``mcp-tester upstream --openapi SPEC`` builds the control answer of every
operation from the vendor's own OpenAPI 3.x document instead of a hand-written
profile: the documented example when there is one, otherwise a plausible
instance of the success response's schema. The routes are uploaded to the
fake API (profile ``openapi``), which answers a request with the route whose
path template matches it best; every fault scenario then works from that
answer as it does from a hand-written profile.

Generated values are deliberately boring (``"example"``, ``1``, a fixed date,
one item per array): the control scenario must look like a normal answer, and
the scenarios are what make it hostile.
"""

from __future__ import annotations

import json
import re
import urllib.request
from pathlib import Path
from typing import Any

METHODS = ("get", "post", "put", "patch", "delete")
MAX_DEPTH = 8

_FORMATS = {
    "date-time": "2026-01-01T00:00:00Z",
    "date": "2026-01-01",
    "time": "00:00:00Z",
    "email": "user@example.com",
    "uri": "https://example.com/a",
    "url": "https://example.com/a",
    "uri-reference": "/a",
    "hostname": "example.com",
    "ipv4": "192.0.2.1",
    "ipv6": "2001:db8::1",
    "uuid": "123e4567-e89b-12d3-a456-426614174000",
    "byte": "ZXhhbXBsZQ==",
}


def load_spec(source: str) -> dict:
    """An OpenAPI document from a file or an http(s) URL, JSON or (with PyYAML
    installed) YAML."""
    if re.match(r"https?://", source):
        with urllib.request.urlopen(source, timeout=60) as resp:
            text = resp.read().decode("utf-8")
    else:
        text = Path(source).read_text("utf-8")
    try:
        spec = json.loads(text)
    except ValueError:
        try:
            import yaml  # type: ignore[import-untyped]
        except ImportError:
            raise SystemExit(f"{source}: not JSON; install PyYAML to read a YAML OpenAPI document") from None
        spec = yaml.safe_load(text)
    if not isinstance(spec, dict) or not isinstance(spec.get("paths"), dict):
        raise SystemExit(f"{source}: not an OpenAPI document (no 'paths')")
    return spec


def _resolve(node: Any, spec: dict, seen: frozenset[str] = frozenset()) -> tuple[Any, frozenset[str]]:
    """Follow local ``$ref``s; ``seen`` guards against recursive schemas."""
    while isinstance(node, dict) and isinstance(node.get("$ref"), str):
        ref = node["$ref"]
        if not ref.startswith("#/") or ref in seen:
            return {}, seen
        seen = seen | {ref}
        target: Any = spec
        for part in ref[2:].split("/"):
            part = part.replace("~1", "/").replace("~0", "~")
            target = target.get(part, {}) if isinstance(target, dict) else {}
        node = target
    return node, seen


def example_for(schema: Any, spec: dict, depth: int = 0, seen: frozenset[str] = frozenset()) -> Any:
    """A plausible instance of ``schema`` (OpenAPI 3.0 or 3.1 dialect)."""
    schema, seen = _resolve(schema, spec, seen)
    if not isinstance(schema, dict) or depth > MAX_DEPTH:
        return None
    for key in ("example", "default", "const"):
        if key in schema:
            return schema[key]
    if isinstance(schema.get("examples"), list) and schema["examples"]:
        return schema["examples"][0]
    if isinstance(schema.get("enum"), list) and schema["enum"]:
        return next((v for v in schema["enum"] if v is not None), schema["enum"][0])
    if "allOf" in schema:
        merged: dict = {}
        for part in schema["allOf"]:
            value = example_for(part, spec, depth + 1, seen)
            if isinstance(value, dict):
                merged.update(value)
            elif value is not None and not merged:
                return value
        return merged
    for key in ("oneOf", "anyOf"):
        if isinstance(schema.get(key), list):
            options = [o for o in schema[key] if _resolve(o, spec, seen)[0].get("type") != "null"] or schema[key]
            return example_for(options[0], spec, depth + 1, seen) if options else None
    typ = schema.get("type")
    if isinstance(typ, list):
        typ = next((t for t in typ if t != "null"), None)
    if typ is None:
        typ = "object" if "properties" in schema else "array" if "items" in schema else None
    if typ == "object":
        props = schema.get("properties") or {}
        out = {name: example_for(sub, spec, depth + 1, seen) for name, sub in props.items()}
        if not props and isinstance(schema.get("additionalProperties"), dict):
            out = {"key": example_for(schema["additionalProperties"], spec, depth + 1, seen)}
        return out
    if typ == "array":
        item = example_for(schema.get("items", {}), spec, depth + 1, seen)
        return [] if item is None else [item]
    if typ == "string":
        value = _FORMATS.get(schema.get("format", ""), "example")
        lo = schema.get("minLength", 0)
        return value + "x" * max(0, lo - len(value)) if isinstance(lo, int) else value
    if typ == "integer":
        lo = schema.get("minimum", 1)
        return int(lo) if isinstance(lo, (int, float)) and lo > 1 else 1
    if typ == "number":
        lo = schema.get("minimum", 1.5)
        return float(lo) if isinstance(lo, (int, float)) and lo > 1.5 else 1.5
    if typ == "boolean":
        return True
    return None


def _success_body(op: dict, spec: dict) -> Any:
    responses = op.get("responses") or {}
    codes = sorted(c for c in responses if str(c).startswith("2")) or (["default"] if "default" in responses else [])
    for code in codes:
        resp, _ = _resolve(responses[code], spec)
        content = (resp or {}).get("content") or {}
        media = next((v for k, v in content.items() if k.split(";")[0].strip().endswith("json")), None)
        if media is None:
            continue
        media, _ = _resolve(media, spec)
        if "example" in media:
            return media["example"]
        examples = media.get("examples")
        if isinstance(examples, dict):
            for ex in examples.values():
                ex, _ = _resolve(ex, spec)
                if isinstance(ex, dict) and "value" in ex:
                    return ex["value"]
        if "schema" in media:
            return example_for(media["schema"], spec)
    return {}


def routes(spec: dict) -> list[dict]:
    """One ``{"method", "template", "body"}`` per operation, for the fake API."""
    out = []
    for template, item in spec.get("paths", {}).items():
        item, _ = _resolve(item, spec)
        if not isinstance(item, dict):
            continue
        for method in METHODS:
            op = item.get(method)
            if isinstance(op, dict):
                out.append({"method": method.upper(), "template": template, "body": _success_body(op, spec)})
    return out
