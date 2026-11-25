"""Deterministic values from a JSON Schema: a minimal valid instance and a
family of invalid variants (each verified to be invalid).

Used by the conformance checks, which must be reproducible without random
generation; the Hypothesis strategies in :mod:`strategies` cover the space
randomly."""

from __future__ import annotations

import copy
from typing import Any

from ..validation import is_valid_instance, make_validator

_SAFE_FORMATS = {
    "uri": "urn:mcp-tester:example",
    "uri-reference": "urn:mcp-tester:example",
    "url": "urn:mcp-tester:example",
    "email": "tester@example.invalid",
    "date": "2026-01-01",
    "date-time": "2026-01-01T00:00:00Z",
    "time": "00:00:00Z",
    "uuid": "00000000-0000-4000-8000-000000000000",
    "hostname": "example.invalid",
    "ipv4": "192.0.2.1",
    "ipv6": "2001:db8::1",
}


def _resolve(schema: Any, root: Any) -> Any:
    if isinstance(schema, dict) and isinstance(schema.get("$ref"), str) and schema["$ref"].startswith("#/"):
        node = root
        for part in schema["$ref"][2:].split("/"):
            part = part.replace("~1", "/").replace("~0", "~")
            if not isinstance(node, dict) or part not in node:
                return schema
            node = node[part]
        merged = {k: v for k, v in schema.items() if k != "$ref"}
        if isinstance(node, dict):
            return {**node, **merged}
        return node
    return schema


def _gen(schema: Any, root: Any, depth: int) -> Any:
    schema = _resolve(schema, root)
    if schema is True or schema is None or schema == {}:
        return "test"
    if schema is False or depth > 8:
        return None
    if "const" in schema:
        return copy.deepcopy(schema["const"])
    if isinstance(schema.get("enum"), list) and schema["enum"]:
        return copy.deepcopy(schema["enum"][0])
    if "default" in schema:
        return copy.deepcopy(schema["default"])
    if isinstance(schema.get("examples"), list) and schema["examples"]:
        return copy.deepcopy(schema["examples"][0])
    for comb in ("anyOf", "oneOf"):
        if isinstance(schema.get(comb), list) and schema[comb]:
            for option in schema[comb]:
                opt = _resolve(option, root)
                if isinstance(opt, dict) and opt.get("type") == "null":
                    continue
                return _gen(option, root, depth + 1)
            return None
    if isinstance(schema.get("allOf"), list) and schema["allOf"]:
        merged: dict = {}
        for part in schema["allOf"]:
            part = _resolve(part, root)
            if isinstance(part, dict):
                for k, v in part.items():
                    if k == "properties" and isinstance(v, dict):
                        merged.setdefault("properties", {}).update(v)
                    elif k == "required" and isinstance(v, list):
                        merged.setdefault("required", []).extend(v)
                    else:
                        merged.setdefault(k, v)
        rest = {k: v for k, v in schema.items() if k != "allOf"}
        return _gen({**merged, **rest}, root, depth + 1)
    t = schema.get("type")
    if isinstance(t, list):
        t = next((x for x in t if x != "null"), t[0] if t else None)
    if t is None:
        if "properties" in schema or "required" in schema:
            t = "object"
        elif "items" in schema:
            t = "array"
        else:
            return "test"
    if t == "string":
        fmt = schema.get("format")
        if fmt in _SAFE_FORMATS:
            return _SAFE_FORMATS[fmt]
        n = schema.get("minLength", 0)
        s = "test"
        if isinstance(n, int) and n > len(s):
            s = s + "x" * (n - len(s))
        mx = schema.get("maxLength")
        if isinstance(mx, int) and mx < len(s):
            s = s[:mx]
        return s
    if t in ("integer", "number"):
        lo = schema.get("minimum")
        xlo = schema.get("exclusiveMinimum")
        hi = schema.get("maximum")
        v: float = 1
        if isinstance(lo, (int, float)):
            v = lo
        if isinstance(xlo, (int, float)) and not isinstance(xlo, bool):
            v = xlo + 1
        if isinstance(hi, (int, float)) and v > hi:
            v = hi
        mo = schema.get("multipleOf")
        if isinstance(mo, (int, float)) and mo:
            v = mo * max(1, round(v / mo))
        return int(v) if t == "integer" else v
    if t == "boolean":
        return True
    if t == "null":
        return None
    if t == "array":
        n = schema.get("minItems", 0) or 0
        items = schema.get("items", {})
        if isinstance(schema.get("prefixItems"), list):
            out = [_gen(s, root, depth + 1) for s in schema["prefixItems"]]
            while len(out) < n:
                out.append(_gen(items if isinstance(items, dict) else {}, root, depth + 1))
            return out
        return [_gen(items, root, depth + 1) for _ in range(min(int(n), 5))]
    if t == "object":
        out = {}
        props = schema.get("properties") or {}
        for key in schema.get("required") or []:
            if isinstance(key, str):
                out[key] = _gen(props.get(key, {}), root, depth + 1)
        mp = schema.get("minProperties", 0) or 0
        for key, sub in props.items():
            if len(out) >= mp:
                break
            out.setdefault(key, _gen(sub, root, depth + 1))
        return out
    return "test"


def minimal_instance(schema: Any) -> tuple[bool, Any]:
    """Return (valid?, instance). ``valid`` is False when we could not build
    an instance that the schema accepts (the instance is then best-effort)."""
    if not isinstance(schema, dict):
        return False, {}
    try:
        inst = _gen(schema, schema, 0)
    except RecursionError:
        return False, {}
    if not isinstance(inst, dict):
        inst = {}
    v = make_validator(schema)
    ok = is_valid_instance(v, inst)
    if ok:
        return True, inst
    # Fall back to a Hypothesis-generated example (deterministic seed).
    try:
        from hypothesis import HealthCheck, given, settings
        from hypothesis_jsonschema import from_schema

        found: list = []

        @settings(max_examples=30, database=None, derandomize=True, deadline=None,
                  suppress_health_check=list(HealthCheck))
        @given(from_schema(schema))
        def _pick(x):
            if not found and isinstance(x, dict):
                found.append(x)

        _pick()
        if found and is_valid_instance(v, found[0]):
            return True, found[0]
    except Exception:
        pass
    return False, inst


_WRONG_BY_TYPE = {
    "string": 12345,
    "integer": "not-an-integer",
    "number": "not-a-number",
    "boolean": "yes",
    "array": {"not": "an array"},
    "object": ["not", "an", "object"],
    "null": "not-null",
}


def invalid_variants(schema: Any, valid: dict, limit: int = 6) -> list[tuple[str, Any]]:
    """Argument objects that violate ``schema`` (each checked with a real
    validator), derived from a valid instance by a single mutation."""
    if not isinstance(schema, dict):
        return []
    v = make_validator(schema)
    out: list[tuple[str, Any]] = []

    def add(desc: str, args: Any) -> None:
        if len(out) < limit and is_valid_instance(v, args) is False:
            out.append((desc, args))

    props = schema.get("properties") or {}
    for key in schema.get("required") or []:
        if key in valid:
            args = dict(valid)
            del args[key]
            add(f"missing required property {key!r}", args)
            break
    for key, sub in props.items():
        sub = _resolve(sub, schema)
        t = sub.get("type") if isinstance(sub, dict) else None
        if isinstance(t, list):
            t = next((x for x in t if x != "null"), None)
        if t in _WRONG_BY_TYPE:
            args = dict(valid)
            args[key] = _WRONG_BY_TYPE[t]
            add(f"property {key!r} with the wrong type ({type(_WRONG_BY_TYPE[t]).__name__} instead of {t})", args)
        if isinstance(sub, dict) and isinstance(sub.get("enum"), list) and sub["enum"]:
            args = dict(valid)
            args[key] = "mcp-tester-not-in-enum"
            add(f"property {key!r} outside its enum", args)
        if isinstance(sub, dict) and isinstance(sub.get("maximum"), (int, float)):
            args = dict(valid)
            args[key] = sub["maximum"] + 1_000_000
            add(f"property {key!r} above its maximum", args)
        if isinstance(sub, dict) and isinstance(sub.get("minimum"), (int, float)):
            args = dict(valid)
            args[key] = sub["minimum"] - 1_000_000
            add(f"property {key!r} below its minimum", args)
    if schema.get("additionalProperties") is False:
        add("an unexpected extra property", {**valid, "mcp_tester_unexpected": 1})
    return out
