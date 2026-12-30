"""One tool, several operations.

Some tools are a menu: ``{"operation": "get-project" | "delete-project", ...}``,
as a ``oneOf`` with a constant in each branch or as a required enum. Calling
them once tests the first operation and says nothing about the rest, so each
operation is treated as a tool of its own, called ``tool:operation`` in the
report. The definition keeps the real name in ``CALL``.
"""

from __future__ import annotations

import copy
import re
from typing import Any, Iterator

CALL = "x-mcpt-call"
MAX_VARIANTS = 40
MAX_DEPTH = 4
_SELECTOR = re.compile(r"(?:^|[_\-. ])(operation|op|action|command|mode|method|verb|entity|resource|type|kind)$")


def _snake(name: str) -> str:
    return re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", name).lower()


def _constants(branch: Any) -> dict[str, str]:
    """The string properties of an object schema that can only have one value."""
    out = {}
    for k, s in ((branch.get("properties") or {}) if isinstance(branch, dict) else {}).items():
        if not isinstance(s, dict):
            continue
        only = s.get("const", s["enum"][0] if isinstance(s.get("enum"), list) and len(s["enum"]) == 1 else None)
        if isinstance(only, str):
            out[k] = only
    return out


def _choices(schema: Any, depth: int = 0) -> Iterator[tuple[str, tuple, Any]]:
    """``(value, path, replacement)`` for each operation of the outermost menu."""
    if not isinstance(schema, dict) or depth > MAX_DEPTH:
        return
    for key in ("oneOf", "anyOf"):
        branches = schema.get(key)
        if not isinstance(branches, list) or len(branches) < 2:
            continue
        constants = [_constants(b) for b in branches]
        names = set(constants[0]).intersection(*constants[1:]) if constants else set()
        name = next((n for n in constants[0] if n in names and len({c[n] for c in constants}) == len(branches)), None)
        if name:
            outer = {k: v for k, v in schema.items() if k != key}
            for b, c in zip(branches, constants):
                merged = {**outer, **b, "properties": {**(outer.get("properties") or {}), **(b.get("properties") or {})},
                          "required": list(dict.fromkeys([*(outer.get("required") or []), *(b.get("required") or []), name]))}
                merged.setdefault("type", "object")
                yield c[name], (), merged
            return
    props = schema.get("properties") or {}
    required = [k for k in schema.get("required") or [] if isinstance(props.get(k), dict)]
    for k in required:
        values = props[k].get("enum")
        if isinstance(values, list) and len(values) > 1 and all(isinstance(v, str) for v in values) \
                and _SELECTOR.search(_snake(k)):
            for v in values:
                yield v, ("properties", k), {**props[k], "enum": [v]}
            return
    for k in required or (list(props) if len(props) == 1 else []):
        found = [(v, ("properties", k, *path), new) for v, path, new in _choices(props[k], depth + 1)]
        if found:
            yield from found
            return


def _replace(schema: dict, path: tuple, new: Any) -> dict:
    if not path:
        return new
    out = copy.copy(schema)
    out[path[0]] = _replace(schema[path[0]], path[1:], new)
    return out


def expand(tool: dict) -> tuple[list[dict], list[str]]:
    """The tool, or one definition per operation; and the operations left out."""
    schema = tool.get("inputSchema") or {}
    found = list(_choices(schema))
    if len(found) < 2:
        return [tool], []
    out = [{**tool, "name": f"{tool['name']}:{value}", CALL: tool["name"], "inputSchema": _replace(schema, path, new)}
           for value, path, new in found[:MAX_VARIANTS]]
    return out, [f"{tool['name']}:{value}" for value, _, _ in found[MAX_VARIANTS:]]


def call_name(tool: dict | None, name: str) -> str:
    """The name to send in ``tools/call``."""
    return (tool or {}).get(CALL, name)
