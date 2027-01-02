"""Does the text that a tool is given reach the API as it is?

Some servers parse every argument that looks like JSON, because some clients
send objects as strings. A note whose text is ``{"retries": 3}`` or ``123``
then reaches the API as an object or a number. Others build the query string
by hand, and lose what comes after ``&``.

Each tool is first called with plain words: only the places of a request where
those arrive untouched are looked at afterwards. So a tool that adds a prefix,
or that turns its text into something else on purpose, is left alone.
"""

from __future__ import annotations

import copy
import json
import re
import time
from collections.abc import Callable, Iterator
from typing import Any
from urllib.parse import parse_qsl, urlsplit

from .fakeapi import is_healthy
from .variants import call_name

TEXT_NAME = re.compile(r"(?:^|_)(text|content|title|name|message|description|query|q|prompt|comment|subject|note|notes|"
                       r"summary|question|instructions|plain_text|caption|label)$")
# Arguments that are meant to be parsed.
STRUCTURED = re.compile(r"json|stringified|serialized|graphql|\bsql\b|expression|filter syntax", re.IGNORECASE)
PROBES = ('{"retries": 3}', "[1, 2]", "123", "true", "Ünï 日本語 👋 50% a&b=c \"d\" #1")
Where = tuple[str, str, str, tuple]  # method, path, body | query, place in it


def _snake(name: str) -> str:
    return re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", name).replace("-", "_").lower()


def _places(node: Any, at: tuple = ()) -> Iterator[tuple[tuple, str]]:
    """The strings of some arguments whose name says that they are text."""
    items = node.items() if isinstance(node, dict) else enumerate(node) if isinstance(node, list) else ()
    for k, v in items:
        if isinstance(v, str):
            if isinstance(k, str) and TEXT_NAME.search(_snake(k)):
                yield (*at, k), v
        else:
            yield from _places(v, (*at, k))


def _put(args: dict, places: list[tuple], values: list[str]) -> dict:
    out = copy.deepcopy(args)
    for at, value in zip(places, values, strict=True):
        node: Any = out
        for k in at[:-1]:
            node = node[k]
        node[at[-1]] = value
    return out


def _is_text(schema: Any) -> bool:
    if not isinstance(schema, dict) or "enum" in schema or "const" in schema or "pattern" in schema or "format" in schema:
        return False
    return schema.get("type") in ("string", ["string", "null"]) and not STRUCTURED.search(str(schema.get("description") or ""))


def text_arguments(schema: dict, args: dict) -> list[tuple[dict, list[tuple]]]:
    """Arguments to try, with the places of their texts: first with the
    optional texts too, then without them, in case the tool rejects those."""
    props = schema.get("properties") or {}
    optional = {k: "x" for k, s in props.items() if k not in args and TEXT_NAME.search(_snake(k)) and _is_text(s)}
    out = []
    for given in ([{**args, **optional}] if optional else []) + [args]:
        places = [at for at, _ in _places(given) if len(at) > 1 or _is_text(props.get(at[0]))]
        if places:
            out.append((given, places))
    return out


def _leaves(node: Any, at: tuple = ()) -> Iterator[tuple[tuple, Any]]:
    yield at, node
    items = node.items() if isinstance(node, dict) else enumerate(node) if isinstance(node, list) else ()
    for k, v in items:
        yield from _leaves(v, (*at, k))


def sent(requests: list[dict]) -> dict[Where, Any]:
    """What each request carries: every value of its JSON body, and its query."""
    out: dict[Where, Any] = {}
    for r in requests:
        url = urlsplit(r["path"])
        for k, v in parse_qsl(url.query, keep_blank_values=True):
            out.setdefault((r["method"], url.path, "query", (k,)), v)
        try:
            body = json.loads(r.get("body") or "null")
        except ValueError:
            continue
        for at, v in _leaves(body):
            out.setdefault((r["method"], url.path, "body", at), v)
    return out


def altered(where: dict[Where, str], now: dict[Where, Any], probe: str) -> list[str]:
    """The places that had the plain words and do not have ``probe`` as it is."""
    out = []
    for (method, path, part, at), words in where.items():
        value = now.get((method, path, part, at), probe)
        if value != probe:
            how = "was cut or changed" if isinstance(value, str) else f"became {_KIND.get(type(value), 'null')}"
            out.append(f"{method} {path}: the text {probe!r} {how} in the {part} at {'.'.join(map(str, at))}: "
                       f"{json.dumps(value, ensure_ascii=False)[:120]}")
    return out


_KIND = {dict: "an object", list: "a list", int: "a number", float: "a number", bool: "a boolean"}


def check_texts(server, api, tool: dict, args: dict, timeout: float, healthy: list[str], why_dead: Callable,
                settle: float = 0.05) -> tuple[dict, list[dict], list[tuple[str, str]]] | None:
    """The problems of one tool, with the arguments and requests of the first
    one; None when none of its texts reaches the API untouched."""
    def call(arguments: dict) -> tuple[dict[Where, Any], list[dict]]:
        seen = len(api.requests())
        conn = server.conn
        msg = conn.build("tools/call", {"name": call_name(tool, tool["name"]), "arguments": arguments})
        conn.send(msg)
        conn.client.wait_response(msg["id"], timeout)
        time.sleep(settle)
        mine = [r for r in api.requests()[seen:]
                if not is_healthy(r["path"], healthy, r.get("host", ""), r.get("body", ""))]
        return sent(mine), mine

    for given, places in text_arguments(tool.get("inputSchema") or {}, args):
        words = [f"mcpt words {chr(97 + i % 26)}{i}" for i in range(len(places))]
        now, requests = call(_put(given, places, words))
        where = {k: v for k, v in now.items() if isinstance(v, str) and v in words}
        if not where:
            continue
        problems: list[tuple[str, str]] = []
        first = (given, requests)
        for probe in PROBES:
            arguments = _put(given, places, [probe] * len(places))
            now, requests = call(arguments)
            found = altered(where, now, probe)
            if found and not problems:
                first = (arguments, requests)
            problems += [("altered-text", f) for f in found[:1]]  # the same cause for every place
            if not server.conn.status().alive:
                problems.append(("crash", f"{why_dead(server.conn)}; with the text {probe!r}"))
                if not server.restart():
                    break
        return *first, problems
    return None
