"""Arguments that make each tool call the API.

A tool that rejects its arguments never calls the API, so no fault can reach
it: its row in the report looks healthy and says nothing. Minimal arguments
(the required ones, with made-up values) are not enough for tools that

* take everything optional and check by hand that *some* of it is there ("give
  either ``projectSlug`` with ``branch`` or ``projectURL``");
* wrap their arguments in one optional object (``{"params": {...}}``);
* parse a value (a slug, a URL of the vendor's web site, a date) whose format
  is only in its description.

Before anything else, every tool is called alone against the control answers.
One that calls the API keeps its minimal arguments. For the rest,
:func:`candidates` are tried in order, with the example values that the
descriptions give, and the first that reaches the API is used in the whole
run. What still does not is listed in the report as not tested.
"""

from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Iterator

from .fakeapi import is_healthy
from .openapi import example_for
from .variants import call_name

MAX_CANDIDATES = 10

_QUOTED = r"(?<!\w)[\"'`“]([^\"'`“”\n]{1,200})[\"'`”]"
_EXAMPLE = re.compile(r"(?:e\.g\.|i\.e\.|\bexamples?\b|\bsuch as\b|\blike\b|\bformat\b)[^\"'`“\n]{0,40}" + _QUOTED,
                      re.IGNORECASE)
_FORBIDDEN = re.compile(r"\b(reject|refus|forbid|not (be )?(allowed|accepted|supported)|invalid|blocked)", re.IGNORECASE)
_URL = re.compile(r"https?://[^\s\"'`<>)\]},]+")
_UUID = re.compile(r"\b[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}\b", re.IGNORECASE)
_WORDS = re.compile(r"[A-Z]?[a-z0-9]+|[A-Z]+(?![a-z])")
_NO_ROUTE = re.compile(r"fetch failed|ENOTFOUND|EAI_AGAIN|ECONNREFUSED|ENETUNREACH|getaddrinfo|name resolution|"
                       r"Name or service not known|ConnectError|network is unreachable", re.IGNORECASE)


def described_value(name: str, schema: dict) -> str | None:
    """The value that a string argument's schema or description gives as an example."""
    for key in ("example", "default"):
        if isinstance(schema.get(key), str) and schema[key]:
            return schema[key]
    if isinstance(schema.get("examples"), list) and schema["examples"] and isinstance(schema["examples"][0], str):
        return schema["examples"][0]
    text = schema.get("description") or ""
    words = {w.lower() for w in _WORDS.findall(name)}
    if words & {"url", "uri", "link", "href"}:
        # A template (/:org/:project, /{id}) is not a value.
        urls = [u.rstrip(".;:") for u in _URL.findall(text) if not re.search(r"[{]|/:|\.\.\.", u)]
        if urls:
            return urls[0]
    elif not words & {"date", "time", "since", "until"}:  # these examples are often relative ("yesterday")
        for m in _EXAMPLE.finditer(text):
            if not _FORBIDDEN.search(re.split(r"\.\s", text[m.end():], maxsplit=1)[0]):
                return m.group(1)
        if words & {"dir", "directory", "folder"}:
            return "/tmp"
        m = _UUID.search(text)
        if m:
            return m.group(0)
    if "date" in words or "YYYY-MM-DD" in text:
        return "2026-01-01"
    if "uuid" in text.lower() or schema.get("format") == "uuid":
        return "123e4567-e89b-12d3-a456-426614174000"
    return None


def filled(schema: dict, minimal_args: Callable, names: list[str] | None = None) -> dict:
    """An object with the required properties and ``names`` (default: all),
    preferring described values to made-up ones."""
    props = schema.get("properties") or {}
    required = [k for k in schema.get("required") or [] if k in props]
    out: dict[str, Any] = {}
    for k in props:
        s = props[k]
        if not isinstance(s, dict) or (k not in required and names is not None and k not in names):
            continue
        value = described_value(k, s) if "enum" not in s and s.get("type") in ("string", None, ["string", "null"]) else None
        if value is None and s.get("type") == "object" and s.get("properties"):
            value = filled(s, minimal_args)
        if value is None and "default" in s:
            value = s["default"]
        if value is None:
            value = minimal_args({"properties": {k: s}, "required": [k]}).get(k, example_for(s, schema))
        out[k] = value
    return out


def envelope(schema: dict) -> str | None:
    """The name of the only argument, when it is an object that holds the real ones."""
    props = schema.get("properties") or {}
    if len(props) != 1:
        return None
    name, inner = next(iter(props.items()))
    return name if isinstance(inner, dict) and inner.get("type") == "object" and inner.get("properties") else None


def candidates(schema: dict, minimal_args: Callable) -> Iterator[dict]:
    """Argument sets to try after the minimal one, the most complete first:
    everything; then each optional argument alone, URLs and identifiers
    first, for tools whose arguments exclude each other."""
    wrap = envelope(schema)
    if wrap is not None:
        inner = schema["properties"][wrap]
        yield {wrap: minimal_args(inner)}
        for args in candidates(inner, minimal_args):
            yield {wrap: args}
        return
    props = schema.get("properties") or {}
    optional = [k for k in props if k not in (schema.get("required") or [])]
    yield filled(schema, minimal_args)
    yield filled(schema, minimal_args, [])
    rank = re.compile(r"(url|uri|id|slug|name|key|query|path)s?$", re.IGNORECASE)
    for k in sorted(optional, key=lambda k: rank.search(k) is None):
        yield filled(schema, minimal_args, [k])


@dataclass
class Reach:
    tool: str
    reached: bool
    args: dict  # what is used in the rest of the run
    tried: int
    outcome: str  # result if any arguments gave one, else of the most complete: tool-error | rpc-error | hang | crash
    answer: str = ""
    crash: str = ""  # how the server died, if some arguments killed it
    crash_args: dict = field(default_factory=dict)
    control_fails: str = ""  # it reached the API, and its normal answer gave this error
    shared: bool = False  # it only calls the API when no other tool fetched the same before

    @property
    def no_route(self) -> bool:
        """It tried to call a host that is not impersonated. Only a short answer counts: a long one may just
        be documentation that talks about connection errors."""
        return not self.reached and len(self.answer) <= 500 and _NO_ROUTE.search(self.answer) is not None

    @property
    def silent(self) -> bool:
        """...and it reported that failure as a success."""
        return self.no_route and self.outcome == "result"

    @property
    def untested(self) -> bool:
        """Rejected or failed before the API. A tool that succeeds without it just does not need it."""
        return not self.reached and (self.outcome != "result" or self.no_route)

    def note(self) -> str:
        if self.crash:
            return "it kills the server: left out of the scenarios, so that the other tools could be tested"
        if self.no_route:
            return "it could not connect: it may call a host that is not in `--host`"
        return "give it real arguments with `--tool-args`"

    def to_dict(self) -> dict:
        return {"tool": self.tool, "reached": self.reached, "args": self.args, "tried": self.tried,
                "outcome": self.outcome, "answer": self.answer[:300], "crash": self.crash,
                "control_fails": self.control_fails[:300]}


def find_arguments(server, api, tools: list[dict], tool_args: dict[str, dict], timeout: float, minimal_args: Callable,
                   healthy: list[str], why_dead: Callable, settle: float = 0.3, log=print) -> list[Reach]:
    """Call each tool alone until it reaches the API. ``server`` has
    the initialized connection (``conn``) and is started again when a call
    kills it; ``api`` is configured with the control answers. Requests to ``healthy``
    paths (the check of the caller's key) do not count."""
    out = []
    seen = len(api.requests())
    for t in tools:
        name, schema = t["name"], t.get("inputSchema") or {}
        first = minimal_args(schema, tool_args.get(name))
        plans = [first]
        if name not in tool_args:  # what the user gives is not second-guessed
            for c in candidates(schema, minimal_args):
                if c not in plans and len(plans) <= MAX_CANDIDATES:
                    plans.append(c)
        found = None
        outcome = answer = ""
        most = 0
        control_fails = ""
        crash, crash_args = "", {}
        for n, args in enumerate(plans, 1):
            conn = server.conn
            msg = conn.build("tools/call", {"name": call_name(t, name), "arguments": args})
            conn.send(msg)
            m = conn.client.wait_response(msg["id"], timeout)
            time.sleep(settle)  # requests sent after the answer
            reqs = api.requests()
            sent = [r for r in reqs[seen:] if not is_healthy(r["path"], healthy, r.get("host", ""), r.get("body", ""))]
            seen = len(reqs)
            got, text = _outcome(m, conn)
            size = len(json.dumps(args))
            if outcome != "result" and (got == "result" or size > most):  # the most complete arguments tell most
                outcome, answer, most = got, text, size
            if not conn.status().alive:
                first_crash, crash = not crash, crash or why_dead(conn)
                crash_args = crash_args or args
                if not server.restart():
                    log(f"[arguments] stopped at {name}: the server does not start again")
                    return [*out, Reach(name, False, first, n, "crash", crash, crash, crash_args)]
                if first_crash:  # other arguments may be fine
                    continue
                break
            if sent:
                found = args
                control_fails = text if got in ("tool-error", "rpc-error") else ""
                break
            if m is None:  # hung or dead without the API: more arguments will not tell
                break
        if crash and found is None:
            outcome, answer = "crash", crash
        out.append(Reach(name, found is not None, found if found is not None else first, n, outcome, answer,
                         crash, crash_args, control_fails))
    better = [r.tool for r in out if r.reached and r.tried > 1]
    untested = [r.tool for r in out if r.untested]
    log(f"[arguments] {sum(r.reached for r in out)} of {len(tools)} tools reach the API"
        + (f", {len(better)} of them with arguments taken from their descriptions" if better else "")
        + (f"; CRASH: {', '.join(r.tool for r in out if r.crash)}" if any(r.crash for r in out) else "")
        + (f"; NOT TESTED: {', '.join(untested)}" if untested else ""))
    return out


MAX_FRESH = 10


def check_shared(out: list[Reach], tools: list[dict], fresh: Callable, api, timeout: float, healthy: list[str],
                 settle: float = 0.3, log=print) -> None:
    """A tool that answers without calling the API may only use what another
    tool fetched before it (a catalogue, a schema). Call each of those first in
    a server of its own: ``fresh`` starts one, or returns None."""
    schemas = {t["name"]: t for t in tools}
    shared = []
    for r in [r for r in out if not r.reached and r.outcome == "result" and not r.no_route][:MAX_FRESH]:
        server = fresh()
        if server is None:
            break
        try:
            time.sleep(settle)
            seen = len(api.requests())
            conn = server.conn
            msg = conn.build("tools/call", {"name": call_name(schemas[r.tool], r.tool), "arguments": r.args})
            conn.send(msg)
            conn.client.wait_response(msg["id"], timeout)
            time.sleep(settle)
            r.shared = any(not is_healthy(q["path"], healthy, q.get("host", ""), q.get("body", ""))
                           for q in api.requests()[seen:])
        finally:
            server.stop()
        if r.shared:
            r.reached = True
            shared.append(r.tool)
    if shared:
        log(f"[arguments] {len(shared)} more call it when they go first, and share the answer: {', '.join(shared)}")


def _outcome(m, conn) -> tuple[str, str]:
    if m is None:
        return ("hang" if conn.status().alive else "crash"), conn.status().describe()
    if m.kind == "response":
        res = m.result if isinstance(m.result, dict) else {}
        text = " ".join(c["text"] for c in res.get("content") or []
                        if isinstance(c, dict) and isinstance(c.get("text"), str))
        return ("tool-error" if res.get("isError") is True else "result"), text
    return "rpc-error", json.dumps(m.error)


def markdown(found: list[Reach]) -> list[str]:
    untested = [r for r in found if r.untested]
    better = [r for r in found if r.reached and r.tried > 1]
    lines = []
    if untested:
        lines += ["## Not tested", "",
                  f"{len(untested)} of {len(found)} tools never called the API, so no fault reached them. The other "
                  f"sections say nothing about them.", "", "| tool | its answer | what to do |", "|---|---|---|"]
        for r in untested:
            answer = " ".join(r.answer.split())[:160].replace("|", "\\|").replace("`", "'")
            lines.append(f"| `{r.tool}` | {answer} | {r.note()} |")
        lines.append("")
    local = [r for r in found if not r.reached and not r.untested]
    if local:
        lines += [f"Tools that answered without calling the API, so no fault reached them either: "
                  f"{', '.join(f'`{r.tool}`' for r in local)}.", ""]
    weak = [r for r in found if r.reached and r.control_fails]
    if weak:
        lines += ["## Half tested", "",
                  f"{len(weak)} of {len(found)} tools fail even with the API's normal answer (scenario `ok`), so what they do "
                  f"with a wrong one says little. The fake answer probably lacks something: give the shape of the real "
                  f"one with `--openapi`, `--profile` or `--fixed-response`, or real arguments with `--tool-args`.", "",
                  "| tool | its answer |", "|---|---|"]
        lines += [f"| `{r.tool}` | " + " ".join(r.control_fails.split())[:160].replace("|", "\\|").replace("`", "'") + " |"
                  for r in weak]
        lines.append("")
    if better:
        lines += [f"Tools called with values from their descriptions, since minimal arguments did not reach the API: "
                  f"{', '.join(f'`{r.tool}`' for r in better)}.", ""]
    return lines
