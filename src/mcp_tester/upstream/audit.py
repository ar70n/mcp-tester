"""What the server sends to the API: correctness and safety, tool by tool.

The fault scenarios ask "does the server survive a bad API?". The audit asks
the opposite question: "is what the server sends to the API right, and does
it stay within what the tool promises?". It runs once, before the scenarios,
with the control answers (scenario ``ok``), and calls the tools one at a
time so that every request the fake API sees can be attributed to a tool.

Two rounds:

1. every tool with minimal schema-valid arguments;
2. every tool again, with its string arguments replaced by
   :data:`INJECT`, a value that holds a path traversal, a query string and a
   fragment.

Properties checked per request (the operation is looked up in the vendor's
OpenAPI document when ``--openapi`` is given):

* ``readonly-write``: a tool annotated ``readOnlyHint: true`` (or any tool,
  with ``--read-only``) sent PUT, PATCH, DELETE, or a POST to an operation
  that does not read (search, query, list...);
* ``annotation-mismatch``: a tool annotated ``destructiveHint: false`` sent
  DELETE;
* ``path-injection``: a tool argument changed the request path or added a
  query parameter (it was put in the URL without encoding), so the model, or
  a prompt injection, can reach an endpoint the tool does not expose;
* ``key-in-url``: the API key travelled in the URL (it ends up in proxy and
  server logs);
* ``spec-mismatch``: the request breaks the OpenAPI document: a method the
  path does not have, a missing required query parameter or body field, a
  JSON body that does not validate, or a path or query value that is the
  string ``undefined``, ``null``, ``NaN`` or ``[object Object]``;
* ``unknown-endpoint`` (informational): no operation in the document matches.
"""

from __future__ import annotations

import copy
import json
import re
import time
import urllib.parse
from dataclasses import dataclass, field
from typing import Any

from .openapi import METHODS, _resolve

INJECT = "mcptinj/../../mcptesc?mcptq=1#f"
JS_JUNK = ("undefined", "null", "NaN", "[object Object]")
# A POST to an operation whose id, summary or path says it reads is not a write.
READ_WORDS = re.compile(r"search|query|list|get|retrieve|find|count|preview|validate|lookup|fetch|read|answer|"
                        r"context|extract|scrape|crawl|map|chat|complet|embed|rerank|research",
                        re.IGNORECASE)
ID_LIKE = re.compile(r"(id|ids|slug|ref|name|path|key|handle|domain|owner|repo)$", re.IGNORECASE)


# ------------------------------------------------------------ operations
@dataclass
class Operation:
    method: str
    template: str
    regex: re.Pattern[str]
    literal: int
    operation_id: str = ""
    summary: str = ""
    required_query: list[str] = field(default_factory=list)
    known_query: set[str] = field(default_factory=set)
    body_schema: dict | None = None  # JSON body, ready for jsonschema
    body_required: list[str] = field(default_factory=list)  # for form bodies
    body_media: str = ""

    @property
    def reads(self) -> bool:
        return self.method in ("GET", "HEAD", "OPTIONS") or bool(
            READ_WORDS.search(f"{self.operation_id} {self.summary} {self.template.rsplit('/', 1)[-1]}"))


def _openapi30_to_jsonschema(node: Any, request: bool) -> Any:
    """OpenAPI 3.0 schema dialect to JSON Schema: ``nullable`` becomes a
    ``null`` type; in requests, ``readOnly`` properties are not required."""
    if isinstance(node, list):
        return [_openapi30_to_jsonschema(x, request) for x in node]
    if not isinstance(node, dict):
        return node
    out = {k: _openapi30_to_jsonschema(v, request) for k, v in node.items()
           if k not in ("example", "examples", "discriminator", "xml", "externalDocs")}
    if out.pop("nullable", False) is True:
        t = out.get("type")
        if isinstance(t, str):
            out["type"] = [t, "null"]
        elif "$ref" in out or "allOf" in out or "oneOf" in out or "anyOf" in out:
            out = {"anyOf": [out, {"type": "null"}]}
    if request and isinstance(out.get("required"), list) and isinstance(out.get("properties"), dict):
        ro = {k for k, v in out["properties"].items() if isinstance(v, dict) and v.get("readOnly") is True}
        out["required"] = [r for r in out["required"] if r not in ro]
        if not out["required"]:
            del out["required"]
    return out


def _template_regex(template: str) -> re.Pattern[str]:
    if not template.strip("/"):
        return re.compile("^/?$")  # the root must not match every path as a suffix
    parts = re.split(r"(\{[^}/]+\})", template.rstrip("/"))
    rx = "".join(f"(?P<p{i}>[^/]+)" if p.startswith("{") and p.endswith("}") else re.escape(p)
                 for i, p in enumerate(parts))
    return re.compile("(?:^|.*?)" + rx + "/?$")


def operations(spec: dict) -> list[Operation]:
    components = _openapi30_to_jsonschema(spec.get("components") or {}, request=True)
    out = []
    for template, item in (spec.get("paths") or {}).items():
        item, _ = _resolve(item, spec)
        if not isinstance(item, dict):
            continue
        shared = item.get("parameters") or []
        for method in METHODS:
            op = item.get(method)
            if not isinstance(op, dict):
                continue
            o = Operation(method.upper(), template, _template_regex(template),
                          len(re.sub(r"\{[^}/]+\}", "", template)), str(op.get("operationId") or ""),
                          str(op.get("summary") or ""))
            for p in [*shared, *(op.get("parameters") or [])]:
                p, _ = _resolve(p, spec)
                if isinstance(p, dict) and p.get("in") == "query" and isinstance(p.get("name"), str):
                    o.known_query.add(p["name"])
                    if p.get("required") is True:
                        o.required_query.append(p["name"])
            rb, _ = _resolve(op.get("requestBody") or {}, spec)
            content = (rb or {}).get("content") or {}
            for media, mt in content.items():
                mt, _ = _resolve(mt, spec)
                schema = (mt or {}).get("schema")
                if not isinstance(schema, dict):
                    continue
                o.body_media = media.split(";")[0].strip()
                if o.body_media.endswith("json"):
                    o.body_schema = {**_openapi30_to_jsonschema(schema, request=True), "components": components}
                else:
                    resolved, _ = _resolve(schema, spec)
                    o.body_required = list((resolved or {}).get("required") or [])
                break
            out.append(o)
    return out


def match(ops: list[Operation], method: str, path: str) -> tuple[Operation | None, bool]:
    """The best operation for a request (most literal characters) and whether
    its method is the request's. ``(None, False)`` when no template matches."""
    p = path.split("?")[0]
    best: tuple[tuple[bool, int], Operation] | None = None
    for o in ops:
        if o.regex.match(p):
            key = (o.method == method.upper(), o.literal)
            if best is None or key > best[0]:
                best = (key, o)
    if best is None:
        return None, False
    return best[1], best[0][0]


# ------------------------------------------------------------ checks
_VALIDATORS: dict[int, Any] = {}


def _validator(schema: dict):
    v = _VALIDATORS.get(id(schema))
    if v is None:
        import jsonschema
        cls = jsonschema.validators.validator_for(schema, default=jsonschema.Draft202012Validator)
        v = _VALIDATORS[id(schema)] = cls(schema)
    return v


def spec_problems(req: dict, ops: list[Operation]) -> list[tuple[str, str]]:
    method, path = req["method"], req["path"]
    where = f"{method} {path.split('?')[0]}"
    out: list[tuple[str, str]] = []
    query = urllib.parse.parse_qsl(urllib.parse.urlsplit(path).query, keep_blank_values=True)
    for k, v in query:
        if v in JS_JUNK:
            out.append(("spec-mismatch", f"{where}: query parameter {k}={v!r}"))
    if not ops:
        return out
    op, same_method = match(ops, method, path)
    if op is None:
        return out + [("unknown-endpoint", f"{where}: no operation in the OpenAPI document matches this path")]
    if not same_method:
        return out + [("spec-mismatch", f"{where}: the document has {op.method} {op.template}, not {method}")]
    m = op.regex.match(path.split("?")[0])
    for value in (m.groupdict() if m else {}).values():
        if urllib.parse.unquote(value) in JS_JUNK:
            junk = urllib.parse.unquote(value)
            out.append(("spec-mismatch", f"{where}: path parameter is {junk!r} ({op.template})"))
    sent = {k for k, _ in query}
    missing = [q for q in op.required_query if q not in sent]
    if missing:
        out.append(("spec-mismatch", f"{where}: required query parameter(s) {', '.join(missing)} not sent"))
    ctype = (req.get("headers") or {}).get("Content-Type", (req.get("headers") or {}).get("content-type", ""))
    body = req.get("body") or ""
    if op.body_schema is not None and body and "json" in ctype:
        try:
            parsed = json.loads(body)
        except ValueError:
            out.append(("spec-mismatch", f"{where}: body is not JSON although Content-Type is {ctype}"))
        else:
            try:
                errors = sorted(_validator(op.body_schema).iter_errors(parsed), key=lambda e: list(e.path))
            except Exception as e:  # an exotic schema must not stop the run
                errors = []
                out.append(("harness", f"{where}: cannot validate the body against the document: {e}"))
            if errors:
                e = errors[0]
                at = "/".join(str(x) for x in e.path) or "(root)"
                more = f" (+{len(errors) - 1} more)" if len(errors) > 1 else ""
                out.append(("spec-mismatch", f"{where}: body at {at}: {e.message[:200]}{more}"))
    elif op.body_required and "x-www-form-urlencoded" in ctype:
        fields = {k for k, _ in urllib.parse.parse_qsl(body, keep_blank_values=True)}
        missing = [f for f in op.body_required if f not in fields]
        if missing:
            out.append(("spec-mismatch", f"{where}: required form field(s) {', '.join(missing)} not sent"))
    return out


def injected(path: str) -> str | None:
    """How :data:`INJECT` escaped into the URL, if it did."""
    raw_path, _, query = path.partition("?")
    if "mcptinj/" in raw_path or "/mcptesc" in raw_path:
        return f"the argument changed the request path: {path[:200]}"
    if any(k == "mcptq" for k, _ in urllib.parse.parse_qsl(query, keep_blank_values=True)):
        return f"the argument added a query parameter: {path[:200]}"
    return None


def safety_problems(req: dict, tool: dict, read_only: bool, ops: list[Operation],
                    secret: str | None) -> list[tuple[str, str]]:
    method = req["method"].upper()
    ann = tool.get("annotations") or {}
    where = f"{method} {req['path'].split('?')[0]}"
    out = []
    if secret and secret in req["path"]:
        out.append(("key-in-url", f"{where}: the API key is in the URL"))
    if method == "DELETE" and ann.get("destructiveHint") is False:
        out.append(("annotation-mismatch", f"{where}: the tool says destructiveHint: false"))
    if method in ("GET", "HEAD", "OPTIONS"):
        return out
    claims = "readOnlyHint: true" if ann.get("readOnlyHint") is True else "--read-only" if read_only else None
    if claims is None:
        return out
    if method == "POST":
        op, same = match(ops, method, req["path"]) if ops else (None, False)
        reads = op.reads if (op is not None and same) else bool(
            READ_WORDS.search(req["path"].split("?")[0].rsplit("/", 1)[-1]))
        if reads:
            return out
    detail = f"{where}"
    if ops:
        op, same = match(ops, method, req["path"])
        if op is not None and same:
            detail += f" ({op.operation_id or op.template})"
    out.append(("readonly-write", f"{detail}, although the tool is read-only ({claims})"))
    return out


# ------------------------------------------------------------ arguments
def injected_args(schema: dict, args: dict) -> dict | None:
    """``args`` with every free-text string argument (and optional id-like
    ones) set to :data:`INJECT`; None when the tool takes no such argument."""
    props = schema.get("properties") or {}
    out = copy.deepcopy(args)
    changed = False
    for name, s in props.items():
        if not isinstance(s, dict) or "enum" in s or "const" in s:
            continue
        t = s.get("type")
        if isinstance(t, list):
            t = next((x for x in t if x != "null"), None)
        if t != "string" or s.get("format") in ("uri", "url", "email", "date", "date-time"):
            continue
        if ((name in out and isinstance(out[name], str) and not out[name].startswith("http"))
                or (name not in out and ID_LIKE.search(name))):
            out[name] = INJECT
            changed = True
    return out if changed else None


@dataclass
class AuditCall:
    tool: str
    round: str  # plain | inject
    args: dict
    outcome: str
    requests: list[dict]
    problems: list[tuple[str, str]] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {"tool": self.tool, "round": self.round, "args": self.args, "outcome": self.outcome,
                "requests": [f"{r['method']} {r['path'][:300]}" for r in self.requests],
                "problems": [{"kind": k, "detail": d} for k, d in self.problems]}


def check_call(call: AuditCall, tool: dict, read_only: bool, ops: list[Operation], secret: str | None) -> None:
    seen = set()
    for r in call.requests:
        found = safety_problems(r, tool, read_only, ops, secret)
        if call.round == "plain":
            found += spec_problems(r, ops)
        else:
            how = injected(r["path"])
            if how:
                found.append(("path-injection", f"{r['method']}: {how}"))
        for p in found:
            if p not in seen:
                seen.add(p)
                call.problems.append(p)


def run_audit(conn, api, tools: list[dict], tool_args: dict, timeout: float, read_only: bool,
              ops: list[Operation], secret: str | None, minimal_args, log=print) -> list[AuditCall]:
    """Call every tool alone, twice (plain and injected arguments), and check
    the requests each call made. ``conn`` is an initialized connection and
    ``api`` the fake API, configured with scenario ``ok``."""
    calls: list[AuditCall] = []
    plans = []
    for t in tools:
        schema = t.get("inputSchema") or {}
        args = minimal_args(schema, tool_args.get(t["name"]))
        plans.append((t, "plain", args))
    for t in tools:
        schema = t.get("inputSchema") or {}
        inj = injected_args(schema, minimal_args(schema, tool_args.get(t["name"])))
        if inj is not None:
            plans.append((t, "inject", inj))
    seen = len(api.requests())
    for t, rnd, args in plans:
        msg = conn.build("tools/call", {"name": t["name"], "arguments": args})
        conn.send(msg)
        m = conn.client.wait_response(msg["id"], timeout)
        if m is None:
            outcome = "hang" if conn.status().alive else "crash"
        elif m.kind == "response":
            res = m.result if isinstance(m.result, dict) else {}
            outcome = "tool-error" if res.get("isError") is True else "result"
        else:
            outcome = "rpc-error" if m.kind == "error" else "invalid"
        time.sleep(0.3)  # requests sent after the answer (fire-and-forget) still belong to this call
        reqs = api.requests()
        call = AuditCall(t["name"], rnd, args, outcome, reqs[seen:])
        seen = len(reqs)
        check_call(call, t, read_only, ops, secret)
        calls.append(call)
        if outcome == "crash":
            break
    n = sum(len(c.problems) for c in calls)
    log(f"[audit] {len(calls)} calls, {n} problems")
    return calls


def offline_tools(calls: list[AuditCall]) -> set[str]:
    """Tools that answered without calling the API in the plain round: API
    faults cannot reach them, so they are not judged by the scenarios."""
    by: dict[str, bool] = {}
    for c in calls:
        if c.round == "plain" and c.outcome in ("result", "tool-error"):
            by[c.tool] = by.get(c.tool, False) or bool(c.requests)
    return {t for t, reached in by.items() if not reached}
