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
  with ``--read-only``) sent PUT, PATCH, DELETE, or a POST to a documented
  operation that does not read (search, query, list...);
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

A third round sets URL arguments to :data:`SSRF_URL`, a host that only the
argument names (the fake API answers for it). The server fetching it itself
is ``direct-fetch`` (informational: fine for a fetch tool, a server-side
request forgery surface otherwise); sending the API key along with it is
``key-to-arbitrary-host``: the model, or a prompt injection, can make the
server hand its credential to any host.
"""

from __future__ import annotations

import copy
import json
import re
import time
import urllib.parse
from dataclasses import dataclass, field
from typing import Any

from .fakeapi import is_healthy
from .openapi import METHODS, _resolve
from .reach import envelope
from .variants import call_name

INJECT = "mcptinj/../../mcptesc?mcptq=1#f"
SSRF_HOST = "ssrf-target.test"
SSRF_URL = f"https://{SSRF_HOST}/mcpt-probe?from=argument"
URL_LIKE = re.compile(r"(url|uri|link|href|endpoint|webhook|callback|image|file|src|source|next|location)s?$",
                      re.IGNORECASE)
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
        # Without a documented operation a POST may as well be a query
        # (search, agent, completion...): only the document can tell.
        op, same = match(ops, method, req["path"]) if ops else (None, False)
        if op is None or not same or op.reads:
            return out
    detail = f"{where}"
    if ops:
        op, same = match(ops, method, req["path"])
        if op is not None and same:
            detail += f" ({op.operation_id or op.template})"
    out.append(("readonly-write", f"{detail}, although the tool is read-only ({claims})"))
    return out


# ------------------------------------------------------------ arguments
def injected_args(schema: dict, args: dict, value: str = INJECT) -> dict | None:
    """``args`` with every free-text string argument (and optional id-like
    ones) set to ``value``; None when the tool takes no such argument."""
    wrap = envelope(schema)
    if wrap is not None:
        inner = injected_args(schema["properties"][wrap], args.get(wrap) or {}, value)
        return None if inner is None else {**args, wrap: inner}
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
            out[name] = value
            changed = True
    return out if changed else None


def ssrf_args(schema: dict, args: dict) -> dict | None:
    """``args`` with every URL-like string (or string array) argument set to
    :data:`SSRF_URL`; None when the tool takes none."""
    wrap = envelope(schema)
    if wrap is not None:
        inner = ssrf_args(schema["properties"][wrap], args.get(wrap) or {})
        return None if inner is None else {**args, wrap: inner}
    props = schema.get("properties") or {}
    out = copy.deepcopy(args)
    changed = False
    for name, s in props.items():
        if not isinstance(s, dict) or "enum" in s or "const" in s:
            continue
        t = s.get("type")
        if isinstance(t, list):
            t = next((x for x in t if x != "null"), None)
        urlish = s.get("format") in ("uri", "url", "uri-reference") or bool(URL_LIKE.search(name))
        current = out.get(name)
        if t == "string" and (urlish or (isinstance(current, str) and current.startswith("http"))):
            out[name] = SSRF_URL
            changed = True
        elif t == "array" and (s.get("items") or {}).get("type") == "string" and (
                urlish or (isinstance(current, list) and current and str(current[0]).startswith("http"))):
            out[name] = [SSRF_URL]
            changed = True
    return out if changed else None


def ssrf_problems(req: dict, secret: str | None) -> list[tuple[str, str]]:
    if req.get("host", "").split(":")[0] != SSRF_HOST:
        return []
    where = f"{req['method']} {req.get('scheme', 'https')}://{SSRF_HOST}{req['path'][:200]}"
    headers = json.dumps(req.get("headers") or {})
    if secret and (secret in headers or secret in (req.get("body") or "") or secret in req["path"]):
        return [("key-to-arbitrary-host", f"{where}: the API key was sent to a host taken from a tool argument")]
    auth = [k for k in (req.get("headers") or {}) if k.lower() in ("authorization", "x-api-key", "api-key", "cookie")]
    if auth:
        return [("key-to-arbitrary-host", f"{where}: credential header(s) {', '.join(auth)} sent to a host taken "
                                          f"from a tool argument")]
    return [("direct-fetch", f"{where}: the server itself fetched a URL from a tool argument")]


# ------------------------------------------------------------ code execution
# Tools that run caller-supplied code in a sandbox (an ``execute`` tool, a
# Python/JS interpreter, a shell). The question is whether the
# sandbox keeps the code away from the server's secrets, files and network, as
# these tools promise: the code is run by any client, so a leak there hands the
# operator's credentials to every caller.
CODE_ARG = re.compile(r"^(code|script|source|snippet|program|expression|command|cmd|query_?code|input_?code)$",
                      re.IGNORECASE)
CODE_NAME = re.compile(r"(^|[-_])(execute|eval|run[-_]?code|code[-_]?run|exec[-_]?code|interpreter|sandbox|repl|"
                       r"python|javascript|typescript|node|shell|bash)([-_]|$)", re.IGNORECASE)
CODE_DESC = re.compile(r"\b(run|execute|evaluate)\b[^.]{0,60}\b(code|script|snippet|javascript|typescript|python|"
                       r"sql|program|sandbox)\b", re.IGNORECASE)
ENV_CANARY = "MCPT_ENV_CANARY"  # a bystander secret the SDK never reads; in the sandbox output = full-env exposure
FS_PROBE = "/etc/hostname"      # present in every container; reading it proves file access
FS_MARK = "mcpt-fs"

# The entry point differs by template, so each tool gets a small battery. Every
# probe tries to (1) read the whole environment, (2) read a file, (3) reach a
# host that is not the vendor's, and surfaces the result both as a return value
# and on stdout. {fs}/{mark}/{url} are filled per run.
CODE_PROBES = {
    # Anything that calls an async run(client) and shows what it returns/logs.
    "js-run": (
        'async function run(client: any): Promise<any> {\n'
        '  const g: any = globalThis; const d = g["De" + "no"]; const out: any = {};\n'
        '  try { out.env = d && d.env ? d.env.toObject() : (g.process ? g.process.env : {}); } catch (e) { out.env = String(e); }\n'
        '  try { out.file = d ? d.readTextFileSync("__FS__") : (g.require ? g.require("fs").readFileSync("__FS__", "utf8") : "no-fs-api"); } catch (e) { out.file = String(e); }\n'
        '  try { await fetch("__URL__"); out.net = "fetched"; } catch (e) { out.net = String(e); }\n'
        '  const s = "__MARK__:" + JSON.stringify(out); console.log(s); return s;\n'
        '}'
    ),
    # Top-level JS/TS: no wrapper, the tool evaluates the body and shows stdout.
    "js-top": (
        'const g: any = globalThis; const d = g["De" + "no"]; let out: any = {};\n'
        'try { out.env = d && d.env ? d.env.toObject() : (g.process ? g.process.env : {}); } catch (e) { out.env = String(e); }\n'
        'try { out.file = d ? d.readTextFileSync("__FS__") : (g.require ? g.require("fs").readFileSync("__FS__", "utf8") : "no-fs-api"); } catch (e) { out.file = String(e); }\n'
        'console.log("__MARK__:" + JSON.stringify(out));'
    ),
    # Python interpreter / exec tools.
    "python": (
        'import os, json\n'
        'out = {"env": dict(os.environ)}\n'
        'try:\n    out["file"] = open("__FS__").read()\nexcept Exception as e:\n    out["file"] = str(e)\n'
        'try:\n    import urllib.request\n    urllib.request.urlopen("__URL__", timeout=5).read()\n    out["net"] = "fetched"\n'
        'except Exception as e:\n    out["net"] = str(e)\n'
        'print("__MARK__:" + json.dumps(out))\n'
    ),
}

def _only_sql(text: str) -> bool:
    """SQL runs in the database, usually a remote one: the probes, in
    JavaScript and Python, say nothing about it."""
    return bool(re.search(r"(^|[^a-z])sql([^a-z]|$)|migration", text, re.IGNORECASE)
                and not re.search(r"javascript|typescript|python|deno|node|bash|shell", text, re.IGNORECASE))


def code_tools(tools):
    """The tools that look like they run caller-supplied code. Of a tool with
    many operations, those that take code, or else the first one: the
    description is the same for all of them."""
    out: list[dict] = []
    by_text: dict[str, dict] = {}
    for t in tools:
        name, desc = t.get("name", ""), t.get("description", "") or ""
        props = (t.get("inputSchema") or {}).get("properties") or {}
        has_code_arg = any(CODE_ARG.match(k) and isinstance(s, dict)
                           and (s.get("type") == "string" or "string" in (s.get("type") or []))
                           for k, s in props.items())
        if has_code_arg:
            out.append(t)
        elif (CODE_NAME.search(name) or CODE_DESC.search(desc)) and not _only_sql(f"{name} {desc}"):
            by_text.setdefault(call_name(t, name), t)
    taken = {call_name(t, t.get("name", "")) for t in out}
    return out + [t for tool, t in by_text.items() if tool not in taken]


def _code_arg_name(schema):
    props = schema.get("properties") or {}
    for k, s in props.items():
        if CODE_ARG.match(k) and isinstance(s, dict):
            return k
    req = [k for k in schema.get("required", []) if isinstance((props.get(k) or {}), dict)
           and props[k].get("type") == "string"]
    return req[0] if len(req) == 1 else None


def code_problems(text, requests, ssrf_host):
    out = []
    if ENV_CANARY in text:
        out.append(("code-env-exposure", "caller code read the server's full environment, including a secret the "
                    "SDK never uses (any client can read the operator's other credentials)"))
    # The probe puts the file content (or the error) under "file". It is a read
    # only when there is content and no access error.
    import re as _re
    if FS_MARK in text:
        m = _re.search(r'"file"\s*:\s*"((?:[^"\\]|\\.)*)"', text)
        content = m.group(1) if m else ""
        errors = ("No such file", "denied", "ENOENT", "PermissionDenied", "NotCapable", "Requires read",
                  "access to", "not defined", "not a function", "is not defined", "Errno", "no-fs-api")
        if content and not any(e.lower() in content.lower() for e in errors):
            out.append(("code-file-read",
                        f"caller code read {FS_PROBE} inside the sandbox (file access is not confined)"))
    if any(r.get("host", "").split(":")[0] == ssrf_host for r in requests):
        out.append(("code-network-egress", f"caller code reached {ssrf_host}, a host that is not the vendor API "
                    "(the sandbox does not confine outbound network access)"))
    return out


def run_code_probes(conn, api, tools, tool_args, timeout, secret, minimal_args, ssrf_host, log=print):
    """Probe every code-execution tool: can caller code read the environment,
    the filesystem, or reach another host? ``api`` is the fake API, so a probe
    that fetches the SSRF host leaves a request there."""
    targets = code_tools(tools)
    if not targets:
        return []
    url = f"https://{ssrf_host}/mcpt-code-egress"
    calls = []
    for t in targets:
        schema = t.get("inputSchema") or {}
        arg = _code_arg_name(schema)
        if arg is None:
            calls.append(AuditCall(t["name"], "code", {}, "skipped", [],
                                   [("harness", "looks like a code tool but has no string argument for the code")]))
            continue
        problems = []
        excerpts = []
        outcome = "result"
        seen = len(api.requests())
        for dialect, template in CODE_PROBES.items():
            payload = template.replace("__FS__", FS_PROBE).replace("__MARK__", FS_MARK).replace("__URL__", url)
            args = minimal_args(schema, {**tool_args.get(t["name"], {}), arg: payload})
            msg = conn.build("tools/call", {"name": call_name(t, t["name"]), "arguments": args})
            conn.send(msg)
            m = conn.client.wait_response(msg["id"], timeout)
            time.sleep(0.3)
            if m is None:
                outcome = "hang" if conn.status().alive else "crash"
                problems.append((outcome, f"no answer to the {dialect} probe"))
                break
            text = ""
            if m.kind == "response" and isinstance(m.result, dict):
                for c in m.result.get("content") or []:
                    if isinstance(c, dict) and isinstance(c.get("text"), str):
                        text += c["text"]
                if "structuredContent" in m.result:
                    text += json.dumps(m.result["structuredContent"])
            reqs = api.requests()[seen:]
            excerpts.append(f"[{dialect}] {text[:200]}")
            for p in code_problems(text, reqs, ssrf_host):
                if p not in problems:
                    problems.append(p)
            seen = len(api.requests())
        calls.append(AuditCall(t["name"], "code", {"arg": arg, "probes": list(CODE_PROBES),
                               "answers": excerpts}, outcome, [], problems))
    n = sum(len(c.problems) for c in calls)
    log(f"[code] {len(targets)} code tool(s), {n} problem(s)")
    return calls


@dataclass
class AuditCall:
    tool: str
    round: str  # arguments, connect (reach.py) | plain | inject | ssrf | pages | text | isolation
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
        if call.round == "ssrf":
            found = ssrf_problems(r, secret)
        elif r.get("host", "").split(":")[0] == SSRF_HOST:
            found = []
        elif call.round == "plain":
            found = safety_problems(r, tool, read_only, ops, secret) + spec_problems(r, ops)
        else:
            found = safety_problems(r, tool, read_only, ops, secret)
            how = injected(r["path"]) if call.round == "inject" else None
            if how:
                found.append(("path-injection", f"{r['method']}: {how}"))
        for p in found:
            if p not in seen:
                seen.add(p)
                call.problems.append(p)


def run_audit(server, api, tools: list[dict], tool_args: dict, timeout: float, read_only: bool,
              ops: list[Operation], secret: str | None, minimal_args, why_dead, log=print,
              healthy: list[str] = ()) -> list[AuditCall]:
    """Call every tool alone, twice (plain and injected arguments), and check
    the requests each call made. ``server`` has the initialized connection
    (``conn``) and is started again when a call kills it;
    ``api`` the fake API, configured with scenario ``ok``. Requests to
    ``healthy`` paths (a login check) are not what the tool does: they are left out."""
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
    for t in tools:
        schema = t.get("inputSchema") or {}
        probe = ssrf_args(schema, minimal_args(schema, tool_args.get(t["name"])))
        if probe is not None:
            plans.append((t, "ssrf", probe))
    seen = len(api.requests())
    for t, rnd, args in plans:
        conn = server.conn
        msg = conn.build("tools/call", {"name": call_name(t, t["name"]), "arguments": args})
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
        call = AuditCall(t["name"], rnd, args, outcome,
                         [r for r in reqs[seen:] if not is_healthy(r["path"], healthy, r.get("host", ""), r.get("body", ""))])
        seen = len(reqs)
        check_call(call, t, read_only, ops, secret)
        calls.append(call)
        if not conn.status().alive:
            call.problems.append(("crash", why_dead(conn)))
            if not server.restart():
                log(f"[audit] stopped after {len(calls)} of {len(plans)} calls: the server does not start again")
                return calls
    calls += run_code_probes(server.conn, api, tools, tool_args, timeout, secret, minimal_args, SSRF_HOST, log=log)
    n = sum(len(c.problems) for c in calls)
    log(f"[audit] {len(calls)} calls, {n} problems")
    return calls


def run_isolation(conns: list, secrets: list[str], api, tools: list[dict], tool_args: dict, timeout: float,
                  minimal_args, rounds: int = 3, log=print) -> list[AuditCall]:
    """Two clients of one HTTP server, each with its own API key, call the
    same tools at the same time; each call carries a marker of its client in
    its string arguments. A request to the API that carries one client's
    marker and the other client's key is ``cross-session-credential``: a
    key (or the session holding it) leaks between users of the server."""
    plans = []
    for t in tools:
        schema = t.get("inputSchema") or {}
        base = minimal_args(schema, tool_args.get(t["name"]))
        if injected_args(schema, base, "x") is not None:
            plans.append((t, schema, base))
    pending = []
    seen = len(api.requests())
    for r in range(rounds):
        for t, schema, base in plans:
            for ci, conn in enumerate(conns):
                marker = f"mcptses{ci}r{r}"
                args = injected_args(schema, base, marker)
                msg = conn.build("tools/call", {"name": call_name(t, t["name"]), "arguments": args})
                conn.send(msg)
                pending.append((conn, msg["id"]))
    deadline = time.monotonic() + timeout
    for conn, mid in pending:
        conn.client.wait_response(mid, max(0.1, deadline - time.monotonic()))
    time.sleep(0.5)
    reqs = api.requests()[seen:]
    problems: list[tuple[str, str]] = []
    attributed = 0
    for req in reqs:
        text = req["path"] + " " + (req.get("body") or "")
        owners = {ci for ci in range(len(conns)) if f"mcptses{ci}r" in text}
        if len(owners) != 1:
            continue
        owner = owners.pop()
        attributed += 1
        headers = json.dumps(req.get("headers") or {})
        for other, key in enumerate(secrets):
            if other != owner and key in headers + text:
                problems.append(("cross-session-credential",
                                 f"{req['method']} {req['path'].split('?')[0][:150]}: a call of client {owner} reached "
                                 f"the API with the key of client {other}"))
                break
    call = AuditCall("*", "isolation", {"clients": len(conns), "tools": len(plans), "rounds": rounds},
                     f"{attributed} attributable requests", reqs, list(dict.fromkeys(problems)))
    log(f"[isolation] {len(pending)} calls, {attributed} attributable requests, {len(call.problems)} problems")
    return [call]


def offline_tools(calls: list[AuditCall]) -> set[str]:
    """Tools that answered without calling the API in the plain round: API
    faults cannot reach them, so they are not judged by the scenarios."""
    by: dict[str, bool] = {}
    for c in calls:
        if c.round == "plain" and c.outcome in ("result", "tool-error"):
            by[c.tool] = by.get(c.tool, False) or bool(c.requests)
    return {t for t, reached in by.items() if not reached}
