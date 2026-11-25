"""Server features: tools, resources, prompts, pagination and caching hints."""

from __future__ import annotations

import re

from .. import spec
from ..report.model import Severity
from ..validation import has_definition, json_schema_problems, make_validator, is_valid_instance, schema_errors
from ..fuzz.values import invalid_variants, minimal_instance
from . import refs
from .base import CheckContext, check

LISTS = {
    "tools": ("tools/list", "tools", "ListToolsResult"),
    "prompts": ("prompts/list", "prompts", "ListPromptsResult"),
    "resources": ("resources/list", "resources", "ListResourcesResult"),
    "templates": ("resources/templates/list", "resourceTemplates", "ListResourceTemplatesResult"),
}
CAP_OF = {"tools": "tools", "prompts": "prompts", "resources": "resources", "templates": "resources"}


def _list_shape(ctx: CheckContext, which: str) -> None:
    method, key, definition = LISTS[which]
    conn = ctx.connect()
    items, pages, err = conn.list_all(method, key)
    if err:
        if pages and pages[-1].kind == "error" and which == "templates" and \
                pages[-1].error.get("code") == spec.METHOD_NOT_FOUND:
            ctx.skip("resources/templates/list not implemented (-32601)")
        if not pages or pages[-1] is None:
            ctx.diagnose_silence(conn, method)
        else:
            ctx.fail(f"{method} failed: {err}", conn=conn, observed=pages[-1].summary(300) if pages else None)
        return
    for i, page in enumerate(pages):
        errs = schema_errors(ctx.era, definition, page.result)
        if errs:
            ctx.fail(f"{method} page {i + 1} does not match the official schema: " + "; ".join(errs), conn=conn,
                     expected=refs.SCHEMA_SHAPE.format(version=spec.MODERN_VERSION if ctx.era == "modern"
                                                       else spec.LEGACY_VERSION, definition=definition),
                     observed=page.summary(400))
            break
    ctx.note(f"{len(items)} item(s) in {len(pages)} page(s)")


for _which, _cap in CAP_OF.items():
    _m, _k, _d = LISTS[_which]

    def _make(which=_which):
        def fn(ctx: CheckContext) -> None:
            _list_shape(ctx, which)
        fn.__doc__ = f"Follows nextCursor through all pages of {LISTS[which][0]} and validates every page " \
                     f"against #/$defs/{LISTS[which][2]} of the official schema of the era."
        return fn

    check(f"{_which}.list-shape", f"{_m} results match the official schema",
          section=f"2026-07-28 server/{_cap} + schema #/$defs/{_d}", url=spec.url(f"server/{_cap}"),
          level="MUST", severity=Severity.MUST, requires=(_cap,),
          requirement=f"Servers that declare the {_cap} capability MUST respond to {_m}; messages MUST follow "
                      f"the protocol schema.")(_make())


@check("tools.input-schema-valid", "Every tool inputSchema is a valid JSON Schema",
       section=refs.TOOLS_INPUT_SCHEMA.section, url=refs.TOOLS_INPUT_SCHEMA.url, level="MUST", severity=Severity.MUST,
       requires=("tools",), requirement=refs.TOOLS_INPUT_SCHEMA.requirement)
def input_schema_valid(ctx: CheckContext) -> None:
    """Uses the meta-schema of the declared dialect (``$schema``) or JSON
    Schema 2020-12 by default. Also checks ``outputSchema`` when present.
    In the legacy era the schema additionally requires ``type: "object"``."""
    conn = ctx.connect()
    tools, _, err = conn.list_all("tools/list", "tools")
    if err:
        ctx.skip(f"tools/list failed: {err}")
    for t in tools:
        for field in ("inputSchema", "outputSchema"):
            if field not in t:
                if field == "inputSchema":
                    ctx.fail(f"Tool {t.get('name')!r} has no inputSchema.", conn=conn)
                continue
            problems = json_schema_problems(t[field])
            if problems:
                ctx.fail(f"Tool {t.get('name')!r}: {field} is not a valid JSON Schema: {problems[0]}", conn=conn,
                         observed=str(t[field])[:400])


@check("tools.names", "Tool names follow the naming rules and are unique",
       section=refs.TOOLS_NAMES.section, url=refs.TOOLS_NAMES.url, level="SHOULD", severity=Severity.SHOULD,
       requires=("tools",), requirement=refs.TOOLS_NAMES.requirement)
def tool_names(ctx: CheckContext) -> None:
    conn = ctx.connect()
    tools, _, err = conn.list_all("tools/list", "tools")
    if err:
        ctx.skip(f"tools/list failed: {err}")
    seen: set[str] = set()
    for t in tools:
        name = t.get("name")
        if not isinstance(name, str):
            continue
        if not (1 <= len(name) <= 128) or not re.fullmatch(r"[A-Za-z0-9_.\-]+", name):
            ctx.fail(f"Tool name {name!r} does not follow the recommended format.", conn=conn,
                     expected="1-128 chars of [A-Za-z0-9_.-]", observed=name)
        if name in seen:
            ctx.fail(f"Duplicate tool name {name!r}.", conn=conn, observed=name)
        seen.add(name)


@check("tools.deterministic-order", "tools/list returns tools in a deterministic order",
       section=refs.TOOLS_ORDER.section, url=refs.TOOLS_ORDER.url, level="SHOULD", severity=Severity.SHOULD,
       requires=("tools",), eras=("modern",), requirement=refs.TOOLS_ORDER.requirement)
def deterministic_order(ctx: CheckContext) -> None:
    """Three listings on the same connection and one on a fresh process."""
    orders = []
    conn = ctx.connect()
    for _ in range(3):
        tools, _, err = conn.list_all("tools/list", "tools")
        if err:
            ctx.skip(f"tools/list failed: {err}")
        orders.append([t.get("name") for t in tools])
    conn2 = ctx.connect()
    tools, _, _ = conn2.list_all("tools/list", "tools")
    orders.append([t.get("name") for t in tools])
    if any(o != orders[0] for o in orders):
        diff = next(o for o in orders if o != orders[0])
        ctx.fail("tools/list order (or content) changes between identical requests.", conn=conn,
                 expected=str(orders[0])[:300], observed=str(diff)[:300])


@check("pagination.invalid-cursor", "Invalid cursors are rejected with -32602",
       section=refs.PAGINATION.section, url=refs.PAGINATION.url, level="SHOULD", severity=Severity.SHOULD,
       requirement=refs.PAGINATION.requirement)
def invalid_cursor(ctx: CheckContext) -> None:
    """For each advertised list method: an opaque but bogus cursor string, a
    numeric cursor and an object cursor (the schema requires a string)."""
    any_list = False
    for which, (method, key, _) in LISTS.items():
        if CAP_OF[which] not in ctx.caps:
            continue
        any_list = True
        conn = ctx.connect()
        for cursor, what in (("mcp-tester-invalid-cursor-!@#", "a bogus cursor string"),
                             (12345, "a numeric cursor"), ({"page": 2}, "an object cursor")):
            r = ctx.expect_response(conn, conn.build(method, {"cursor": cursor}), f"{method} with {what}")
            if r is None:
                if not conn.status().alive:
                    break
                continue
            if r.kind == "error" and r.error.get("code") == spec.METHOD_NOT_FOUND and which == "templates":
                break
            if r.kind == "response":
                sev = Severity.SHOULD if isinstance(cursor, str) else Severity.SUSPICIOUS
                ctx.fail(f"{method} with {what} returned a result instead of an error.", severity=sev, conn=conn,
                         expected="error -32602", observed=r.summary(250))
            elif ctx.error_shape_ok(conn, r, f"{method} with {what}") and r.error.get("code") != spec.INVALID_PARAMS:
                ctx.fail(f"{method} with {what} returned code {r.error.get('code')} instead of -32602.", conn=conn,
                         expected="-32602", observed=r.summary(250))
    if not any_list:
        ctx.skip("no list capabilities advertised")


@check("cache.hints", "Cacheable results carry valid ttlMs and cacheScope",
       section=refs.MCP_CACHING.section, url=refs.MCP_CACHING.url, level="MUST", severity=Severity.MUST,
       eras=("modern",), requirement=refs.MCP_CACHING.requirement)
def cache_hints(ctx: CheckContext) -> None:
    """server/discover, every advertised list method (all pages: the same
    cacheScope is required across pages) and resources/read of the first
    listed resource."""
    conn = ctx.connect()
    targets = [("server/discover", {})]
    for which, (method, key, _) in LISTS.items():
        if CAP_OF[which] in ctx.caps:
            targets.append((method, None))
    if "resources" in ctx.caps and ctx.profile.resources:
        targets.append(("resources/read", {"uri": ctx.profile.resources[0].get("uri")}))
    for method, params in targets:
        if params is None:
            key = next(k for m, k, _ in LISTS.values() if m == method)
            _, pages, err = conn.list_all(method, key)
            if err and pages and pages[-1].kind == "error" and pages[-1].error.get("code") == spec.METHOD_NOT_FOUND:
                continue
        else:
            r = ctx.expect_response(conn, conn.build(method, params), method)
            pages = [r] if r is not None else []
        scopes = set()
        for p in pages:
            if p.kind != "response" or not isinstance(p.result, dict):
                continue
            res = p.result
            if res.get("resultType", "complete") != "complete":
                continue
            ttl, scope = res.get("ttlMs"), res.get("cacheScope")
            if ttl is None or scope is None:
                ctx.fail(f"{method} result lacks {'ttlMs' if ttl is None else 'cacheScope'}.", conn=conn,
                         expected='"ttlMs": <integer >= 0>, "cacheScope": "public"|"private"',
                         observed=p.summary(250))
                break
            if isinstance(ttl, bool) or not isinstance(ttl, (int, float)) or ttl < 0 or \
                    (isinstance(ttl, float) and not ttl.is_integer()):
                ctx.fail(f"{method} has an invalid ttlMs {ttl!r}.", conn=conn, expected="integer >= 0",
                         observed=p.summary(250))
            if scope not in ("public", "private"):
                ctx.fail(f"{method} has an invalid cacheScope {scope!r}.", conn=conn,
                         expected='"public" or "private"', observed=p.summary(250))
            scopes.add(str(scope))
        if len(scopes) > 1:
            ctx.fail(f"{method} pages use different cacheScope values {sorted(scopes)}.", conn=conn)


# -------------------------------------------------------------------- tools
@check("tools.call-unknown", "Calling an unknown tool yields a JSON-RPC protocol error",
       section=refs.TOOLS_ERRORS.section, url=refs.TOOLS_ERRORS.url, level="SHOULD", severity=Severity.SHOULD,
       requires=("tools",), requirement=refs.TOOLS_ERRORS.requirement)
def call_unknown(ctx: CheckContext) -> None:
    conn = ctx.connect()
    for name in ("mcp-tester-no-such-tool", "", "../../etc/passwd"):
        r = ctx.expect_response(conn, conn.build("tools/call", {"name": name, "arguments": {}}),
                                f"tools/call of unknown tool {name!r}")
        if r is None:
            return
        if r.kind == "response":
            is_err = isinstance(r.result, dict) and r.result.get("isError") is True
            ctx.fail(f"Unknown tool {name!r} produced a {'tool result with isError' if is_err else 'success result'}"
                     f" instead of a JSON-RPC error.", conn=conn, expected="JSON-RPC error (e.g. -32602)",
                     observed=r.summary(250),
                     severity=Severity.SHOULD if is_err else Severity.MUST)
        else:
            ctx.error_shape_ok(conn, r, "tools/call of an unknown tool")


@check("tools.call-malformed", "Malformed tools/call requests yield JSON-RPC errors, not crashes",
       section=refs.TOOLS_ERRORS.section, url=refs.TOOLS_ERRORS.url, level="SHOULD", severity=Severity.SHOULD,
       requires=("tools",), requirement=refs.TOOLS_ERRORS.requirement)
def call_malformed(ctx: CheckContext) -> None:
    """Requests that fail the CallToolRequest schema: no name, numeric name,
    arguments as string / array / number / null."""
    tools = ctx.tools()
    name = tools[0]["name"] if tools else "mcp-tester-no-such-tool"
    variants = [
        ({"arguments": {}}, "no tool name"),
        ({"name": 42, "arguments": {}}, "a numeric tool name"),
        ({"name": name, "arguments": "not-an-object"}, "string arguments"),
        ({"name": name, "arguments": [1, 2, 3]}, "array arguments"),
        ({"name": name, "arguments": 7}, "numeric arguments"),
        ({"name": name, "arguments": None}, "null arguments"),
    ]
    conn = ctx.connect()
    for params, what in variants:
        r = ctx.expect_response(conn, conn.build("tools/call", params), f"tools/call with {what}")
        if r is None:
            if not conn.status().alive:
                conn = ctx.connect()
            continue
        if r.kind == "response":
            is_err = isinstance(r.result, dict) and r.result.get("isError") is True
            if what == "null arguments":
                # Treating null as "no arguments" is a common and harmless
                # leniency; it is noted, not reported.
                ctx.note("tools/call with null arguments was processed as if arguments were absent")
                continue
            ctx.fail(f"tools/call with {what} returned a {'tool error result' if is_err else 'success result'} "
                     f"instead of a JSON-RPC error.", conn=conn, expected="JSON-RPC error -32602",
                     observed=r.summary(250), severity=Severity.SHOULD if is_err else Severity.SUSPICIOUS)
        else:
            ctx.error_shape_ok(conn, r, f"tools/call with {what}")
    ctx.check_alive_after(conn, "malformed tools/call requests")


@check("tools.call-schema-violations", "Arguments violating inputSchema are rejected, never crash the server",
       section=refs.TOOLS_ERRORS.section + "; " + refs.TOOLS_VALIDATE_INPUT.section, url=refs.TOOLS_ERRORS.url,
       level="MUST", severity=Severity.SUSPICIOUS, requires=("tools",),
       requirement=refs.TOOLS_ERRORS.requirement + " " + refs.TOOLS_VALIDATE_INPUT.requirement)
def call_schema_violations(ctx: CheckContext) -> None:
    """For each tool: a minimal valid argument object is built from its
    inputSchema and mutated once at a time (drop a required property, wrong
    type, out of enum/range, extra property when additionalProperties is
    false). Every mutation is verified to be invalid with a JSON Schema
    validator. Expected: a JSON-RPC error or a result with isError: true.
    Accepting the input is 'suspicious'; dying or hanging is a crash. Each
    failure is re-run alone on a fresh process for a minimal reproducer."""
    conn = ctx.connect()
    tested = 0
    for tool in ctx.tools():
        schema = tool.get("inputSchema")
        ok, valid = minimal_instance(schema)
        if not ok:
            ctx.note(f"{tool.get('name')}: could not build a valid instance; mutations skipped")
            continue
        for desc, args in invalid_variants(schema, valid, limit=4):
            tested += 1
            what = f"tools/call {tool['name']} with {desc}"
            msg = conn.build("tools/call", {"name": tool["name"], "arguments": args})
            conn.send(msg)
            r = conn.wait(msg["id"])
            if r is None:
                # Re-run this call alone on a fresh process: if it fails there
                # too, that transcript is the minimal reproducer.
                n = len(ctx.findings)
                iso = ctx.connect()
                ctx.expect_response(iso, iso.build("tools/call", {"name": tool["name"], "arguments": args}), what)
                iso.close()
                if len(ctx.findings) == n:
                    ctx.diagnose_silence(conn, what)
                conn.close()
                conn = ctx.connect()
                continue
            if r.kind == "error":
                ctx.error_shape_ok(conn, r, what)
                continue
            res = r.result if isinstance(r.result, dict) else {}
            if res.get("resultType") == "input_required" or res.get("isError") is True:
                continue
            iso = ctx.connect()
            r2 = iso.request("tools/call", {"name": tool["name"], "arguments": args})
            ctx.fail(f"Tool {tool['name']!r} accepted arguments with {desc} and returned a success result.",
                     conn=iso if r2 is not None else conn, spec=refs.TOOLS_VALIDATE_INPUT,
                     expected="isError: true or a JSON-RPC error", observed=(r2 or r).summary(300))
            iso.close()
    if not tested:
        ctx.skip("no tool with a schema from which invalid arguments could be derived")


@check("tools.call-valid", "Tools called with schema-valid arguments return well-formed results",
       section=refs.TOOLS_OUTPUT_SCHEMA.section + " + schema #/$defs/CallToolResult", url=refs.TOOLS_OUTPUT_SCHEMA.url,
       level="MUST", severity=Severity.MUST, requires=("tools",), requirement=refs.TOOLS_OUTPUT_SCHEMA.requirement)
def call_valid(ctx: CheckContext) -> None:
    """Calls every (non-excluded) tool once with a minimal valid argument
    object. The result must match CallToolResult (or InputRequiredResult in
    the modern era); structuredContent must conform to outputSchema when
    one is declared (unless isError)."""
    conn = ctx.connect()
    for tool in ctx.tools():
        ok, args = minimal_instance(tool.get("inputSchema"))
        if not ok:
            continue
        what = f"tools/call {tool['name']} with valid arguments {str(args)[:80]}"
        r = ctx.expect_response(conn, conn.build("tools/call", {"name": tool["name"], "arguments": args}), what)
        if r is None:
            conn = ctx.connect()
            continue
        if r.kind == "error":
            ctx.error_shape_ok(conn, r, what)
            continue
        res = r.result
        if isinstance(res, dict) and res.get("resultType") == "input_required":
            if has_definition(ctx.era, "InputRequiredResult"):
                errs = schema_errors(ctx.era, "InputRequiredResult", res)
                if errs:
                    ctx.fail(f"{tool['name']}: InputRequiredResult does not match the schema: {'; '.join(errs)}",
                             conn=conn, observed=r.summary(300))
            continue
        errs = schema_errors(ctx.era, "CallToolResult", res)
        if errs:
            ctx.fail(f"{tool['name']}: CallToolResult does not match the official schema: {'; '.join(errs)}",
                     conn=conn, observed=r.summary(400))
            continue
        if "outputSchema" in tool and isinstance(res, dict) and not res.get("isError"):
            if "structuredContent" not in res:
                ctx.fail(f"{tool['name']} declares an outputSchema but returned no structuredContent.", conn=conn,
                         spec=refs.TOOLS_OUTPUT_SCHEMA, observed=r.summary(300))
            else:
                v = make_validator(tool["outputSchema"])
                if is_valid_instance(v, res["structuredContent"]) is False:
                    ctx.fail(f"{tool['name']}: structuredContent does not conform to its outputSchema.", conn=conn,
                             spec=refs.TOOLS_OUTPUT_SCHEMA, observed=r.summary(400))


# ---------------------------------------------------------------- resources
@check("resources.read-unknown", "Reading a non-existent resource returns a resource-not-found error",
       section=refs.RESOURCES_ERRORS.section, url=refs.RESOURCES_ERRORS.url, level="MUST", severity=Severity.MUST,
       requires=("resources",), requirement=refs.RESOURCES_ERRORS.requirement)
def read_unknown(ctx: CheckContext) -> None:
    """Modern era: -32602 is required (-32002 is reported as a MUST
    violation: the 2026-07-28 spec forbids emitting it). Legacy era: -32002
    or -32602 accepted. An empty ``contents`` array is never acceptable."""
    conn = ctx.connect()
    for uri in ("mcp-tester://does-not-exist/42", "file:///nonexistent/mcp-tester-404.txt"):
        r = ctx.expect_response(conn, conn.build("resources/read", {"uri": uri}), f"resources/read {uri}")
        if r is None:
            return
        if r.kind == "response":
            contents = r.result.get("contents") if isinstance(r.result, dict) else None
            ctx.fail(f"Reading non-existent {uri} returned a result"
                     f"{' with an empty contents array' if contents == [] else ''}.", conn=conn,
                     expected="JSON-RPC error -32602", observed=r.summary(250))
            continue
        if not ctx.error_shape_ok(conn, r, "resources/read"):
            continue
        code = r.error.get("code")
        if ctx.era == "modern" and code != spec.INVALID_PARAMS:
            ctx.fail(f"Resource not found reported with code {code} instead of -32602.", conn=conn,
                     severity=Severity.MUST, expected="-32602", observed=r.summary(250))
        elif ctx.era == "legacy" and code not in (spec.INVALID_PARAMS, spec.LEGACY_RESOURCE_NOT_FOUND):
            ctx.fail(f"Resource not found reported with code {code}.", conn=conn, severity=Severity.SHOULD,
                     spec=refs.LEGACY_RESOURCES_ERRORS, expected="-32002 (or -32602)", observed=r.summary(250))


@check("resources.read-listed", "Listed resources can be read and match ReadResourceResult",
       section="2026-07-28 server/resources#reading-resources", url=spec.url("server/resources#reading-resources"),
       level="MUST", severity=Severity.MUST, requires=("resources",),
       requirement="Messages MUST follow the protocol schema (#/$defs/ReadResourceResult).")
def read_listed(ctx: CheckContext) -> None:
    if not ctx.profile.resources:
        ctx.skip("no resources listed")
    conn = ctx.connect()
    for res in ctx.profile.resources[:10]:
        uri = res.get("uri")
        r = ctx.expect_response(conn, conn.build("resources/read", {"uri": uri}), f"resources/read {uri}")
        if r is None:
            return
        if r.kind == "error":
            ctx.fail(f"A listed resource ({uri}) cannot be read.", severity=Severity.SUSPICIOUS, conn=conn,
                     observed=r.summary(250))
            continue
        errs = schema_errors(ctx.era, "ReadResourceResult", r.result)
        if errs:
            ctx.fail(f"resources/read {uri}: result does not match the schema: {'; '.join(errs)}", conn=conn,
                     observed=r.summary(300))


# ------------------------------------------------------------------ prompts
@check("prompts.get-errors", "prompts/get rejects unknown prompts and missing required arguments with -32602",
       section=refs.PROMPTS_ERRORS.section, url=refs.PROMPTS_ERRORS.url, level="SHOULD", severity=Severity.SHOULD,
       requires=("prompts",), requirement=refs.PROMPTS_ERRORS.requirement)
def prompts_errors(ctx: CheckContext) -> None:
    conn = ctx.connect()
    cases = [({"name": "mcp-tester-no-such-prompt"}, "an unknown prompt name")]
    for p in ctx.profile.prompts:
        req = [a.get("name") for a in p.get("arguments") or [] if isinstance(a, dict) and a.get("required")]
        if req:
            cases.append(({"name": p.get("name"), "arguments": {}},
                          f"prompt {p.get('name')!r} without its required argument(s) {req}"))
    for params, what in cases[:6]:
        r = ctx.expect_response(conn, conn.build("prompts/get", params), f"prompts/get with {what}")
        if r is None:
            return
        if r.kind == "response":
            ctx.fail(f"prompts/get with {what} returned a result.", conn=conn, expected="error -32602",
                     observed=r.summary(250))
        elif ctx.error_shape_ok(conn, r, "prompts/get") and r.error.get("code") != spec.INVALID_PARAMS:
            ctx.fail(f"prompts/get with {what} returned code {r.error.get('code')} instead of -32602.", conn=conn,
                     expected="-32602", observed=r.summary(250))


@check("prompts.get-valid", "prompts/get with plausible arguments returns a valid GetPromptResult",
       section="2026-07-28 server/prompts#getting-a-prompt", url=spec.url("server/prompts#getting-a-prompt"),
       level="MUST", severity=Severity.MUST, requires=("prompts",),
       requirement="Messages MUST follow the protocol schema (#/$defs/GetPromptResult).")
def prompts_valid(ctx: CheckContext) -> None:
    if not ctx.profile.prompts:
        ctx.skip("no prompts listed")
    conn = ctx.connect()
    for p in ctx.profile.prompts[:15]:
        args = {a["name"]: "1" for a in p.get("arguments") or [] if isinstance(a, dict) and a.get("required")
                and isinstance(a.get("name"), str)}
        r = ctx.expect_response(conn, conn.build("prompts/get", {"name": p.get("name"), "arguments": args}),
                                f"prompts/get {p.get('name')}")
        if r is None:
            return
        if r.kind == "response":
            errs = schema_errors(ctx.era, "GetPromptResult", r.result)
            if errs:
                ctx.fail(f"prompts/get {p.get('name')!r}: result does not match the schema: {'; '.join(errs)}",
                         conn=conn, observed=r.summary(300))
