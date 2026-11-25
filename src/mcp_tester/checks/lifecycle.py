"""Versioning, discovery and per-request metadata (modern era, 2026-07-28)
and the initialize handshake (legacy era, 2025-11-25)."""

from __future__ import annotations

from .. import spec
from ..client.session import CLIENT_INFO
from ..report.model import Severity
from ..validation import schema_errors
from . import refs
from .base import CheckContext, check

M = ("modern",)
L = ("legacy",)


# ------------------------------------------------------------------ modern
@check("discover.result", "server/discover is implemented and returns a valid DiscoverResult",
       section="2026-07-28 server/discover", url=spec.url("server/discover"), level="MUST", severity=Severity.MUST,
       eras=M, requirement="Servers MUST implement server/discover. The result carries supportedVersions, "
                           "capabilities and (as a CacheableResult) resultType, ttlMs and cacheScope.")
def discover_result(ctx: CheckContext) -> None:
    """Validates the result against ``#/$defs/DiscoverResult`` of the
    official 2026-07-28 JSON Schema, and checks that the version the client
    is using appears in ``supportedVersions``."""
    conn = ctx.connect()
    msg = conn.build("server/discover", {})
    r = ctx.expect_response(conn, msg, "server/discover")
    if r is None:
        return
    if r.kind != "response":
        ctx.fail("server/discover returned an error.", conn=conn, expected="DiscoverResult", observed=r.summary(300))
        return
    errs = schema_errors("modern", "DiscoverResult", r.result)
    if errs:
        ctx.fail("DiscoverResult does not match the official schema: " + "; ".join(errs), conn=conn,
                 expected=refs.SCHEMA_SHAPE.format(version=spec.MODERN_VERSION, definition="DiscoverResult"),
                 observed=r.summary(400))
    sv = r.result.get("supportedVersions") if isinstance(r.result, dict) else None
    if isinstance(sv, list) and not sv:
        ctx.fail("supportedVersions is empty.", conn=conn, observed=r.summary(300))


@check("meta.server-info", "Results identify the server in _meta.io.modelcontextprotocol/serverInfo",
       section=refs.MCP_SERVER_INFO.section, url=refs.MCP_SERVER_INFO.url, level="SHOULD", severity=Severity.SHOULD,
       eras=M, requirement=refs.MCP_SERVER_INFO.requirement)
def server_info(ctx: CheckContext) -> None:
    conn = ctx.connect()
    methods = ["server/discover"] + (["tools/list"] if "tools" in ctx.caps else [])
    for method in methods:
        r = ctx.expect_response(conn, conn.build(method, {}), method)
        if r is None or r.kind != "response" or not isinstance(r.result, dict):
            continue
        meta = r.result.get("_meta")
        info = meta.get(spec.META_SERVER_INFO) if isinstance(meta, dict) else None
        if not isinstance(info, dict):
            ctx.fail(f"{method} result has no _meta['{spec.META_SERVER_INFO}'].", conn=conn,
                     expected="serverInfo {name, version}", observed=r.summary(300))
            return
        errs = schema_errors("modern", "Implementation", info)
        if errs:
            ctx.fail(f"serverInfo in the {method} result is not a valid Implementation: {'; '.join(errs)}",
                     severity=Severity.MUST, conn=conn, observed=str(info)[:300])
            return


@check("version.unsupported", "Unsupported protocol versions get UnsupportedProtocolVersionError (-32022)",
       section=refs.MCP_VERSION_NEGOTIATION.section, url=refs.MCP_VERSION_NEGOTIATION.url, level="MUST",
       severity=Severity.MUST, eras=M, requirement=refs.MCP_VERSION_NEGOTIATION.requirement)
def version_unsupported(ctx: CheckContext) -> None:
    """Sends requests declaring protocol version ``1900-01-01`` (the spec's
    own example) on server/discover and, if available, tools/list."""
    conn = ctx.connect()
    methods = ["server/discover"] + (["tools/list"] if "tools" in ctx.caps else [])
    for method in methods:
        params = {"_meta": conn.meta(version=spec.BOGUS_VERSION)}
        msg = conn.build(method, params, meta=False)
        r = ctx.expect_response(conn, msg, f"{method} with protocol version {spec.BOGUS_VERSION}")
        if r is None:
            return
        if r.kind == "response":
            ctx.fail(f"{method} declaring protocol version {spec.BOGUS_VERSION} was processed normally.",
                     conn=conn, expected="error -32022 with data.supported and data.requested",
                     observed=r.summary(300))
            continue
        if not ctx.error_shape_ok(conn, r, method):
            continue
        err = r.error
        if err.get("code") != spec.UNSUPPORTED_PROTOCOL_VERSION:
            ctx.fail(f"{method} with an unsupported version returned code {err.get('code')} instead of -32022.",
                     conn=conn, expected="-32022", observed=r.summary(300))
            continue
        data = err.get("data")
        if not isinstance(data, dict) or not isinstance(data.get("supported"), list) \
                or data.get("requested") != spec.BOGUS_VERSION:
            ctx.fail("UnsupportedProtocolVersionError lacks data.supported (array) or data.requested "
                     f"(= {spec.BOGUS_VERSION!r}).", conn=conn,
                     expected='data: {"supported": [...], "requested": "1900-01-01"}', observed=r.summary(300))


@check("meta.required-fields", "Requests missing required _meta fields are rejected with -32602",
       section=refs.MCP_META_REQUIRED.section, url=refs.MCP_META_REQUIRED.url, level="MUST", severity=Severity.MUST,
       eras=M, requirement=refs.MCP_META_REQUIRED.requirement)
def meta_required(ctx: CheckContext) -> None:
    """Four variants: no params at all, params without ``_meta``, ``_meta``
    without clientCapabilities, ``_meta`` without protocolVersion. Applied to
    tools/list when available (else server/discover). A non-string
    protocolVersion is also tried; -32602 or -32022 are both accepted
    there."""
    method = "tools/list" if "tools" in ctx.caps else "server/discover"
    pv, caps, info = spec.META_PROTOCOL_VERSION, spec.META_CLIENT_CAPABILITIES, spec.META_CLIENT_INFO
    variants = [
        (None, "no params"),
        ({}, "params without _meta"),
        ({"_meta": {pv: spec.MODERN_VERSION, info: CLIENT_INFO}}, "_meta without clientCapabilities"),
        ({"_meta": {caps: {}, info: CLIENT_INFO}}, "_meta without protocolVersion"),
        ({"_meta": {pv: 20260728, caps: {}}}, "_meta with a numeric protocolVersion"),
        ({"_meta": {pv: spec.MODERN_VERSION, caps: "none"}}, "_meta with a string clientCapabilities"),
    ]
    conn = ctx.connect()
    # Open the connection with a valid modern request first: dual-era servers
    # pick the era from the opening message, and a claim-less *opening*
    # message is legitimately treated as legacy traffic by some of them
    # (that case is covered by legacy.request-before-initialize).
    opener = conn.request(method, {})
    if opener is None:
        ctx.diagnose_silence(conn, f"a valid {method}")
        return
    for params, what in variants:
        msg = conn.client.build_request(method, params)
        r = ctx.expect_response(conn, msg, f"{method} with {what}")
        if r is None:
            if not conn.status().alive:
                return
            continue
        if r.kind == "response":
            ctx.fail(f"{method} with {what} was processed normally.", conn=conn, expected="error -32602",
                     observed=r.summary(300))
            continue
        if not ctx.error_shape_ok(conn, r, what):
            continue
        ok = {spec.INVALID_PARAMS} | ({spec.UNSUPPORTED_PROTOCOL_VERSION} if "protocolVersion" in what else set())
        if r.error.get("code") not in ok:
            ctx.fail(f"{method} with {what} returned code {r.error.get('code')} instead of -32602.", conn=conn,
                     expected="-32602", observed=r.summary(300))


STATELESS_MUST = (
    "Servers MUST NOT rely on prior requests over the same connection to establish context (e.g., "
    "capabilities, protocol version, client identity). Every request supplies this metadata in its _meta field.")


@check("era.notification-keeps-era", "A notification without _meta does not change how later requests are served",
       section="2026-07-28 basic/index#statelessness", url=spec.url("basic/index#statelessness"), level="MUST NOT",
       severity=Severity.MUST, eras=M, requirement=STATELESS_MUST)
def notification_keeps_era(ctx: CheckContext) -> None:
    """server/discover, then notifications/cancelled exactly as in the spec's
    own example (``params`` without ``_meta``: notification ``_meta`` is
    optional), then server/discover and a list request again. Both must
    still be served as 2026-07-28 requests (DiscoverResult; resultType and
    caching hints present). A dual-era server that re-classifies the
    connection as legacy on a claim-less notification breaks this."""
    conn = ctx.connect()
    r1 = ctx.expect_response(conn, conn.build("server/discover", {}), "server/discover")
    if r1 is None or r1.kind != "response":
        ctx.skip("server/discover does not work on a fresh connection")
    conn.client.notify("notifications/cancelled", {"requestId": "123", "reason": "User requested cancellation"})
    r2 = ctx.expect_response(conn, conn.build("server/discover", {}), "server/discover after a notification")
    if r2 is None:
        return
    if r2.kind != "response":
        ctx.fail("After a notification without _meta, server/discover is no longer served "
                 f"({r2.error.get('code') if isinstance(r2.error, dict) else '?'}): the connection was switched "
                 "to another protocol era.", conn=conn, expected="DiscoverResult", observed=r2.summary(300))
    lists = [m for c, m in (("tools", "tools/list"), ("prompts", "prompts/list"), ("resources", "resources/list"))
             if c in ctx.caps]
    if lists:
        r3 = ctx.expect_response(conn, conn.build(lists[0], {}), f"{lists[0]} after a notification")
        if r3 is not None and r3.kind == "response" and isinstance(r3.result, dict):
            missing = [k for k in ("resultType", "ttlMs", "cacheScope") if k not in r3.result]
            if missing and r2.kind != "response":
                ctx.fail(f"After the switch, a 2026-07-28 {lists[0]} request is answered without "
                         f"{', '.join(missing)} (served under legacy semantics).", conn=conn,
                         spec=refs.MCP_RESULT_TYPE, expected="resultType, ttlMs, cacheScope",
                         observed=r3.summary(250))


@check("version.initialize-on-modern-only", "A modern-only server rejects initialize and names its versions",
       section=refs.MCP_INITIALIZE_MODERN_ONLY.section, url=refs.MCP_INITIALIZE_MODERN_ONLY.url, level="SHOULD",
       severity=Severity.SHOULD, eras=M, requirement=refs.MCP_INITIALIZE_MODERN_ONLY.requirement)
def initialize_on_modern(ctx: CheckContext) -> None:
    if ctx.profile.legacy:
        ctx.skip("server is dual-era (accepts initialize)")
    conn = ctx.connect(handshake=False)
    msg = conn.client.build_request("initialize", {"protocolVersion": spec.LEGACY_VERSION, "capabilities": {},
                                                   "clientInfo": CLIENT_INFO})
    r = ctx.expect_response(conn, msg, "a legacy initialize request")
    if r is None or r.kind != "error":
        return
    text = str(r.error)
    if not any(v in text for v in ctx.profile.modern_versions or [spec.MODERN_VERSION]):
        ctx.fail("The error returned to initialize does not name the supported protocol versions.", conn=conn,
                 expected=f"an error mentioning {ctx.profile.modern_versions}", observed=r.summary(300))


@check("result.result-type", "Every result carries a valid resultType",
       section=refs.MCP_RESULT_TYPE.section, url=refs.MCP_RESULT_TYPE.url, level="MUST", severity=Severity.MUST,
       eras=M, requirement=refs.MCP_RESULT_TYPE.requirement)
def result_type(ctx: CheckContext) -> None:
    """Calls every list method the server advertises, reads the first
    resource, gets the first prompt and calls the first tool with minimal
    arguments, and checks ``resultType`` on each result."""
    from ..fuzz.values import minimal_instance
    conn = ctx.connect()
    calls = [("server/discover", {})]
    if "tools" in ctx.caps:
        calls.append(("tools/list", {}))
        tools = ctx.tools()
        if tools:
            ok, args = minimal_instance(tools[0].get("inputSchema") or {})
            calls.append(("tools/call", {"name": tools[0].get("name"), "arguments": args if ok else {}}))
    if "prompts" in ctx.caps:
        calls.append(("prompts/list", {}))
    if "resources" in ctx.caps:
        calls.append(("resources/list", {}))
        calls.append(("resources/templates/list", {}))
        if ctx.profile.resources:
            calls.append(("resources/read", {"uri": ctx.profile.resources[0].get("uri")}))
    for method, params in calls:
        r = ctx.expect_response(conn, conn.build(method, params), method)
        if r is None:
            if not conn.status().alive:
                return
            continue
        if r.kind != "response" or not isinstance(r.result, dict):
            continue
        rt = r.result.get("resultType")
        if rt is None:
            ctx.fail(f"The {method} result has no resultType.", conn=conn, expected='"resultType": "complete"',
                     observed=r.summary(300))
        elif rt not in ("complete", "input_required"):
            ctx.fail(f"The {method} result has an unknown resultType {rt!r}.", conn=conn,
                     expected='"complete" or "input_required"', observed=r.summary(300))


# ------------------------------------------------------------------ legacy
@check("legacy.initialize-result", "initialize returns protocolVersion, capabilities and serverInfo",
       section=refs.LEGACY_LIFECYCLE.section, url=refs.LEGACY_LIFECYCLE.url, level="MUST", severity=Severity.MUST,
       eras=L, requirement=refs.LEGACY_LIFECYCLE.requirement)
def initialize_result(ctx: CheckContext) -> None:
    conn = ctx.connect(handshake=False)
    r = conn.initialize(spec.LEGACY_VERSION)
    if r is None:
        ctx.diagnose_silence(conn, "initialize")
        return
    if r.kind != "response":
        ctx.fail("initialize returned an error.", conn=conn, observed=r.summary(300))
        return
    errs = schema_errors("legacy", "InitializeResult", r.result)
    if errs:
        ctx.fail("InitializeResult does not match the official 2025-11-25 schema: " + "; ".join(errs), conn=conn,
                 expected=refs.SCHEMA_SHAPE.format(version=spec.LEGACY_VERSION, definition="InitializeResult"),
                 observed=r.summary(400))


@check("legacy.version-negotiation", "initialize version negotiation (supported, unsupported, missing)",
       section=refs.LEGACY_VERSION_NEGOTIATION.section, url=refs.LEGACY_VERSION_NEGOTIATION.url, level="MUST",
       severity=Severity.MUST, eras=L, requirement=refs.LEGACY_VERSION_NEGOTIATION.requirement)
def version_negotiation(ctx: CheckContext) -> None:
    """(1) every known legacy version: the answer must be that version or
    another the server supports; (2) ``1900-01-01``: the server must not echo
    it back (an error is tolerated); (3) no protocolVersion: an error is
    expected (-32602)."""
    answered: dict[str, str] = {}
    for v in spec.KNOWN_LEGACY_VERSIONS:
        conn = ctx.connect(handshake=False)
        r = conn.initialize(v)
        if r is None:
            ctx.diagnose_silence(conn, f"initialize with protocolVersion {v}")
            return
        if r.kind == "response" and isinstance(r.result, dict):
            got = r.result.get("protocolVersion")
            answered[v] = got
            if not isinstance(got, str):
                ctx.fail(f"initialize({v}) result has no protocolVersion string.", conn=conn, observed=r.summary(300))
        conn.close()
    supported = set(answered.values())
    for v, got in answered.items():
        if v in supported and got != v:
            ctx.fail(f"The server supports {v} (it answers it to other clients) but replied {got!r} when {v} was "
                     f"requested.", conn=None, expected=v, observed=str(got))
    conn = ctx.connect(handshake=False)
    r = conn.initialize(spec.BOGUS_VERSION)
    if r is None:
        ctx.diagnose_silence(conn, f"initialize with protocolVersion {spec.BOGUS_VERSION}")
        return
    if r.kind == "response" and isinstance(r.result, dict) and r.result.get("protocolVersion") == spec.BOGUS_VERSION:
        ctx.fail(f"The server accepted unknown protocol version {spec.BOGUS_VERSION} by echoing it back.", conn=conn,
                 expected="a version the server supports (or an error)", observed=r.summary(300))
    conn.close()
    conn = ctx.connect(handshake=False)
    r = conn.initialize(params={"capabilities": {}, "clientInfo": CLIENT_INFO})
    if r is None:
        ctx.diagnose_silence(conn, "initialize without protocolVersion")
        return
    if r.kind == "response":
        ctx.fail("initialize without protocolVersion succeeded.", severity=Severity.SHOULD, conn=conn,
                 expected="error -32602 (protocolVersion is required by InitializeRequest)", observed=r.summary(300))


@check("legacy.request-before-initialized", "Requests before notifications/initialized are handled without crashing",
       section="2025-11-25 basic/lifecycle#initialization", url=spec.legacy_url("basic/lifecycle#initialization"),
       level="-", severity=Severity.CRASH, eras=L,
       requirement="After successful initialization, the client MUST send an initialized notification to indicate it "
                   "is ready to begin normal operations. The server's handling of a request that arrives between the "
                   "initialize response and that notification is not specified: any answer is acceptable, dying or "
                   "hanging is not.")
def request_before_initialized(ctx: CheckContext) -> None:
    """initialize, then a list request *before* notifications/initialized,
    then the notification and a ping. Which answer the early request gets
    (result or error) is recorded as a note."""
    method = "tools/list" if "tools" in ctx.caps else ("prompts/list" if "prompts" in ctx.caps else "resources/list")
    conn = ctx.connect(handshake=False)
    r = conn.initialize(ctx.version)
    if r is None:
        ctx.diagnose_silence(conn, "initialize")
        return
    if r.kind != "response":
        ctx.skip("initialize failed")
    early = ctx.expect_response(conn, conn.client.build_request(method, {}),
                                f"{method} sent before notifications/initialized")
    if early is None:
        return
    ctx.note(f"{method} before notifications/initialized got "
             f"{'a result' if early.kind == 'response' else 'error ' + str((early.error or {}).get('code'))}")
    conn.client.notify("notifications/initialized")
    ctx.check_alive_after(conn, f"{method} sent before notifications/initialized")


@check("legacy.request-before-initialize", "Requests before initialize are not processed",
       section=refs.LEGACY_FIRST.section, url=refs.LEGACY_FIRST.url, level="MUST", severity=Severity.SUSPICIOUS,
       eras=L, requirement=refs.LEGACY_FIRST.requirement)
def request_before_initialize(ctx: CheckContext) -> None:
    """A legacy-style tools/list (or prompts/list) sent before initialize.
    The spec puts the MUST on the client, so a server that processes it is
    graded 'suspicious', not a violation. It must not crash or hang."""
    method = "tools/list" if "tools" in ctx.caps else ("prompts/list" if "prompts" in ctx.caps else "resources/list")
    conn = ctx.connect(handshake=False)
    r = ctx.expect_response(conn, conn.client.build_request(method, {}), f"{method} before initialize")
    if r is not None and r.kind == "response":
        ctx.fail(f"{method} was processed before initialize.", conn=conn, expected="an error",
                 observed=r.summary(200))
    if r is not None:
        r2 = conn.initialize(ctx.version)
        if r2 is None or r2.kind != "response":
            ctx.fail("After an early request, initialize no longer succeeds.", severity=Severity.SHOULD, conn=conn,
                     expected="initialize result", observed=r2.summary(200) if r2 else "no response")
