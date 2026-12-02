"""Streamable HTTP checks (only run over the HTTP transport).

Positive conformance of the transport is partly covered elsewhere (MCPJam
inspector, the official conformance suite); these checks emphasise what
neither covers (see informes/fase-2-notas): exact error codes *and* status
codes together, missing headers, Base64-encoded names, malformed / batched /
huge bodies, wrong Content-Type and Accept, foreign Origin with a valid
Host, session handling of legacy servers, GET/DELETE on modern-only
servers. Every request here is built by hand on top of the HTTP transport
so that headers can be dropped or falsified one at a time.
"""

from __future__ import annotations

import json

from .. import spec
from ..client.jsonrpc import encode
from ..client.session import Connection
from ..report.model import Severity
from ..transport.http import HttpExchange
from . import refs
from .base import CheckContext, check

M = ("modern",)
L = ("legacy",)
H = ("http",)
NO_SUCH_TOOL = "mcp-tester-no-such-tool"


def xpost(ctx: CheckContext, conn: Connection, body, *, headers: dict | None = None, drop: tuple = (),
          method: str = "POST", replace: list | None = None, what: str = "an HTTP request",
          timeout: float | None = None) -> HttpExchange | None:
    """Send one HTTP request and wait for the whole exchange. Returns None
    (after reporting) when no HTTP response arrives in time."""
    data = body if isinstance(body, bytes) else (b"" if body is None else encode(body))
    if data:
        conn.client.track_raw(data)
    ex = conn.transport.post(data, headers=headers, drop=drop, method=method, replace_headers=replace)
    t = timeout or ctx.target.timeout
    if not ex.done.wait(t):
        st = conn.status()
        if not st.alive:
            ctx.fail(f"Server process {st.describe()} after {what}.", severity=Severity.CRASH, conn=conn,
                     expected="an HTTP response", observed=st.describe())
            return None
        ok, r = conn.liveness()
        if r is None:
            conn.transport.mark_unhealthy()
            ctx.fail(f"Server stopped answering after {what}.", severity=Severity.CRASH, conn=conn,
                     expected="an HTTP response", observed="no HTTP response and no answer to a liveness probe")
        else:
            ctx.fail(f"No HTTP response to {what} within {t:.0f}s (the server still answers other requests).",
                     severity=Severity.MUST, conn=conn, spec=refs.HTTP_REQUEST_RESPONSE,
                     expected="an HTTP response", observed="the request hangs")
        return None
    conn.client.collect(0.05)  # ingest what the exchange delivered
    if ex.status is None:
        st = conn.status()
        sev = Severity.CRASH if not st.alive else Severity.MUST
        ctx.fail(f"{what}: the connection failed without an HTTP response ({ex.error}); process {st.describe()}.",
                 severity=sev, conn=conn, expected="an HTTP response", observed=ex.error)
        return None
    return ex


def expect(ctx: CheckContext, conn: Connection, ex: HttpExchange | None, what: str, *, status: int | tuple,
           code: int | None, ref, severity: Severity | None = None, code_severity: Severity | None = None) -> bool:
    """Compare an exchange with the expected status (and JSON-RPC error
    code). Returns True when it matched."""
    if ex is None:
        return False
    statuses = status if isinstance(status, tuple) else (status,)
    got_code = ex.jsonrpc_error_code()
    ok_status = ex.status in statuses
    ok_code = code is None or got_code == code
    if ok_status and ok_code:
        return True
    exp = f"HTTP {' or '.join(map(str, statuses))}" + (f" with JSON-RPC error {code}" if code is not None else "")
    if not ok_status:
        ctx.fail(f"{what}: answered HTTP {ex.status}" + (f" (JSON-RPC error {got_code})" if got_code is not None
                                                          else "") + f" instead of {exp}.",
                 severity=severity, conn=conn, spec=ref, expected=exp, observed=ex.summary(400))
    else:
        ctx.fail(f"{what}: right status ({ex.status}) but JSON-RPC error code {got_code} instead of {code}.",
                 severity=code_severity or severity, conn=conn, spec=ref, expected=exp, observed=ex.summary(400))
    return False


def modern_body(conn: Connection, method: str, params: dict | None = None, id=None) -> dict:
    return conn.build(method, params or {}, id=id)


def named_request(ctx: CheckContext, conn: Connection) -> tuple[dict, str, bool]:
    """A request that needs Mcp-Name, preferring one without side effects:
    resources/read or prompts/get of a listed item; else tools/call of a
    tool that does not exist. Returns (body, name, real)."""
    if ctx.profile.resources and "resources" in ctx.caps:
        uri = ctx.profile.resources[0].get("uri")
        if isinstance(uri, str):
            return modern_body(conn, "resources/read", {"uri": uri}), uri, True
    if ctx.profile.prompts and "prompts" in ctx.caps:
        p = ctx.profile.prompts[0]
        args = {a["name"]: "x" for a in p.get("arguments") or [] if isinstance(a, dict) and a.get("required")}
        return modern_body(conn, "prompts/get", {"name": p.get("name"), "arguments": args}), p.get("name"), True
    return modern_body(conn, "tools/call", {"name": NO_SUCH_TOOL, "arguments": {}}), NO_SUCH_TOOL, False


# --------------------------------------------------------------- modern era
@check("http.header-mismatch", "Headers that disagree with the body are rejected with 400 + HeaderMismatch (-32020)",
       section=refs.HTTP_SERVER_VALIDATION.section, url=refs.HTTP_SERVER_VALIDATION.url, level="MUST",
       severity=Severity.MUST, eras=M, transports=H, requirement=refs.HTTP_SERVER_VALIDATION.requirement)
def header_mismatch(ctx: CheckContext) -> None:
    """One header falsified at a time on an otherwise valid request:
    MCP-Protocol-Version (2025-11-25 vs body 2026-07-28), Mcp-Method
    (tools/list for a server/discover body; same value in upper case:
    header values are case-sensitive) and Mcp-Name (another name)."""
    conn = ctx.connect()
    conn.liveness()
    cases = [
        ({"MCP-Protocol-Version": spec.LEGACY_VERSION}, "MCP-Protocol-Version 2025-11-25 for a 2026-07-28 body",
         refs.HTTP_VERSION_HEADER),
        ({"Mcp-Method": "tools/list"}, "Mcp-Method: tools/list for a server/discover body",
         refs.HTTP_SERVER_VALIDATION),
        ({"Mcp-Method": "SERVER/DISCOVER"}, "Mcp-Method in upper case (values are case-sensitive)",
         refs.HTTP_SERVER_VALIDATION),
    ]
    for hdrs, what, ref in cases:
        ex = xpost(ctx, conn, modern_body(conn, "server/discover"), headers=hdrs, what=what)
        expect(ctx, conn, ex, what, status=400, code=spec.HEADER_MISMATCH, ref=ref)
    body, name, real = named_request(ctx, conn)
    ex = xpost(ctx, conn, body, headers={"Mcp-Name": "mcp-tester-other-name"},
               what=f"Mcp-Name not matching the body ({body['method']})")
    if ex is not None and not real and ex.status != 400 and ex.jsonrpc_error_code() is not None:
        ctx.note(f"Mcp-Name mismatch on a call to a non-existent tool answered {ex.summary(150)}; inconclusive "
                 "(the body itself is invalid)")
        return
    expect(ctx, conn, ex, f"Mcp-Name not matching the body ({body['method']})", status=400,
           code=spec.HEADER_MISMATCH, ref=refs.HTTP_SERVER_VALIDATION)


@check("http.header-missing", "Requests missing Mcp-Method or Mcp-Name are rejected with 400 + -32020",
       section=refs.HTTP_SERVER_VALIDATION.section, url=refs.HTTP_SERVER_VALIDATION.url, level="MUST",
       severity=Severity.MUST, eras=M, transports=H, requirement=refs.HTTP_SERVER_VALIDATION.requirement)
def header_missing(ctx: CheckContext) -> None:
    conn = ctx.connect()
    conn.liveness()
    ex = xpost(ctx, conn, modern_body(conn, "server/discover"), drop=("Mcp-Method",), what="a request without "
               "Mcp-Method")
    expect(ctx, conn, ex, "A request without Mcp-Method", status=400, code=spec.HEADER_MISMATCH,
           ref=refs.HTTP_SERVER_VALIDATION)
    body, name, real = named_request(ctx, conn)
    what = f"a {body['method']} request without Mcp-Name"
    ex = xpost(ctx, conn, body, drop=("Mcp-Name",), what=what)
    if ex is not None and not real and ex.status != 400 and ex.jsonrpc_error_code() is not None:
        ctx.note(f"{what} (non-existent tool) answered {ex.summary(150)}; inconclusive")
        return
    expect(ctx, conn, ex, what[0].upper() + what[1:], status=400, code=spec.HEADER_MISMATCH,
           ref=refs.HTTP_SERVER_VALIDATION)


@check("http.version-header-missing", "A request without MCP-Protocol-Version is not served as a 2026-07-28 request",
       section=refs.HTTP_SERVER_VALIDATION.section, url=refs.HTTP_SERVER_VALIDATION.url, level="SHOULD",
       severity=Severity.SHOULD, eras=M, transports=H, requirement=(
           "A server that does not support clients older than 2025-06-18 MUST reject a request without the header "
           "per Server Validation (400 + -32020); one that does MAY treat it as 2025-03-26, which then disagrees "
           "with the 2026-07-28 _meta of the body."))
def version_header_missing(ctx: CheckContext) -> None:
    conn = ctx.connect()
    conn.liveness()
    ex = xpost(ctx, conn, modern_body(conn, "server/discover"), drop=("MCP-Protocol-Version",),
               what="a server/discover request without MCP-Protocol-Version")
    if ex is None:
        return
    if ex.status is not None and 200 <= ex.status < 300 and ex.jsonrpc_error_code() is None:
        ctx.fail("A 2026-07-28 request without the MCP-Protocol-Version header was served normally.", conn=conn,
                 expected="HTTP 400 with JSON-RPC error -32020", observed=ex.summary(300))
    elif ex.status != 400 or ex.jsonrpc_error_code() != spec.HEADER_MISMATCH:
        ctx.note(f"request without MCP-Protocol-Version answered {ex.summary(150)}")


@check("http.name-header-base64", "A Base64-sentinel encoded Mcp-Name is decoded before comparison",
       section=refs.HTTP_BASE64.section, url=refs.HTTP_BASE64.url, level="MUST", severity=Severity.MUST, eras=M,
       transports=H, requirement=refs.HTTP_BASE64.requirement)
def name_header_base64(ctx: CheckContext) -> None:
    """The same request twice: Mcp-Name plain and Mcp-Name as
    ``=?base64?...?=`` (clients may always encode). Both must be handled
    identically; the encoded one must not get -32020."""
    conn = ctx.connect()
    conn.liveness()
    body, name, real = named_request(ctx, conn)
    plain = xpost(ctx, conn, body, what=f"{body['method']} with a plain Mcp-Name")
    import base64
    enc = "=?base64?" + base64.b64encode(name.encode("utf-8")).decode() + "?="
    body2 = dict(body, id=conn.client.next_id())
    ex = xpost(ctx, conn, body2, headers={"Mcp-Name": enc}, what=f"{body['method']} with a Base64-encoded Mcp-Name")
    if ex is None or plain is None:
        return
    if ex.jsonrpc_error_code() == spec.HEADER_MISMATCH and plain.jsonrpc_error_code() != spec.HEADER_MISMATCH:
        ctx.fail(f"Mcp-Name {enc!r} (Base64 of {name!r}) was rejected as a header mismatch: the server compares "
                 "the encoded value instead of decoding it.", conn=conn, expected="same answer as with the plain name",
                 observed=ex.summary(300))


@check("http.unsupported-version", "An unsupported protocol version gets 400 + UnsupportedProtocolVersion (-32022)",
       section=refs.HTTP_UNSUPPORTED_VERSION.section, url=refs.HTTP_UNSUPPORTED_VERSION.url, level="MUST",
       severity=Severity.MUST, eras=M, transports=H, requirement=refs.HTTP_UNSUPPORTED_VERSION.requirement)
def unsupported_version(ctx: CheckContext) -> None:
    conn = ctx.connect()
    conn.liveness()
    body = conn.client.build_request("server/discover", {"_meta": conn.meta(version=spec.BOGUS_VERSION)})
    ex = xpost(ctx, conn, body, headers={"MCP-Protocol-Version": spec.BOGUS_VERSION},
               what=f"server/discover declaring version {spec.BOGUS_VERSION} (header and _meta)")
    if expect(ctx, conn, ex, f"Version {spec.BOGUS_VERSION} in header and _meta", status=400,
              code=spec.UNSUPPORTED_PROTOCOL_VERSION, ref=refs.HTTP_UNSUPPORTED_VERSION):
        err = None
        for raw in ex.messages:
            try:
                err = json.loads(raw).get("error")
            except (ValueError, AttributeError):
                pass
        data = err.get("data") if isinstance(err, dict) else None
        sup = data.get("supported") if isinstance(data, dict) else None
        if not (isinstance(sup, list) and sup and all(isinstance(v, str) for v in sup)):
            ctx.fail("UnsupportedProtocolVersionError without a non-empty data.supported list of versions.",
                     conn=conn, expected='error.data.supported: ["2026-07-28", ...]', observed=ex.summary(300))


@check("http.method-not-found-404", "Unknown methods get 404 + -32601",
       section=refs.HTTP_METHOD_NOT_FOUND.section, url=refs.HTTP_METHOD_NOT_FOUND.url, level="MUST",
       severity=Severity.MUST, eras=M, transports=H, requirement=refs.HTTP_METHOD_NOT_FOUND.requirement)
def method_not_found_404(ctx: CheckContext) -> None:
    conn = ctx.connect()
    conn.liveness()
    ex = xpost(ctx, conn, modern_body(conn, "mcp-tester/no-such-method"), what="an unknown method")
    expect(ctx, conn, ex, "An unknown method", status=404, code=spec.METHOD_NOT_FOUND,
           ref=refs.HTTP_METHOD_NOT_FOUND)


REMOVED_2026_METHODS = ("initialize", "ping", "logging/setLevel", "resources/subscribe", "resources/unsubscribe")


@check("http.removed-methods-404", "Methods removed by 2026-07-28 (initialize, ping, ...) get 404 + -32601",
       section=refs.HTTP_METHOD_NOT_FOUND.section, url=refs.HTTP_METHOD_NOT_FOUND.url, level="MUST",
       severity=Severity.MUST, eras=M, transports=H, requirement=refs.HTTP_METHOD_NOT_FOUND.requirement)
def removed_methods_404(ctx: CheckContext) -> None:
    """``initialize``, ``ping``, ``logging/setLevel`` and
    ``resources/(un)subscribe`` are not 2026-07-28 methods: sent as modern
    requests (valid headers and ``_meta``) they are unimplemented methods,
    404 + -32601. A dual-era server may instead answer ``initialize`` as a
    legacy handshake (an InitializeResult), which is accepted. (MCPJam's
    conformance suite has the same check.)"""
    conn = ctx.connect()
    conn.liveness()
    wrong = []
    for method in REMOVED_2026_METHODS:
        ex = xpost(ctx, conn, modern_body(conn, method), what=f"a 2026-07-28 {method} request")
        if ex is None:
            if not conn.status().alive:
                return
            continue
        code = ex.jsonrpc_error_code()
        if ex.status == 404 and code == spec.METHOD_NOT_FOUND:
            continue
        if method == "initialize" and ex.status == 200 and _initialize_result(ex):
            continue
        wrong.append((method, ex))
    if wrong:
        method, ex = wrong[0]
        listed = "; ".join(f"{m}: HTTP {e.status}" + (f" (JSON-RPC error {e.jsonrpc_error_code()})"
                                                       if e.jsonrpc_error_code() is not None else "")
                           for m, e in wrong)
        ctx.fail(f"Methods removed by 2026-07-28, sent as modern requests, are not answered 404 + -32601: "
                 f"{listed}.", conn=conn, spec=refs.HTTP_METHOD_NOT_FOUND,
                 expected="HTTP 404 with JSON-RPC error -32601", observed=ex.summary(400))


def _initialize_result(ex: HttpExchange) -> bool:
    for raw in ex.messages:
        try:
            m = json.loads(raw)
        except ValueError:
            continue
        r = m.get("result") if isinstance(m, dict) else None
        if isinstance(r, dict) and isinstance(r.get("protocolVersion"), str):
            return True
    return False


@check("http.old-traffic", "A modern-only server answers GET/DELETE with 405 and ignores Mcp-Session-Id",
       section=refs.HTTP_OLD_TRAFFIC.section, url=refs.HTTP_OLD_TRAFFIC.url, level="SHOULD", severity=Severity.SHOULD,
       eras=M, transports=H, requirement=refs.HTTP_OLD_TRAFFIC.requirement)
def old_traffic(ctx: CheckContext) -> None:
    if ctx.profile.legacy:
        ctx.skip("dual-era server: GET, DELETE and Mcp-Session-Id are 2025-era traffic it legitimately serves")
    conn = ctx.connect()
    conn.liveness()
    for method in ("GET", "DELETE"):
        ex = xpost(ctx, conn, None, method=method, what=f"HTTP {method}", timeout=min(ctx.target.timeout, 5))
        if ex is not None and ex.status != 405:
            ctx.fail(f"HTTP {method} on the MCP endpoint answered {ex.status} instead of 405.", conn=conn,
                     expected="405 Method Not Allowed", observed=ex.summary(200))
    ex = xpost(ctx, conn, modern_body(conn, "server/discover"), headers={"Mcp-Session-Id": "mcp-tester-bogus-session"},
               what="server/discover with an Mcp-Session-Id header")
    if ex is not None:
        if ex.jsonrpc_error_code() is not None or not (200 <= ex.status < 300):
            ctx.fail("A valid request carrying an (ignorable) Mcp-Session-Id header was rejected.", conn=conn,
                     expected="the header is ignored", observed=ex.summary(300))
        if ex.header("mcp-session-id"):
            ctx.fail("A modern-only server minted or echoed an Mcp-Session-Id.", conn=conn,
                     expected="no Mcp-Session-Id in responses", observed=f"Mcp-Session-Id: {ex.header('mcp-session-id')}")


# ------------------------------------------------------------- both eras
@check("http.notification-accepted", "A notification POST is answered 202 with no body (or a 4xx if refused)",
       section=refs.HTTP_NOTIFICATION_202.section, url=refs.HTTP_NOTIFICATION_202.url, level="MUST",
       severity=Severity.MUST, transports=H, requirement=refs.HTTP_NOTIFICATION_202.requirement)
def notification_accepted(ctx: CheckContext) -> None:
    conn = ctx.connect()
    conn.liveness()
    note = {"jsonrpc": "2.0", "method": "notifications/cancelled",
            "params": {"requestId": "mcp-tester-never-sent", "reason": "mcp-tester"}}
    ex = xpost(ctx, conn, note, what="a notifications/cancelled POST")
    if ex is None:
        return
    ctx.suppressed_anomalies.add("http-notification-status")  # reported here, with this check's id
    if 200 <= ex.status < 300 and (ex.status != 202 or ex.body_len or ex.events):
        ctx.fail(f"A notification was answered HTTP {ex.status}{' with a body' if ex.body_len or ex.events else ''}.",
                 conn=conn, expected="202 Accepted with no body (or a 4xx)", observed=ex.summary(300))
    elif ex.status >= 500:
        ctx.fail(f"A notification was answered HTTP {ex.status}.", conn=conn, expected="202 (or a 4xx)",
                 observed=ex.summary(300))


@check("http.origin", "A foreign Origin (with a valid Host) is rejected with 403",
       section=refs.HTTP_ORIGIN.section, url=refs.HTTP_ORIGIN.url, level="MUST", severity=Severity.MUST,
       transports=H, requirement=refs.HTTP_ORIGIN.requirement)
def origin(ctx: CheckContext) -> None:
    """Only the Origin is foreign (``http://mcp-tester.invalid``): Host is
    the real one. The conformance suites change Host and Origin together,
    which tests Host validation instead.

    Origin validation is a MUST for servers that bind to localhost (the
    DNS-rebinding threat model). A public, auth-gated deployment (e.g. one
    reached with an Authorization header) legitimately accepts any Origin
    because the bearer token, not the Origin, is the gate: there we downgrade
    the non-403 to an advisory rather than a failure, to avoid a false
    positive. Pass --public-server, or set an Authorization header, to opt in."""
    conn = ctx.connect(handshake=ctx.era == "legacy")
    if ctx.era == "modern":
        conn.liveness()
        body = modern_body(conn, "server/discover")
    else:
        body = conn.client.build_request("ping")
    ex = xpost(ctx, conn, body, headers={"Origin": "http://mcp-tester.invalid"},
               what="a request with Origin: http://mcp-tester.invalid")
    if ex is not None and ex.status != 403:
        has_auth = any(k.lower() == "authorization" for k in _http_headers(ctx))
        public = ctx.config.public_server or has_auth
        if public:
            why = "an Authorization header is set" if has_auth else "--public-server was given"
            ctx.fail(f"A request with a foreign Origin was answered HTTP {ex.status} instead of 403. The server "
                     f"looks like a public auth-gated deployment ({why}), where accepting any Origin is expected; "
                     "if it is actually a localhost server, this is missing DNS-rebinding protection.",
                     severity=Severity.SUSPICIOUS, conn=conn, expected="403 Forbidden (for a localhost server)",
                     observed=ex.summary(300))
        else:
            ctx.fail(f"A request with a foreign Origin was answered HTTP {ex.status} instead of 403 (no DNS-rebinding "
                     "protection).", conn=conn, expected="403 Forbidden", observed=ex.summary(300))


def _http_headers(ctx: CheckContext) -> dict:
    http = getattr(ctx.target, "http", None)
    return getattr(http, "extra_headers", {}) or {}


@check("http.malformed-body", "Malformed or empty bodies get a 4xx with a JSON-RPC error, never a 5xx or a hang",
       section=refs.HTTP_SINGLE_MESSAGE.section, url=refs.HTTP_SINGLE_MESSAGE.url, level="MUST",
       severity=Severity.SHOULD, transports=H, requirement=refs.HTTP_SINGLE_MESSAGE.requirement)
def malformed_body(ctx: CheckContext) -> None:
    """Invalid JSON, empty body, JSON null / string / number, invalid
    UTF-8. Expected: 400 with -32700 (or -32600); graded SHOULD (the exact
    code), and a 5xx or a death/hang separately."""
    conn = ctx.connect()
    conn.liveness()
    cases = [(b'{"jsonrpc": "2.0", "id": 1, "method": ', "truncated JSON", spec.PARSE_ERROR),
             (b"", "an empty body", None), (b"null", "the JSON value null", spec.INVALID_REQUEST),
             (b'"x"', "a JSON string", spec.INVALID_REQUEST), (b"42", "a JSON number", spec.INVALID_REQUEST),
             (b'{"jsonrpc":"2.0","id":"u","method":"\xff\xfe"}', "invalid UTF-8", None)]
    for data, what, code in cases:
        ex = xpost(ctx, conn, data, what=f"a POST with {what}")
        if ex is None:
            return
        if ex.status >= 500:
            ctx.fail(f"A POST with {what} caused HTTP {ex.status}.", severity=Severity.MUST, conn=conn,
                     expected="a 4xx with a JSON-RPC error", observed=ex.summary(300))
        elif 200 <= ex.status < 300 and ex.jsonrpc_error_code() is None:
            ctx.fail(f"A POST with {what} was accepted (HTTP {ex.status}) without any error.", conn=conn,
                     expected="a 4xx with a JSON-RPC error", observed=ex.summary(300))
        elif code is not None and ex.jsonrpc_error_code() not in (code, spec.PARSE_ERROR, spec.INVALID_REQUEST):
            ctx.note(f"POST with {what}: {ex.summary(150)}")
        if not ctx.check_alive_after(conn, f"a POST with {what}"):
            return


@check("http.batch", "A JSON-RPC batch (array) body is rejected, not served or crashed on",
       section=refs.HTTP_SINGLE_MESSAGE.section, url=refs.HTTP_SINGLE_MESSAGE.url, level="MUST",
       severity=Severity.SHOULD, transports=H, requirement=refs.HTTP_SINGLE_MESSAGE.requirement)
def batch(ctx: CheckContext) -> None:
    conn = ctx.connect()
    conn.liveness()
    if ctx.era == "modern":
        items = [modern_body(conn, "server/discover", id="batch-1"), modern_body(conn, "server/discover", id="batch-2")]
    else:
        items = [conn.client.build_request("ping", id="batch-1"), conn.client.build_request("ping", id="batch-2")]
    ctx.suppressed_anomalies.add("invalid-message")  # an array answer is reported here instead
    ex = xpost(ctx, conn, json.dumps(items).encode(), what="a JSON-RPC batch of two requests")
    if ex is None:
        return
    if ex.status >= 500:
        ctx.fail(f"A batch body caused HTTP {ex.status}.", severity=Severity.MUST, conn=conn,
                 expected="400 with a JSON-RPC error", observed=ex.summary(300))
    elif 200 <= ex.status < 300:
        ctx.fail(f"A batch body was processed (HTTP {ex.status}); batching is not part of MCP since 2025-06-18 and "
                 "the body MUST be a single message.", conn=conn, expected="400 with a JSON-RPC error",
                 observed=ex.summary(300))
    ctx.check_alive_after(conn, "a batch body")


@check("http.request-content-type", "Wrong or missing Content-Type and Accept never cause a 5xx",
       section=refs.HTTP_REQUEST_RESPONSE.section, url=refs.HTTP_REQUEST_RESPONSE.url, level="-",
       severity=Severity.SUSPICIOUS, transports=H, requirement=(
           "The client MUST send Accept listing application/json and text/event-stream; a server may refuse a "
           "request that does not (e.g. 406/415), but must not fail with a 5xx, and should not answer with a media "
           "type the client did not accept."))
def request_content_type(ctx: CheckContext) -> None:
    conn = ctx.connect()
    conn.liveness()
    variants = [({"Content-Type": "text/plain"}, (), "Content-Type: text/plain"),
                ({}, ("Content-Type",), "no Content-Type"),
                ({}, ("Accept",), "no Accept header"),
                ({"Accept": "application/json"}, (), "Accept: application/json only"),
                ({"Accept": "text/event-stream"}, (), "Accept: text/event-stream only")]
    for hdrs, drop, what in variants:
        body = modern_body(conn, "server/discover") if ctx.era == "modern" else conn.client.build_request("ping")
        ex = xpost(ctx, conn, body, headers=hdrs, drop=drop, what=f"a request with {what}")
        if ex is None:
            return
        if ex.status >= 500:
            ctx.fail(f"A request with {what} caused HTTP {ex.status}.", conn=conn, expected="a 2xx or a 4xx",
                     observed=ex.summary(300))
        accept = hdrs.get("Accept")
        if accept and 200 <= ex.status < 300 and ex.content_type and ex.content_type not in accept:
            ctx.fail(f"A request with {what} was answered with Content-Type {ex.content_type}.", conn=conn,
                     expected=f"{accept} (or 406)", observed=ex.summary(200))


@check("http.huge-body", "A very large body (20 MiB) is refused or handled without crashing",
       section=refs.HTTP_NO_5XX.section, url=refs.HTTP_NO_5XX.url, level="-", severity=Severity.CRASH, transports=H,
       requirement="A server must not die or hang on large inputs; 413 is the expected HTTP answer.")
def huge_body(ctx: CheckContext) -> None:
    conn = ctx.connect()
    conn.liveness()
    pad = "A" * (20 * 1024 * 1024)
    if ctx.era == "modern":
        body = conn.build("server/discover", {"x-mcp-tester-padding": pad})
    else:
        body = conn.client.build_request("ping", {"x-mcp-tester-padding": pad})
    ex = xpost(ctx, conn, body, what="a 20 MiB request", timeout=ctx.target.timeout * 3)
    if ex is None:
        return
    if ex.status >= 500:
        ctx.fail(f"A 20 MiB request caused HTTP {ex.status}.", severity=Severity.SUSPICIOUS, conn=conn,
                 expected="413 or a JSON-RPC answer", observed=ex.summary(300))
    ctx.check_alive_after(conn, "a 20 MiB request")


# ------------------------------------------------------------- legacy era
@check("http.legacy-session", "Legacy sessions: visible-ASCII id; 400 without it, 404 for unknown/ended sessions",
       section=refs.HTTP_LEGACY_SESSION.section, url=refs.HTTP_LEGACY_SESSION.url, level="MUST",
       severity=Severity.MUST, eras=L, transports=H, requirement=refs.HTTP_LEGACY_SESSION.requirement)
def legacy_session(ctx: CheckContext) -> None:
    conn = ctx.connect()
    sid = conn.transport.session_id
    if not sid:
        ctx.skip("the server does not assign session ids (stateless legacy server)")
    if not all(0x21 <= ord(c) <= 0x7E for c in sid):
        ctx.fail(f"Mcp-Session-Id {sid!r} contains characters outside visible ASCII (0x21-0x7E).", conn=conn,
                 expected="visible ASCII only", observed=repr(sid))
    ping = conn.client.build_request("ping")
    ex = xpost(ctx, conn, ping, drop=("Mcp-Session-Id",), what="a request without Mcp-Session-Id")
    requires = ex is None or not (200 <= ex.status < 300 and ex.jsonrpc_error_code() is None)
    if not requires:
        # The id is issued but not required (e.g. a stateless handler that mints ids for analytics):
        # the 400/404 expectations are for servers that require sessions.
        ctx.note("the server serves requests without Mcp-Session-Id: sessions are not required")
    elif ex is not None and ex.status != 400:
        ctx.fail(f"A request without Mcp-Session-Id (session-based server) was answered HTTP {ex.status} "
                 "instead of 400.", severity=Severity.SHOULD, conn=conn, expected="400 Bad Request",
                 observed=ex.summary(250))
    ex = xpost(ctx, conn, conn.client.build_request("ping"), headers={"Mcp-Session-Id": "mcp-tester-unknown-session"},
               what="a request with an unknown Mcp-Session-Id")
    if requires and ex is not None and ex.status != 404:
        ctx.fail(f"A request with an unknown Mcp-Session-Id was answered HTTP {ex.status} instead of 404 (the "
                 "client's signal to start a new session).", severity=Severity.SHOULD, conn=conn,
                 expected="404 Not Found", observed=ex.summary(250))
    ex = xpost(ctx, conn, None, method="DELETE", what="DELETE of the session")
    if ex is None or ex.status == 405:
        return
    if not 200 <= ex.status < 300:
        ctx.fail(f"DELETE with a valid Mcp-Session-Id answered HTTP {ex.status} (expected 2xx, or 405 if sessions "
                 "cannot be terminated).", severity=Severity.SHOULD, conn=conn, expected="2xx or 405",
                 observed=ex.summary(250))
        return
    ex = xpost(ctx, conn, conn.client.build_request("ping"), what="a request on the deleted session")
    if ex is not None and ex.status != 404:
        ctx.fail(f"After DELETE, a request with the terminated Mcp-Session-Id was answered HTTP {ex.status} instead "
                 "of 404.", conn=conn, expected="404 Not Found", observed=ex.summary(250))


@check("http.legacy-version-header", "Legacy: an unsupported MCP-Protocol-Version header gets 400",
       section=refs.HTTP_LEGACY_VERSION_HEADER.section, url=refs.HTTP_LEGACY_VERSION_HEADER.url, level="MUST",
       severity=Severity.MUST, eras=L, transports=H, requirement=refs.HTTP_LEGACY_VERSION_HEADER.requirement)
def legacy_version_header(ctx: CheckContext) -> None:
    conn = ctx.connect()
    ex = xpost(ctx, conn, conn.client.build_request("ping"), headers={"MCP-Protocol-Version": spec.BOGUS_VERSION},
               what=f"a request with MCP-Protocol-Version: {spec.BOGUS_VERSION}")
    if ex is not None and ex.status != 400:
        ctx.fail(f"A request with MCP-Protocol-Version: {spec.BOGUS_VERSION} was answered HTTP {ex.status} "
                 "instead of 400.", conn=conn, expected="400 Bad Request", observed=ex.summary(250))


@check("http.legacy-get", "Legacy: GET opens an SSE stream or answers 405",
       section=refs.HTTP_LEGACY_GET.section, url=refs.HTTP_LEGACY_GET.url, level="MUST", severity=Severity.MUST,
       eras=L, transports=H, requirement=refs.HTTP_LEGACY_GET.requirement)
def legacy_get(ctx: CheckContext) -> None:
    conn = ctx.connect()
    ex = conn.transport.post(b"", method="GET")
    # An SSE stream stays open: only the status line and headers matter.
    import time
    end = time.monotonic() + ctx.target.timeout
    while ex.t_headers is None and not ex.done.is_set() and time.monotonic() < end:
        time.sleep(0.05)
    if ex.status is None:
        ctx.fail(f"No HTTP response to GET within {ctx.target.timeout:.0f}s.", conn=conn,
                 expected="text/event-stream or 405", observed=ex.error or "no response")
        return
    if ex.status == 405 or (200 <= ex.status < 300 and ex.is_sse):
        return
    ctx.fail(f"GET on the MCP endpoint answered HTTP {ex.status} ({ex.header('content-type')}).", conn=conn,
             expected="200 text/event-stream, or 405", observed=ex.summary(200))
