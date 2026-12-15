"""JSON-RPC 2.0 base-protocol checks (both eras)."""

from __future__ import annotations

import json

from .. import spec
from ..client.jsonrpc import id_key
from ..report.model import Severity
from . import refs
from .base import CheckContext, check


def probe(conn) -> tuple[str, dict | None]:
    """A request every server must answer with a result: server/discover
    (modern) or ping (legacy)."""
    if conn.era == "legacy":
        return "ping", None
    return "server/discover", conn.with_meta({})


def _unsolicited(conn, before: int) -> list:
    """Messages received after index ``before`` that answer no tracked request."""
    out = []
    for m in conn.client.messages[before:]:
        if m.kind in ("response", "error"):
            key = id_key(m.id) if m.has_id else None
            if key is None or key not in conn.client.requests or key == ("null", None):
                out.append(m)
    return out


def _error_responses_without_id(conn, before: int) -> list:
    return [m for m in conn.client.messages[before:]
            if m.kind == "error" and (not m.has_id or m.id is None)]


def _expect_error_for_untracked(ctx: CheckContext, conn, raw: bytes | str, what: str, code: int,
                                severity_missing: Severity = Severity.SHOULD) -> None:
    """Send a message the server cannot correlate (invalid JSON / invalid
    request) and expect an error response with id null (or absent)."""
    before = len(conn.client.messages)
    conn.send_raw(raw)
    alive, _ = conn.settle()
    if not alive:
        ctx.check_alive_after(conn, what)
        return
    errs = _error_responses_without_id(conn, before)
    results = [m for m in _unsolicited(conn, before) if m.kind == "response"]
    if results:
        ctx.fail(f"The server answered {what} with a success result.", severity=Severity.MUST, conn=conn,
                 expected=f"error {code}", observed=results[0].summary(300), spec=refs.JSONRPC_RESPONSE)
        return
    if not errs:
        ctx.fail(f"No error response to {what}; the message was silently ignored.", severity=severity_missing,
                 conn=conn, expected=f'{{"jsonrpc":"2.0","id":null,"error":{{"code":{code},...}}}}',
                 observed="no response (server still alive)", spec=refs.JSONRPC_RESPONSE)
        return
    e = errs[0]
    if not ctx.error_shape_ok(conn, e, what):
        return
    if e.error.get("code") != code:
        ctx.fail(f"Wrong error code for {what}: {e.error.get('code')} instead of {code}.",
                 severity=Severity.SHOULD, conn=conn, expected=f"code {code}", observed=e.summary(300),
                 spec=refs.JSONRPC_ERRORS)


@check("jsonrpc.parse-error", "Malformed JSON gets a -32700 Parse error and the server survives",
       section="JSON-RPC 2.0 §5.1 / §7 (example 'rpc call with invalid JSON')", url=spec.JSONRPC_SPEC + "#examples",
       level="SHOULD", severity=Severity.SHOULD,
       requirement="-32700 Parse error: Invalid JSON was received by the server. The response id MUST be Null "
                   "when the id could not be detected.")
def parse_error(ctx: CheckContext) -> None:
    """Truncated JSON, plain text and a JSON with a trailing comma, each on a
    fresh connection. The server must not die; ideally it answers -32700
    with a null id. Missing responses are graded SHOULD (MCP does not spell
    this case out; JSON-RPC's own example does)."""
    samples = [
        ('{"jsonrpc":"2.0","id":1,"method":"tools/list"', "truncated JSON"),
        ("this is not json", "a plain-text line"),
        ('{"jsonrpc":"2.0","id":1,"method":"tools/list",}', "JSON with a trailing comma"),
    ]
    for raw, what in samples:
        conn = ctx.connect()
        _expect_error_for_untracked(ctx, conn, raw, what, spec.PARSE_ERROR)
        conn.close()


@check("jsonrpc.invalid-request", "Structurally invalid requests get -32600 Invalid Request",
       section="JSON-RPC 2.0 §5.1 / §7", url=spec.JSONRPC_SPEC + "#examples", level="SHOULD",
       severity=Severity.SHOULD,
       requirement="-32600 Invalid Request: The JSON sent is not a valid Request object.")
def invalid_request(ctx: CheckContext) -> None:
    """Valid JSON that is not a Request object: a number, an empty array, an
    object with a non-string method. The server cannot read a usable id, so
    the expected answer is -32600 with id null."""
    samples = [
        ("42", "a bare JSON number"),
        ("[]", "an empty JSON array"),
        ('{"jsonrpc":"2.0","method":1,"params":"bar"}', "a request whose method is a number (no id)"),
        ('{"foo":"bar"}', "an object that is neither request nor notification"),
    ]
    conn = ctx.connect()
    for raw, what in samples:
        _expect_error_for_untracked(ctx, conn, raw, what, spec.INVALID_REQUEST)
        if not conn.status().alive:
            break


@check("jsonrpc.invalid-request-with-id", "Invalid request with a readable id gets an error with that id",
       section="2026-07-28 basic/index#responses + JSON-RPC 2.0 §5", url=spec.url("basic/index#responses"),
       level="MUST", severity=Severity.MUST,
       requirement="When a rpc call is made, the Server MUST reply with a Response; error responses MUST include "
                   "the same ID as the request they correspond to.")
def invalid_request_with_id(ctx: CheckContext) -> None:
    """Requests with a valid id but a missing method, wrong ``jsonrpc``
    version or non-object params. The id is readable, so the error must
    carry it."""
    meta = ctx.params({})
    cases = [
        ({"jsonrpc": "2.0", "id": "no-method", "params": meta}, "a request without method", spec.INVALID_REQUEST),
        ({"jsonrpc": "2.0", "id": "method-num", "method": 42, "params": meta}, "a request whose method is a number",
         spec.INVALID_REQUEST),
        ({"jsonrpc": "2.0", "id": "params-array", "method": "tools/list", "params": [1, 2]},
         "a request whose params is an array", spec.INVALID_PARAMS),
        ({"jsonrpc": "2.0", "id": "params-string", "method": "tools/list", "params": "x"},
         "a request whose params is a string", None),
    ]
    conn = ctx.connect()
    for msg, what, code in cases:
        r = ctx.expect_response(conn, msg, what)
        if r is None:
            if not conn.status().alive:
                return
            continue
        if r.kind == "response":
            ctx.fail(f"The server returned a success result to {what}.", severity=Severity.SHOULD, conn=conn,
                     expected="a JSON-RPC error", observed=r.summary(300), spec=refs.JSONRPC_ERRORS)
            continue
        if not ctx.error_shape_ok(conn, r, what):
            continue
        got = r.error.get("code")
        acceptable = {spec.INVALID_REQUEST, spec.INVALID_PARAMS} if code is None else {code, spec.INVALID_REQUEST}
        if got not in acceptable:
            ctx.fail(f"Unexpected error code {got} for {what}.", severity=Severity.SHOULD, conn=conn,
                     expected=" or ".join(str(c) for c in sorted(acceptable)), observed=r.summary(300),
                     spec=refs.JSONRPC_ERRORS)
    ctx.check_alive_after(conn, "invalid requests")


@check("jsonrpc.method-not-found", "Unknown methods get -32601 Method not found",
       section="JSON-RPC 2.0 §5.1", url=spec.JSONRPC_SPEC + "#error_object", level="SHOULD",
       severity=Severity.SHOULD,
       requirement="-32601 Method not found: The method does not exist / is not available.")
def method_not_found(ctx: CheckContext) -> None:
    """A well-formed request (valid ``_meta`` in the modern era) for a
    method that does not exist."""
    conn = ctx.connect()
    for method in ("mcp-tester/no-such-method", "tools/listt", ""):
        msg = conn.build(method, {})
        r = ctx.expect_response(conn, msg, f"a request for unknown method {method!r}")
        if r is None:
            return
        if r.kind == "response":
            ctx.fail(f"Unknown method {method!r} returned a success result.", severity=Severity.MUST, conn=conn,
                     expected="error -32601", observed=r.summary(300), spec=refs.JSONRPC_RESPONSE)
            continue
        if conn.is_http and r.error.get("code") == spec.HEADER_MISMATCH:
            ex = conn.exchange(msg["id"])
            if ex is not None and ex.req_header("Mcp-Method") is None:
                ctx.note(f"method {method!r} cannot be mirrored in Mcp-Method; -32020 is the right answer")
                continue
        if ctx.error_shape_ok(conn, r, f"unknown method {method!r}") and r.error.get("code") != spec.METHOD_NOT_FOUND:
            ctx.fail(f"Unknown method {method!r} returned error code {r.error.get('code')} instead of -32601.",
                     conn=conn, expected="-32601", observed=r.summary(300), spec=refs.JSONRPC_ERRORS)


@check("jsonrpc.id-echo", "Responses echo string and integer ids exactly (value and type)",
       section="2026-07-28 basic/index#responses", url=spec.url("basic/index#responses"), level="MUST",
       severity=Severity.MUST,
       requirement="Requests MUST include a string or integer ID. Result responses MUST include the same ID as the "
                   "request they correspond to.")
def id_echo(ctx: CheckContext) -> None:
    """Ids 0, -1, 2^53-1, "", "1" (numeric-looking string), unicode, a long
    string: each response must carry exactly the same id, with the same
    JSON type. Integers above 2^53 are tried separately (JSON number
    precision is an interoperability grey zone, RFC 8259 §6)."""
    ids = [0, -1, 2**53 - 1, "", "1", "ñ-😀-‮-id", "x" * 1024, "null", 7]
    conn = ctx.connect()
    method, params = probe(conn)
    for i in ids:
        msg = {"jsonrpc": "2.0", "id": i, "method": method}
        if params is not None:
            msg["params"] = params
        r = ctx.expect_response(conn, msg, f"a request with id {json.dumps(i)[:40]}")
        if r is None:
            # Maybe the server answered with a *different* id: say so.
            if not conn.status().alive:
                return
            continue
    # Big integer beyond IEEE-754 safe range.
    big = 2**63 + 1
    msg = {"jsonrpc": "2.0", "id": big, "method": method}
    if params is not None:
        msg["params"] = params
    conn.send(msg)
    r = conn.wait(big)
    if r is None:
        ctx.suppressed_anomalies.add("unexpected-response")
        stray = [m for m in conn.client.messages if m.kind in ("response", "error") and m.has_id
                 and isinstance(m.id, (int, float)) and not isinstance(m.id, bool) and m.id != big
                 and abs(m.id - big) < 2**20]
        if stray:
            ctx.fail(f"Integer id {big} (> 2^53) came back altered as {stray[0].id!r}: the server parses ids as "
                     f"IEEE-754 doubles and loses precision.", severity=Severity.SUSPICIOUS, conn=conn,
                     expected=f"id {big}", observed=stray[0].summary(200), spec=refs.MCP_RESPONSES)
        elif conn.status().alive:
            ctx.note(f"no response to id {big} (> 2^53)")


@check("jsonrpc.invalid-id-types", "Requests with null/boolean/object/array ids are rejected without crashing",
       section="2026-07-28 basic/index#requests", url=spec.url("basic/index#requests"), level="MUST",
       severity=Severity.SUSPICIOUS,
       requirement="Requests MUST include a string or integer ID. Unlike base JSON-RPC, the ID MUST NOT be null.")
def invalid_id_types(ctx: CheckContext) -> None:
    """The ids violate the spec, so the server should reply -32600 (Invalid
    Request) rather than process the request. Processing it is graded
    'suspicious'; dying is a crash. Fractional ids are only noted."""
    conn = ctx.connect()
    method, params = probe(conn)
    ctx.suppressed_anomalies.update({"unexpected-response"})
    for bad in (None, True, {"a": 1}, [1], 1.5):
        msg = {"jsonrpc": "2.0", "id": bad, "method": method}
        if params is not None:
            msg["params"] = params
        before = len(conn.client.messages)
        conn.send_raw(json.dumps(msg))
        alive, _ = conn.settle()
        if not alive:
            ctx.check_alive_after(conn, f"a request with id {json.dumps(bad)}")
            return
        got = [m for m in conn.client.messages[before:] if m.kind in ("response", "error")
               and (not m.has_id or m.id is None or id_key(m.id) == id_key(bad))]
        processed = [m for m in got if m.kind == "response"]
        if processed and bad != 1.5:
            ctx.fail(f"A request with id {json.dumps(bad)} was processed normally instead of being rejected as "
                     f"an Invalid Request.", conn=conn, expected="error -32600 (id null)",
                     observed=processed[0].summary(200))
        elif processed:
            ctx.note("fractional id 1.5 accepted (JSON-RPC: numbers SHOULD NOT contain fractional parts)")


@check("jsonrpc.notifications-no-response", "Notifications never receive a response",
       section="2026-07-28 basic/index#notifications; JSON-RPC 2.0 §4.1", url=spec.url("basic/index#notifications"),
       level="MUST NOT", severity=Severity.MUST,
       requirement="Notifications: the receiver MUST NOT send a response. The Server MUST NOT reply to a "
                   "Notification (JSON-RPC 2.0 §4.1), even to report errors.")
def notifications_no_response(ctx: CheckContext) -> None:
    """Unknown notification, a request method sent without id, an unknown
    method without id, a cancellation for an unknown request, and a
    notification with malformed params. Then a liveness round-trip and a
    quiet period: nothing but the liveness answer may come back."""
    conn = ctx.connect()
    meta = conn.with_meta({})
    notes = [
        {"jsonrpc": "2.0", "method": "notifications/mcp-tester/unknown", "params": {}},
        {"jsonrpc": "2.0", "method": "tools/list", "params": meta},
        {"jsonrpc": "2.0", "method": "mcp-tester/no-such-method"},
        {"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": "never-sent-123"}},
        {"jsonrpc": "2.0", "method": "notifications/cancelled", "params": "not-an-object"},
        {"jsonrpc": "2.0", "method": "notifications/progress", "params": {"progressToken": 1, "progress": "x"}},
    ]
    if ctx.era == "legacy":
        notes.append({"jsonrpc": "2.0", "method": "notifications/initialized"})
    before = len(conn.client.messages)
    for n in notes:
        conn.send(n)
    alive, _ = conn.settle()
    if not alive:
        ctx.check_alive_after(conn, "a burst of notifications")
        return
    extra = _unsolicited(conn, before)
    if extra:
        ctx.fail(f"The server answered {len(extra)} notification(s); first answer: {extra[0].summary(200)}",
                 conn=conn, expected="no response to any notification", observed=extra[0].summary(400))


def _retry_refused_connections(ctx: CheckContext, conn, sent: list, missing: list) -> list:
    """HTTP only. The tester opens one TCP connection per POST, so a burst of
    30 requests is also a burst of 30 connections. A server whose listen
    backlog overflows (machine under load) has the kernel reset some of them
    before any HTTP answer: that is a transport event that depends on our
    connection strategy and on the load, not a dropped JSON-RPC response.

    Those requests (exchange ended with a socket error and no HTTP status)
    are sent again one at a time under a fresh id; the fresh id replaces the
    old one in ``sent`` so the cross-talk check below also covers the answer.
    A request that got an HTTP answer without its JSON-RPC response, or whose
    retry also fails, stays missing: that is the real drop this check is for.
    Returns the ids still missing."""
    still = []
    retried = []
    for rid in missing:
        ex = conn.exchange(rid)
        if ex is None or ex.status is not None or not ex.error or ex.cancelled:
            still.append(rid)
            continue
        i = next(i for i, (r, _, _) in enumerate(sent) if r == rid)
        _, kind, msg = sent[i]
        new_id = f"{rid}-retry"
        conn.send({**msg, "id": new_id})
        if conn.wait(new_id) is None:
            still.append(rid)
            continue
        sent[i] = (new_id, kind, {**msg, "id": new_id})
        retried.append(f"{rid!r} ({ex.error})")
    if retried:
        ctx.note(f"{len(retried)} of 30 simultaneous connections failed before any HTTP answer and were answered "
                 f"when retried one at a time (listen backlog overflow under load?): " + "; ".join(retried[:5]))
    return still


@check("jsonrpc.concurrent-requests", "Interleaved requests each get exactly one correctly-correlated response",
       section="2026-07-28 basic/index#responses; basic/index#statelessness", url=spec.url("basic/index#responses"),
       level="MUST", severity=Severity.MUST,
       requirement="Result responses MUST include the same ID as the request they correspond to; clients may "
                   "interleave unrelated requests on the same transport.")
def concurrent_requests(ctx: CheckContext) -> None:
    """30 requests written back-to-back without waiting (probe, list
    methods, unknown method), mixing string and integer ids. Every id must
    be answered once, and each answer must be of the kind its method calls
    for (no cross-talk between requests)."""
    conn = ctx.connect()
    method, params = probe(conn)
    kinds = [(method, params, "probe")]
    if "tools" in ctx.caps:
        kinds.append(("tools/list", conn.with_meta({}), "tools"))
    if "prompts" in ctx.caps:
        kinds.append(("prompts/list", conn.with_meta({}), "prompts"))
    if "resources" in ctx.caps:
        kinds.append(("resources/list", conn.with_meta({}), "resources"))
    kinds.append(("mcp-tester/no-such-method", conn.with_meta({}), "error"))
    sent = []
    for n in range(30):
        m, p, kind = kinds[n % len(kinds)]
        rid = f"c-{n}" if n % 2 else 1000 + n
        msg = {"jsonrpc": "2.0", "id": rid, "method": m}
        if p is not None:
            msg["params"] = p
        conn.send(msg)
        sent.append((rid, kind, msg))
    conn.client.wait_all([rid for rid, _, _ in sent], conn.wait_timeout() * 2)
    missing = [rid for rid, _, _ in sent if not conn.client.responses_for(rid)]
    if missing and conn.is_http:
        # An unknown-method ("error" kind) request the server answered with an
        # HTTP client error (e.g. 400, as the Go SDK v1.9 does over the
        # 2025-11-25 transport) was not dropped under concurrency: whether that
        # should have been an in-band JSON-RPC error is jsonrpc.method-not-found's
        # call, not this one.
        kind_by_id = {rid: kind for rid, kind, _ in sent}
        missing = [rid for rid in missing if not (kind_by_id.get(rid) == "error"
                   and (ex := conn.exchange(rid)) is not None and ex.status is not None and ex.status >= 400)]
    if missing:
        if not conn.status().alive:
            ctx.check_alive_after(conn, "30 concurrent requests")
            return
        # A genuinely dropped/mis-correlated response never arrives; a merely
        # slow server (loaded CPU) answers late. Grant a generous grace wait on
        # just the stragglers before declaring a drop, so we don't flap under
        # load without weakening detection: a server that truly drops a response
        # stays missing no matter how long we wait.
        conn.client.wait_all(missing, max(conn.wait_timeout() * 6, 15.0))
        missing = [rid for rid in missing if not conn.client.responses_for(rid)]
    if missing and conn.is_http:
        missing = _retry_refused_connections(ctx, conn, sent, missing)
    if missing:
        observed = f"{30 - len(missing)} responses"
        if conn.is_http:
            # Say what happened to each lost exchange (no HTTP answer at all,
            # an HTTP error, an empty 200...), so a drop can be told apart from
            # a transport problem on our side.
            notes = []
            for rid in missing[:5]:
                ex = conn.exchange(rid)
                if ex is None:
                    notes.append(f"{rid!r}: no HTTP exchange recorded")
                else:
                    notes.append(f"{rid!r}: HTTP {ex.status} error={ex.error!r} body={(ex.body_excerpt or '')[:80]!r}")
            observed += "; " + "; ".join(notes)
        ctx.fail(f"{len(missing)} of 30 concurrent requests got no response (ids {missing[:5]}...).", conn=conn,
                 expected="30 responses", observed=observed)
    for rid, kind, _ in sent:
        rs = conn.client.responses_for(rid)
        if not rs:
            continue
        r = rs[0]
        wrong = None
        if kind == "error" and r.kind != "error":
            wrong = "a success result for an unknown method"
        elif kind == "tools" and not (r.kind == "error" or isinstance((r.result or {}).get("tools"), list)):
            wrong = "a tools/list answer without a tools array"
        elif kind == "prompts" and not (r.kind == "error" or isinstance((r.result or {}).get("prompts"), list)):
            wrong = "a prompts/list answer without a prompts array"
        elif kind == "resources" and not (r.kind == "error" or isinstance((r.result or {}).get("resources"), list)):
            wrong = "a resources/list answer without a resources array"
        elif kind == "probe" and r.kind == "error":
            wrong = "an error for the liveness probe"
        if wrong:
            ctx.fail(f"Cross-talk under concurrency: request {rid!r} got {wrong}.", conn=conn,
                     expected=f"the response to request {rid!r}", observed=r.summary(300))
            break
    ctx.check_alive_after(conn, "30 concurrent requests")


@check("legacy.ping", "ping gets a prompt empty result",
       section="2025-11-25 basic/utilities/ping", url=spec.legacy_url("basic/utilities/ping"), level="MUST",
       severity=Severity.MUST, eras=("legacy",),
       requirement="The receiver MUST respond promptly with an empty response.")
def legacy_ping(ctx: CheckContext) -> None:
    conn = ctx.connect()
    msg = conn.build("ping", None)
    r = ctx.expect_response(conn, msg, "ping")
    if r is None:
        return
    if r.kind != "response":
        ctx.fail("ping returned an error.", conn=conn, expected="{} result", observed=r.summary(300))
    elif r.result not in ({},) and not (isinstance(r.result, dict) and set(r.result) <= {"_meta"}):
        ctx.fail("ping result is not empty.", severity=Severity.SUSPICIOUS, conn=conn, expected="{}",
                 observed=r.summary(300))
