"""Robustness: framing, huge and deeply nested messages, exotic Unicode,
extra fields, end of input."""

from __future__ import annotations

import json
import time

from .. import spec
from ..client.jsonrpc import PendingRequest, encode
from ..report.model import Severity, SpecRef
from . import refs
from .base import CheckContext, check
from .jsonrpc_checks import probe

ROBUST = SpecRef("Robustness (no specific requirement)", spec.url("basic/index#messages"), "-",
                 "A server must not crash or hang on any input; this is graded as crash/hang, not as a spec "
                 "violation.")


def _probe_msg(conn, id, extra_params: dict | None = None, top: dict | None = None) -> dict:
    method, params = probe(conn)
    msg = {"jsonrpc": "2.0", "id": id, "method": method}
    if params is not None or extra_params:
        msg["params"] = {**(params or {}), **(extra_params or {})}
    if top:
        msg.update(top)
    return msg


@check("stdio.framing", "Messages split across writes or coalesced in one write are handled",
       section=refs.STDIO_FRAMING.section, url=refs.STDIO_FRAMING.url, level="MUST", severity=Severity.MUST,
       transports=("stdio",), requirement=refs.STDIO_FRAMING.requirement)
def framing(ctx: CheckContext) -> None:
    """(1) one message written in two chunks 300 ms apart; (2) two messages
    in a single write; (3) a message terminated by CRLF. A server that
    parses each read() chunk instead of each line fails (1)/(2)."""
    conn = ctx.connect()
    # Warm-up so the server is ready to read.
    conn.liveness()
    a = _probe_msg(conn, "split-1")
    data = encode(a)
    half = len(data) // 2
    conn.client.requests[("str", "split-1")] = PendingRequest("split-1", a["method"], time.monotonic())
    conn.transport.send_raw(data[:half], framed=False)  # no newline yet
    time.sleep(0.3)
    # The transport adds the newline after this second chunk.
    conn.transport.send_raw(data[half:])
    r = conn.wait("split-1")
    if r is None:
        ctx.diagnose_silence(conn, "a request written in two chunks", "split-1")
        if not conn.status().alive:
            return
    b1, b2 = _probe_msg(conn, "joined-1"), _probe_msg(conn, "joined-2")
    for m in (b1, b2):
        conn.client.requests[("str", m["id"])] = PendingRequest(m["id"], m["method"], time.monotonic())
    conn.transport.send_raw(encode(b1) + b"\n" + encode(b2))
    conn.client.wait_all(["joined-1", "joined-2"], conn.wait_timeout())
    for i in ("joined-1", "joined-2"):
        if not conn.client.responses_for(i):
            ctx.diagnose_silence(conn, "two requests written in a single chunk", i)
            return
    c = _probe_msg(conn, "crlf-1")
    conn.client.requests[("str", "crlf-1")] = PendingRequest("crlf-1", c["method"], time.monotonic())
    conn.transport.send_raw(encode(c) + b"\r")
    r = conn.wait("crlf-1")
    if r is None:
        ctx.fail("A request terminated by CRLF got no response.", severity=Severity.SUSPICIOUS, conn=conn,
                 expected="a response (\\r is JSON whitespace)", observed="no response")


@check("stdio.exit-on-eof", "The server exits promptly when its stdin is closed",
       section=refs.STDIO_SHUTDOWN.section, url=refs.STDIO_SHUTDOWN.url, level="SHOULD", severity=Severity.SHOULD,
       transports=("stdio",), requirement=refs.STDIO_SHUTDOWN.requirement)
def exit_on_eof(ctx: CheckContext) -> None:
    conn = ctx.connect()
    ok, _ = conn.liveness()
    if not ok:
        ctx.skip("server not responsive")
    ctx.expected_exit.add(len(ctx.connections) - 1)
    conn.transport.close_input()
    t0 = time.monotonic()
    st = conn.transport.wait_exit(5.0)
    if st.alive:
        ctx.fail("The server was still running 5 s after its stdin was closed.", conn=conn,
                 expected="process exits", observed="still running")
    else:
        ctx.note(f"exited after {time.monotonic() - t0:.2f}s ({st.describe()})")


@check("robust.large-message", "A multi-megabyte request is answered (or rejected) without crashing",
       section=ROBUST.section, url=ROBUST.url, level="-", severity=Severity.CRASH, requirement=ROBUST.requirement)
def large_message(ctx: CheckContext) -> None:
    """A liveness probe padded with an extra ``params`` member of N MiB
    (default 4 MiB). Any answer is fine; silence or death are not."""
    size = int(ctx.config.large_message_mb * 1024 * 1024)
    conn = ctx.connect()
    msg = _probe_msg(conn, conn.client.next_id(), {"x-mcp-tester-padding": "A" * size})
    r = ctx.expect_response(conn, msg, f"a {ctx.config.large_message_mb:g} MiB request", timeout=ctx.target.timeout * 3)
    if r is not None:
        ctx.check_alive_after(conn, f"a {ctx.config.large_message_mb:g} MiB request")


@check("robust.deep-nesting", "Deeply nested JSON is rejected or processed without crashing",
       section=ROBUST.section, url=ROBUST.url, level="-", severity=Severity.CRASH, requirement=ROBUST.requirement)
def deep_nesting(ctx: CheckContext) -> None:
    """A liveness probe carrying an extra member nested 1 000 and then
    100 000 levels deep (arrays and objects). Parsers with recursion limits
    must turn the overflow into an error, not a crash."""
    for depth, kind in ((1_000, "array"), (ctx.config.deep_nesting, "array"), (ctx.config.deep_nesting, "object")):
        conn = ctx.connect()
        conn.liveness()  # warm-up
        if kind == "array":
            nested = "[" * depth + "]" * depth
        else:
            nested = '{"a":' * depth + "1" + "}" * depth
        rid = conn.client.next_id()
        base = _probe_msg(conn, rid)
        text = json.dumps(base, separators=(",", ":"))
        if "params" in base:
            text = text[:-2] + ',"x-mcp-tester-nested":' + nested + "}}"
        else:
            text = text[:-1] + ',"params":{"x-mcp-tester-nested":' + nested + "}}"
        conn.send_raw(text)
        r = conn.wait(rid)
        what = f"a request with {kind}s nested {depth} levels deep"
        if r is None:
            errs = [m for m in conn.client.messages if m.kind == "error" and (not m.has_id or m.id is None)]
            if errs:
                ctx.check_alive_after(conn, what)  # parse error with id null: acceptable
            else:
                st = conn.status()
                if not st.alive:
                    ctx.fail(f"Server process {st.describe()} after {what}.", severity=Severity.CRASH, conn=conn,
                             expected="an error response (or a result)", observed=st.describe())
                    continue
                ok = ctx.check_alive_after(conn, what)
                if ok:
                    ctx.fail(f"No response to {what} (the server keeps running).", severity=Severity.SHOULD,
                             conn=conn, spec=refs.JSONRPC_RESPONSE, expected="a response or error",
                             observed="silence")
        else:
            ctx.check_alive_after(conn, what)
        conn.close()


UNICODE_SAMPLES = [
    ("\ud800", "a lone high surrogate (escaped)"),
    ("\udfff", "a lone low surrogate (escaped)"),
    ("\u0000", "a NUL character (escaped)"),
    ("﻿‮⁦​", "BOM, bidi overrides and zero-width characters"),
    ("😀\U0010ffff\U000e0001", "astral-plane characters"),
    ("é" * 1000, "1000 combining sequences"),
    ("  ", "line/paragraph separators"),
]
RAW_BYTES = [
    (b"\xff\xfe", "invalid UTF-8 bytes 0xFF 0xFE"),
    (b"\xc0\xaf", "an overlong UTF-8 encoding"),
    (b"\xed\xa0\x80", "a UTF-8-encoded surrogate (CESU)"),
]


@check("robust.unicode", "Exotic Unicode and invalid UTF-8 do not crash or hang the server",
       section=ROBUST.section, url=ROBUST.url, level="-", severity=Severity.CRASH, requirement=ROBUST.requirement)
def unicode(ctx: CheckContext) -> None:
    """Exotic strings in an extra params member (and in the request id), then
    raw invalid UTF-8 inside a JSON string. For invalid UTF-8 a -32700 is the
    ideal answer; any answer is accepted, death and silence are not."""
    conn = ctx.connect()
    conn.liveness()
    for s, what in UNICODE_SAMPLES:
        msg = _probe_msg(conn, conn.client.next_id(), {"x-mcp-tester-text": s})
        r = ctx.expect_response(conn, msg, f"a request containing {what}")
        if r is None:
            return
        msg = _probe_msg(conn, "id-" + s[:50])
        conn.send_raw(encode(msg))
        r = conn.wait(msg["id"])
        if r is None:
            if not ctx.check_alive_after(conn, f"a request whose id contains {what}"):
                return
            ctx.fail(f"No response to a request whose string id contains {what}.", severity=Severity.SHOULD,
                     conn=conn, spec=refs.MCP_RESPONSES, expected="a response carrying the same id")
    for raw, what in RAW_BYTES:
        rid = conn.client.next_id()
        base = encode(_probe_msg(conn, rid, {"x-mcp-tester-text": "@@"}))
        data = base.replace(b"@@", raw)
        conn.send_raw(data)
        r = conn.wait(rid, timeout=3.0)
        if not ctx.check_alive_after(conn, f"a request containing {what}"):
            return


@check("robust.extra-fields", "Unknown members in requests are ignored",
       section="2026-07-28 schema (Request.params allows additional members)", url=spec.url("schema"), level="-",
       severity=Severity.SUSPICIOUS,
       requirement="Request params and _meta are open objects ([key: string]: unknown); unknown members should not "
                   "make a valid request fail.")
def extra_fields(ctx: CheckContext) -> None:
    conn = ctx.connect()
    variants = [
        ({"x-extra": [1, {"b": None}]}, None, "an unknown params member"),
        ({"_meta": {**(conn.meta() if ctx.era == "modern" else {}), "com.example/extra": {"k": 1}}}, None,
         "an unknown _meta key"),
        (None, {"x-top-level": True}, "an unknown top-level member"),
    ]
    for extra, top, what in variants:
        msg = _probe_msg(conn, conn.client.next_id(), extra, top)
        r = ctx.expect_response(conn, msg, f"a request with {what}")
        if r is None:
            return
        if r.kind == "error":
            ctx.fail(f"A valid request with {what} was rejected.", conn=conn, expected="a normal result",
                     observed=r.summary(250))


@check("robust.empty-lines", "Blank lines and JSON batches do not break the server",
       section=refs.STDIO_FRAMING.section, url=refs.STDIO_FRAMING.url, level="-", severity=Severity.CRASH,
       transports=("stdio",), requirement="Each message is a single JSON-RPC request, notification, or response (JSON-RPC batches are not "
                   "part of MCP since 2025-06-18).")
def empty_lines(ctx: CheckContext) -> None:
    conn = ctx.connect()
    conn.liveness()
    ctx.suppressed_anomalies.add("invalid-message")  # a batch reply is an array; reported below instead
    for raw, what in ((b"", "an empty line"), (b"   \t ", "a whitespace-only line"), (b"\r", "a lone CR")):
        conn.send_raw(raw)
        if not ctx.check_alive_after(conn, what):
            return
    m1, m2 = _probe_msg(conn, "batch-1"), _probe_msg(conn, "batch-2")
    before = len(conn.client.messages)
    conn.send_raw(json.dumps([m1, m2]))
    if not ctx.check_alive_after(conn, "a JSON-RPC batch (array of two requests)"):
        return
    arrays = [m for m in conn.client.messages[before:] if isinstance(m.obj, list)]
    if arrays:
        ctx.note("server processed a JSON-RPC batch and answered with an array (not MCP since 2025-06-18)")
