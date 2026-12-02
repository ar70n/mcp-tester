"""Cancellation (notifications/cancelled) and in-flight concurrency."""

from __future__ import annotations

import time

from .. import spec
from ..report.model import Severity
from . import refs
from .base import CheckContext, check
from .jsonrpc_checks import _unsolicited, probe

SLOW_HINTS = ("long-running", "long_running", "sleep", "delay", "wait", "slow")
DURATION_KEYS = ("duration", "seconds", "delay", "sleep", "ms", "milliseconds", "time")


def find_slow_tool(ctx: CheckContext) -> tuple[str, dict] | None:
    """A tool call that takes a few seconds: from --slow-tool, or guessed
    from tool names/properties (e.g. trigger-long-running-operation)."""
    if ctx.config.slow_tool:
        return ctx.config.slow_tool
    for t in ctx.tools():
        name = t.get("name", "")
        if not any(h in name.lower() for h in SLOW_HINTS):
            continue
        props = (t.get("inputSchema") or {}).get("properties") or {}
        args = {}
        for k, sub in props.items():
            if k.lower() in DURATION_KEYS and isinstance(sub, dict) and sub.get("type") in ("number", "integer"):
                args[k] = 4000 if "ms" in k.lower() or "milli" in k.lower() else 4
            elif k.lower() == "steps" and isinstance(sub, dict):
                args[k] = 4
        if args:
            return name, args
    return None


@check("cancel.ignored-when-invalid", "Cancellations for unknown/completed requests or malformed ones are ignored",
       section=refs.CANCELLATION.section, url=refs.CANCELLATION.url, level="SHOULD", severity=Severity.SHOULD,
       requirement=refs.CANCELLATION.requirement)
def cancel_invalid(ctx: CheckContext) -> None:
    """Cancel a request id never sent, cancel an already-answered request,
    and send cancellations with missing / wrongly-typed fields. The server
    must not answer (they are notifications) and must keep working."""
    conn = ctx.connect()
    method, params = probe(conn)
    r = conn.request(method, params)
    done_id = conn.client.requests and list(conn.client.requests.values())[-1].id
    before = len(conn.client.messages)
    for p in ({"requestId": "mcp-tester-never-sent"}, {"requestId": done_id, "reason": "already done"},
              {}, {"requestId": {"nested": True}}, {"requestId": None}, {"requestId": 1, "reason": 42}):
        conn.client.notify("notifications/cancelled", p)
    alive, _ = conn.settle()
    if not alive:
        ctx.check_alive_after(conn, "invalid cancellation notifications")
        return
    extra = _unsolicited(conn, before)
    if extra:
        ctx.fail("The server responded to a cancellation notification.", severity=Severity.MUST, conn=conn,
                 spec=refs.MCP_NOTIFICATIONS, expected="no response", observed=extra[0].summary(300))
    if r is None:
        ctx.note("initial probe got no response")


@check("cancel.in-flight", "A cancelled in-flight request gets no further messages; the server keeps working",
       section=refs.STDIO_CANCELLATION.section, url=refs.STDIO_CANCELLATION.url, level="MUST NOT",
       severity=Severity.MUST, requires=("tools",), requirement=refs.STDIO_CANCELLATION.requirement)
def cancel_in_flight(ctx: CheckContext) -> None:
    """Needs a slow tool (``--slow-tool name:{json}`` or auto-detected). The
    call is cancelled 0.5 s after being sent; the server should then send
    nothing more for it — no result, no progress. In the legacy era the
    2025-11-25 text is SHOULD ('Not send a response for the cancelled
    request'), so a late response is graded SHOULD there."""
    slow = find_slow_tool(ctx)
    if not slow:
        ctx.skip("no slow tool found (use --slow-tool NAME:JSON_ARGS)")
    name, args = slow
    conn = ctx.connect()
    # Warm up first, so that start-up time is not mistaken for processing time.
    method, params = probe(conn)
    if conn.request(method, params) is None:
        ctx.diagnose_silence(conn, "a liveness probe")
        return
    msg = conn.build("tools/call", {"name": name, "arguments": args,
                                    **({"_meta": {**conn.meta(), "progressToken": "mcp-tester-p1"}}
                                       if ctx.era == "modern" else {"_meta": {"progressToken": "mcp-tester-p1"}})})
    conn.send(msg)
    t_sent = time.monotonic()
    conn.client.collect(0.5)  # let the call start (progress notifications may arrive)
    # stdio / legacy HTTP: notifications/cancelled; 2026-07-28 HTTP: close the response stream.
    conn.cancel(msg["id"], "mcp-tester cancellation check")
    t_cancel = time.monotonic()
    n_cancel = len(conn.client.messages)
    # Is the server still responsive while (maybe) cancelling?
    pr = conn.request(method, params)
    if pr is None:
        ctx.diagnose_silence(conn, "a liveness probe sent right after cancelling an in-flight request")
        return
    # Wait long enough for the slow call to have finished had it not been cancelled.
    conn.client.collect(max(6.0, ctx.target.timeout / 2))
    late = [m for m in conn.client.messages[n_cancel:]
            if (m.kind in ("response", "error") and m.has_id and m.id == msg["id"])
            or (m.kind == "notification" and m.method == "notifications/progress"
                and isinstance(m.obj.get("params"), dict) and m.obj["params"].get("progressToken") == "mcp-tester-p1")]
    responses_before = [m for m in conn.client.messages[:n_cancel] if m.kind in ("response", "error")
                        and m.has_id and m.id == msg["id"]]
    if responses_before:
        ctx.note(f"the slow call finished before the cancellation (after {t_cancel - t_sent:.1f}s); inconclusive")
        return
    if late:
        sev = Severity.MUST if ctx.era == "modern" else Severity.SHOULD
        kinds = sorted({"response" if m.kind in ("response", "error") else "progress" for m in late})
        ctx.fail(f"After notifications/cancelled, the server still sent {len(late)} message(s) ({', '.join(kinds)}) "
                 f"for the cancelled request.", severity=sev, conn=conn,
                 expected="no further messages for the cancelled request", observed=late[0].summary(300))
    ctx.check_alive_after(conn, "cancelling an in-flight request")


@check("cancel.cross-client", "One client's notifications/cancelled does not cancel another client's request",
       section=refs.CROSS_CLIENT_CANCELLATION.section, url=refs.CROSS_CLIENT_CANCELLATION.url, level="SHOULD",
       severity=Severity.SHOULD, requires=("tools",), transports=("http",),
       requirement=refs.CROSS_CLIENT_CANCELLATION.requirement)
def cancel_cross_client(ctx: CheckContext) -> None:
    """Two independent clients (connections, and sessions where the server
    has them). Client A starts the slow tool; client B then POSTs a
    notifications/cancelled naming A's request id. A must still get its
    result. Request ids are per sender, and usually small integers, so a
    server that keys in-flight requests by id alone (e.g. every request
    without a session) lets any client cancel everyone else's work. When A
    gets no result, the call is repeated without B as a control."""
    slow = find_slow_tool(ctx)
    if not slow:
        ctx.skip("no slow tool found (use --slow-tool NAME:JSON_ARGS)")
    name, args = slow
    a, b = ctx.connect(), ctx.connect()
    for conn in (a, b):
        method, params = probe(conn)
        if conn.request(method, params) is None:
            ctx.diagnose_silence(conn, "a liveness probe")
            return
    wait = max(10.0, ctx.target.timeout)

    def call_a(cancel_from_b: bool):
        """A's slow call, with or without B's notification 0.5 s in.
        Returns (request, response or None, seconds, finished before 0.5 s)."""
        msg = a.build("tools/call", {"name": name, "arguments": args})
        a.send(msg)
        t_sent = time.monotonic()
        a.client.collect(0.5)  # let the call start
        if a.client.responses_for(msg["id"]):
            return msg, a.client.responses_for(msg["id"])[0], time.monotonic() - t_sent, True
        if cancel_from_b:
            b.client.notify("notifications/cancelled",
                            b.with_meta({"requestId": msg["id"], "reason": "mcp-tester: sent by another client"}))
        r = a.wait(msg["id"], wait)
        return msg, r, time.monotonic() - t_sent, False

    msg, r, took, early = call_a(cancel_from_b=True)
    if early:
        ctx.note(f"the slow call finished within {took:.1f}s, before the other client's notification; inconclusive")
        return
    if r is not None and r.kind == "response":
        return
    _, ctrl, ctrl_took, _ = call_a(cancel_from_b=False)
    if ctrl is None or ctrl.kind != "response":
        ctx.note("without the other client's notification the slow call did not return a result either; "
                 "inconclusive")
        return
    observed = (f"no answer within {wait:.0f}s" if r is None
                else f"answered after {took:.1f}s with: {r.summary(300)}")
    sids = {getattr(c.transport, "session_id", None) for c in (a, b)}
    where = "its own connection and session" if len(sids) == 2 and None not in sids else "its own connection"
    ctx.fail(f"A notifications/cancelled naming this client's request id {msg['id']!r}, sent by another client "
             f"({where}) 0.5 s into the call, cancelled this client's call to {name!r}; without it the call "
             f"returned a result after {ctrl_took:.1f}s.",
             conn=a, expected="the call is unaffected and returns its result", observed=observed)
    ctx.check_alive_after(a, "a cancellation sent by another client")


@check("concurrency.no-head-of-line-blocking", "A slow request does not block unrelated requests",
       section=refs.STATELESS.section, url=refs.STATELESS.url, level="SHOULD", severity=Severity.SUSPICIOUS,
       requires=("tools",), requirement=refs.STATELESS.requirement)
def head_of_line(ctx: CheckContext) -> None:
    """While the slow tool runs, a liveness probe is sent; it should be
    answered before the slow call completes. Sequential servers are legal
    but make every client hang behind long tool calls, hence 'suspicious'."""
    slow = find_slow_tool(ctx)
    if not slow:
        ctx.skip("no slow tool found (use --slow-tool NAME:JSON_ARGS)")
    name, args = slow
    conn = ctx.connect()
    # Warm up so that start-up time does not count.
    method, params = probe(conn)
    conn.request(method, params)
    slow_msg = conn.build("tools/call", {"name": name, "arguments": args})
    conn.send(slow_msg)
    time.sleep(0.3)
    probe_msg = {"jsonrpc": "2.0", "id": conn.client.next_id(), "method": method}
    if params is not None:
        probe_msg["params"] = params
    conn.send(probe_msg)
    conn.client.wait_all([slow_msg["id"], probe_msg["id"]], ctx.target.timeout * 2)
    rs, rp = conn.client.responses_for(slow_msg["id"]), conn.client.responses_for(probe_msg["id"])
    if not rp:
        ctx.diagnose_silence(conn, "a probe sent while a slow tool call was running", probe_msg["id"])
        return
    if rs and rs[0].index < rp[0].index:
        ctx.fail(f"The liveness probe was only answered after the slow call to {name!r} completed "
                 f"(head-of-line blocking).", conn=conn, expected="probe answered first",
                 observed="probe answered after the slow tool")
