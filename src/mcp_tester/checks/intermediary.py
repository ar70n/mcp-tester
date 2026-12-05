"""Cancellation through an intermediary (proxy, bridge, gateway).

The target is an intermediary with the tester's spy server behind it
(``{spy}`` or ``{spy_url}`` in the command that starts it; see
:mod:`mcp_tester.intermediary.spy`). Seen from the client, a proxy that drops
a cancellation and one that forwards it look the same: the client stops
getting messages for the call either way. Only the server behind the proxy
knows whether it heard about the cancellation, so these checks read the spy's
event log: did a cancellation arrive, naming the id *the backend* gave the
call (proxies rewrite ids), and did the backend stop working?

When the backend did not stop, the same call is made directly to the spy and
cancelled the way its transport and era define (the control): if the spy
stops then, the fault is in the intermediary, not in the spy or the harness.
"""

from __future__ import annotations

import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Callable

from .. import spec
from ..client.jsonrpc import Message
from ..client.session import Connection
from ..intermediary.spy_server import MARKER
from ..report.model import Severity, SpecRef
from . import refs
from .base import CheckContext, check
from .jsonrpc_checks import probe

SLOW_SECONDS = 8.0  # how long the spy's call works unless cancelled
CANCEL_AFTER = 0.5  # seconds between the backend starting the call and the client cancelling it
CLOSE_TO_CANCEL = 0.3  # close-then-cancel: delay between closing the stream and the notification
QUIET_STOP = 3.0  # no sign of life from the backend call for this long after the cancellation: it was stopped
# The cancelled call's id is offset far above the small counters proxies number
# their own backend requests with (1, 2, 3... per connection, e.g. FastMCP):
# with the client's own small id, the backend could know the call by the very
# same number, and a cancellation forwarded untranslated would look correct.
CALL_ID_BASE = 900_000


@dataclass
class Attempt:
    """One slow call through a connection, cancelled, as the spy saw it."""

    tag: str
    request_id: Any
    cancel_desc: str
    t_cancel: float | None = None  # wall clock, like the spy's log
    start: dict | None = None  # spy event: call-start
    end: dict | None = None  # spy event: call-end
    exit: dict | None = None  # spy event: the process running the call exited
    cancels: list[dict] = field(default_factory=list)  # spy events: cancel (after the client cancelled)
    answer: Message | None = None  # what the client got for the call, if anything
    outcome: str = "not-forwarded"  # cancelled | terminated | stopped | completed | finished-early

    @property
    def backend(self) -> str:
        s = self.start or {}
        return f"{s.get('transport', '?')}, {era_name(s.get('era'))}"

    def stop_delay(self) -> float | None:
        if self.t_cancel is None:
            return None
        ev = self.end or self.exit
        if ev is not None:
            return max(0.0, ev["t"] - self.t_cancel)
        return None


def era_name(era: str | None) -> str:
    return {"modern": spec.MODERN_VERSION, "legacy": spec.LEGACY_VERSION}.get(era or "", "?")


def _find(events: list[dict], ev: str, tag: str) -> dict | None:
    return next((e for e in events if e.get("ev") == ev and e.get("tag") == tag), None)


def _pause(conn: Connection, seconds: float) -> None:
    """Read what the client gets for ``seconds`` (just wait once it is closed)."""
    conn.client.collect(seconds)
    if conn.client.closed:
        time.sleep(seconds)


def run_attempt(conn: Connection, spy, tool: str, cancel: Callable[[Connection, Any], None], cancel_desc: str,
                wait_start: float) -> Attempt:
    """Call the spy's slow tool through ``conn`` with a fresh tag, wait until
    the spy has started it, cancel it with ``cancel`` and follow the call in
    the spy's log until it ends."""
    tag = f"mcpt-{uuid.uuid4().hex[:12]}"
    rid = conn.client.next_id()
    if isinstance(rid, int):
        rid += CALL_ID_BASE
    msg = conn.build("tools/call", {"name": tool, "arguments": {"seconds": SLOW_SECONDS, "tag": tag}}, id=rid)
    a = Attempt(tag, msg["id"], cancel_desc)
    conn.send(msg)
    # 1. The call reaches the backend (an intermediary may start it lazily).
    deadline = time.monotonic() + wait_start
    while time.monotonic() < deadline:
        a.start = _find(spy.events(), "call-start", tag)
        if a.start is not None:
            break
        got = conn.client.responses_for(msg["id"])
        if got:  # answered without reaching the backend
            a.answer = got[0]
            return a
        _pause(conn, 0.05)
    if a.start is None:
        return a
    # 2. Let it work, then cancel.
    _pause(conn, CANCEL_AFTER)
    got = conn.client.responses_for(msg["id"])
    if got:
        a.answer, a.outcome = got[0], "finished-early"
        return a
    a.t_cancel = time.time()
    cancel(conn, msg["id"])
    # 3. Follow the backend until the call ends (or its process is gone).
    hard = a.start["t"] + float(a.start.get("seconds") or SLOW_SECONDS) + 3.0
    while True:
        evs = spy.events()
        a.end = _find(evs, "call-end", tag)
        a.exit = next((e for e in evs if e.get("ev") == "exit" and e.get("pid") == a.start.get("pid")
                       and tag in (e.get("inflight") or [])), None)
        if a.end is not None or a.exit is not None:
            break
        now = time.time()
        alive = max([e["t"] for e in evs if e.get("ev") == "tick" and e.get("tag") == tag] + [a.start["t"]])
        if (now - a.t_cancel > QUIET_STOP and now - alive > QUIET_STOP) or now > hard:
            break  # stopped without a word (e.g. its process was killed)
        _pause(conn, 0.1)
    if a.end is not None:
        a.outcome = "cancelled" if a.end.get("how") == "cancelled" else "completed"
    else:
        a.outcome = "terminated" if a.exit is not None else "stopped"
    a.cancels = [e for e in spy.events() if e.get("ev") == "cancel" and e.get("t", 0) >= a.t_cancel - 0.05]
    got = conn.client.responses_for(msg["id"])
    a.answer = got[0] if got else None
    return a


def _natural_cancel(conn: Connection, rid: Any) -> None:
    conn.cancel(rid, "mcp-tester: cancelled through an intermediary")


def _natural_desc(conn: Connection) -> str:
    if conn.is_http and conn.era == "modern":
        return "closed the call's response stream (2026-07-28 Streamable HTTP)"
    if conn.is_http:
        where = "in its session" if getattr(conn.transport, "session_id", None) else "(no session)"
        return f"POSTed notifications/cancelled {where}, keeping the call's stream open (2025-11-25 HTTP)"
    return f"sent notifications/cancelled ({era_name(conn.era)} stdio)"


def _close_then_cancel(conn: Connection, rid: Any) -> None:
    conn.transport.cancel(rid)
    time.sleep(CLOSE_TO_CANCEL)
    conn.client.notify("notifications/cancelled", {"requestId": rid, "reason": "mcp-tester: closed, then cancelled"})


def _spy_tool(ctx: CheckContext) -> str | None:
    """The spy's slow tool as the intermediary lists it (it may add a prefix)."""
    for t in ctx.tools():
        name = t.get("name")
        if isinstance(name, str) and name.endswith("slow") and MARKER in str(t.get("description") or ""):
            return name
    return None


def _control(ctx: CheckContext, spy, era: str) -> Attempt:
    """The same call made directly to the spy, cancelled the way its
    transport and era define."""
    target = spy.direct_target(ctx.target.timeout)
    conn = target.connect(era=era, version=spec.MODERN_VERSION if era == "modern" else spec.LEGACY_VERSION)
    ctx.connections.append(conn)
    return run_attempt(conn, spy, "slow", _natural_cancel, _natural_desc(conn), max(10.0, ctx.target.timeout))


def _describe(e: dict) -> str:
    what = (f"notifications/cancelled requestId={e.get('requestId')!r}" if e.get("via") == "notification"
            else f"closed response stream of request {e.get('requestId')!r}")
    return f"{what} ({'honoured' if e.get('effective') else 'ignored: ' + str(e.get('why'))})"


def _diagnose(a: Attempt) -> tuple[str, Severity, SpecRef]:
    """Why the backend kept working: what reached it, if anything."""
    bid = (a.start or {}).get("id")
    pid = (a.start or {}).get("pid")
    other = [c for c in a.cancels if c.get("tag") not in (None, a.tag)]
    elsewhere = [c for c in a.cancels if c.get("tag") is None and c.get("pid") != pid]
    unknown = [c for c in a.cancels if c.get("tag") is None and c.get("via") == "notification"
               and c.get("pid") == pid]
    notified = [c for c in a.cancels if c.get("tag") == a.tag and c.get("via") == "notification"]
    closed = [c for c in a.cancels if c.get("tag") == a.tag and c.get("via") == "stream-closed"]
    if other:
        rid = other[0].get("requestId")
        return (f"The cancellation reached the backend naming {rid!r}, the id of a different call in flight "
                f"there; this call (known to the backend as {bid!r}) was not cancelled.",
                Severity.MUST, refs.CANCEL_REFERENCES_ISSUED)
    if elsewhere and not unknown:
        rid = elsewhere[0].get("requestId")
        return (f"The intermediary passed the cancellation (requestId {rid!r}) to a different backend process "
                f"(pid {elsewhere[0].get('pid')}) than the one running the call (pid {pid}, which knows it as "
                f"{bid!r}); the process running the call never heard of it and kept working.",
                Severity.SHOULD, refs.INTERMEDIARY_CANCELLATION)
    if unknown:
        rid = unknown[0].get("requestId")
        same = rid == a.request_id and type(rid) is type(a.request_id)
        whose = " (the client's own id, not translated)" if same else ""
        return (f"The intermediary forwarded notifications/cancelled with requestId {rid!r}{whose}, but the "
                f"backend knows this call as {bid!r}: it names no request the intermediary issued to the backend, "
                f"so the backend ignored it and kept working.", Severity.MUST, refs.CANCEL_REFERENCES_ISSUED)
    if notified:
        return (f"The intermediary POSTed notifications/cancelled naming the backend's id {bid!r} to a "
                f"{spec.MODERN_VERSION} Streamable HTTP backend instead of closing the call's response stream, "
                f"which is the cancellation signal there (no notifications/cancelled is expected); the stream "
                f"stayed open and the backend kept working.", Severity.SHOULD, refs.HTTP_CANCEL_BY_CLOSING)
    if closed:
        return (f"The intermediary closed the call's response stream to the backend but sent no "
                f"notifications/cancelled; in a {spec.LEGACY_VERSION} session a disconnection SHOULD NOT be taken "
                f"as a cancellation, so the backend kept working.", Severity.SHOULD, refs.LEGACY_HTTP_CANCEL)
    return (f"Nothing reached the backend: no notifications/cancelled and no closed response stream for the "
            f"call it knows as {bid!r}; it kept working.", Severity.SHOULD, refs.INTERMEDIARY_CANCELLATION)


def _alive_after(ctx: CheckContext, conn: Connection, probe_ok: bool) -> bool:
    """After the cancellation the intermediary must still answer. If the
    liveness probe already got an error before anything was cancelled, that
    error is not the cancellation's doing: then only silence or a dead
    intermediary counts."""
    if not probe_ok and conn.status().alive and conn.liveness()[1] is not None:
        return True
    return ctx.check_alive_after(conn, "cancelling a call through it")


def _through(ctx: CheckContext, cancel: Callable[[Connection, Any], None] | None, desc: str | None) -> None:
    spy = ctx.config.spy
    if spy is None:
        ctx.skip("no spy server behind the target: put {spy} (stdio backend) or {spy_url} (Streamable HTTP "
                 "backend) in the command that starts the intermediary")
    tool = _spy_tool(ctx)
    if tool is None:
        ctx.skip("the intermediary does not list the spy server's 'slow' tool")
    conn = ctx.connect()
    method, params = probe(conn)
    r = conn.request(method, params)
    if r is None:
        ctx.diagnose_silence(conn, "a liveness probe")
        return
    probe_ok = r.kind == "response"
    if not probe_ok:
        ctx.note(f"the liveness probe ({method}) gets an error even before any cancellation ({r.summary(200)}); "
                 f"not judged here, and afterwards only silence or a dead intermediary counts")
    wait_start = max(10.0, ctx.target.timeout)
    a = run_attempt(conn, spy, tool, cancel or _natural_cancel, desc or _natural_desc(conn), wait_start)
    if a.start is None:
        got = f"the client got {a.answer.summary(200)}" if a.answer else "the client got no answer either"
        ctx.note(f"inconclusive: the call to {tool!r} did not reach the spy server within {wait_start:.0f}s ({got})")
        return
    bid = a.start.get("id")
    if a.outcome == "finished-early":
        ctx.note(f"inconclusive: the call was answered before it could be cancelled ({a.answer.summary(200)})")
        return
    dt = a.stop_delay()
    when = f"{dt:.1f}s after the client cancelled" if dt is not None else "after the client cancelled"
    if a.outcome == "cancelled":
        via = next((c for c in a.cancels if c.get("tag") == a.tag and c.get("effective")), {})
        how = "notifications/cancelled" if via.get("via") == "notification" else "a closed response stream"
        ctx.note(f"the backend ({a.backend}) knew the call as {bid!r} (client id {a.request_id!r}); the "
                 f"cancellation reached it as {how} and it stopped {when}")
        _alive_after(ctx, conn, probe_ok)
        return
    if a.outcome in ("terminated", "stopped"):
        if not _alive_after(ctx, conn, probe_ok):
            return  # the intermediary itself went down (reported as such), taking the backend with it
        how = f"its process exited ({a.exit.get('why')})" if a.exit else "its process stopped (no more signs of life)"
        ctx.note(f"the backend ({a.backend}) did not get a cancellation for {bid!r}, but {how} {when}: the "
                 f"intermediary stops the server process instead of cancelling the call")
        return
    # The backend completed the call: the cancellation did not reach it. Control.
    ctrl = _control(ctx, spy, a.start.get("era") or ctx.era)
    if ctrl.outcome != "cancelled":
        ctx.note(f"inconclusive: the backend completed the cancelled call, but the spy server did not stop a "
                 f"direct call either (control outcome: {ctrl.outcome}); not attributing it to the intermediary")
        return
    headline, severity, ref = _diagnose(a)
    got = " The cancelled call's result still reached the client." if a.answer is not None else ""
    seen = "; ".join(_describe(c) for c in a.cancels) or "nothing"
    cdt = ctrl.stop_delay()
    ctx.fail(f"{headline} {CANCEL_AFTER}s after the backend ({a.backend}) started the call (client id "
             f"{a.request_id!r}, backend id {bid!r}), the client {a.cancel_desc}; the backend completed the call "
             f"after {float(a.start.get('seconds') or SLOW_SECONDS):.0f}s.{got} Control without the intermediary: "
             f"the same call made directly to the spy server ({ctrl.backend}) stopped {(cdt or 0):.1f}s after the "
             f"tester {ctrl.cancel_desc}.",
             severity=severity, conn=conn, spec=ref,
             expected=f"the backend gets a cancellation for the id it knows ({bid!r}) and stops working on the call",
             observed=f"the backend saw: {seen}; it completed the call")


@check("cancel.through-intermediary",
       "A call cancelled through an intermediary is cancelled on the server behind it, by the id that server knows",
       section=refs.INTERMEDIARY_CANCELLATION.section, url=refs.INTERMEDIARY_CANCELLATION.url, level="SHOULD",
       severity=Severity.SHOULD, requires=("tools",), requirement=refs.INTERMEDIARY_CANCELLATION.requirement,
       tags=("intermediary",))
def cancel_through_intermediary(ctx: CheckContext) -> None:
    """Needs the spy server behind the target ({spy} / {spy_url}). The
    client calls the spy's slow tool through the intermediary and cancels it
    the way its own transport and era define (stdio: notifications/cancelled;
    2025-11-25 HTTP: notifications/cancelled in the session; 2026-07-28 HTTP:
    closing the response stream). The spy must then receive a cancellation
    that names the id *it* gave the call, in the form its own transport and
    era expect, and stop. Forwarding the client's id untranslated is graded
    MUST (it names a request never issued to the backend); not cancelling at
    all, or in a form the backend's era does not define, SHOULD. Stopping the
    backend process instead passes, with a note. When the backend kept
    working, the call is repeated directly against the spy as a control."""
    _through(ctx, None, None)


@check("cancel.through-intermediary.close-then-cancel",
       "Through an intermediary: closing a call's stream and then cancelling it still cancels it behind",
       section=refs.INTERMEDIARY_CANCELLATION.section, url=refs.INTERMEDIARY_CANCELLATION.url, level="SHOULD",
       severity=Severity.SHOULD, eras=("legacy",), transports=("http",), requires=("tools",),
       requirement=refs.INTERMEDIARY_CANCELLATION.requirement + " [2025-11-25 HTTP: Disconnection MAY occur at any "
       "time; to cancel, the client SHOULD explicitly send an MCP CancelledNotification.]", tags=("intermediary",))
def close_then_cancel(ctx: CheckContext) -> None:
    """2025-11-25 HTTP only. Some clients (e.g. the Go SDK) close the call's
    response stream first and send notifications/cancelled right after. The
    intermediary must not forget the call when its stream closes: the
    notification that follows still has to reach the backend with the
    backend's id. Same verdicts and control as cancel.through-intermediary."""
    _through(ctx, _close_then_cancel,
             f"closed the call's response stream, then {CLOSE_TO_CANCEL}s later POSTed notifications/cancelled "
             f"in its session (2025-11-25 HTTP)")
