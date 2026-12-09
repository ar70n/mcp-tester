"""Reconnection and resumability of Streamable HTTP streams (2025-11-25).

2025-11-25 basic/transports#resumability-and-redelivery: a server MAY attach
an ``id`` to its SSE events; after a disconnection the client resumes with an
HTTP GET carrying ``Last-Event-ID``, and the server MAY replay what that
stream would have sent after that id, on that stream only, and go on from
there. All of it is optional for the server: one without event ids, or one
that does not replay, is skipped with a note. Only a server that does resume,
and does it wrong, fails.

2026-07-28 dropped the mechanism ("Resumable SSE streams via Last-Event-ID
are not supported"; no GET, no sessions) and made a closed response stream a
cancellation; what a modern-only server must do with GET/DELETE is checked by
``http.old-traffic``. These checks run in the legacy era only.

The network failure is simulated by closing the TCP connection of a POST
right after a chosen SSE event (``HttpTransport.post(cut=...)``); in
2025-11-25 that "SHOULD NOT be interpreted as the client cancelling its
request", so the call goes on and its later messages are what a resumption
must deliver. A control call on another connection, never disconnected, says
what the uninterrupted stream looks like and how long the tool takes.
"""

from __future__ import annotations

import json
import threading
import time
from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Callable

from ..client.jsonrpc import encode
from ..client.session import Connection
from ..report.model import Severity
from ..transport.http import HttpExchange
from . import refs
from .base import CheckContext, check
from .cancellation import find_slow_tool
from .http_checks import xpost

L = ("legacy",)
H = ("http",)
RESUME_DELAY = 1.0  # between the disconnection and the first GET: the call goes on meanwhile
CALL_BUDGET = 30.0  # longest wait for a call or a resumption when nothing else bounds it
MAX_POLLS = 20  # reconnections, for servers that close the connection after each event
MAX_RETRY = 5.0  # cap on an SSE retry field, in seconds


# ------------------------------------------------------------------ helpers
def _parse(raw: str) -> Any:
    try:
        return json.loads(raw)
    except (ValueError, RecursionError):
        return None


def _canon(raw: str) -> str:
    obj = _parse(raw)
    return raw if obj is None else json.dumps(obj, sort_keys=True)


def _is_response_to(obj: Any, rid: Any) -> bool:
    return isinstance(obj, dict) and ("result" in obj or "error" in obj) and "id" in obj \
        and obj["id"] == rid and type(obj["id"]) is type(rid)


def _progress_of(obj: Any, token: str) -> dict | None:
    if isinstance(obj, dict) and obj.get("method") == "notifications/progress" \
            and isinstance(obj.get("params"), dict) and obj["params"].get("progressToken") == token:
        return obj["params"]
    return None


@dataclass
class Call:
    """A slow tools/call with a progress token, sent on its own POST."""

    rid: Any
    token: str
    ex: HttpExchange
    t0: float

    def owns(self, raw: str) -> bool:
        obj = _parse(raw)
        return _is_response_to(obj, self.rid) or _progress_of(obj, self.token) is not None

    def responses(self, msgs: list[str]) -> list[str]:
        return [m for m in msgs if _is_response_to(_parse(m), self.rid)]

    def progress(self, msgs: list[str]) -> list[str]:
        """Progress of this call, without the token (comparable across calls)."""
        out = []
        for m in msgs:
            p = _progress_of(_parse(m), self.token)
            if p is not None:
                out.append(json.dumps({k: v for k, v in p.items() if k != "progressToken"}, sort_keys=True))
        return out

    @property
    def duration(self) -> float | None:
        return None if self.ex.t_done is None else self.ex.t_done - self.t0


def _failure(raw: str) -> str | None:
    """How a response reports that the call failed (a JSON-RPC error or a
    tool result with isError); None for a success."""
    obj = _parse(raw)
    if not isinstance(obj, dict):
        return None
    if "error" in obj:
        return f"a JSON-RPC error ({json.dumps(obj['error'])[:200]})"
    res = obj.get("result")
    if isinstance(res, dict) and res.get("isError") is True:
        return f"a tool error ({json.dumps(res)[:200]})"
    return None


def _event_kind(ev: dict, rid: Any) -> str:
    """none (no id of its own) | priming (id, no data) | response | message."""
    if not ev.get("id_field") or not ev.get("id"):
        return "none"
    if not ev.get("data", "").strip():
        return "priming"
    return "response" if _is_response_to(_parse(ev["data"]), rid) else "message"


def _start(conn: Connection, slow: tuple[str, dict], token: str, cut: str | None = None, rid: Any = None) -> Call:
    """Send the slow call (with request id ``rid`` if given); with ``cut``
    ("message" or "priming"), drop the connection right after the first SSE
    event of that kind."""
    name, args = slow
    msg = conn.build("tools/call", {"name": name, "arguments": args, "_meta": {"progressToken": token}}, id=rid)
    rid = msg["id"]
    data = encode(msg)
    conn.client.track_raw(data)
    pred: Callable[[dict], bool] | None = None
    if cut is not None:
        def pred(ev: dict) -> bool:
            return _event_kind(ev, rid) == cut
    return Call(rid, token, conn.transport.post(data, cut=pred), time.monotonic())


def _broken_call(ctx: CheckContext, conn: Connection, slow: tuple[str, dict], token: str,
                 rid: int | None = None) -> Call:
    """A slow call whose stream is cut after its first event that has an id
    and carries a message (so that a replay of what came before the cut can
    be seen), or failing that after its priming event. Skips the check when
    there is nothing to resume."""
    for n, attempt in enumerate(("message", "priming")):
        call = _start(conn, slow, f"{token}-{attempt}", cut=attempt, rid=None if rid is None else rid + n)
        if not call.ex.done.wait(max(CALL_BUDGET, ctx.target.timeout * 3)):
            conn.transport.disconnect(call.ex)
            ctx.skip(f"the slow call ({slow[0]}) neither finished nor sent an SSE event with an id within "
                     f"{max(CALL_BUDGET, ctx.target.timeout * 3):.0f}s")
        ex = call.ex
        if ex.disconnected:
            return call
        if ex.status != 200 or not ex.is_sse:
            ctx.skip(f"the slow call was answered without an SSE stream ({ex.summary(150)}): nothing to resume")
        kinds = [_event_kind(ev, call.rid) for ev in ex.events]
        if attempt == "message" and "priming" in kinds:
            continue  # no message event with an id: cut after the priming event instead
        if set(kinds) <= {"none"}:
            ctx.skip("the server attaches no id to its SSE events (resumability is optional: 2025-11-25 "
                     "resumability-and-redelivery, MAY)")
        ctx.skip("the only SSE event with an id was the final response: nothing left to resume")
    raise AssertionError("unreachable")


@dataclass
class Resumption:
    exchanges: list[HttpExchange] = field(default_factory=list)
    messages: list[str] = field(default_factory=list)
    refused: HttpExchange | None = None  # the first GET was not answered with an SSE stream

    @property
    def gets(self) -> int:
        return len(self.exchanges)


def _resume(conn: Connection, last_id: str, enough: Callable[[list[str]], bool],
            deadline: Callable[[], float]) -> Resumption:
    """GET with ``Last-Event-ID: last_id``; read until ``enough(messages)``,
    the end of the stream or the deadline. A server may close the connection
    without ending the stream (2025-11-25: the client SHOULD then "poll" by
    reconnecting, after the retry delay it was given): reconnect from the
    last id seen while that brings new events."""
    r = Resumption()
    while True:
        gx = conn.transport.open_stream(last_event_id=last_id)
        r.exchanges.append(gx)
        while not gx.done.wait(0.05):
            if enough(r.messages + gx.messages) or time.monotonic() > deadline():
                conn.transport.disconnect(gx)
                gx.done.wait(2.0)
                break
        r.messages += gx.messages
        if gx.status != 200 or not gx.is_sse:
            if r.gets == 1:
                r.refused = gx
            break
        if enough(r.messages) or time.monotonic() > deadline() or r.gets >= MAX_POLLS or gx.disconnected:
            break
        if not gx.events:
            time.sleep(0.2)
            continue
        last_id = gx.last_event_id or last_id
        retries = [ev["retry"] for ev in gx.events if ev.get("retry") and ev["retry"].isdigit()]
        time.sleep(min(int(retries[-1]) / 1000, MAX_RETRY) if retries else 0.1)
    conn.client.collect(0.05)
    return r


def _complete(call: Call, budget: float) -> tuple[list[str], float | None]:
    """Everything a call delivers when nobody breaks its stream: its POST
    and, from a server that closes the connection before the response
    (2025-11-25 polling), the GETs with Last-Event-ID the transport sends
    after it. Returns (messages, seconds until the response or None)."""
    call.ex.done.wait(budget)
    msgs = call.ex.all_messages()
    return msgs, (call.duration if call.responses(msgs) else None)


class Control:
    """The same slow call on a connection of its own, never disconnected,
    run in the background: what the uninterrupted stream carries and how
    long the tool takes."""

    def __init__(self, ctx: CheckContext, slow: tuple[str, dict]):
        self.conn = ctx.connect()
        # Its own id, so that nothing it sends can pass for the checked call's messages.
        self.call = _start(self.conn, slow, "mcp-tester-resume-control", rid="mcp-tester-resume-control")
        self.messages: list[str] = []
        self.duration: float | None = None  # None: no response (yet)
        self.finished = threading.Event()
        budget = max(CALL_BUDGET, ctx.target.timeout * 3)
        threading.Thread(target=self._run, args=(budget,), daemon=True, name="resume-control").start()

    def _run(self, budget: float) -> None:
        try:
            self.messages, self.duration = _complete(self.call, budget)
        except Exception:  # the check ended first and closed the connection
            pass
        finally:
            self.finished.set()


def _require_slow(ctx: CheckContext) -> tuple[str, dict]:
    slow = find_slow_tool(ctx)
    if not slow:
        ctx.skip("no slow tool found (use --slow-tool NAME:JSON_ARGS): a stream that lasts is needed to break it")
    return slow


def _refused_note(r: Resumption, last_id: str) -> str:
    gx = r.refused
    assert gx is not None
    what = f"HTTP {gx.status}" if gx.status is not None else f"no HTTP answer ({gx.error})"
    return (f"the server attaches SSE event ids but does not resume: GET with Last-Event-ID {last_id!r} got "
            f"{what} ({gx.summary(150)}); resumability is optional (MAY)")


# ------------------------------------------------------------------ checks
@check("resume.replay-after-last-event-id",
       "A broken SSE stream resumed with GET + Last-Event-ID delivers the rest exactly once",
       section=refs.RESUMABILITY.section, url=refs.RESUMABILITY.url, level="MAY", severity=Severity.SHOULD,
       eras=L, transports=H, requires=("tools",), requirement=refs.RESUMABILITY.requirement)
def replay_after_last_event_id(ctx: CheckContext) -> None:
    """A slow tool call with a progress token; its stream is cut right after
    the first event that has an id and carries a message. One second later
    the client resumes with GET + Last-Event-ID (reconnecting while the server
    closes the connection between events) until the response arrives.

    Skipped when the server attaches no event ids, refuses the GET (405 or
    anything but an SSE stream) or replays nothing of the broken stream: all
    of that is optional. When it does replay, a message already received
    before the cut must not come again, nothing may be missing (compared with
    a control call that was never disconnected, which also shows that the
    tool does answer), and the response must arrive exactly once."""
    slow = _require_slow(ctx)
    ctx.suppressed_anomalies.add("duplicate-response")  # judged here, with the resumption as context
    control = Control(ctx, slow)
    conn = ctx.connect()
    call = _broken_call(ctx, conn, slow, "mcp-tester-resume")
    before = list(call.ex.messages)
    last_id = call.ex.last_event_id
    assert last_id is not None
    time.sleep(RESUME_DELAY)

    def deadline() -> float:
        d = control.duration if control.finished.is_set() else None
        return call.t0 + (CALL_BUDGET if d is None else 2 * d + ctx.target.timeout + 1.0)

    r = _resume(conn, last_id, lambda msgs: bool(call.responses(msgs)), deadline)
    if r.refused is not None:
        ctx.skip(_refused_note(r, last_id))
    control.finished.wait(max(0.0, deadline() - time.monotonic()))
    after = [m for m in r.messages if call.owns(m)]
    foreign = [m for m in r.messages if not call.owns(m)]
    if foreign:
        ctx.note(f"the resumed stream also carried {len(foreign)} message(s) of no request of this connection "
                 f"(first: {foreign[0][:150]})")
    control_answered = control.finished.is_set() and control.duration is not None
    cut_at = f"after the event with id {last_id!r}" + (" (a priming event)" if not before else "")
    if not after:
        ctx.skip(f"the server accepted GET with Last-Event-ID {last_id!r} ({r.gets} GET(s)) but replayed nothing of "
                 f"the broken stream: it does not keep events for resumption (optional)")
    ctx.note(f"stream cut {cut_at}; {len(before)} message(s) before the cut, {len(after)} delivered by {r.gets} "
             f"GET(s) with Last-Event-ID; control call "
             + (f"answered in {control.duration:.1f}s" if control_answered and control.duration else "unanswered"))

    counts = Counter(_canon(m) for m in before + after)
    dups = [m for m in after if counts[_canon(m)] > 1]
    responses = call.responses(after)
    if dups:
        dup_resp = [m for m in dups if call.responses([m])]
        what = "the response" if dup_resp else f"{len({_canon(m) for m in dups})} notification(s)"
        ctx.fail(f"Resuming {cut_at} delivered {what} again: the server replayed messages that were already "
                 f"delivered (at or before Last-Event-ID), instead of only what would have been sent after it.",
                 severity=Severity.MUST if dup_resp else Severity.SHOULD, conn=conn,
                 spec=refs.JSONRPC_RESPONSE if dup_resp else None,
                 expected="only the messages after the last event id, each once",
                 observed=f"repeated: {dups[0][:300]}")
    if not responses:
        if not control_answered:
            ctx.note("no response after resuming, but the control call got none either: inconclusive")
            return
        ctx.fail(f"After the stream was cut {cut_at}, the server resumed it (replayed {len(after)} message(s) of "
                 f"the call) but never delivered the response, although the same call answers in "
                 f"{control.duration:.1f}s without a disconnection. The request is never answered: either the "
                 f"messages produced after the resumption are not routed to the resumed stream, or the call was "
                 f"cancelled when the connection dropped (2025-11-25: disconnection SHOULD NOT be interpreted as "
                 f"cancellation).", severity=Severity.MUST, conn=conn, spec=refs.JSONRPC_RESPONSE,
                 expected="the response to the call, on the resumed stream",
                 observed=f"{len(after)} replayed message(s), no response within "
                          f"{deadline() - call.t0:.0f}s of the call")
        return
    if dups:
        return
    # The call itself must not have been cut short by the disconnection: the
    # control call, never disconnected, says how it ends.
    ctrl = control.call.responses(control.messages) if control_answered else []
    why = _failure(responses[0])
    if ctrl and why and _failure(ctrl[0]) is None:
        ctx.fail(f"After the stream was cut {cut_at}, the resumption delivered the response as {why}, while the "
                 f"same call on a connection that was never broken succeeds (in {control.duration:.1f}s). The "
                 f"server treated the disconnection as the client cancelling the call, so resuming only redelivers "
                 f"the failure (2025-11-25: disconnection SHOULD NOT be interpreted as cancellation; a client "
                 f"cancels with notifications/cancelled).", severity=Severity.SHOULD, conn=conn,
                 spec=refs.LEGACY_HTTP_CANCEL, expected=f"the call's result, as without a disconnection: "
                                                        f"{ctrl[0][:200]}",
                 observed=responses[0][:300])
        return
    # Something missing in the middle of what was delivered (the tail may differ
    # between two runs of a timed tool, so only inner gaps count).
    ref = control.call.progress(control.messages)
    got = call.progress(before) + call.progress(after)
    if not ref or not got or len(set(ref)) != len(ref) or not set(got) <= set(ref):
        if ref and got and not set(got) <= set(ref):
            ctx.note("the progress of the resumed call differs from the control call's: not compared")
        return
    pos = sorted(ref.index(g) for g in got)
    missing = [ref[i] for i in range(pos[0], pos[-1] + 1) if ref[i] not in got]
    if missing:
        ctx.fail(f"Resuming {cut_at} lost {len(missing)} progress notification(s) in the middle of the stream "
                 f"(the control call, never disconnected, sent them all): the replay does not start right after "
                 f"Last-Event-ID.", conn=conn, expected=f"progress {', '.join(ref[pos[0]:pos[-1] + 1])}",
                 observed=f"missing: {', '.join(missing)}")


def _cut_a_run_b(ctx: CheckContext, conn: Connection, slow: tuple[str, dict], prefix: str) \
        -> tuple[Call, Call, str, Resumption]:
    """Two slow calls on one connection (one session): A, whose stream is
    cut after its first event with an id, and B, started right after the cut
    and left to finish on its own stream. Then A is resumed with its
    Last-Event-ID. Skips the check when the server has no event ids or does
    not resume."""
    a = _broken_call(ctx, conn, slow, f"{prefix}-a")
    last_id = a.ex.last_event_id
    assert last_id is not None
    b = _start(conn, slow, f"{prefix}-b")
    _, b_took = _complete(b, max(CALL_BUDGET, ctx.target.timeout * 3))
    if b_took is None:
        ctx.note("call B got no response; A is resumed anyway")
        b_took = CALL_BUDGET
    time.sleep(0.3)
    r = _resume(conn, last_id, lambda msgs: bool(a.responses(msgs)),
                lambda: a.t0 + 2 * b_took + ctx.target.timeout + 1.0)
    if r.refused is not None:
        ctx.skip(_refused_note(r, last_id))
    if not any(a.owns(m) for m in r.messages):
        ctx.skip(f"the server accepted GET with Last-Event-ID {last_id!r} but replayed nothing of the broken "
                 f"stream: it does not keep events for resumption (optional)")
    return a, b, last_id, r


@check("resume.no-cross-stream-replay", "Resuming one stream never replays messages of another stream",
       section=refs.RESUME_SAME_STREAM.section, url=refs.RESUME_SAME_STREAM.url, level="MUST NOT",
       severity=Severity.MUST, eras=L, transports=H, requires=("tools",),
       requirement=refs.RESUME_SAME_STREAM.requirement)
def no_cross_stream_replay(ctx: CheckContext) -> None:
    """Two slow calls on one connection (one session): A, whose stream is
    cut after its first event with an id, and B, started right after the cut
    and left alone. Once B has finished, A is resumed with its Last-Event-ID:
    the continuation must not carry B's progress or B's response, which were
    delivered on B's own stream. Skipped when the server has no event ids or
    does not resume."""
    slow = _require_slow(ctx)
    ctx.suppressed_anomalies.add("duplicate-response")  # B's response twice: reported here
    conn = ctx.connect()
    a, b, last_id, r = _cut_a_run_b(ctx, conn, slow, "mcp-tester-stream")
    leaked = [m for m in r.messages if b.owns(m)]
    ctx.note(f"A cut after event {last_id!r}; resumed with {r.gets} GET(s): {len(r.messages)} message(s), "
             f"{len(leaked)} of them B's")
    if leaked:
        ctx.fail(f"Resuming stream A with Last-Event-ID {last_id!r} also replayed {len(leaked)} message(s) of call "
                 f"B, which ran on another stream of the same session and had already been delivered there"
                 + (" (B's response included: B is answered twice)" if b.responses(leaked) else "") + ".",
                 conn=conn, expected="only messages of A's stream", observed=leaked[0][:300])


@check("resume.no-reroute-while-broken",
       "Messages of a broken stream are kept for its resumption, not sent on another stream",
       section=refs.POST_STREAM_RELATED.section, url=refs.POST_STREAM_RELATED.url, level="SHOULD",
       severity=Severity.SHOULD, eras=L, transports=H, requires=("tools",),
       requirement=refs.POST_STREAM_RELATED.requirement)
def no_reroute_while_broken(ctx: CheckContext) -> None:
    """The scenario of resume.no-cross-stream-replay seen from the other
    side: while A's stream is broken, A's call goes on, and what it sends
    meanwhile (progress, its response) belongs to A's stream, to be replayed
    when A resumes. None of it may come out on the stream of call B, another
    request of the same session that is still running (messages on a POST
    stream SHOULD relate to its own request; a client that resumes A then
    misses them). Skipped when the server has no event ids or does not
    resume."""
    slow = _require_slow(ctx)
    ctx.suppressed_anomalies.add("duplicate-response")  # A's response on B's stream and on A's: reported here
    conn = ctx.connect()
    a, b, last_id, r = _cut_a_run_b(ctx, conn, slow, "mcp-tester-reroute")
    on_b = [m for m in b.ex.all_messages() if a.owns(m)]
    resumed = {_canon(m) for m in r.messages}
    lost = [m for m in on_b if _canon(m) not in resumed]
    ctx.note(f"A cut after event {last_id!r}; B's stream carried {len(on_b)} message(s) of A; A's resumption "
             f"({r.gets} GET(s)) carried {sum(a.owns(m) for m in r.messages)}")
    if on_b:
        ctx.fail(f"While A's stream was broken (cut after event {last_id!r}), {len(on_b)} of A's message(s) were "
                 f"sent on the stream of call B, another request of the same session, instead of being kept for "
                 f"A's resumption"
                 + (f"; {len(lost)} of them never reached A's resumed stream (lost for A)" if lost else
                    " (they were also replayed to A: delivered twice)") + ". Messages on a POST stream SHOULD "
                 "relate to its own request; a server that resumes streams should record them on the broken one "
                 "(e.g. a call whose context is cancelled with the connection falls back to a shared channel).",
                 conn=conn, expected="A's messages only on A's stream and its resumption",
                 observed=on_b[0][:300])


@check("resume.no-cross-session-replay", "Resuming a stream never replays messages of another session",
       section=refs.RESUME_SAME_STREAM.section, url=refs.RESUME_SAME_STREAM.url, level="MUST NOT",
       severity=Severity.MUST, eras=L, transports=H, requires=("tools",),
       requirement=refs.RESUME_SAME_STREAM.requirement)
def no_cross_session_replay(ctx: CheckContext) -> None:
    """Two clients, each with its own session, call the slow tool with the
    same JSON-RPC request id (ids are only unique within a session, and
    clients number their requests alike). Client A's stream is cut after
    its first event with an id; client B's call runs to its end; then A
    resumes with its Last-Event-ID. Nothing of B's call (its progress, its
    response) may reach A: it belongs to a stream of another session, and
    handing it to A leaks one client's data to another. Skipped when the
    server has no sessions, no event ids or does not resume."""
    slow = _require_slow(ctx)
    ctx.suppressed_anomalies.add("duplicate-response")  # B's response arriving at A: reported here
    conn_a, conn_b = ctx.connect(), ctx.connect()
    if not (conn_a.transport.session_id and conn_b.transport.session_id):
        ctx.skip("the server does not assign session ids")
    shared_id = 4242  # an ordinary integer id, unused so far on both sessions
    a = _broken_call(ctx, conn_a, slow, "mcp-tester-session-a", rid=shared_id)
    last_id = a.ex.last_event_id
    assert last_id is not None
    b = _start(conn_b, slow, "mcp-tester-session-b", rid=a.rid)
    _, b_took = _complete(b, max(CALL_BUDGET, ctx.target.timeout * 3))
    if b_took is None:
        ctx.note("client B's call got no response; A is resumed anyway")
        b_took = CALL_BUDGET
    time.sleep(0.3)
    r = _resume(conn_a, last_id, lambda msgs: bool(a.responses(msgs)), lambda: a.t0 + 2 * b_took + ctx.target.timeout + 1.0)
    if r.refused is not None:
        ctx.skip(_refused_note(r, last_id))
    if not any(a.owns(m) for m in r.messages):
        ctx.skip(f"the server accepted GET with Last-Event-ID {last_id!r} but replayed nothing of the broken "
                 f"stream: it does not keep events for resumption (optional)")
    leaked = [m for m in r.messages if _progress_of(_parse(m), b.token) is not None]
    answers = a.responses(r.messages)
    ctx.note(f"both calls had request id {a.rid!r}; A cut after event {last_id!r}; resumed with {r.gets} GET(s): "
             f"{len(r.messages)} message(s), {len(leaked)} progress notification(s) of client B, "
             f"{len(answers)} response(s) with that id")
    if leaked or len(answers) > 1:
        extra = (f", and {len(answers)} responses with that id (A made one call: the others can only be B's, "
                 f"delivered to A as the answer to A's own request)" if len(answers) > 1 else "")
        ctx.fail(f"Resuming client A's stream (Last-Event-ID {last_id!r}) replayed {len(leaked)} progress "
                 f"notification(s) of client B, another session whose request had the same id ({a.rid!r})"
                 f"{extra}. The resumption mixes streams of different sessions (e.g. events stored per request id "
                 f"in one store for all sessions): a data leak between clients.",
                 conn=conn_a, expected="only messages of client A's own stream",
                 observed=(leaked or answers)[0][:300])


@check("resume.event-id-unique", "SSE event ids are unique across all streams of a session",
       section=refs.RESUME_EVENT_IDS.section, url=refs.RESUME_EVENT_IDS.url, level="MUST", severity=Severity.MUST,
       eras=L, transports=H, requirement=refs.RESUME_EVENT_IDS.requirement)
def event_id_unique(ctx: CheckContext) -> None:
    """Several streams of one session at once: the standalone GET stream
    and two concurrent slow calls with progress (when a slow tool is known;
    otherwise whatever streams a tools/list produces). Every event that
    carries its own id must have an id no other event of the session has:
    a repeated id makes Last-Event-ID ambiguous. Skipped when no event
    carries an id (event ids are optional)."""
    conn = ctx.connect()
    standalone = conn.transport.open_stream()
    slow = find_slow_tool(ctx)
    if slow:
        calls = [_start(conn, slow, f"mcp-tester-ids-{i}") for i in (1, 2)]
        for c in calls:
            c.ex.done.wait(max(CALL_BUDGET, ctx.target.timeout * 3))
    else:
        conn.request("tools/list" if "tools" in ctx.caps else "ping", {} if "tools" in ctx.caps else None)
    conn.transport.disconnect(standalone)
    standalone.done.wait(2.0)
    conn.client.collect(0.05)
    seen: dict[str, list[tuple[HttpExchange, int]]] = {}
    for ex in conn.transport.exchanges:
        if ex.req_header("Last-Event-ID") is not None:
            continue
        for i, ev in enumerate(ex.events):
            if ev.get("id_field") and ev.get("id"):
                seen.setdefault(ev["id"], []).append((ex, i))
    if not seen:
        ctx.skip("no SSE event carried an id (event ids are optional: 2025-11-25 resumability-and-redelivery, MAY)")
    streams = {ex.seq for occ in seen.values() for ex, _ in occ}
    dups = {eid: occ for eid, occ in seen.items() if len(occ) > 1}
    ctx.note(f"{len(seen)} distinct event id(s) on {len(streams)} stream(s)"
             + (f"; {len(dups)} used more than once" if dups else ""))
    if dups:
        eid, occ = next(iter(dups.items()))

        def where(ex: HttpExchange, i: int) -> str:
            data = ex.events[i].get("data", "")
            return f"{ex.method} stream #{ex.seq}, event {i + 1}: {data[:120] or '(no data)'}"
        ctx.fail(f"{len(dups)} SSE event id(s) were given to more than one event of the session; e.g. {eid!r} on "
                 f"{len(occ)} events. A client resuming with that Last-Event-ID cannot say where it stopped.",
                 conn=conn, expected="every event id used once in the session",
                 observed="; ".join(where(ex, i) for ex, i in occ[:3]))


@check("resume.session-terminated-404", "A terminated session cannot be resumed: GET + Last-Event-ID gets 404",
       section=refs.HTTP_LEGACY_SESSION.section, url=refs.HTTP_LEGACY_SESSION.url, level="MUST",
       severity=Severity.MUST, eras=L, transports=H, requires=("tools",),
       requirement=refs.HTTP_LEGACY_SESSION.requirement)
def session_terminated_404(ctx: CheckContext) -> None:
    """Only for servers that assign sessions, resume broken streams and
    accept DELETE. A stream is cut and resumed once on the live session (the
    control: resumption works there); the session is then terminated with
    DELETE, and resuming the same stream again with the old Mcp-Session-Id
    must get 404 like any other request on that session. A POST on the
    terminated session that is not 404 either is left to
    http.legacy-session."""
    slow = _require_slow(ctx)
    conn = ctx.connect()
    if not conn.transport.session_id:
        ctx.skip("the server does not assign session ids")
    control = Control(ctx, slow)
    call = _broken_call(ctx, conn, slow, "mcp-tester-resume-end")
    last_id = call.ex.last_event_id
    assert last_id is not None
    time.sleep(RESUME_DELAY)

    def deadline() -> float:
        d = control.duration if control.finished.is_set() else None
        return call.t0 + (CALL_BUDGET if d is None else 2 * d + ctx.target.timeout + 1.0)
    r = _resume(conn, last_id, lambda msgs: any(call.owns(m) for m in msgs), deadline)
    if r.refused is not None:
        ctx.skip(_refused_note(r, last_id))
    if not any(call.owns(m) for m in r.messages):
        ctx.skip("the server does not replay a broken stream even on a live session: nothing to compare with")
    ex = xpost(ctx, conn, None, method="DELETE", what="DELETE of the session")
    if ex is None:
        return
    if ex.status == 405:
        ctx.skip("the server does not let clients terminate sessions (DELETE answered 405)")
    if not 200 <= ex.status < 300:
        ctx.skip(f"DELETE answered HTTP {ex.status} (see http.legacy-session): the session may still be alive")
    gx = conn.transport.open_stream(last_event_id=last_id)
    end = time.monotonic() + max(ctx.target.timeout, 2.0)
    while not gx.done.is_set() and time.monotonic() < end and not (gx.t_headers and gx.messages):
        time.sleep(0.05)
    if gx.t_headers is not None and gx.status == 200:
        gx.done.wait(min(1.0, max(0.0, end - time.monotonic())))  # what it replays
    conn.transport.disconnect(gx)
    gx.done.wait(2.0)
    conn.client.collect(0.05)
    if gx.status == 404:
        ctx.note(f"after DELETE, GET with Last-Event-ID {last_id!r} got 404")
        return
    post = xpost(ctx, conn, conn.client.build_request("ping"), what="a request on the terminated session")
    if post is not None and post.status != 404:
        ctx.note(f"a POST on the terminated session is not answered 404 either (HTTP {post.status}): reported by "
                 f"http.legacy-session")
        return
    replayed = [m for m in gx.messages if call.owns(m)]
    got = f"HTTP {gx.status}" if gx.status is not None else f"no HTTP answer ({gx.error})"
    ctx.fail(f"After DELETE terminated the session, GET with its Mcp-Session-Id and Last-Event-ID {last_id!r} got "
             f"{got}" + (f" and replayed {len(replayed)} message(s) of the terminated session's stream"
                         if replayed else "") + " instead of 404, while POSTs on that session do get 404.",
             conn=conn, expected="404 Not Found", observed=gx.summary(300))
