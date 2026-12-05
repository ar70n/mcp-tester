#!/usr/bin/env python3
"""Spy MCP server: the backend mcp-tester puts behind an intermediary (proxy,
bridge, gateway) to see what the intermediary really forwards to it.

    python spy_server.py --log FILE [--transport stdio|http] [--port N] [--host H]
                         [--era dual|modern|legacy]

A small, honest MCP server (standard library only, no MCP SDK, so it can run
in any image that has a Python 3) with one slow tool. It speaks stdio and
Streamable HTTP, in both protocol eras: 2025-11-25 (``initialize`` handshake,
``Mcp-Session-Id`` sessions over HTTP) and 2026-07-28 (stateless, per-request
``_meta``). ``--era dual`` (default) answers each request in the era it is
written in.

Tools:

* ``slow {seconds, tag}`` works for ``seconds`` (default 6) and then answers.
  It stops early, without answering, when the call is cancelled the way the
  spec defines for the transport and era it arrived on:

  - stdio (both eras) and 2025-11-25 HTTP: a ``notifications/cancelled``
    whose ``requestId`` is the id *this server* received for the call (and,
    over HTTP, sent in the same session);
  - 2026-07-28 HTTP: the client closing the call's response stream.

  What the spec says a server must not take as a cancellation is logged but
  ignored: a closed stream in a 2025-11-25 session ("Disconnection SHOULD NOT
  be interpreted as the client cancelling its request"), a POSTed
  ``notifications/cancelled`` under 2026-07-28 HTTP ("No
  notifications/cancelled message is required or expected"), and a
  ``requestId`` this server never received or already answered ("MAY ignore
  [...] if the referenced request is unknown").
* ``echo {message}``.

The spy is strict about cancellation and deliberately lenient about the
rest: it answers requests without the full 2026-07-28 ``_meta`` envelope,
with unknown protocol versions or cursors, and loosely typed tool arguments,
because it has to take whatever an intermediary forwards in order to observe
it. It is not a conformance reference: the conformance checks run against it
would report its leniency (only malformed JSON-RPC envelopes are rejected).

Every event is appended to ``--log`` (or ``$MCPT_SPY_LOG``) as one JSON line
written with a single ``O_APPEND`` write, so several spy processes (one per
session, as many bridges spawn them) can share one file. All events carry
``t`` (UNIX time), ``pid`` and ``ev``:

* ``start``      transport, era
* ``request``    method, id, era, session
* ``call-start`` id, tag, seconds, era, transport, session
* ``tick``       tag (every 0.25 s while the call works)
* ``cancel``     via (notification | stream-closed), requestId, effective,
  tag (of the in-flight call it names, if any), why (when not effective)
* ``call-end``   id, tag, how (completed | cancelled), after, delivered
* ``exit``       why (stdin-eof | signal), inflight (tags still working)

The ``tag`` is chosen by the tester and travels in the tool arguments, so a
call can be recognised whatever id the intermediary gave it.
"""

from __future__ import annotations

import argparse
import json
import os
import select
import signal
import socket
import sys
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MODERN = "2026-07-28"
LEGACY = ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"]
PV = "io.modelcontextprotocol/protocolVersion"
SERVER_INFO = {"name": "mcp-tester-spy", "version": "0.1.0"}
MARKER = "[mcp-tester spy]"
TICK = 0.25
POLL = 0.05
DEFAULT_SECONDS = 6.0

TOOLS = [
    {"name": "slow",
     "description": f"{MARKER} Works for `seconds` seconds, then answers. Stops when the call is cancelled.",
     "inputSchema": {"type": "object", "additionalProperties": False,
                     "properties": {"seconds": {"type": "number", "minimum": 0, "maximum": 120},
                                    "tag": {"type": "string", "maxLength": 200}}}},
    {"name": "echo", "description": f"{MARKER} Echoes `message`.",
     "inputSchema": {"type": "object", "additionalProperties": False,
                     "properties": {"message": {"type": "string"}}, "required": ["message"]}},
]


class Log:
    def __init__(self, path: str | None):
        self.fd = None
        if path:
            try:
                self.fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o644)
            except OSError as e:  # e.g. an image run without the log mounted: still serve, unobserved
                print(f"mcp-tester spy: cannot open the log {path}: {e}", file=sys.stderr, flush=True)

    def __call__(self, ev: str, **kw) -> None:
        if self.fd is None:
            return
        rec = {"t": round(time.time(), 3), "pid": os.getpid(), "ev": ev, **kw}
        try:
            os.write(self.fd, (json.dumps(rec, separators=(",", ":"), default=str) + "\n").encode())
        except OSError:
            pass


def is_modern(params) -> bool:
    meta = params.get("_meta") if isinstance(params, dict) else None
    return isinstance(meta, dict) and isinstance(meta.get(PV), str)


def valid_id(i) -> bool:
    return isinstance(i, str) or (isinstance(i, int) and not isinstance(i, bool))


def ok(rid, result: dict, era: str, cacheable: bool = False) -> dict:
    if era == "modern":
        result = {**result, "resultType": "complete", "_meta": {"io.modelcontextprotocol/serverInfo": SERVER_INFO}}
        if cacheable:
            result.update(ttlMs=0, cacheScope="private")
    return {"jsonrpc": "2.0", "id": rid, "result": result}


def err(rid, code: int, message: str, data=None) -> dict:
    e = {"code": code, "message": message}
    if data is not None:
        e["data"] = data
    return {"jsonrpc": "2.0", "id": rid, "error": e}


def envelope_problem(msg: dict):
    """``"response"`` for a client response (nothing to do), an error to
    answer for an invalid envelope, or None for a request/notification."""
    if "method" not in msg and ("result" in msg or "error" in msg):
        return "response"
    has_id = "id" in msg
    rid = msg.get("id") if valid_id(msg.get("id")) else None
    if msg.get("jsonrpc") != "2.0" or not isinstance(msg.get("method"), str):
        return err(rid, -32600, "Invalid Request")
    if has_id and not valid_id(msg["id"]):
        return err(None, -32600, "Invalid Request: id must be a string or an integer")
    if has_id and "params" in msg and not isinstance(msg["params"], dict):
        return err(rid, -32602, "Invalid params: params must be an object")
    return None


class Call:
    def __init__(self, key, rid, tag, seconds: float, era: str, session: str | None):
        self.key, self.rid, self.tag, self.seconds, self.era, self.session = key, rid, tag, seconds, era, session
        self.cancelled = threading.Event()


class Spy:
    """Protocol logic shared by both transports."""

    def __init__(self, era: str, log: Log, transport: str):
        self.era_mode, self.log, self.transport = era, log, transport
        self.lock = threading.Lock()
        self.inflight: dict[tuple, Call] = {}

    # --------------------------------------------------------------- eras
    def era_of(self, method: str, params) -> str:
        if self.era_mode != "dual":
            return self.era_mode
        if method == "initialize" and not is_modern(params):
            return "legacy"
        return "modern" if is_modern(params) or method == "server/discover" else "legacy"

    def answer(self, rid, method: str, params, era: str) -> dict:
        """Answer every request except tools/call slow (handled by the transports)."""
        if method == "initialize":
            requested = params.get("protocolVersion") if isinstance(params, dict) else None
            if era == "modern" and is_modern(params):
                return err(rid, -32601, "Method not found: initialize (removed in 2026-07-28)")
            if era == "modern":  # a handshake sent to a server that only speaks 2026-07-28
                return err(rid, -32022, "Unsupported protocol version",
                           {"supported": [MODERN], "requested": requested})
            version = requested if requested in LEGACY else LEGACY[0]
            return ok(rid, {"protocolVersion": version, "capabilities": {"tools": {}}, "serverInfo": SERVER_INFO},
                      "legacy")
        if method == "server/discover" and self.era_mode != "legacy":
            return ok(rid, {"supportedVersions": [MODERN], "capabilities": {"tools": {}}}, "modern", cacheable=True)
        if method == "ping" and era == "legacy":
            return ok(rid, {}, era)
        if method == "tools/list":
            return ok(rid, {"tools": TOOLS}, era, cacheable=True)
        if method == "tools/call":
            name = params.get("name") if isinstance(params, dict) else None
            args = params.get("arguments") if isinstance(params, dict) else None
            if name == "echo" and isinstance(args, dict) and isinstance(args.get("message"), str):
                return ok(rid, {"content": [{"type": "text", "text": args["message"]}]}, era)
            return err(rid, -32602, f"unknown tool or invalid arguments: {name!r}")
        return err(rid, -32601, f"Method not found: {method}")

    @staticmethod
    def slow_args(method: str, params) -> tuple[float, str | None] | None:
        if method != "tools/call" or not isinstance(params, dict) or params.get("name") != "slow":
            return None
        args = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
        s = args.get("seconds", DEFAULT_SECONDS)
        seconds = float(s) if isinstance(s, (int, float)) and not isinstance(s, bool) and 0 <= s <= 120 \
            else DEFAULT_SECONDS
        tag = args.get("tag") if isinstance(args.get("tag"), str) else None
        return seconds, tag

    # -------------------------------------------------------------- calls
    def begin(self, rid, seconds: float, tag, era: str, session: str | None) -> Call:
        # Without a session (stdio: one client per process; 2026-07-28 HTTP: one
        # stream per call, ids may repeat across clients) the key only has to
        # be unique; notifications look calls up by (session, id).
        unique = self.transport == "http" and session is None
        key = ("~" + uuid.uuid4().hex if unique else session or "", json.dumps(rid))
        call = Call(key, rid, tag, seconds, era, session)
        with self.lock:
            self.inflight[key] = call
        self.log("call-start", id=rid, tag=tag, seconds=seconds, era=era, transport=self.transport, session=session)
        return call

    def work(self, call: Call, poll=None) -> bool:
        """Run the slow call. True: completed; False: cancelled. ``poll()``
        (HTTP) is called every few milliseconds to notice a closed stream."""
        t0 = time.monotonic()
        end, next_tick = t0 + call.seconds, t0 + TICK
        try:
            while True:
                if call.cancelled.wait(POLL):
                    self.log("call-end", id=call.rid, tag=call.tag, how="cancelled",
                             after=round(time.monotonic() - t0, 3), delivered=False)
                    return False
                if poll is not None:
                    poll(call)
                now = time.monotonic()
                if now >= end:
                    return True
                if now >= next_tick:
                    self.log("tick", tag=call.tag)
                    next_tick += TICK
        finally:
            with self.lock:
                if self.inflight.get(call.key) is call:
                    del self.inflight[call.key]

    def completed(self, call: Call, delivered: bool) -> None:
        self.log("call-end", id=call.rid, tag=call.tag, how="completed", after=round(call.seconds, 3),
                 delivered=delivered)

    def cancel_notification(self, params, session: str | None, effective_if_known: bool = True,
                            why_not: str | None = None) -> None:
        rid = params.get("requestId") if isinstance(params, dict) else None
        key = (session or "", json.dumps(rid)) if valid_id(rid) else None
        with self.lock:
            call = self.inflight.get(key) if key else None
            if call is None and not effective_if_known and valid_id(rid):
                # Not a cancellation here; still say which in-flight call it names, for the diagnosis.
                call = next((c for c in self.inflight.values() if c.rid == rid and type(c.rid) is type(rid)), None)
        effective = call is not None and effective_if_known
        why = None
        if not effective:
            why = why_not if why_not else ("the requestId names no request in flight on this server"
                                           + (" in this session" if session else ""))
        self.log("cancel", via="notification", requestId=rid, effective=effective,
                 tag=call.tag if call else None, session=session, why=why)
        if effective:
            call.cancelled.set()

    def stream_closed(self, call: Call, effective: bool, why: str | None = None) -> None:
        self.log("cancel", via="stream-closed", requestId=call.rid, effective=effective, tag=call.tag,
                 session=call.session, why=why)
        if effective:
            call.cancelled.set()

    def inflight_tags(self) -> list:
        with self.lock:
            return [c.tag for c in self.inflight.values()]


# ------------------------------------------------------------------ stdio
def serve_stdio(spy: Spy) -> None:
    out_lock = threading.Lock()

    def write(obj) -> None:
        with out_lock:
            sys.stdout.buffer.write((json.dumps(obj, separators=(",", ":")) + "\n").encode())
            sys.stdout.buffer.flush()

    def run_slow(call: Call) -> None:
        if spy.work(call):
            spy.completed(call, delivered=True)
            write(ok(call.rid, {"content": [{"type": "text", "text": f"slow: done after {call.seconds}s"}]},
                     call.era))

    for line in sys.stdin.buffer:
        if not line.strip():
            continue
        try:
            msg = json.loads(line)
        except (ValueError, RecursionError):
            write(err(None, -32700, "Parse error"))
            continue
        if not isinstance(msg, dict):
            write(err(None, -32600, "Invalid Request"))
            continue
        problem = envelope_problem(msg)
        if problem == "response":
            continue  # a response from the client: nothing to do
        if problem is not None:
            write(problem)
            continue
        method, params, rid = msg["method"], msg.get("params"), msg.get("id")
        if "id" not in msg:
            if method == "notifications/cancelled":
                spy.cancel_notification(params, None)
            continue
        era = spy.era_of(method, params)
        spy.log("request", method=method, id=rid, era=era, session=None)
        slow = spy.slow_args(method, params)
        if slow is not None:
            call = spy.begin(rid, slow[0], slow[1], era, None)
            threading.Thread(target=run_slow, args=(call,), daemon=True).start()
            continue
        write(spy.answer(rid, method, params, era))
    spy.log("exit", why="stdin-eof", inflight=spy.inflight_tags())
    os._exit(0)


# ------------------------------------------------------------------- HTTP
class Handler(BaseHTTPRequestHandler):
    server_version = "mcp-tester-spy/0.1"

    def log_message(self, fmt, *args):
        pass

    @property
    def spy(self) -> Spy:
        return self.server.spy  # type: ignore[attr-defined]

    def send_json(self, status: int, obj, headers: dict | None = None) -> None:
        body = json.dumps(obj, separators=(",", ":")).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def send_empty(self, status: int, headers: dict | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Length", "0")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()

    def client_gone(self) -> bool:
        """Has the client closed its side of this connection? (It sent its
        whole request already, so readable + empty read means EOF.)"""
        try:
            r, _, _ = select.select([self.connection], [], [], 0)
            if not r:
                return False
            return self.connection.recv(1, socket.MSG_PEEK) == b""
        except (OSError, ValueError):
            return True

    def do_GET(self):
        self.send_empty(405, {"Allow": "POST" if self.spy.era_mode == "modern" else "POST, DELETE"})

    def do_DELETE(self):
        sid = self.headers.get("Mcp-Session-Id")
        if self.spy.era_mode == "modern" or sid is None:
            return self.send_empty(405, {"Allow": "POST"})
        with self.server.lock:  # type: ignore[attr-defined]
            known = self.server.sessions.pop(sid, None) is not None  # type: ignore[attr-defined]
        self.send_empty(200 if known else 404)

    def do_POST(self):
        try:
            self.handle_post()
        except (BrokenPipeError, ConnectionResetError):
            pass

    def handle_post(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        try:
            msg = json.loads(body)
        except (ValueError, RecursionError):
            return self.send_json(400, err(None, -32700, "Parse error"))
        if not isinstance(msg, dict):
            return self.send_json(400, err(None, -32600, "Invalid Request"))
        problem = envelope_problem(msg)
        if problem == "response":
            return self.send_empty(202)  # a response from the client
        if problem is not None:
            return self.send_json(400, problem)
        method, params, rid = msg["method"], msg.get("params"), msg.get("id")
        has_id = "id" in msg
        sid = self.headers.get("Mcp-Session-Id")
        spy = self.spy
        mode = spy.era_mode
        if mode == "modern":
            sid = None  # 2026-07-28 has no sessions: the header is ignored
        legacy = mode == "legacy" or sid is not None or (mode == "dual" and method == "initialize"
                                                         and not is_modern(params))
        era = "legacy" if legacy else "modern"
        if legacy and method != "initialize":
            with self.server.lock:  # type: ignore[attr-defined]
                known = sid is not None and sid in self.server.sessions  # type: ignore[attr-defined]
            if sid is None:
                return self.send_json(400, err(rid if has_id else None, -32000,
                                               "Bad Request: missing Mcp-Session-Id"))
            if not known:
                return self.send_json(404, err(rid if has_id else None, -32001, "Session not found"))
        if not has_id:
            if method == "notifications/cancelled":
                if legacy:
                    spy.cancel_notification(params, sid)
                else:
                    spy.cancel_notification(params, None, effective_if_known=False,
                                            why_not="2026-07-28 Streamable HTTP: closing the request's response "
                                                    "stream is the cancellation signal; a POSTed "
                                                    "notifications/cancelled is not expected and is ignored")
            return self.send_empty(202)
        spy.log("request", method=method, id=rid, era=era, session=sid)
        if legacy and method == "initialize":
            if sid is not None:
                return self.send_json(400, err(rid, -32600, "initialize inside an existing session"))
            resp = spy.answer(rid, method, params, "legacy")
            headers = {}
            if "result" in resp:
                new = uuid.uuid4().hex
                with self.server.lock:  # type: ignore[attr-defined]
                    self.server.sessions[new] = True  # type: ignore[attr-defined]
                headers["Mcp-Session-Id"] = new
            return self.send_json(200, resp, headers)
        slow = spy.slow_args(method, params)
        if slow is not None:
            return self.serve_slow(rid, slow, era, sid)
        resp = spy.answer(rid, method, params, era)
        status = 200  # 2025-11-25 answers JSON-RPC errors in-band
        if era == "modern" and "error" in resp:
            status = 404 if resp["error"]["code"] == -32601 else 400
        self.send_json(status, resp)

    def serve_slow(self, rid, slow, era: str, sid: str | None) -> None:
        spy = self.spy
        call = spy.begin(rid, slow[0], slow[1], era, sid)
        sse = "text/event-stream" in (self.headers.get("Accept") or "")
        if sse:  # headers now, the result (if any) at the end
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-cache")
            self.end_headers()
            self.wfile.flush()
        closed = [False]

        def poll(c: Call) -> None:
            if closed[0] or not self.client_gone():
                return
            closed[0] = True
            if era == "modern":
                spy.stream_closed(c, effective=True)
            else:
                spy.stream_closed(c, effective=False,
                                  why="2025-11-25: disconnection SHOULD NOT be interpreted as the client "
                                      "cancelling its request; to cancel, the client SHOULD send notifications/cancelled")
        if not spy.work(call, poll):
            return  # cancelled: no response; ending the stream closes the connection
        resp = ok(rid, {"content": [{"type": "text", "text": f"slow: done after {call.seconds}s"}]}, era)
        delivered = not closed[0]
        try:
            if sse:
                self.wfile.write(f"event: message\ndata: {json.dumps(resp, separators=(',', ':'))}\n\n".encode())
                self.wfile.flush()
            else:
                self.send_json(200, resp)
        except OSError:
            delivered = False
        spy.completed(call, delivered=delivered)


class _HttpServer(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 128  # the default (5) resets bursts of connections


def serve_http(spy: Spy, host: str, port: int) -> None:
    httpd = _HttpServer((host, port), Handler)
    httpd.spy = spy  # type: ignore[attr-defined]
    httpd.sessions = {}  # type: ignore[attr-defined]
    httpd.lock = threading.Lock()  # type: ignore[attr-defined]
    print(f"mcp-tester spy listening on http://{host}:{httpd.server_address[1]}/mcp", file=sys.stderr, flush=True)
    httpd.serve_forever()


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description="mcp-tester spy MCP server")
    ap.add_argument("--log", default=os.environ.get("MCPT_SPY_LOG"), help="JSON-lines event log (append)")
    ap.add_argument("--transport", choices=["stdio", "http"], default="stdio")
    ap.add_argument("--era", choices=["dual", "modern", "legacy"], default=os.environ.get("MCPT_SPY_ERA") or "dual")
    ap.add_argument("--host", default=os.environ.get("HOST") or "127.0.0.1")
    ap.add_argument("--port", type=int, default=int(os.environ.get("PORT") or 0))
    a = ap.parse_args(argv)
    log = Log(a.log)
    spy = Spy(a.era, log, a.transport)

    def on_signal(signum, _frame):
        log("exit", why="signal", signal=signum, inflight=spy.inflight_tags())
        os._exit(0)

    signal.signal(signal.SIGTERM, on_signal)
    signal.signal(signal.SIGINT, on_signal)
    log("start", transport=a.transport, era=a.era)
    if a.transport == "http":
        serve_http(spy, a.host, a.port)
    else:
        serve_stdio(spy)


if __name__ == "__main__":
    main()
