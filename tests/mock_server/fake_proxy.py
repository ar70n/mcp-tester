#!/usr/bin/env python3
"""A small MCP proxy with switchable, deliberate cancellation bugs: the oracle
for the cancel.through-intermediary checks (as buggy_server.py is for the
others).

    python fake_proxy.py --front stdio|http [--port N] (--back-cmd CMD | --back-url URL) [--bugs b1,b2] [--int-ids]

It passes messages through in whatever era the client speaks (2025-11-25 or
2026-07-28), giving every request its own backend id (``fp-N``, or 1, 2, 3...
with ``--int-ids``, as many real proxies number them) and mapping responses
back, like real proxies do. Without bugs it cancels correctly: a
client cancellation (notifications/cancelled on stdio and 2025-11-25 HTTP, a
closed response stream on 2026-07-28 HTTP) becomes a cancellation of the
backend call in the form the backend's transport expects (notifications/
cancelled with the backend id on stdio and 2025-11-25 HTTP, closing the call's
stream on 2026-07-28 HTTP). Standard library only.
"""

from __future__ import annotations

import argparse
import http.client
import itertools
import json
import os
import queue
import select
import shlex
import socket
import subprocess
import sys
import threading
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

BUGS = {
    "untranslated-cancel": "forwards the client's notifications/cancelled unchanged: the client's id, not the "
                           "backend's (the ToolHive streamable proxy before its fix)",
    "drop-cancel": "never passes a cancellation on",
    "notify-modern-http": "cancels a call to a 2026-07-28 HTTP backend by POSTing notifications/cancelled instead "
                          "of closing its stream (mcp-remote before 0.17.4)",
    "close-only-legacy": "cancels a call to a 2025-11-25 HTTP backend by closing its stream, without "
                         "notifications/cancelled",
    "forget-on-close": "2025-11-25 HTTP front: forgets a call when the client closes its stream, so the "
                       "notifications/cancelled that follows is dropped",
    "kill-backend": "stdio backend: cancels by killing the backend process",
    "cancel-to-new-backend": "stdio backend: writes the (translated) cancellation to a new backend process, not to "
                             "the one running the call (a backend process per request, as stateless gateways do)",
    "ping-error": "answers ping with an error, cancellations aside (a proxy that relays ping to a backend era "
                  "without it)",
}
PV = "io.modelcontextprotocol/protocolVersion"


def is_modern(msg: dict) -> bool:
    params = msg.get("params")
    meta = params.get("_meta") if isinstance(params, dict) else None
    return isinstance(meta, dict) and PV in meta


def key(i) -> str:
    return json.dumps(i)


class Call:
    """A client request forwarded to the backend."""

    def __init__(self, front_id, back_id: str | int, modern: bool):
        self.front_id, self.back_id, self.modern = front_id, back_id, modern
        self.q: queue.Queue = queue.Queue()  # messages for the client (ids restored); None ends the call
        self.sock: socket.socket | None = None  # HTTP backend: the connection carrying the call


class Proxy:
    def __init__(self, bugs: set, back_cmd: str | None, back_url: str | None, int_ids: bool = False):
        self.bugs, self.back_cmd, self.back_url, self.int_ids = bugs, back_cmd, back_url, int_ids
        self.ids = itertools.count(1)
        self.lock = threading.Lock()
        self.calls: dict[str | int, Call] = {}  # back id -> call
        self.child: subprocess.Popen | None = None
        self.wlock = threading.Lock()
        self.back_session: str | None = None  # 2025-11-25 HTTP backend session
        self.back_version: str | None = None

    # ------------------------------------------------------------ backend
    def forward(self, msg: dict) -> Call:
        n = next(self.ids)
        back_id = n if self.int_ids else f"fp-{n}"
        call = Call(msg["id"], back_id, is_modern(msg))
        if msg.get("method") == "ping" and "ping-error" in self.bugs:
            call.q.put({"jsonrpc": "2.0", "id": msg["id"], "error": {"code": -32601, "message": "Method not found"}})
            call.q.put(None)
            return call
        with self.lock:
            self.calls[back_id] = call
        out = dict(msg, id=back_id)
        if self.back_url:
            threading.Thread(target=self._post_call, args=(call, out), daemon=True).start()
        else:
            self._write_child(out)
        return call

    def notify(self, msg: dict) -> None:
        if self.back_url:
            self._post_notification(msg)
        else:
            self._write_child(msg)

    def deliver(self, obj) -> None:
        """A message from the backend: route a response to its call."""
        if not isinstance(obj, dict) or not ("result" in obj or "error" in obj):
            return
        with self.lock:
            call = self.calls.pop(obj.get("id"), None) if type(obj.get("id")) in (str, int) else None
        if call is not None:
            call.q.put(dict(obj, id=call.front_id))
            call.q.put(None)

    def cancel(self, call: Call) -> None:
        """Cancel ``call`` on the backend, the way the backend's transport and era define it."""
        with self.lock:
            self.calls.pop(call.back_id, None)
        call.q.put(None)  # the client's call ends without a response
        note = {"jsonrpc": "2.0", "method": "notifications/cancelled",
                "params": {"requestId": call.back_id, "reason": "cancelled by the client"}}
        if self.back_url:
            if call.modern:
                close = "notify-modern-http" not in self.bugs
            else:
                close = "close-only-legacy" in self.bugs
            if close:
                if call.sock is not None:
                    try:
                        call.sock.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass
            else:
                self._post_notification(note)
        elif "cancel-to-new-backend" in self.bugs:
            fresh = subprocess.Popen(shlex.split(self.back_cmd), stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
                                     stderr=subprocess.DEVNULL)
            fresh.stdin.write((json.dumps(note) + "\n").encode())
            fresh.stdin.close()  # the fresh process exits on EOF
        elif "kill-backend" in self.bugs:
            with self.wlock:
                if self.child is not None:
                    self.child.kill()
                    self.child = None
        else:
            self._write_child(note)

    def client_cancelled(self, calls: dict, msg: dict) -> None:
        """The client sent notifications/cancelled; ``calls`` are its in-flight calls (front id -> call)."""
        if "drop-cancel" in self.bugs:
            return
        if "untranslated-cancel" in self.bugs:
            self.notify(msg)
            return
        rid = (msg.get("params") or {}).get("requestId")
        call = calls.pop(key(rid), None)
        if call is not None:
            self.cancel(call)

    # stdio backend
    def _write_child(self, obj: dict) -> None:
        with self.wlock:
            if self.child is None or self.child.poll() is not None:
                self.child = subprocess.Popen(shlex.split(self.back_cmd), stdin=subprocess.PIPE,
                                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
                threading.Thread(target=self._read_child, args=(self.child,), daemon=True).start()
            try:
                self.child.stdin.write((json.dumps(obj) + "\n").encode())
                self.child.stdin.flush()
            except OSError:
                pass

    def _read_child(self, child: subprocess.Popen) -> None:
        for line in child.stdout:
            try:
                self.deliver(json.loads(line))
            except ValueError:
                pass

    # HTTP backend
    def _headers(self, msg: dict) -> dict:
        h = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
        if is_modern(msg):
            h["MCP-Protocol-Version"] = msg["params"]["_meta"][PV]
            if "id" in msg:
                h["Mcp-Method"] = msg["method"]
                name = (msg.get("params") or {}).get("name")
                if isinstance(name, str):
                    h["Mcp-Name"] = name
        elif msg.get("method") != "initialize":
            if self.back_session:
                h["Mcp-Session-Id"] = self.back_session
            if self.back_version:
                h["MCP-Protocol-Version"] = self.back_version
        return h

    def _connection(self) -> tuple[http.client.HTTPConnection, str]:
        u = urlsplit(self.back_url)
        return http.client.HTTPConnection(u.hostname, u.port, timeout=60), u.path or "/"

    def _post_call(self, call: Call, msg: dict) -> None:
        c, path = self._connection()
        try:
            c.request("POST", path, json.dumps(msg), self._headers(msg))
            call.sock = c.sock
            r = c.getresponse()
            if msg["method"] == "initialize" and r.getheader("Mcp-Session-Id"):
                self.back_session = r.getheader("Mcp-Session-Id")
            for obj in read_messages(r):
                if msg["method"] == "initialize" and isinstance(obj.get("result"), dict):
                    self.back_version = obj["result"].get("protocolVersion")
                self.deliver(obj)
        except (OSError, http.client.HTTPException, ValueError):
            pass
        finally:
            c.close()

    def _post_notification(self, msg: dict) -> None:
        c, path = self._connection()
        try:
            c.request("POST", path, json.dumps(msg), self._headers(msg))
            c.getresponse().read()
        except (OSError, http.client.HTTPException):
            pass
        finally:
            c.close()


def read_messages(r):
    if "text/event-stream" not in (r.getheader("Content-Type") or ""):
        data = r.read()
        if data.strip():
            yield json.loads(data)
        return
    data: list[str] = []
    for raw in iter(r.readline, b""):
        line = raw.decode().rstrip("\r\n")
        if line.startswith("data:"):
            data.append(line[5:].lstrip())
        elif line == "" and data:
            yield json.loads("\n".join(data))
            data = []


# ---------------------------------------------------------------- stdio front
def serve_stdio(proxy: Proxy) -> None:
    calls: dict[str, Call] = {}
    out = threading.Lock()

    def pump(call: Call) -> None:
        while (m := call.q.get()) is not None:
            with out:
                sys.stdout.write(json.dumps(m) + "\n")
                sys.stdout.flush()

    for line in sys.stdin:
        try:
            msg = json.loads(line)
        except ValueError:
            continue
        if not isinstance(msg, dict) or not isinstance(msg.get("method"), str):
            continue
        if "id" in msg:
            call = calls[key(msg["id"])] = proxy.forward(msg)
            threading.Thread(target=pump, args=(call,), daemon=True).start()
        elif msg["method"] == "notifications/cancelled":
            proxy.client_cancelled(calls, msg)
        else:
            proxy.notify(msg)
    if proxy.child is not None:
        proxy.child.kill()


# ----------------------------------------------------------------- HTTP front
class Front(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    @property
    def proxy(self) -> Proxy:
        return self.server.proxy  # type: ignore[attr-defined]

    def client_gone(self) -> bool:
        try:
            r, _, _ = select.select([self.connection], [], [], 0)
            return bool(r) and self.connection.recv(1, socket.MSG_PEEK) == b""
        except OSError:
            return True

    def reply(self, status: int, obj=None, headers: dict | None = None) -> None:
        body = json.dumps(obj).encode() if obj is not None else b""
        self.send_response(status)
        if obj is not None:
            self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self.reply(405)

    def do_DELETE(self):
        self.reply(405)

    def do_POST(self):
        msg = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"null")
        if not isinstance(msg, dict) or not isinstance(msg.get("method"), str):
            return self.reply(202)
        sessions = self.server.sessions  # type: ignore[attr-defined]
        sid = self.headers.get("Mcp-Session-Id")
        calls = sessions.get(sid, {}) if sid else {}
        if "id" not in msg:
            if msg["method"] == "notifications/cancelled":
                self.proxy.client_cancelled(calls, msg)
            else:
                self.proxy.notify(msg)
            return self.reply(202)
        call = self.proxy.forward(msg)
        if msg["method"] == "initialize" and not is_modern(msg):
            m = call.q.get(timeout=30)
            new = uuid.uuid4().hex
            sessions[new] = {}
            return self.reply(200, m, {"Mcp-Session-Id": new})
        if sid:
            calls[key(msg["id"])] = call
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.end_headers()
        self.wfile.flush()
        while True:
            try:
                m = call.q.get(timeout=0.05)
            except queue.Empty:
                if not self.client_gone():
                    continue
                if call.modern:  # 2026-07-28: the closed stream is the cancellation
                    if "drop-cancel" not in self.proxy.bugs:
                        self.proxy.cancel(call)
                elif "forget-on-close" in self.proxy.bugs:
                    calls.pop(key(msg["id"]), None)
                return  # 2025-11-25: a disconnection is not a cancellation
            if m is None:
                return
            self.wfile.write(f"event: message\ndata: {json.dumps(m)}\n\n".encode())
            self.wfile.flush()


class _Server(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 128


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--front", choices=["stdio", "http"], default="stdio")
    ap.add_argument("--port", type=int, default=int(os.environ.get("PORT") or 0))
    ap.add_argument("--back-cmd")
    ap.add_argument("--back-url")
    ap.add_argument("--bugs", default="")
    ap.add_argument("--int-ids", action="store_true", help="number backend requests 1, 2, 3... instead of fp-N")
    a = ap.parse_args()
    bugs = {b for b in a.bugs.split(",") if b}
    if bugs - set(BUGS) or not (a.back_cmd or a.back_url):
        sys.exit(f"unknown bugs {bugs - set(BUGS)} or no backend")
    proxy = Proxy(bugs, a.back_cmd, a.back_url, a.int_ids)
    if a.front == "stdio":
        return serve_stdio(proxy)
    httpd = _Server(("127.0.0.1", a.port), Front)
    httpd.proxy = proxy  # type: ignore[attr-defined]
    httpd.sessions = {}  # type: ignore[attr-defined]
    httpd.serve_forever()


if __name__ == "__main__":
    main()
