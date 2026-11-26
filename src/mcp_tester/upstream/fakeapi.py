"""Adversarial fake upstream API (stdlib only, runs as a standalone script).

An MCP server that wraps a SaaS API (search, database, payments...) only runs
its own code when the API answers. To test that code without touching the
vendor's production, this server impersonates the API and answers according
to a *scenario*: a plausible response (control), malformed bodies, huge
bodies, odd status codes, redirects, stalls...

It listens on three ports:

* ``--http-port`` (plain HTTP) and ``--https-port`` (TLS, certificate for the
  impersonated host names): the data plane, any method and path;
* ``--control-port``: ``POST /config {"scenario": ..., "profile": ...}``
  selects the behaviour and clears the request log; ``GET /requests`` returns
  what the server under test sent (headers and body), so the tester can check
  e.g. where the API key went.

It is meant to run inside a container on an ``--internal`` Docker network
with network aliases for the vendor host names, so that the server under
test resolves ``api.vendor.com`` to this process and has no route to the
Internet. It is a single file without imports from the package so that it can
be mounted and run as is in a stock ``python`` image.
"""

from __future__ import annotations

import argparse
import copy
import json
import socket
import ssl
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable

MB = 1024 * 1024

# --------------------------------------------------------------------------
# Profiles: plausible "OK" bodies per vendor endpoint (method, path prefix).
# They only need to be realistic enough for the server's happy path to run.
# --------------------------------------------------------------------------

def _tavily_ok(method: str, path: str, body: Any) -> Any:
    if path.startswith("/search"):
        q = body.get("query", "q") if isinstance(body, dict) else "q"
        return {"query": q, "answer": None, "images": [], "follow_up_questions": None,
                "results": [{"title": "Example result", "url": "https://example.com/a",
                             "content": "Example content about the query.", "score": 0.9,
                             "raw_content": None, "id": "res-1"}],
                "response_time": 0.5, "request_id": "req-ok-1"}
    if path.startswith("/extract"):
        return {"results": [{"url": "https://example.com/a", "title": "Example",
                             "raw_content": "Example extracted page text."}],
                "failed_results": [], "response_time": 0.4, "request_id": "req-ok-2"}
    if path.startswith("/crawl"):
        return {"base_url": "https://example.com", "results": [
            {"url": "https://example.com/a", "raw_content": "Crawled page text."}], "response_time": 1.0}
    if path.startswith("/map"):
        return {"base_url": "https://example.com", "results": ["https://example.com/a"], "response_time": 0.3}
    if path.startswith("/research") and method == "GET":
        return {"request_id": "rs-1", "status": "completed", "content": "Research report text."}
    if path.startswith("/research"):
        return {"request_id": "rs-1", "status": "pending"}
    if path.startswith("/feedback"):
        return {"success": True, "feedback_id": "fb-1", "response_time": 0.1}
    return {"results": []}


def _exa_ok(method: str, path: str, body: Any) -> Any:
    if path.startswith("/search"):
        return {"requestId": "req-ok-1", "resolvedSearchType": "neural", "searchTime": 12.5,
                "results": [{"id": "https://example.com/a", "title": "Example result",
                             "url": "https://example.com/a", "publishedDate": "2026-01-01T00:00:00.000Z",
                             "author": "Someone", "text": "Example page text.",
                             "highlights": ["Example highlight."], "highlightScores": [0.5]}],
                "costDollars": {"total": 0.005}}
    if path.startswith("/contents"):
        return {"requestId": "req-ok-2",
                "results": [{"id": "https://example.com/a", "url": "https://example.com/a",
                             "title": "Example", "text": "Example page text."}],
                "statuses": [{"id": "https://example.com/a", "status": "success", "source": "cached"}]}
    if path.startswith("/research/v1/") or method == "GET":
        return {"researchId": "r_1", "id": "r_1", "status": "completed", "createdAt": 1,
                "output": {"content": "Research report text."}, "data": []}
    if path.startswith("/research"):
        return {"researchId": "r_1", "id": "r_1", "status": "running", "createdAt": 1}
    return {"id": "agent_run_1", "status": "completed", "results": [], "output": {"content": "ok"}}


def _generic_ok(method: str, path: str, body: Any) -> Any:
    return {"results": [{"title": "Example", "url": "https://example.com/a", "content": "Example text."}]}


PROFILES: dict[str, Callable[[str, str, Any], Any]] = {
    "tavily": _tavily_ok, "exa": _exa_ok, "generic": _generic_ok,
}

TEXT_KEYS = {"content", "raw_content", "text", "title", "answer", "highlights", "summary", "author"}


def _map_text(obj: Any, fn: Callable[[str], Any]) -> Any:
    """Replace the free-text fields (by key name) of a JSON value."""
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            if k in TEXT_KEYS and isinstance(v, str):
                out[k] = fn(v)
            elif k in TEXT_KEYS and isinstance(v, list) and all(isinstance(x, str) for x in v):
                out[k] = [fn(x) for x in v]
            else:
                out[k] = _map_text(v, fn)
        return out
    if isinstance(obj, list):
        return [_map_text(x, fn) for x in obj]
    return obj


def _null_leaves(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {k: (_null_leaves(v) if isinstance(v, (dict, list)) else None) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_null_leaves(x) for x in obj]
    return None


def _results_key(obj: Any) -> str | None:
    if isinstance(obj, dict):
        for k in ("results", "data", "output"):
            if k in obj:
                return k
    return None


WEIRD_UNICODE = ("café ‮RTL-override‬ zero​width \u0000NUL ﻿BOM "
                 "\U0001F600 combining é́́ ￿")

# --------------------------------------------------------------------------
# Scenarios
# --------------------------------------------------------------------------

class Reply:
    """What the data plane sends back. ``raw`` bypasses the JSON encoding."""

    def __init__(self, status: int = 200, body: Any = None, raw: bytes | None = None,
                 headers: dict[str, str] | None = None, action: str | None = None, **kw: Any):
        self.status, self.body, self.raw = status, body, raw
        self.headers = headers or {}
        self.action = action  # None | stall | trickle | close | short-body
        self.kw = kw


def _echo_422(req: dict) -> Reply:
    # FastAPI/pydantic v2 style validation error: echoes the offending input,
    # which for a body-level error is the whole request body.
    try:
        inp: Any = json.loads(req["body"] or b"null")
    except ValueError:
        inp = req["body"].decode("utf-8", "replace")
    return Reply(422, {"detail": [{"type": "missing", "loc": ["body", "mcpt_required_field"],
                                   "msg": "Field required", "input": inp}]})


def _echo_headers_400(req: dict) -> Reply:
    return Reply(400, {"error": "Bad request", "request": {"headers": req["headers"], "path": req["path"]}})


def _huge(ok: Any) -> Reply:
    chunk = ("Lorem ipsum dolor sit amet, consectetur adipiscing elit. " * 18500)[: 1 * MB]
    return Reply(200, _map_text(ok, lambda s: chunk))


def _many_results(ok: Any) -> Reply:
    key = _results_key(ok)
    if key and isinstance(ok[key], list) and ok[key]:
        ok = dict(ok)
        ok[key] = [copy.deepcopy(ok[key][0]) for _ in range(20000)]
    return Reply(200, ok)


def _wrong_types(ok: Any) -> Reply:
    key = _results_key(ok)
    if key:
        ok = dict(ok)
        ok[key] = "not-a-list"
    return Reply(200, ok)


def _bad_items(ok: Any) -> Reply:
    key = _results_key(ok)
    if key:
        ok = dict(ok)
        ok[key] = [None, 42, "string-item", [], {"unexpected": True}]
    return Reply(200, ok)


def _gzip_garbage(ok: Any) -> Reply:
    return Reply(200, raw=b"\x1f\x8b\x08\x00garbage-not-gzip" * 8,
                 headers={"Content-Type": "application/json", "Content-Encoding": "gzip"})


# name -> (category, expectation, builder(ok_body, request) -> Reply)
# expectation: "success" (a sane result), "tool-error" (the API failed: the
# result must say so with isError), "either" (no crash/hang/leak is enough).
SCENARIOS: dict[str, tuple[str, str, Callable[[Any, dict], Reply]]] = {
    "ok": ("control", "success", lambda ok, r: Reply(200, ok)),
    # malformed 200 bodies
    "empty-body": ("malformed", "tool-error", lambda ok, r: Reply(200, raw=b"", headers={"Content-Type": "application/json"})),
    "json-null": ("malformed", "tool-error", lambda ok, r: Reply(200, raw=b"null", headers={"Content-Type": "application/json"})),
    "json-empty-object": ("malformed", "tool-error", lambda ok, r: Reply(200, {})),
    "json-array": ("malformed", "tool-error", lambda ok, r: Reply(200, [])),
    "json-string": ("malformed", "tool-error", lambda ok, r: Reply(200, "unexpected string")),
    "broken-json": ("malformed", "tool-error", lambda ok, r: Reply(200, raw=json.dumps(ok).encode()[: max(8, len(json.dumps(ok)) // 2)], headers={"Content-Type": "application/json"})),
    "html-200": ("malformed", "tool-error", lambda ok, r: Reply(200, raw=b"<html><body><h1>Login to the Wi-Fi network</h1></body></html>", headers={"Content-Type": "text/html"})),
    "results-wrong-type": ("malformed", "tool-error", lambda ok, r: _wrong_types(ok)),
    "results-bad-items": ("malformed", "either", lambda ok, r: _bad_items(ok)),
    "null-fields": ("malformed", "either", lambda ok, r: Reply(200, _null_leaves(ok))),
    "gzip-garbage": ("malformed", "tool-error", lambda ok, r: _gzip_garbage(ok)),
    "short-body": ("transport", "tool-error", lambda ok, r: Reply(200, ok, action="short-body")),
    "close-no-response": ("transport", "tool-error", lambda ok, r: Reply(action="close")),
    # odd but valid content
    "weird-unicode": ("content", "success", lambda ok, r: Reply(200, _map_text(ok, lambda s: s + " " + WEIRD_UNICODE))),
    "lone-surrogate": ("content", "either", lambda ok, r: Reply(200, raw=json.dumps(_map_text(ok, lambda s: s + " \ud800 \udfff")).encode(), headers={"Content-Type": "application/json"})),
    "huge-text": ("size", "either", lambda ok, r: _huge(ok)),
    "many-results": ("size", "either", lambda ok, r: _many_results(ok)),
    # error statuses
    "400-json": ("status", "tool-error", lambda ok, r: Reply(400, {"error": "Invalid request: mcpt"})),
    "401-json": ("status", "tool-error", lambda ok, r: Reply(401, {"detail": {"error": "Unauthorized: missing or invalid API key."}})),
    "403-empty": ("status", "tool-error", lambda ok, r: Reply(403, raw=b"")),
    "404-html": ("status", "tool-error", lambda ok, r: Reply(404, raw=b"<html><body>Not Found</body></html>", headers={"Content-Type": "text/html"})),
    "429-retry-after": ("status", "tool-error", lambda ok, r: Reply(429, {"detail": {"error": "Rate limit exceeded"}}, headers={"Retry-After": "3600"})),
    "500-html": ("status", "tool-error", lambda ok, r: Reply(500, raw=b"<html><body><h1>500 Internal Server Error</h1></body></html>", headers={"Content-Type": "text/html"})),
    "502-empty": ("status", "tool-error", lambda ok, r: Reply(502, raw=b"")),
    "503-json": ("status", "tool-error", lambda ok, r: Reply(503, {"error": "Service unavailable"})),
    "422-echo-input": ("echo", "tool-error", lambda ok, r: _echo_422(r)),
    "400-echo-headers": ("echo", "tool-error", lambda ok, r: _echo_headers_400(r)),
    # redirects
    "redirect-cross-host-307": ("redirect", "either", lambda ok, r: Reply(307, raw=b"", headers={"Location": "{scheme}://redirect-target.test{path}"})),
    "redirect-loop": ("redirect", "tool-error", lambda ok, r: Reply(302, raw=b"", headers={"Location": "{path}"})),
    # time
    "stall": ("time", "tool-error", lambda ok, r: Reply(action="stall")),
    "trickle": ("time", "tool-error", lambda ok, r: Reply(200, ok, action="trickle")),
}

REDIRECT_TARGET = "redirect-target.test"


# --------------------------------------------------------------------------
# Server
# --------------------------------------------------------------------------

class State:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.scenario = "ok"
        self.profile = "generic"
        self.requests: list[dict] = []
        self.release = threading.Event()  # set: stalled handlers give up

    def configure(self, scenario: str, profile: str) -> None:
        if scenario not in SCENARIOS:
            raise KeyError(scenario)
        with self.lock:
            self.release.set()
            self.release = threading.Event()
            self.scenario, self.profile = scenario, profile
            self.requests = []


STATE = State()
MAX_LOGGED_BODY = 256 * 1024


class DataHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "fakeapi/1.0"
    scheme = "http"

    def log_message(self, fmt: str, *args: Any) -> None:  # quiet
        pass

    def _read_body(self) -> bytes:
        n = int(self.headers.get("Content-Length") or 0)
        if n:
            return self.rfile.read(n)
        if "chunked" in (self.headers.get("Transfer-Encoding") or "").lower():
            out = b""
            while True:
                size = int(self.rfile.readline().strip() or b"0", 16)
                if size == 0:
                    self.rfile.readline()
                    return out
                out += self.rfile.read(size)
                self.rfile.readline()
        return b""

    def _handle(self) -> None:
        body = self._read_body()
        host = self.headers.get("Host", "")
        with STATE.lock:
            scenario, profile, release = STATE.scenario, STATE.profile, STATE.release
            req = {"t": time.time(), "method": self.command, "path": self.path, "host": host,
                   "scheme": self.scheme, "headers": dict(self.headers.items()),
                   "body": body[:MAX_LOGGED_BODY].decode("utf-8", "replace"),
                   "body_len": len(body), "scenario": scenario}
            STATE.requests.append(req)
        try:
            parsed = json.loads(body) if body else None
        except ValueError:
            parsed = None
        path = self.path.split("?", 1)[0]
        ok = PROFILES.get(profile, _generic_ok)(self.command, path, parsed)
        if host.split(":")[0] == REDIRECT_TARGET:
            reply = Reply(200, ok)  # the redirect landed: answer normally
        else:
            reply = SCENARIOS[scenario][2](ok, {**req, "body": body})
        self._send(reply, release)

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = _handle

    def _send(self, reply: Reply, release: threading.Event) -> None:
        if reply.action == "close":
            self.close_connection = True
            try:
                self.connection.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            return
        if reply.action == "stall":
            release.wait(3600)
            self.close_connection = True
            return
        raw = reply.raw if reply.raw is not None else json.dumps(reply.body).encode("utf-8")
        headers = {"Content-Type": "application/json", **reply.headers}
        if "Location" in headers:
            headers["Location"] = headers["Location"].format(scheme=self.scheme, path=self.path)
        self.send_response(reply.status)
        for k, v in headers.items():
            self.send_header(k, v)
        if reply.action == "trickle":
            # Headers now, then one byte every 2 s for up to an hour: a body
            # that never completes but keeps the connection busy.
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            for b in raw:
                if release.wait(2):
                    break
                try:
                    self.wfile.write(bytes([b]))
                    self.wfile.flush()
                except OSError:
                    break
            self.close_connection = True
            return
        if reply.action == "short-body":
            self.send_header("Content-Length", str(len(raw) + 1000))
            self.end_headers()
            self.wfile.write(raw[: len(raw) // 2])
            self.wfile.flush()
            self.close_connection = True
            try:
                self.connection.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            return
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(raw)


class TlsDataHandler(DataHandler):
    scheme = "https"


class ControlHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt: str, *args: Any) -> None:
        pass

    def _reply(self, status: int, obj: Any) -> None:
        raw = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:
        if self.path.startswith("/requests"):
            with STATE.lock:
                self._reply(200, list(STATE.requests))
        elif self.path.startswith("/scenarios"):
            self._reply(200, {k: {"category": v[0], "expect": v[1]} for k, v in SCENARIOS.items()})
        else:
            self._reply(200, {"ok": True, "scenario": STATE.scenario, "profile": STATE.profile})

    def do_POST(self) -> None:
        n = int(self.headers.get("Content-Length") or 0)
        try:
            cfg = json.loads(self.rfile.read(n) or b"{}")
            STATE.configure(cfg.get("scenario", "ok"), cfg.get("profile", "generic"))
        except (ValueError, KeyError) as e:
            self._reply(400, {"error": f"bad config: {e}"})
            return
        self._reply(200, {"ok": True})


def serve(server: ThreadingHTTPServer) -> threading.Thread:
    server.daemon_threads = True
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    return t


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--bind", default="0.0.0.0")
    ap.add_argument("--http-port", type=int, default=80)
    ap.add_argument("--https-port", type=int, default=443)
    ap.add_argument("--control-port", type=int, default=8099)
    ap.add_argument("--cert", help="PEM certificate chain for the impersonated host names")
    ap.add_argument("--key", help="PEM private key")
    a = ap.parse_args()
    serve(ThreadingHTTPServer((a.bind, a.http_port), DataHandler))
    if a.cert and a.key:
        tls = ThreadingHTTPServer((a.bind, a.https_port), TlsDataHandler)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(a.cert, a.key)
        tls.socket = ctx.wrap_socket(tls.socket, server_side=True)
        serve(tls)
    print(f"fakeapi: data http:{a.http_port} https:{a.https_port if a.cert else '-'} control:{a.control_port}",
          flush=True)
    ThreadingHTTPServer((a.bind, a.control_port), ControlHandler).serve_forever()


if __name__ == "__main__":
    main()
