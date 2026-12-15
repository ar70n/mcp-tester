#!/usr/bin/env python3
"""A small MCP server over stdio with *switchable, deliberate bugs*.

Without ``--bugs`` it aims to be fully conformant, so running mcp-tester
against it must produce no findings (no false positives). Each bug flag
injects one known defect that mcp-tester must detect (no false negatives).

    python buggy_server.py [--era modern|legacy|dual] [--bugs bug1,bug2,...]
    python buggy_server.py --transport http --port N [--era ...] [--bugs ...] [--resumable]

Only the standard library is used, so the server is independent of any MCP
SDK. It is intentionally simple and readable rather than fast.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import sys
import threading
import time

MODERN = "2026-07-28"
LEGACY_SUPPORTED = ["2025-11-25", "2025-06-18", "2025-03-26"]
SERVER_INFO = {"name": "buggy-mock", "version": "0.1.0"}

BUGS = {
    # framing / transport
    "stdout-pollution": "prints a banner to stdout at start-up",
    "split-read": "parses each read() chunk as a message instead of each line",
    "no-exit-on-eof": "keeps running after stdin is closed",
    "server-request": "sends a JSON-RPC request (roots/list) to the client in the modern era",
    # JSON-RPC base
    "no-parse-error": "silently ignores invalid JSON",
    "wrong-code-unknown-method": "answers unknown methods with -32603 instead of -32601",
    "malformed-error": "error objects carry the code as a string",
    "wrong-id": "answers tools/list with a different id",
    "duplicate-response": "answers tools/list twice",
    "respond-to-notifications": "answers notifications with a result",
    "drop-extra-fields": "silently drops requests that have unknown top-level members",
    "concurrency-mixup": "answers concurrent tools/list requests with each other's ids",
    # crashes and hangs
    "crash-on-surrogate": "exits when a request contains a lone surrogate",
    "crash-on-deep-nesting": "exits on deeply nested JSON (unhandled RecursionError)",
    "crash-on-invalid-args": "exits when 'add' gets a non-integer argument",
    "hang-on-big-int": "stops answering anything when 'add' gets a >= 1000",
    "bad-pagination": "exits on an invalid cursor",
    "cancel-crash": "exits on a cancellation for an unknown request",
    # MCP semantics
    "missing-result-type": "omits resultType",
    "missing-cache-hints": "omits ttlMs/cacheScope",
    "accept-unsupported-version": "serves requests declaring an unknown protocol version",
    "accept-missing-meta": "serves requests without the required _meta fields",
    "era-flip": "dual era: a notification without _meta switches the process to legacy",
    "invalid-input-schema": "exposes a tool whose inputSchema is not a valid JSON Schema",
    "invalid-output": "'add' returns structuredContent that violates its outputSchema",
    "unknown-tool-success": "calling an unknown tool returns a success result",
    "ignore-cancel": "a cancelled 'sleep' still sends its result",
    "head-of-line": "'sleep' blocks the whole server while it runs",
    "legacy-echo-version": "initialize echoes back unsupported protocol versions",
    "crash-before-initialized": "exits on a request between the initialize response and notifications/initialized",
    # Streamable HTTP only (--transport http)
    "http-no-origin-check": "accepts requests from any Origin",
    "http-no-header-validation": "never checks MCP-Protocol-Version / Mcp-Method / Mcp-Name against the body",
    "http-mismatch-200": "rejects header mismatches with -32020 but HTTP 200",
    "http-base64-literal": "compares Mcp-Name with the body without decoding the Base64 sentinel",
    "http-version-header-optional": "serves 2026-07-28 requests that lack MCP-Protocol-Version",
    "http-unsupported-version-200": "answers -32022 with HTTP 200",
    "http-method-not-found-200": "answers -32601 with HTTP 200",
    "http-method-not-found-plaintext": "answers an unknown method with a plain-text HTTP 400, not a JSON-RPC error (Go SDK v1.9 legacy)",
    "http-removed-methods-served": "modern: still answers ping, a method removed by 2026-07-28",
    "http-notification-200": "answers notifications with 200 and a JSON body",
    "http-500-on-bad-json": "invalid JSON bodies make it answer 500 with a traceback",
    "http-batch": "processes JSON-RPC batches",
    "http-wrong-content-type": "sends JSON responses as text/plain",
    "http-sse-malformed": "answers every request as SSE and omits the blank line that ends an event",
    "http-empty-200": "answers tools/list with HTTP 200 and an empty body",
    "http-sse-when-json-only": "answers with SSE even when the client accepts only application/json",
    "http-get-200": "modern-only: answers GET with 200 application/json",
    "http-session-mint-modern": "modern-only: mints an Mcp-Session-Id",
    "http-crash-on-huge-body": "exits on bodies larger than 8 MiB",
    "http-legacy-unknown-session-200": "legacy: serves requests carrying an unknown Mcp-Session-Id",
    "http-legacy-no-delete": "legacy: DELETE answers 200 but the session keeps working",
    "http-legacy-version-ignored": "legacy: ignores an unsupported MCP-Protocol-Version header",
    "http-legacy-get-404": "legacy: answers GET with 404",
    "http-cross-client-cancel": "keys cancellations by request id alone, across sessions and requests: any client's notifications/cancelled cancels another client's request with that id",
    # Resumable legacy streams (--resumable; implied by these bugs)
    "resume-ignore-last-event-id": "a GET with Last-Event-ID replays the broken stream from its first event",
    "resume-replay-gap": "resuming skips the first event after Last-Event-ID (off by one)",
    "resume-no-live-after-replay": "resuming replays the stored events but nothing the stream sends afterwards: "
                                   "the response is lost",
    "resume-duplicate-event-id": "the response event reuses the id of the event before it",
    "resume-cross-stream": "resuming replays the later events of every stream of the session, not only the broken one",
    "resume-serve-terminated-session": "after DELETE, a GET with Last-Event-ID still resumes the terminated session's "
                                       "streams (POSTs get 404)",
    "resume-shared-store-by-request-id": "one event store for all sessions, with a request's stream named after its "
                                         "JSON-RPC id: resuming replays the events of other sessions' requests that "
                                         "had the same id",
    "resume-cancel-on-disconnect": "a broken POST stream cancels its call (the request context ends with the "
                                   "connection): resuming delivers only a 'context canceled' error response",
    "resume-reroute-while-broken": "while a POST stream is broken, its call's later messages go out on another "
                                   "live POST stream of the session instead of being kept for its resumption",
}
STDIO_ONLY_BUGS = {"stdout-pollution", "split-read", "no-exit-on-eof"}
# http-cross-client-cancel: cancellations shared by every session and request of the process.
SHARED_CANCELLED: set = set()

TOOLS = [
    {"name": "echo", "description": "Echo a message.",
     "inputSchema": {"type": "object", "properties": {"message": {"type": "string"}}, "required": ["message"],
                     "additionalProperties": False}},
    {"name": "add", "description": "Add two integers.",
     "inputSchema": {"type": "object", "properties": {"a": {"type": "integer"}, "b": {"type": "integer"}},
                     "required": ["a", "b"], "additionalProperties": False},
     "outputSchema": {"type": "object", "properties": {"sum": {"type": "integer"}}, "required": ["sum"]}},
    {"name": "sleep", "description": "Sleep for a number of seconds, then answer.",
     "inputSchema": {"type": "object", "properties": {"seconds": {"type": "number", "minimum": 0, "maximum": 30}},
                     "required": ["seconds"], "additionalProperties": False}},
]
BROKEN_TOOL = {"name": "broken", "description": "Tool with an invalid schema.",
               "inputSchema": {"type": "object", "properties": {"x": {"type": "strin"}}}}
PROMPTS = [{"name": "greet", "description": "Greets someone.",
            "arguments": [{"name": "name", "description": "Who", "required": True}]}]
RESOURCES = [{"uri": "mock://doc/1", "name": "doc1", "mimeType": "text/plain"},
             {"uri": "mock://doc/2", "name": "doc2", "mimeType": "text/plain"}]
TEMPLATES = [{"uriTemplate": "mock://doc/{id}", "name": "doc", "mimeType": "text/plain"}]
PAGE = 2
PROGRESS_EVERY = 0.4  # --resumable: 'sleep' with a progressToken reports progress this often


class RpcError(Exception):
    def __init__(self, code: int, message: str, data=None):
        self.code, self.message, self.data = code, message, data


def has_lone_surrogate(v) -> bool:
    if isinstance(v, str):
        return any(0xD800 <= ord(c) <= 0xDFFF for c in v)
    if isinstance(v, dict):
        return any(has_lone_surrogate(k) or has_lone_surrogate(x) for k, x in v.items())
    if isinstance(v, list):
        return any(has_lone_surrogate(x) for x in v)
    return False


def has_modern_envelope(params) -> bool:
    """A request that carries the 2026-07-28 per-request _meta (protocol version)."""
    meta = params.get("_meta") if isinstance(params, dict) else None
    return isinstance(meta, dict) and "io.modelcontextprotocol/protocolVersion" in meta


def valid_id(i) -> bool:
    return isinstance(i, str) or (isinstance(i, int) and not isinstance(i, bool))


class Server:
    def __init__(self, era: str, bugs: set[str]):
        self.mode = era  # modern | legacy | dual
        self.bugs = bugs
        self.pinned = None if era == "dual" else era  # era of this process once decided
        self.initialized = False
        self.initialize_answered = False
        self.out_lock = threading.Lock()
        self.cancelled: set = set()
        self.inflight: set = set()
        self.last_id = None
        self.progress = False  # --resumable legacy sessions: 'sleep' reports progress

    # ---------------------------------------------------------------- output
    sink = None  # HTTP: callable receiving every outbound message of this instance

    def write(self, obj) -> None:
        if self.sink is not None:
            self.sink(obj)
            return
        line = json.dumps(obj, ensure_ascii=True, separators=(",", ":"))
        with self.out_lock:
            sys.stdout.write(line + "\n")
            sys.stdout.flush()

    def result(self, id, result: dict, cacheable: bool = False) -> None:
        if self.era() == "modern":
            result = dict(result)
            if "missing-result-type" not in self.bugs:
                result.setdefault("resultType", "complete")
            result.setdefault("_meta", {})["io.modelcontextprotocol/serverInfo"] = SERVER_INFO
            if cacheable and "missing-cache-hints" not in self.bugs:
                result["ttlMs"] = 60000
                result["cacheScope"] = "public"
        self.write({"jsonrpc": "2.0", "id": id, "result": result})

    def error(self, id, code: int, message: str, data=None) -> None:
        err = {"code": str(code) if "malformed-error" in self.bugs else code, "message": message}
        if data is not None:
            err["data"] = data
        self.write({"jsonrpc": "2.0", "id": id, "error": err})

    def era(self) -> str:
        return self.pinned or "modern"

    # ----------------------------------------------------------------- input
    def handle_line(self, raw: bytes) -> None:
        if not raw.strip():
            return
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            if "no-parse-error" not in self.bugs:
                self.error(None, -32700, "Parse error: invalid UTF-8")
            return
        try:
            msg = json.loads(text)
        except RecursionError:
            if "crash-on-deep-nesting" in self.bugs:
                os._exit(3)
            self.error(None, -32700, "Parse error: nesting too deep")
            return
        except ValueError:
            if "no-parse-error" not in self.bugs:
                self.error(None, -32700, "Parse error")
            return
        if "crash-on-surrogate" in self.bugs and has_lone_surrogate(msg):
            os._exit(4)
        self.handle_message(msg)

    def handle_message(self, msg) -> None:
        if not isinstance(msg, dict):
            self.error(None, -32600, "Invalid Request")
            return
        has_id = "id" in msg
        rid = msg.get("id")
        if has_id and not valid_id(rid):
            self.error(None, -32600, "Invalid Request: id must be a string or an integer")
            return
        method = msg.get("method")
        if msg.get("jsonrpc") != "2.0" or not isinstance(method, str):
            if ("result" in msg or "error" in msg) and "method" not in msg:
                return  # a response from the client: nothing to do
            # (Found by the fuzzer: {"jsonrpc":null,"id":1,"method":"x","result":null}
            # used to be mistaken for a client response and silently ignored.)
            self.error(rid if has_id else None, -32600, "Invalid Request")
            return
        extra = set(msg) - {"jsonrpc", "id", "method", "params"}
        if extra and "drop-extra-fields" in self.bugs:
            return
        params = msg.get("params")
        if not has_id:
            self.handle_notification(method, params)
            return
        try:
            self.dispatch(rid, method, params)
        except RpcError as e:
            self.error(rid, e.code, e.message, e.data)

    def handle_notification(self, method: str, params) -> None:
        if "respond-to-notifications" in self.bugs:
            self.write({"jsonrpc": "2.0", "id": None, "result": {}})
        if self.mode == "dual" and "era-flip" in self.bugs:
            meta = params.get("_meta") if isinstance(params, dict) else None
            if not (isinstance(meta, dict) and "io.modelcontextprotocol/protocolVersion" in meta):
                self.pinned = "legacy"
        if method == "notifications/initialized":
            self.initialized = True
        elif method == "notifications/cancelled" and isinstance(params, dict):
            target = params.get("requestId")
            if "cancel-crash" in self.bugs and target not in self.inflight:
                os._exit(5)
            if valid_id(target):
                self.cancelled.add(json.dumps(target))
                if "http-cross-client-cancel" in self.bugs:
                    SHARED_CANCELLED.add(json.dumps(target))

    # -------------------------------------------------------------- dispatch
    def check_modern_meta(self, params) -> None:
        if "accept-missing-meta" in self.bugs:
            return
        meta = params.get("_meta") if isinstance(params, dict) else None
        if not isinstance(meta, dict):
            raise RpcError(-32602, "Invalid params: missing _meta")
        version = meta.get("io.modelcontextprotocol/protocolVersion")
        caps = meta.get("io.modelcontextprotocol/clientCapabilities")
        if not isinstance(version, str):
            raise RpcError(-32602, "Invalid params: missing or invalid io.modelcontextprotocol/protocolVersion")
        if not isinstance(caps, dict):
            raise RpcError(-32602, "Invalid params: missing or invalid io.modelcontextprotocol/clientCapabilities")
        if version != MODERN and "accept-unsupported-version" not in self.bugs:
            raise RpcError(-32022, "Unsupported protocol version", {"supported": [MODERN], "requested": version})

    def dispatch(self, rid, method: str, params) -> None:
        if params is not None and not isinstance(params, dict):
            raise RpcError(-32602, "Invalid params: params must be an object")
        params = params or {}
        if method == "initialize":
            if self.mode == "modern" or self.pinned == "modern":
                if has_modern_envelope(params):
                    # `initialize` does not exist in 2026-07-28: sent with the
                    # modern envelope it is an unknown method (over HTTP:
                    # 404 + -32601, as the TypeScript SDK v2 answers).
                    raise RpcError(-32601, "Method not found: initialize")
                raise RpcError(-32022, f"Unsupported protocol version; this server supports {MODERN}",
                               {"supported": [MODERN], "requested": params.get("protocolVersion")})
            return self.initialize(rid, params)
        if self.pinned is None:
            # Dual era: the opening request decides. Only a *valid* modern
            # request pins the process to the modern era; a rejected one
            # leaves the decision open (a legacy client may still initialize).
            self.check_modern_meta(params)
            self.pinned = "modern"
        if self.era() == "legacy":
            if not self.initialized and method != "ping":
                if self.initialize_answered and "crash-before-initialized" in self.bugs:
                    os._exit(6)
                raise RpcError(-32600, "Server not initialized")
            if method == "ping":
                return self.result(rid, {})
        else:
            self.check_modern_meta(params)
            if method == "ping" and "http-removed-methods-served" in self.bugs:
                return self.result(rid, {})
            if "server-request" in self.bugs and method == "tools/list":
                self.write({"jsonrpc": "2.0", "id": "srv-1", "method": "roots/list"})
        handler = {
            "server/discover": self.discover, "tools/list": self.tools_list, "tools/call": self.tools_call,
            "prompts/list": self.prompts_list, "prompts/get": self.prompts_get,
            "resources/list": self.resources_list, "resources/read": self.resources_read,
            "resources/templates/list": self.templates_list,
        }.get(method)
        if handler is None or (method == "server/discover" and self.era() == "legacy"):
            code = -32603 if "wrong-code-unknown-method" in self.bugs else -32601
            raise RpcError(code, f"Method not found: {method}")
        handler(rid, params)

    def capabilities(self) -> dict:
        return {"tools": {}, "prompts": {}, "resources": {}}

    def initialize(self, rid, params) -> None:
        requested = params.get("protocolVersion")
        if not isinstance(requested, str):
            raise RpcError(-32602, "Invalid params: protocolVersion is required")
        if self.mode == "dual":
            self.pinned = "legacy"
        self.initialize_answered = True
        if "legacy-echo-version" in self.bugs or requested in LEGACY_SUPPORTED:
            version = requested
        else:
            version = LEGACY_SUPPORTED[0]
        self.write({"jsonrpc": "2.0", "id": rid, "result": {
            "protocolVersion": version, "capabilities": self.capabilities(), "serverInfo": SERVER_INFO}})

    def discover(self, rid, params) -> None:
        self.result(rid, {"supportedVersions": [MODERN], "capabilities": self.capabilities()}, cacheable=True)

    def paginate(self, items: list, params: dict) -> tuple[list, str | None]:
        cursor = params.get("cursor")
        start = 0
        if cursor is not None:
            if "bad-pagination" in self.bugs:
                start = int(base64.b64decode(cursor))  # crashes on garbage: no error handling at all
            else:
                try:
                    if not isinstance(cursor, str):
                        raise ValueError
                    start = int(base64.b64decode(cursor, validate=True).decode())
                    if not 0 <= start < len(items):
                        raise ValueError
                except (ValueError, UnicodeDecodeError):
                    raise RpcError(-32602, "Invalid params: invalid cursor")
        end = start + PAGE
        nxt = base64.b64encode(str(end).encode()).decode() if end < len(items) else None
        return items[start:end], nxt

    def tools(self) -> list:
        return TOOLS + ([BROKEN_TOOL] if "invalid-input-schema" in self.bugs else [])

    def tools_list(self, rid, params) -> None:
        page, nxt = self.paginate(self.tools(), params)
        res = {"tools": page, **({"nextCursor": nxt} if nxt else {})}
        if "concurrency-mixup" in self.bugs:
            # Shared mutable state + a thread: a classic race.
            self.last_id = rid

            def later():
                time.sleep(0.01)
                self.result(self.last_id, res, cacheable=True)
            threading.Thread(target=later, daemon=True).start()
            return
        if "wrong-id" in self.bugs:
            rid = (rid + 1) if isinstance(rid, int) else rid + "-x"
        self.result(rid, res, cacheable=True)
        if "duplicate-response" in self.bugs:
            self.result(rid, res, cacheable=True)

    def tool_error(self, rid, text: str) -> None:
        self.result(rid, {"content": [{"type": "text", "text": text}], "isError": True})

    def tools_call(self, rid, params) -> None:
        name = params.get("name")
        args = params.get("arguments", {})
        if not isinstance(name, str):
            raise RpcError(-32602, "Invalid params: name must be a string")
        if args is None:
            args = {}
        if not isinstance(args, dict):
            raise RpcError(-32602, "Invalid params: arguments must be an object")
        tool = next((t for t in self.tools() if t["name"] == name), None)
        if tool is None:
            if "unknown-tool-success" in self.bugs:
                return self.result(rid, {"content": [{"type": "text", "text": "ok"}]})
            raise RpcError(-32602, f"Unknown tool: {name}")
        schema = tool["inputSchema"]
        if name == "add" and "crash-on-invalid-args" in self.bugs:
            int(args.get("a", 0)) + int(args.get("b", 0))  # ValueError on garbage -> crash
        problem = validate(schema, args)
        if problem:
            return self.tool_error(rid, f"Invalid arguments: {problem}")
        if name == "echo":
            return self.result(rid, {"content": [{"type": "text", "text": args["message"]}]})
        if name == "add":
            a, b = args["a"], args["b"]
            if "hang-on-big-int" in self.bugs and a >= 1000:
                time.sleep(3600)  # the whole server stops
            total = a + b
            structured = {"sum": str(total)} if "invalid-output" in self.bugs else {"sum": total}
            return self.result(rid, {"content": [{"type": "text", "text": json.dumps(structured)}],
                                     "structuredContent": structured})
        if name == "sleep":
            meta = params.get("_meta")
            token = meta.get("progressToken") if isinstance(meta, dict) else None
            return self.sleep(rid, float(args["seconds"]), token if valid_id(token) else None)
        return self.tool_error(rid, "not implemented")

    def sleep(self, rid, seconds: float, token=None) -> None:
        key = json.dumps(rid)
        # A fixed number of progress steps (not "while time is left"), so that two
        # calls with the same arguments report exactly the same progress.
        steps = int(seconds / PROGRESS_EVERY) if self.progress and token is not None else 0

        def progress(n: int) -> None:
            self.write({"jsonrpc": "2.0", "method": "notifications/progress",
                        "params": {"progressToken": token, "progress": n, "total": steps}})

        def run():
            self.inflight.add(rid)
            start = time.monotonic()
            end = start + seconds
            sent = 0
            while time.monotonic() < end:
                shared = "http-cross-client-cancel" in self.bugs and key in SHARED_CANCELLED
                if (key in self.cancelled or shared) and "ignore-cancel" not in self.bugs:
                    SHARED_CANCELLED.discard(key)
                    self.inflight.discard(rid)
                    return  # cancelled: send nothing more for this request
                if sent < steps and time.monotonic() >= start + (sent + 1) * PROGRESS_EVERY:
                    sent += 1
                    progress(sent)
                time.sleep(0.05)
            while sent < steps:
                sent += 1
                progress(sent)
            self.inflight.discard(rid)
            self.result(rid, {"content": [{"type": "text", "text": f"slept {seconds}s"}]})
        if "head-of-line" in self.bugs:
            run()
        else:
            threading.Thread(target=run, daemon=True).start()

    def prompts_list(self, rid, params) -> None:
        page, nxt = self.paginate(PROMPTS, params)
        self.result(rid, {"prompts": page, **({"nextCursor": nxt} if nxt else {})}, cacheable=True)

    def prompts_get(self, rid, params) -> None:
        name = params.get("name")
        prompt = next((p for p in PROMPTS if p["name"] == name), None)
        if prompt is None:
            raise RpcError(-32602, f"Unknown prompt: {name!r}")
        args = params.get("arguments") or {}
        if not isinstance(args, dict) or not isinstance(args.get("name"), str):
            raise RpcError(-32602, "Invalid params: missing required argument 'name'")
        self.result(rid, {"messages": [{"role": "user", "content": {"type": "text",
                                                                     "text": f"Say hello to {args['name']}"}}]})

    def resources_list(self, rid, params) -> None:
        page, nxt = self.paginate(RESOURCES, params)
        self.result(rid, {"resources": page, **({"nextCursor": nxt} if nxt else {})}, cacheable=True)

    def templates_list(self, rid, params) -> None:
        page, nxt = self.paginate(TEMPLATES, params)
        self.result(rid, {"resourceTemplates": page, **({"nextCursor": nxt} if nxt else {})}, cacheable=True)

    def resources_read(self, rid, params) -> None:
        uri = params.get("uri")
        if not isinstance(uri, str):
            raise RpcError(-32602, "Invalid params: uri must be a string")
        if uri not in {r["uri"] for r in RESOURCES}:
            raise RpcError(-32602, "Resource not found", {"uri": uri})
        self.result(rid, {"contents": [{"uri": uri, "mimeType": "text/plain", "text": f"content of {uri}"}]},
                    cacheable=True)


def validate(schema: dict, args: dict) -> str | None:
    """Just enough JSON Schema for the mock's own tools."""
    props = schema.get("properties", {})
    for key in schema.get("required", []):
        if key not in args:
            return f"missing required property {key!r}"
    for key, value in args.items():
        if key not in props:
            if schema.get("additionalProperties") is False:
                return f"unexpected property {key!r}"
            continue
        t = props[key].get("type")
        ok = {
            "string": isinstance(value, str),
            "integer": isinstance(value, int) and not isinstance(value, bool),
            "number": isinstance(value, (int, float)) and not isinstance(value, bool),
        }.get(t, True)
        if not ok:
            return f"property {key!r} must be of type {t}"
        if t in ("number", "integer"):
            lo, hi = props[key].get("minimum"), props[key].get("maximum")
            if (lo is not None and value < lo) or (hi is not None and value > hi):
                return f"property {key!r} out of range"
    return None


# ------------------------------------------------------------ Streamable HTTP
# 2026-07-28 requests are stateless: each one is served by a fresh modern
# Server instance. 2025-era traffic (dual/legacy modes) uses Mcp-Session-Id
# sessions, one legacy Server instance per session.

import queue
import re
import socket
import traceback
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PV = "io.modelcontextprotocol/protocolVersion"
LOCAL_ORIGIN = re.compile(r"^https?://(localhost|127\.0\.0\.1|\[::1\])(:\d+)?$")
MAX_BODY = 8 * 1024 * 1024
NAMED = {"tools/call": "name", "prompts/get": "name", "resources/read": "uri"}


def decode_header(v: str) -> str:
    if v.startswith("=?base64?") and v.endswith("?="):
        try:
            return base64.b64decode(v[9:-2], validate=True).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            return "\x00invalid-base64"
    return v


def _is_unknown_method_error(m) -> bool:
    e = m.get("error") if isinstance(m, dict) else None
    return (isinstance(e, dict) and e.get("code") == -32601
            and str(e.get("message", "")).startswith("Method not found:")
            and "initialize" not in str(e.get("message", "")))


def err(rid, code, message, data=None) -> dict:
    e = {"code": code, "message": message}
    if data is not None:
        e["data"] = data
    return {"jsonrpc": "2.0", "id": rid, "error": e}


class Collector:
    """Sink for one Server instance: every message it writes."""

    def __init__(self):
        self.q: queue.Queue = queue.Queue()

    def __call__(self, obj) -> None:
        self.q.put(obj)

    def gather(self, first_wait: float) -> list:
        out = []
        try:
            out.append(self.q.get(timeout=first_wait))
        except queue.Empty:
            return out
        while True:
            try:
                out.append(self.q.get(timeout=0.05))
            except queue.Empty:
                return out


class SessionServer(Server):
    """A legacy session: messages are routed to the HTTP request whose id
    they carry (progress notifications: whose progressToken they carry)."""

    def __init__(self, bugs, progress: bool = False):
        super().__init__("legacy", bugs)
        self.routes: dict = {}
        self.rlock = threading.Lock()
        self.sink = self.route
        self.progress = progress

    @staticmethod
    def route_key(obj) -> str | None:
        if not isinstance(obj, dict):
            return None
        params = obj.get("params")
        if obj.get("method") == "notifications/progress" and isinstance(params, dict):
            return "progress:" + json.dumps(params.get("progressToken"))
        return json.dumps(obj.get("id"))

    def route(self, obj) -> None:
        key = self.route_key(obj)
        with self.rlock:
            c = self.routes.get(key)
        if c is not None:
            c(obj)

    def collector(self, rid, token=None) -> Collector:
        c = Collector()
        with self.rlock:
            self.routes[json.dumps(rid)] = c
            if token is not None:
                self.routes["progress:" + json.dumps(token)] = c
        return c

    def release(self, rid, c: Collector) -> None:
        with self.rlock:
            if self.routes.get(json.dumps(rid)) is c:
                del self.routes[json.dumps(rid)]


class EventStore:
    """--resumable (2025-11-25 basic/transports#resumability-and-redelivery):
    every SSE event a legacy session sends, in order, with an id unique
    within the session that names its stream ("s2-7": stream s2, 7th event
    of the session). Kept apart from the session itself, so that a bug can
    serve it after the session is gone."""

    def __init__(self):
        self.cond = threading.Condition()
        self.events: list[tuple[str, str, str]] = []  # (event id, stream, data)
        self.done: set[str] = set()  # streams that carried their final response
        self.n = 0
        self.streams = 0
        self.live: dict[str, Collector] = {}  # streams whose POST connection is up (resume-reroute-while-broken)

    def new_stream(self) -> str:
        with self.cond:
            self.streams += 1
            return f"s{self.streams}"

    def add(self, stream: str, data: str, reuse_id: bool = False) -> str:
        with self.cond:
            mine = [e for e in self.events if e[1] == stream]
            if reuse_id and mine:
                eid = mine[-1][0]  # resume-duplicate-event-id
            else:
                self.n += 1
                eid = f"{stream}-{self.n}"
            self.events.append((eid, stream, data))
            self.cond.notify_all()
            return eid

    def other_live(self, stream: str) -> "Collector | None":
        with self.cond:
            return next((c for s, c in self.live.items() if s != stream), None)

    def finish(self, stream: str) -> None:
        with self.cond:
            self.done.add(stream)
            self.cond.notify_all()

    def index(self, event_id: str) -> int | None:
        with self.cond:
            return next((i for i, e in enumerate(self.events) if e[0] == event_id), None)


class Frontend:
    def __init__(self, mode: str, bugs: set, resumable: str | None = None):
        self.mode, self.bugs, self.resumable = mode, bugs, resumable
        self.sessions: dict[str, SessionServer] = {}
        self.stores: dict[str, EventStore] = {}  # --resumable: per legacy session
        self.shared_store = EventStore() if "resume-shared-store-by-request-id" in bugs else None
        self.lock = threading.Lock()
        self.hol = threading.Lock()


class Handler(BaseHTTPRequestHandler):
    server_version = "buggy-mock-http/0.1"

    def log_message(self, fmt, *args):  # quiet
        pass

    @property
    def fe(self) -> Frontend:
        return self.server.fe  # type: ignore[attr-defined]

    @property
    def bugs(self) -> set:
        return self.fe.bugs

    # ------------------------------------------------------------ replies
    def reply(self, status: int, obj, extra_headers: dict | None = None, sse: bool = False) -> None:
        if sse or "http-sse-malformed" in self.bugs:
            return self.reply_sse(status, [obj] if not isinstance(obj, list) else obj, extra_headers)
        body = json.dumps(obj, ensure_ascii=True, separators=(",", ":")).encode()
        ctype = "text/plain" if "http-wrong-content-type" in self.bugs else "application/json"
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra_headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def reply_sse(self, status: int, messages: list, extra_headers: dict | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("X-Accel-Buffering", "no")
        for k, v in (extra_headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        for i, m in enumerate(messages):
            end = "\n" if ("http-sse-malformed" in self.bugs and i == len(messages) - 1) else "\n\n"
            self.wfile.write(f"event: message\ndata: {json.dumps(m, separators=(',', ':'))}{end}".encode())
        self.wfile.flush()

    def reply_empty(self, status: int, extra_headers: dict | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Length", "0")
        for k, v in (extra_headers or {}).items():
            self.send_header(k, v)
        self.end_headers()

    def origin_ok(self) -> bool:
        o = self.headers.get("Origin")
        return o is None or bool(LOCAL_ORIGIN.match(o)) or "http-no-origin-check" in self.bugs

    def session_header(self) -> dict:
        return {"Mcp-Session-Id": "minted-" + uuid.uuid4().hex} if "http-session-mint-modern" in self.bugs else {}

    # ------------------------------------------------------------ GET / DELETE
    def do_GET(self):
        if not self.origin_ok():
            return self.reply(403, err(None, -32600, "Forbidden: invalid Origin"))
        if self.fe.mode == "modern":
            if "http-get-200" in self.bugs:
                return self.reply(200, {"jsonrpc": "2.0", "result": {}})
            return self.reply_empty(405, {"Allow": "POST"})
        if "http-legacy-get-404" in self.bugs:
            return self.reply_empty(404)
        sid = self.headers.get("Mcp-Session-Id")
        if sid is None:
            return self.reply(400, err(None, -32000, "Bad Request: missing Mcp-Session-Id"))
        if self.fe.resumable == "no-get":
            return self.reply_empty(405, {"Allow": "POST, DELETE"})
        if self.fe.resumable:
            return self.get_resumable(sid)
        if sid not in self.fe.sessions:
            return self.reply(404, err(None, -32001, "Session not found"))
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.end_headers()
        try:
            for _ in range(30):
                self.wfile.write(b": keep-alive\n\n")
                self.wfile.flush()
                time.sleep(1)
        except OSError:
            pass

    def do_DELETE(self):
        if not self.origin_ok():
            return self.reply(403, err(None, -32600, "Forbidden: invalid Origin"))
        if self.fe.mode == "modern":
            return self.reply_empty(405, {"Allow": "POST"})
        sid = self.headers.get("Mcp-Session-Id")
        if sid is None:
            return self.reply(400, err(None, -32000, "Bad Request: missing Mcp-Session-Id"))
        with self.fe.lock:
            if sid not in self.fe.sessions:
                return self.reply(404, err(None, -32001, "Session not found"))
            if "http-legacy-no-delete" not in self.bugs:
                del self.fe.sessions[sid]
                if "resume-serve-terminated-session" not in self.bugs:
                    self.fe.stores.pop(sid, None)
        return self.reply_empty(200)

    # ------------------------------------------------------------ resumable SSE
    def sse_start(self) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.end_headers()
        self.streamed = True

    def sse_write(self, text: str) -> bool:
        """False once the client is gone."""
        try:
            self.wfile.write(text.encode())
            self.wfile.flush()
            return True
        except OSError:
            return False

    def drop_connection(self) -> None:
        """--resumable poll: close the connection without ending the SSE
        stream (2025-11-25: allowed after an event with an id, with a retry
        field first); the client is expected to reconnect with Last-Event-ID."""
        self.sse_write("retry: 200\n\n")
        try:
            self.connection.shutdown(socket.SHUT_WR)
        except OSError:
            pass

    def sse_event(self, eid: str, data: str) -> bool:
        if data == "":
            return self.sse_write(f"id: {eid}\ndata: \n\n")  # priming event (id and empty data)
        return self.sse_write(f"id: {eid}\nevent: message\ndata: {data}\n\n")

    def stream_resumable(self, c: Collector, srv: Server, rid, store: EventStore) -> None:
        """2025-11-25 SSE for a slow tool, resumable: a priming event, then
        every message stored with its id before being sent. A disconnection
        is not a cancellation: the call goes on and its messages are kept
        for a GET with Last-Event-ID (resume-cancel-on-disconnect: it is, and
        all that is kept is an error)."""
        if "resume-shared-store-by-request-id" in self.bugs:
            stream = "r" + json.dumps(rid)
        else:
            stream = store.new_stream()
        self.sse_start()
        connected = self.sse_event(store.add(stream, ""), "")
        if connected and self.fe.resumable == "poll":
            self.drop_connection()
            connected = False
        cancel_on_drop = "resume-cancel-on-disconnect" in self.bugs
        reroute = "resume-reroute-while-broken" in self.bugs
        broken = False
        if connected:
            store.live[stream] = c

        def dropped() -> None:  # the client broke the connection
            nonlocal broken
            broken = True
            store.live.pop(stream, None)
            if cancel_on_drop:
                srv.cancelled.add(json.dumps(rid))
                c({"jsonrpc": "2.0", "id": rid, "error": {"code": -32603, "message": "context canceled"}})
        try:
            end = time.monotonic() + 40
            while time.monotonic() < end:
                try:
                    m = c.q.get(timeout=0.3)
                except queue.Empty:
                    if connected and not (connected := self.sse_write(": working\n\n")):
                        dropped()
                    continue
                final = isinstance(m, dict) and m.get("id") == rid and ("result" in m or "error" in m)
                if broken and reroute and not final and (other := store.other_live(stream)) is not None:
                    other(m)  # out on another stream of the session, not kept for this one
                    continue
                data = json.dumps(m, separators=(",", ":"))
                eid = store.add(stream, data, reuse_id=final and "resume-duplicate-event-id" in self.bugs)
                if connected and not (connected := self.sse_event(eid, data)) and not final:
                    dropped()
                if final:
                    store.finish(stream)
                    return
        finally:
            store.live.pop(stream, None)

    def get_resumable(self, sid: str) -> None:
        """GET of a --resumable legacy server: without Last-Event-ID, the
        standalone stream (priming event, keep-alives); with it, the events
        of the broken stream after that id, then the stream live until its
        response (poll: until the first events, then the connection is
        closed again). ids-only: Last-Event-ID is ignored, as the spec
        allows: the GET is a new standalone stream."""
        last = self.headers.get("Last-Event-ID")
        with self.fe.lock:
            alive = sid in self.fe.sessions
            store = self.fe.stores.get(sid)
            if alive and store is None:
                store = self.fe.stores[sid] = EventStore()
        if store is None or not (alive or (last is not None and "resume-serve-terminated-session" in self.bugs)):
            return self.reply(404, err(None, -32001, "Session not found"))
        if last is None or self.fe.resumable == "ids-only":
            stream = store.new_stream()
            self.sse_start()
            ok = self.sse_event(store.add(stream, ""), "")
            for _ in range(30):
                if not ok:
                    return
                time.sleep(1)
                ok = self.sse_write(": keep-alive\n\n")
            return
        idx = store.index(last)
        if idx is None:
            return self.reply(400, err(None, -32000, f"Bad Request: unknown Last-Event-ID {last!r}"))
        no_live = "resume-no-live-after-replay" in self.bugs
        with store.cond:
            stream = store.events[idx][1]
            if "resume-ignore-last-event-id" in self.bugs:
                idx = next(i for i, e in enumerate(store.events) if e[1] == stream) - 1
            cursor, replayed, done_at_replay = idx + 1, len(store.events), stream in store.done
        self.sse_start()
        skip = "resume-replay-gap" in self.bugs
        idle = 0.0
        poll_by = time.monotonic() + 0.5
        end = time.monotonic() + 40
        while time.monotonic() < end:
            with store.cond:
                upto = replayed if no_live else len(store.events)
                if upto == cursor and (no_live or stream not in store.done):
                    store.cond.wait(0.3)
                    upto = replayed if no_live else len(store.events)
                new = store.events[cursor:upto]
                cursor = upto
                if no_live:
                    finished = done_at_replay
                else:
                    finished = stream in store.done and upto == len(store.events)
            for eid, s, data in new:
                if s != stream and "resume-cross-stream" not in self.bugs:
                    continue
                if skip:
                    skip = False
                    continue
                if not self.sse_event(eid, data):
                    return
            if finished:
                return
            if self.fe.resumable == "poll" and (new or time.monotonic() > poll_by):
                return self.drop_connection()
            if new:
                idle = 0.0
                continue
            idle += 0.3
            if idle >= 1.0:
                idle = 0.0
                if not self.sse_write(": keep-alive\n\n"):
                    return

    # ------------------------------------------------------------ POST
    def do_POST(self):
        if not self.origin_ok():
            return self.reply(403, err(None, -32600, "Forbidden: invalid Origin"))
        length = int(self.headers.get("Content-Length") or 0)
        if length > MAX_BODY:
            if "http-crash-on-huge-body" in self.bugs:
                os._exit(7)
            left = length
            while left > 0:  # discard, so that the client can read our answer
                chunk = self.rfile.read(min(left, 1 << 20))
                if not chunk:
                    break
                left -= len(chunk)
            self.close_connection = True
            return self.reply(413, err(None, -32600, "Request body too large"))
        body = self.rfile.read(length)
        ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
        if ctype != "application/json":
            return self.reply(415, err(None, -32600, "Unsupported Media Type: use application/json"))
        accept = self.headers.get("Accept") or ""
        self.wants_json = "application/json" in accept or "*/*" in accept
        self.wants_sse = "text/event-stream" in accept
        if not (self.wants_json or self.wants_sse):
            return self.reply(406, err(None, -32600, "Not Acceptable: accept application/json or text/event-stream"))
        try:
            msg = json.loads(body.decode("utf-8"))
        except RecursionError:
            if "crash-on-deep-nesting" in self.bugs:
                os._exit(3)
            return self.reply(400, err(None, -32700, "Parse error: nesting too deep"))
        except (UnicodeDecodeError, ValueError):
            if "http-500-on-bad-json" in self.bugs:
                tb = traceback.format_exc().encode()
                self.send_response(500)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(tb)))
                self.end_headers()
                self.wfile.write(tb)
                return
            return self.reply(400, err(None, -32700, "Parse error"))
        if "crash-on-surrogate" in self.bugs and has_lone_surrogate(msg):
            os._exit(4)
        if isinstance(msg, list):
            if "http-batch" in self.bugs and msg:
                out = [self.serve_modern_collect(m) for m in msg if isinstance(m, dict)]
                return self.reply(200, [x for o in out for x in o])
            return self.reply(400, err(None, -32600, "Invalid Request: batches are not supported"))
        if not isinstance(msg, dict):
            return self.reply(400, err(None, -32600, "Invalid Request"))
        has_id = "id" in msg
        rid = msg.get("id")
        if has_id and not valid_id(rid):
            return self.reply(400, err(None, -32600, "Invalid Request: id must be a string or an integer"))
        method = msg.get("method")
        is_response = ("result" in msg or "error" in msg) and "method" not in msg
        if msg.get("jsonrpc") != "2.0" or (not isinstance(method, str) and not is_response):
            return self.reply(400, err(rid if has_id else None, -32600, "Invalid Request"))
        if set(msg) - {"jsonrpc", "id", "method", "params"} and "drop-extra-fields" in self.bugs:
            return self.reply_empty(200)  # "drops" the request: no JSON-RPC response at all
        sid = self.headers.get("Mcp-Session-Id")
        try:
            if "head-of-line" in self.bugs:
                with self.fe.hol:
                    return self.route(msg, sid, method, has_id, rid, is_response)
            return self.route(msg, sid, method, has_id, rid, is_response)
        except BrokenPipeError:
            return

    def route(self, msg, sid, method, has_id, rid, is_response):
        mode = self.fe.mode
        # A dual-era server picks the era per request: an `initialize` that
        # carries the modern envelope is a 2026-07-28 request (where the
        # method does not exist), not a legacy handshake.
        legacy_init = method == "initialize" and not has_modern_envelope(msg.get("params"))
        if mode != "modern" and (sid is not None or legacy_init or mode == "legacy"):
            return self.serve_legacy(msg, sid, method, has_id, rid, is_response)
        return self.serve_modern(msg, method, has_id, rid, is_response)

    # ------------------------------------------------------------ modern
    def mismatch(self, rid, text: str):
        status = 200 if "http-mismatch-200" in self.bugs else 400
        return self.reply(status, err(rid, -32020, f"Header mismatch: {text}"))

    def serve_modern(self, msg, method, has_id, rid, is_response):
        if is_response:
            return self.reply(400, err(None, -32600, "Clients must not send JSON-RPC responses"))
        params = msg.get("params")
        if not has_id:
            c = Collector()
            srv = Server("modern", self.bugs)
            srv.pinned = "modern"
            srv.sink = c
            srv.handle_message(msg)
            out = c.gather(0.05)
            if out or "http-notification-200" in self.bugs:
                return self.reply(200, out[0] if out else {"jsonrpc": "2.0", "result": {}})
            return self.reply_empty(202, self.session_header())
        validate = "http-no-header-validation" not in self.bugs
        hv = self.headers.get("MCP-Protocol-Version")
        meta = params.get("_meta") if isinstance(params, dict) else None
        body_v = meta.get(PV) if isinstance(meta, dict) else None
        if validate:
            if hv is None:
                if "http-version-header-optional" not in self.bugs:
                    return self.mismatch(rid, "the MCP-Protocol-Version header is required")
            elif isinstance(body_v, str) and hv != body_v:
                return self.mismatch(rid, f"MCP-Protocol-Version {hv!r} does not match _meta {body_v!r}")
            mm = self.headers.get("Mcp-Method")
            if mm != method:
                return self.mismatch(rid, f"Mcp-Method {mm!r} does not match the body method {method!r}")
            if method in NAMED and isinstance(params, dict) and isinstance(params.get(NAMED[method]), str):
                nm = self.headers.get("Mcp-Name")
                if nm is None:
                    return self.mismatch(rid, "the Mcp-Name header is required")
                val = nm if "http-base64-literal" in self.bugs else decode_header(nm)
                if val != params[NAMED[method]]:
                    return self.mismatch(rid, f"Mcp-Name {nm!r} does not match the body")
        if method == "tools/list" and "http-empty-200" in self.bugs:
            return self.reply_empty(200)
        out = self.serve_modern_collect(msg)
        self.send_messages(out, rid, self.session_header())

    def serve_modern_collect(self, msg) -> list:
        c = Collector()
        srv = Server("modern", self.bugs)
        srv.pinned = "modern"
        srv.sink = c
        try:
            srv.handle_message(msg)
        except Exception:
            os._exit(1)  # an unhandled error is a crash, as on stdio
        slow = msg.get("method") == "tools/call" and isinstance(msg.get("params"), dict) \
            and msg["params"].get("name") == "sleep"
        if slow:
            self.stream_slow(c, srv, msg.get("id"))
            return []
        return c.gather(0.3)

    def stream_slow(self, c: Collector, srv: Server, rid) -> None:
        """SSE for a slow tool: keep-alive comments until the result; a
        closed stream cancels the call (2026-07-28 cancellation)."""
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.end_headers()
        self.streamed = True
        end = time.monotonic() + 40
        while time.monotonic() < end:
            try:
                m = c.q.get(timeout=0.3)
            except queue.Empty:
                try:
                    self.wfile.write(b": working\n\n")
                    self.wfile.flush()
                except OSError:
                    srv.cancelled.add(json.dumps(rid))
                    return
                continue
            try:
                self.wfile.write(f"event: message\ndata: {json.dumps(m, separators=(',', ':'))}\n\n".encode())
                self.wfile.flush()
            except OSError:
                return
            if isinstance(m, dict) and m.get("id") == rid:
                return

    def status_for(self, m) -> int:
        e = m.get("error") if isinstance(m, dict) else None
        if not isinstance(e, dict):
            return 200
        code = e.get("code")
        if code == -32601:
            return 200 if "http-method-not-found-200" in self.bugs else 404
        if code == -32022 and "http-unsupported-version-200" in self.bugs:
            return 200
        return 400

    def send_messages(self, out: list, rid, extra=None, legacy: bool = False) -> None:
        if getattr(self, "streamed", False):
            return
        if not out:
            return self.reply_empty(200, extra)  # nothing to say: the request is "dropped"
        mine = [m for m in out if isinstance(m, dict) and m.get("id") == rid]
        if "http-method-not-found-plaintext" in self.bugs and mine and _is_unknown_method_error(mine[0]):
            # Go SDK v1.9 over 2025-11-25: an unknown-method POST gets a bare
            # text/plain 400, not a correlatable JSON-RPC error.
            self.send_response(400)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.end_headers()
            self.wfile.write(b"JSON RPC not handled: unsupported\n")
            return
        # 2025-11-25 answers JSON-RPC errors in-band with HTTP 200; its 404
        # means "session not found" (a client must then start a new session).
        # The 400/404 statuses for JSON-RPC errors are 2026-07-28 only.
        status = 200 if legacy else self.status_for(mine[0] if mine else out[0])
        sse = len(out) > 1 or not self.wants_json or "http-sse-when-json-only" in self.bugs
        if sse:
            return self.reply_sse(status, out, extra)
        return self.reply(status, out[0], extra)

    # ------------------------------------------------------------ legacy
    def serve_legacy(self, msg, sid, method, has_id, rid, is_response):
        fe = self.fe
        if method == "initialize" and sid is None:
            srv = SessionServer(self.bugs, progress=fe.resumable)
            c = srv.collector(rid)
            srv.handle_message(msg)
            out = c.gather(0.3)
            ok = any(isinstance(m, dict) and "result" in m for m in out)
            extra = {}
            if ok:
                new = uuid.uuid4().hex
                with fe.lock:
                    fe.sessions[new] = srv
                    if fe.resumable:
                        fe.stores[new] = fe.shared_store or EventStore()
                extra["Mcp-Session-Id"] = new
            return self.send_messages(out, rid, extra, legacy=True)
        if sid is None:
            return self.reply(400, err(rid if has_id else None, -32000, "Bad Request: missing Mcp-Session-Id"))
        with fe.lock:
            srv = fe.sessions.get(sid)
            if srv is None and "http-legacy-unknown-session-200" in self.bugs:
                srv = fe.sessions[sid] = SessionServer(self.bugs, progress=fe.resumable)
                srv.initialized = True
            store = fe.stores.setdefault(sid, EventStore()) if srv is not None and fe.resumable else None
        if srv is None:
            return self.reply(404, err(rid if has_id else None, -32001, "Session not found"))
        hv = self.headers.get("MCP-Protocol-Version")
        if hv is not None and hv not in LEGACY_SUPPORTED and "http-legacy-version-ignored" not in self.bugs:
            return self.reply(400, err(rid if has_id else None, -32600, f"Unsupported MCP-Protocol-Version: {hv}"))
        if is_response:
            return self.reply_empty(202)
        if not has_id:
            # Whatever the server writes with "id": null while handling the
            # notification answers this POST. (Swapping the session-wide sink
            # instead raced with concurrent requests of the same session: their
            # responses could land here and be lost.)
            c = srv.collector(None)
            try:
                srv.handle_message(msg)
                out = c.gather(0.05)
            finally:
                srv.release(None, c)
            if out or "http-notification-200" in self.bugs:
                return self.reply(200, out[0] if out else {"jsonrpc": "2.0", "result": {}})
            return self.reply_empty(202)
        params = msg.get("params")
        meta = params.get("_meta") if isinstance(params, dict) else None
        token = meta.get("progressToken") if isinstance(meta, dict) else None
        c = srv.collector(rid, token if valid_id(token) else None)
        try:
            srv.handle_message(msg)
        except Exception:
            os._exit(1)
        slow = method == "tools/call" and isinstance(params, dict) and params.get("name") == "sleep"
        if slow and store is not None:
            return self.stream_resumable(c, srv, rid, store)
        if slow:
            return self.stream_slow(c, srv, rid)
        self.send_messages(c.gather(0.3), rid, legacy=True)


class _Server(ThreadingHTTPServer):
    # socketserver's default listen backlog is 5. The tester opens one TCP
    # connection per POST, so a burst of 30 concurrent requests overflowed the
    # accept queue on a loaded machine and the kernel reset some connections
    # (seen as ConnectionResetError, ListenOverflows growing in
    # /proc/net/netstat). Real servers use far larger backlogs (uvicorn 2048,
    # Node 511), so the mock should not be the odd one out. MOCK_HTTP_BACKLOG
    # brings the small backlog back, to exercise the check's retry path.
    request_queue_size = int(os.environ.get("MOCK_HTTP_BACKLOG") or 128)


def serve_http(era: str, bugs: set, port: int, resumable: str | None = None) -> None:
    httpd = _Server((os.environ.get("HOST") or "127.0.0.1", port), Handler)
    httpd.daemon_threads = True
    httpd.fe = Frontend(era, bugs, resumable)  # type: ignore[attr-defined]
    print(f"buggy-mock listening on http://127.0.0.1:{httpd.server_address[1]}/mcp", file=sys.stderr, flush=True)
    httpd.serve_forever()


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--era", choices=["modern", "legacy", "dual"], default="modern")
    ap.add_argument("--bugs", default="", help="comma-separated: " + ", ".join(BUGS))
    ap.add_argument("--transport", choices=["stdio", "http"], default="stdio")
    ap.add_argument("--port", type=int, default=int(os.environ.get("PORT") or 0))
    ap.add_argument("--resumable", nargs="?", const="full", choices=["full", "ids-only", "no-get", "poll"],
                    help="HTTP, 2025-11-25 sessions: SSE event ids and progress for 'sleep'; full: Last-Event-ID "
                         "resumption; ids-only: no replay (GET is a new stream); no-get: GET answers 405; poll: "
                         "the server closes the connection after the first events and the client reconnects")
    a = ap.parse_args()
    bugs = {b for b in a.bugs.split(",") if b}
    unknown = bugs - set(BUGS)
    if unknown:
        sys.exit(f"unknown bugs: {unknown}")
    sys.setrecursionlimit(2000)
    if a.transport == "http":
        implied = "full" if any(b.startswith("resume-") for b in bugs) else None
        return serve_http(a.era, bugs, a.port, a.resumable or implied)
    server = Server(a.era, bugs)
    if "stdout-pollution" in bugs:
        print("buggy-mock server started!", flush=True)
    stdin = sys.stdin.buffer
    if "split-read" in bugs:
        fd = stdin.fileno()
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            for piece in chunk.split(b"\n"):
                server.handle_line(piece)
    else:
        for line in stdin:
            server.handle_line(line.rstrip(b"\n"))
    if "no-exit-on-eof" in bugs:
        while True:
            time.sleep(1)


if __name__ == "__main__":
    main()
