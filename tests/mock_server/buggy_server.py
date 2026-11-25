#!/usr/bin/env python3
"""A small MCP server over stdio with *switchable, deliberate bugs*.

Without ``--bugs`` it aims to be fully conformant, so running mcp-tester
against it must produce no findings (no false positives). Each bug flag
injects one known defect that mcp-tester must detect (no false negatives).

    python buggy_server.py [--era modern|legacy|dual] [--bugs bug1,bug2,...]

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
}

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

    # ---------------------------------------------------------------- output
    def write(self, obj) -> None:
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
            return self.sleep(rid, float(args["seconds"]))
        return self.tool_error(rid, "not implemented")

    def sleep(self, rid, seconds: float) -> None:
        key = json.dumps(rid)

        def run():
            self.inflight.add(rid)
            end = time.monotonic() + seconds
            while time.monotonic() < end:
                if key in self.cancelled and "ignore-cancel" not in self.bugs:
                    self.inflight.discard(rid)
                    return  # cancelled: send nothing more for this request
                time.sleep(0.05)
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


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--era", choices=["modern", "legacy", "dual"], default="modern")
    ap.add_argument("--bugs", default="", help="comma-separated: " + ", ".join(BUGS))
    a = ap.parse_args()
    bugs = {b for b in a.bugs.split(",") if b}
    unknown = bugs - set(BUGS)
    if unknown:
        sys.exit(f"unknown bugs: {unknown}")
    sys.setrecursionlimit(2000)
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
