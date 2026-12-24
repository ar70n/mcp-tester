"""Streamable HTTP transport (MCP spec 2026-07-28 basic/transports/streamable-http,
and the 2025-11-25 revision for legacy servers).

Every outbound message is its own HTTP POST to the MCP endpoint. The answer
is either one JSON object (``application/json``) or a Server-Sent Events
stream (``text/event-stream``) carrying request-related notifications and the
final response; every JSON-RPC message found in a body or an SSE ``data``
field is pushed into the same inbound queue the stdio transport uses, so the
JSON-RPC client and every check work unchanged on top of it.

What HTTP adds on top of "a queue of messages" is recorded per exchange
(:class:`HttpExchange`: request headers, status, response headers, SSE
events, timings) for the HTTP-specific checks, and protocol problems that
only exist at the HTTP layer (5xx, wrong Content-Type, a notification not
answered with 202, a request answered without any JSON-RPC response...) are
reported as anomalies, exactly like the JSON-RPC client reports malformed
messages.

Request metadata headers are derived from the body, per era:

* modern (2026-07-28): ``MCP-Protocol-Version`` (from ``params._meta`` when
  present), ``Mcp-Method``, ``Mcp-Name`` (``tools/call``, ``prompts/get``:
  ``params.name``; ``resources/read``: ``params.uri``), Base64-sentinel
  encoded when not plain ASCII; no session.
* legacy (2025-11-25): ``Mcp-Session-Id`` captured from the ``initialize``
  response and sent on every later request; ``MCP-Protocol-Version`` = the
  negotiated version after ``initialize``.

Checks can override or drop any header per request (``post(...,
headers=..., drop=...)``) to build mismatches.

The server under test is either an external URL (``--http``), or a command
started and supervised by the tester (``--http-cmd``): one shared process
for the whole run, restarted when it dies or after a hang was diagnosed.
Its stderr is copied into the transcript of every connection open at the
time.

Implementation: one thread and one TCP connection per POST (no keep-alive),
so that concurrent requests and long SSE streams never block each other, and
an in-flight request can be cancelled by closing its socket (which is the
2026-07-28 cancellation signal).

2025-11-25 streams may be resumable: when a server closes the connection of a
request's SSE stream after an event with an id and before the response, the
transport reconnects with GET + ``Last-Event-ID`` (after the ``retry`` delay)
as a client SHOULD ("polling"), and what those GETs deliver counts as that
request's. For the resume.* checks, ``post(cut=...)`` / :meth:`disconnect`
simulate a network failure and :meth:`open_stream` sends the GET.
"""

from __future__ import annotations

import base64
import http.client
import itertools
import json
import os
import queue
import re
import shlex
import socket
import subprocess
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable
from urllib.parse import urlsplit

from .. import spec
from .base import Direction, ProcessStatus, Transcript, Transport, TransportClosed
from .stdio import ENV_ALLOWLIST, StdioConfig

MAX_BODY_BYTES = 64 * 1024 * 1024
MAX_STDERR_LINES = 2000
BODY_EXCERPT = 2000
_SAFE_HEADER_VALUE = re.compile(r"^[\x21-\x7e]([\x20-\x7e]*[\x21-\x7e])?$")


def encode_header_value(value: str) -> str:
    """2026-07-28 streamable-http#value-encoding: plain when safe visible
    ASCII without leading/trailing whitespace and not looking like the
    sentinel; ``=?base64?...?=`` otherwise."""
    if _SAFE_HEADER_VALUE.match(value) and not (value.startswith("=?base64?") and value.endswith("?=")):
        return value
    raw = value.encode("utf-8", errors="surrogatepass")
    return "=?base64?" + base64.b64encode(raw).decode("ascii") + "?="


@dataclass
class TransportEvent:
    """Non-message signal pushed through the inbound queue: an HTTP exchange
    for a request finished without delivering a JSON-RPC message carrying
    that request's id."""

    kind: str  # "no-response"
    request_id: Any
    exchange: "HttpExchange"


@dataclass
class HttpExchange:
    seq: int
    method: str
    url: str
    headers: list[tuple[str, str]]
    body: bytes
    t_sent: float
    msg_kind: str = "invalid"  # request | notification | response | invalid (what the body is)
    msg_id: Any = None
    msg_method: str | None = None
    status: int | None = None
    reason: str = ""
    resp_headers: list[tuple[str, str]] = field(default_factory=list)
    body_excerpt: str | None = None  # non-SSE body (clipped)
    body_len: int = 0
    # SSE events: {"event", "id", "id_field", "data", "retry"}. "id" is the last
    # event ID buffer (WHATWG: it persists across events); "id_field" tells
    # whether this event itself carried an id line.
    events: list[dict] = field(default_factory=list)
    sse_comments: int = 0
    messages: list[str] = field(default_factory=list)  # JSON-RPC messages delivered from this exchange
    error: str | None = None
    t_headers: float | None = None
    t_done: float | None = None
    cancelled: bool = False
    # The client sent notifications/cancelled for this request: the server
    # SHOULD then not answer it, so an answer without a response is fine.
    cancel_notified: bool = False
    # Simulated network failure: the tester drops the connection right after
    # the first SSE event for which ``cut(event)`` is true (resumability).
    cut: Callable[[dict], bool] | None = None
    disconnected: bool = False
    # 2025-11-25 polling: GETs with Last-Event-ID the transport sent to finish
    # this request's stream after the server closed the connection early.
    resumed: list[HttpExchange] = field(default_factory=list)
    done: threading.Event = field(default_factory=threading.Event)

    def all_messages(self) -> list[str]:
        """Messages of this exchange, and of the GETs that resumed it."""
        return self.messages + [m for g in self.resumed for m in g.messages]

    @property
    def last_event_id(self) -> str | None:
        """What a client sends as ``Last-Event-ID`` after this stream broke:
        the last event ID buffer, or None when no event carried an id."""
        last = self.events[-1].get("id") if self.events else None
        return last or None

    def header(self, name: str) -> str | None:
        name = name.lower()
        for k, v in self.resp_headers:
            if k.lower() == name:
                return v
        return None

    def req_header(self, name: str) -> str | None:
        name = name.lower()
        for k, v in self.headers:
            if k.lower() == name:
                return v
        return None

    @property
    def content_type(self) -> str:
        return (self.header("content-type") or "").split(";")[0].strip().lower()

    @property
    def is_sse(self) -> bool:
        return self.content_type == "text/event-stream"

    def json_body(self) -> Any:
        if self.body_excerpt is None:
            return None
        try:
            return json.loads(self.body_excerpt)
        except ValueError:
            return None

    def jsonrpc_error_code(self) -> int | None:
        """Error code of the (first) JSON-RPC error delivered by this exchange."""
        for raw in self.messages:
            try:
                obj = json.loads(raw)
            except ValueError:
                continue
            if isinstance(obj, dict) and isinstance(obj.get("error"), dict):
                c = obj["error"].get("code")
                return c if isinstance(c, int) else None
        return None

    def summary(self, limit: int = 300) -> str:
        if self.error and self.status is None:
            return f"{self.method} -> no HTTP response ({self.error})"
        body = self.messages[0] if self.messages else (self.body_excerpt or "")
        if len(body) > limit:
            body = body[:limit] + f"... ({len(body)} chars)"
        ct = self.header("content-type") or "-"
        return f"HTTP {self.status} {self.reason} [{ct}] {body}".rstrip()

    def to_dict(self) -> dict:
        return {
            "method": self.method, "url": self.url, "headers": self.headers,
            "status": self.status, "reason": self.reason, "response_headers": self.resp_headers,
            "body_excerpt": self.body_excerpt, "sse_events": len(self.events), "error": self.error,
            "duration_s": None if self.t_done is None else round(self.t_done - self.t_sent, 3),
        }


@dataclass
class HttpConfig:
    """Where the MCP endpoint is and, optionally, how to start its server.

    ``url`` and ``server.command`` may contain ``{port}``; when ``port`` is
    None and the command needs one, a free port is chosen. The port is also
    exported to the server as ``PORT``.
    """

    url: str
    server: StdioConfig | None = None  # command that starts the server (None: external URL)
    port: int | None = None
    ready_timeout: float = 60.0
    origin: str | None = None  # Origin header sent on every request (None: none, like a non-browser client)
    extra_headers: dict[str, str] = field(default_factory=dict)
    docker_container: str | None = None  # name of the container to kill on shutdown (docker mode)
    resolve_url: Callable[["HttpConfig"], str] | None = None  # e.g. docker: container IP known after start
    # The port opens before the server can answer (wrangler dev holds requests until the Worker is up):
    # ready means that an HTTP request got an answer, whatever its status.
    ready_http: bool = False
    crash_markers: tuple[str, ...] = ()  # output that means the server died although its supervisor lives on
    ready_below_500: bool = False  # ...and that the MCP endpoint does not answer 5xx (a proxy whose backend starts)

    def describe(self) -> str:
        if self.server:
            return f"http: {self.server.command_str()} @ {self.url}"
        return f"http: {self.url}"


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class HttpServerProcess:
    """The supervised server process behind ``--http-cmd`` (shared by all
    connections of a run)."""

    def __init__(self, config: HttpConfig):
        self.config = config
        self.port = config.port
        self.proc: subprocess.Popen | None = None
        self.unhealthy = False
        self.starts = 0
        self.url = config.url
        self._subscribers: list[Transcript] = []
        self._lock = threading.Lock()
        self.stderr_tail: list[str] = []
        self.start_error: str | None = None
        self.crashed: str | None = None  # the output line with the crash marker, for this start

    # ------------------------------------------------------------ stderr
    def subscribe(self, t: Transcript) -> None:
        with self._lock:
            self._subscribers.append(t)

    def unsubscribe(self, t: Transcript) -> None:
        with self._lock:
            if t in self._subscribers:
                self._subscribers.remove(t)

    def _pump(self, stream, label: str) -> None:
        proc = self.proc
        n = 0
        try:
            for line in iter(lambda: stream.readline(1024 * 1024), b""):
                text = line.decode("utf-8", "replace").rstrip("\n")
                if label == "stdout":
                    text = "[stdout] " + text
                n += 1
                if n > MAX_STDERR_LINES:
                    continue
                if self.crashed is None and proc is self.proc and any(m in text for m in self.config.crash_markers):
                    self.crashed = text
                with self._lock:
                    self.stderr_tail.append(text)
                    del self.stderr_tail[:-200]
                    subs = list(self._subscribers)
                for t in subs:
                    t.add(Direction.STDERR, text)
        except (OSError, ValueError):
            pass

    # ------------------------------------------------------------ control
    def alive(self) -> bool:
        return self.proc is not None and self.proc.poll() is None and self.crashed is None

    def status(self) -> ProcessStatus:
        if self.proc is None:
            return ProcessStatus(alive=False)
        if self.crashed is not None:
            return ProcessStatus(alive=False, detail=self.crashed.removeprefix("[stdout] "))
        rc = self.proc.poll()
        if rc is None:
            return ProcessStatus(alive=True)
        if rc < 0:
            return ProcessStatus(alive=False, exit_code=rc, signal=-rc)
        return ProcessStatus(alive=False, exit_code=rc)

    def ensure(self) -> None:
        if self.alive() and not self.unhealthy:
            return
        self.stop()
        self.start()

    def start(self) -> None:
        cfg = self.config
        srv = cfg.server
        assert srv is not None
        cmd = srv.command_str()
        if self.port is None:
            self.port = _free_port() if ("{port}" in cmd or "{port}" in cfg.url) else None
        port = str(self.port) if self.port is not None else ""
        argv = [a.replace("{port}", port) for a in srv.argv()]
        wrapped = StdioConfig(command=argv, cwd=srv.cwd, env=srv.env, nice=srv.nice, memory_max=srv.memory_max,
                              inherit_env=srv.inherit_env).wrapped_argv()
        env = dict(os.environ) if srv.inherit_env else {k: v for k, v in os.environ.items() if k in ENV_ALLOWLIST}
        env.update(srv.env)
        if port:
            env.setdefault("PORT", port)
        self.unhealthy = False
        self.start_error = self.crashed = None
        self.starts += 1
        self.proc = subprocess.Popen(wrapped, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                     stderr=subprocess.PIPE, cwd=srv.cwd, env=env, start_new_session=True)
        for stream, label in ((self.proc.stdout, "stdout"), (self.proc.stderr, "stderr")):
            threading.Thread(target=self._pump, args=(stream, label), daemon=True, name=f"http-srv-{label}").start()
        self.url = cfg.url.replace("{port}", port)
        if cfg.resolve_url:
            self.url = cfg.resolve_url(cfg)
        self.wait_ready()

    def wait_ready(self) -> None:
        """Wait until something accepts TCP connections on the endpoint."""
        u = urlsplit(self.url)
        host, port = u.hostname or "127.0.0.1", u.port or (443 if u.scheme == "https" else 80)
        end = time.monotonic() + self.config.ready_timeout
        while time.monotonic() < end:
            if not self.alive():
                self.start_error = f"server process {self.status().describe()} before accepting connections"
                return
            if self.config.resolve_url and (not host or host == "{ip}"):
                self.url = self.config.resolve_url(self.config)
                u = urlsplit(self.url)
                host, port = u.hostname or "", u.port or 80
                if not host:
                    time.sleep(0.2)
                    continue
            try:
                with socket.create_connection((host, port), timeout=1.0):
                    pass
                if not self.config.ready_http or self._answers_http(host, port, min(5.0, end - time.monotonic())):
                    return
            except OSError:
                pass
            time.sleep(0.1)
        what = "HTTP answer from" if self.config.ready_http else "TCP listener on"
        self.start_error = f"no {what} {host}:{port} after {self.config.ready_timeout:.0f}s"

    def _answers_http(self, host: str, port: int, timeout: float) -> bool:
        hc = http.client.HTTPConnection(host, port, timeout=max(timeout, 0.5))
        try:
            headers = {"Accept": "text/event-stream", **self.config.extra_headers}
            hc.request("GET", urlsplit(self.url).path or "/", headers=headers)
            status = hc.getresponse().status  # headers are enough: a body may be an endless stream
            return status < 500 or not self.config.ready_below_500
        except (OSError, http.client.HTTPException):
            return False
        finally:
            hc.close()

    def stop(self) -> None:
        if self.config.docker_container:
            from .docker import docker_kill
            docker_kill(self.config.docker_container)
        if self.proc is None:
            return
        import signal
        for sig, grace in ((signal.SIGTERM, 3.0), (signal.SIGKILL, 2.0)):
            if self.proc.poll() is not None:
                break
            try:
                os.killpg(self.proc.pid, sig)
            except (ProcessLookupError, PermissionError):
                pass
            try:
                self.proc.wait(timeout=grace)
            except subprocess.TimeoutExpired:
                pass
        try:
            os.killpg(self.proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass


_SERVERS: dict[int, HttpServerProcess] = {}


def server_for(config: HttpConfig) -> HttpServerProcess | None:
    """The shared process of a config (created lazily, one per config)."""
    if config.server is None:
        return None
    srv = _SERVERS.get(id(config))
    if srv is None:
        srv = _SERVERS[id(config)] = HttpServerProcess(config)
    return srv


def stop_server(config: HttpConfig) -> None:
    """Stop (and forget) the process of one config, e.g. a fresh server per scenario."""
    srv = _SERVERS.pop(id(config), None)
    if srv is not None:
        srv.stop()


def stop_all_servers() -> None:
    for srv in list(_SERVERS.values()):
        srv.stop()
    _SERVERS.clear()


class SSEParser:
    """Incremental parser for text/event-stream (WHATWG HTML §9.2.6), fed
    line by line (without the end-of-line)."""

    def __init__(self):
        self.data: list[str] = []
        self.event: str | None = None
        self.id: str | None = None  # last event ID buffer: not reset between events
        self.id_field = False  # the current event has its own id line
        self.retry: str | None = None
        self.comments = 0
        self.problems: list[str] = []

    def feed(self, line: str) -> dict | None:
        if line == "":
            if not self.data and self.event is None and not self.id_field and self.retry is None:
                return None
            ev = {"event": self.event or "message", "id": self.id, "id_field": self.id_field, "retry": self.retry,
                  "data": "\n".join(self.data), "has_data": bool(self.data)}
            self.data, self.event, self.retry, self.id_field = [], None, None, False
            return ev
        if line.startswith(":"):
            self.comments += 1
            return None
        name, sep, value = line.partition(":")
        if sep and value.startswith(" "):
            value = value[1:]
        if name == "data":
            self.data.append(value)
        elif name == "event":
            self.event = value
        elif name == "id":
            if "\x00" not in value:  # WHATWG: an id containing NULL is ignored
                self.id = value
                self.id_field = True
        elif name == "retry":
            self.retry = value
        else:
            self.problems.append(f"unknown SSE field {name!r}")
        return None


def _classify_body(data: bytes) -> tuple[str, Any, str | None, Any]:
    """(kind, id, method, parsed) of an outbound body."""
    try:
        obj = json.loads(data)
    except (ValueError, RecursionError):
        return "invalid", None, None, None
    if not isinstance(obj, dict):
        return "invalid", None, None, obj
    m = obj.get("method")
    if isinstance(m, str):
        if "id" in obj:
            return "request", obj.get("id"), m, obj
        return "notification", None, m, obj
    if "result" in obj or "error" in obj:
        return "response", obj.get("id"), None, obj
    return "invalid", obj.get("id"), None, obj


def _valid_id(i: Any) -> bool:
    return isinstance(i, str) or (isinstance(i, int) and not isinstance(i, bool))


class HttpTransport(Transport):
    """One logical client connection (modern: a series of independent POSTs;
    legacy: one ``Mcp-Session-Id`` session) to a Streamable HTTP server."""

    kind = "http"

    def __init__(self, config: HttpConfig, read_timeout: float = 120.0):
        self.config = config
        self.server = server_for(config)
        self.transcript = Transcript()
        self.read_timeout = read_timeout
        self.exchanges: list[HttpExchange] = []
        self._seq = itertools.count(1)
        self._inbox: queue.Queue = queue.Queue()
        self._lock = threading.Lock()
        self._socks: dict[int, socket.socket] = {}
        self._closed = False
        self.era: str | None = None
        self.protocol_version: str | None = None  # header value for this connection
        self.session_id: str | None = None
        self.send_metadata_headers = True
        self.anomaly_sink: Callable[[str, str, str | None], None] | None = None
        self.url = config.url
        self.secrets: list[tuple[str, str]] = []

    # ------------------------------------------------------------ setup
    def start(self) -> None:
        if self.server is not None:
            self.server.ensure()
            self.server.subscribe(self.transcript)
            self.url = self.server.url
            if self.server.start_error:
                self.transcript.add(Direction.STDERR, f"[mcp-tester] {self.server.start_error}")
        else:
            self.url = self.config.url

    def set_era(self, era: str | None, version: str | None) -> None:
        self.era = era
        self.protocol_version = version if era == "modern" else None

    # ------------------------------------------------------------ headers
    def default_headers(self, kind: str, method: str | None, obj: Any) -> list[tuple[str, str]]:
        h: list[tuple[str, str]] = [("Content-Type", "application/json"),
                                    ("Accept", "application/json, text/event-stream")]
        if self.config.origin:
            h.append(("Origin", self.config.origin))
        params = obj.get("params") if isinstance(obj, dict) else None
        if self.era == "modern":
            version = None
            if isinstance(params, dict) and isinstance(params.get("_meta"), dict):
                v = params["_meta"].get(spec.META_PROTOCOL_VERSION)
                version = v if isinstance(v, str) else None
            if version is not None and not _SAFE_HEADER_VALUE.match(version):
                version = None  # cannot travel in a header (no encoding is defined for it)
            version = version or self.protocol_version or spec.MODERN_VERSION
            h.append(("MCP-Protocol-Version", version))
            if self.send_metadata_headers and method is not None and kind == "request" \
                    and (method == "" or _SAFE_HEADER_VALUE.match(method)):
                # (a method that is not header-safe cannot be mirrored: the header is omitted)
                h.append(("Mcp-Method", method))
                name = None
                if method in ("tools/call", "prompts/get") and isinstance(params, dict):
                    name = params.get("name")
                elif method == "resources/read" and isinstance(params, dict):
                    name = params.get("uri")
                if isinstance(name, str):
                    h.append(("Mcp-Name", encode_header_value(name)))
        else:
            if self.protocol_version and method != "initialize":
                h.append(("MCP-Protocol-Version", self.protocol_version))
            if self.session_id and method != "initialize":
                h.append(("Mcp-Session-Id", self.session_id))
        for k, v in self.config.extra_headers.items():
            h.append((k, v))
        return h

    # ------------------------------------------------------------ sending
    def send_raw(self, data: bytes, framed: bool = True) -> None:
        self.post(data)

    def post(self, data: bytes, headers: dict[str, str] | None = None, drop: tuple[str, ...] = (),
             method: str = "POST", replace_headers: list[tuple[str, str]] | None = None,
             record: bool = True, cut: Callable[[dict], bool] | None = None) -> HttpExchange:
        """Send one HTTP request (asynchronously). ``headers`` override or
        add, ``drop`` removes (case-insensitive) default headers;
        ``replace_headers`` sends exactly these headers instead. With
        ``cut``, an SSE answer is disconnected right after the first event
        for which ``cut(event)`` is true (see :meth:`disconnect`)."""
        if self._closed:
            raise TransportClosed("transport closed")
        kind, mid, mname, obj = _classify_body(data) if data else ("invalid", None, None, None)
        if replace_headers is not None:
            hdrs = list(replace_headers)
        else:
            hdrs = self.default_headers(kind, mname, obj) if method == "POST" else []
            if method != "POST":
                hdrs.append(("Accept", "text/event-stream"))
                if self.era != "modern" and self.session_id:
                    hdrs.append(("Mcp-Session-Id", self.session_id))
                if self.era != "modern" and self.protocol_version:
                    hdrs.append(("MCP-Protocol-Version", self.protocol_version))
                if self.config.origin:
                    hdrs.append(("Origin", self.config.origin))
                hdrs.extend(self.config.extra_headers.items())
            low_drop = {d.lower() for d in drop} | {k.lower() for k in (headers or {})}
            hdrs = [(k, v) for k, v in hdrs if k.lower() not in low_drop]
            for k, v in (headers or {}).items():
                if v is not None:
                    hdrs.append((k, v))
        ex = HttpExchange(next(self._seq), method, self.url, hdrs, data, time.monotonic(), kind, mid, mname, cut=cut)
        if kind == "notification" and mname == "notifications/cancelled" and isinstance(obj.get("params"), dict):
            target = self.exchange_for(obj["params"].get("requestId"))
            if target is not None:
                target.cancel_notified = True
        with self._lock:
            self.exchanges.append(ex)
        if record:
            text = data.decode("utf-8", errors="backslashreplace") if method == "POST" else ""
            ev = self.transcript.add(Direction.SENT, text, data, True)
            ev.http = {"method": method, "headers": [list(h) for h in hdrs]}
        threading.Thread(target=self._run_exchange, args=(ex,), daemon=True, name=f"http-{ex.seq}").start()
        if method == "POST" and ex.msg_kind in ("notification", "response"):
            # Real clients await the (202) answer to a notification before
            # sending the next message; without this, notifications/initialized
            # and the first request race each other on separate connections.
            ex.done.wait(5.0)
        return ex

    def _anomaly(self, kind: str, detail: str, raw: str | None = None) -> None:
        if self.anomaly_sink:
            self.anomaly_sink(kind, detail, raw)

    def _deliver(self, ex: HttpExchange, text: str) -> None:
        ex.messages.append(text)
        self.transcript.add(Direction.RECEIVED, text)
        self._inbox.put(text)

    def _run_exchange(self, ex: HttpExchange) -> None:
        u = urlsplit(ex.url)
        path = (u.path or "/") + (f"?{u.query}" if u.query else "")
        conn_cls = http.client.HTTPSConnection if u.scheme == "https" else http.client.HTTPConnection
        hc = conn_cls(u.hostname or "127.0.0.1", u.port, timeout=self.read_timeout)
        try:
            custom_host = any(k.lower() == "host" for k, _ in ex.headers)
            hc.putrequest(ex.method, path, skip_host=custom_host, skip_accept_encoding=True)
            has_len = any(k.lower() == "content-length" for k, _ in ex.headers)
            for k, v in ex.headers:
                hc.putheader(k, v.encode("latin-1", "replace") if isinstance(v, str) else v)
            if ex.method in ("POST", "PUT") and not has_len:
                hc.putheader("Content-Length", str(len(ex.body)))
            hc.endheaders()
            with self._lock:
                if hc.sock is not None:
                    self._socks[ex.seq] = hc.sock
            if ex.body:
                try:
                    hc.send(ex.body)
                except OSError as e:
                    # The server may answer (e.g. 413) and close before reading everything.
                    ex.error = f"while sending body: {e.__class__.__name__}: {e}"
            resp = hc.getresponse()
            ex.t_headers = time.monotonic()
            ex.status, ex.reason = resp.status, resp.reason
            ex.resp_headers = list(resp.getheaders())
            self._after_headers(ex)
            if ex.is_sse:
                self._read_sse(ex, resp)
                if self._should_poll(ex):
                    self._poll(ex)
            else:
                body = resp.read(MAX_BODY_BYTES)
                ex.body_len = len(body)
                text = body.decode("utf-8", "replace")
                ex.body_excerpt = text if len(text) <= BODY_EXCERPT * 4 else text[:BODY_EXCERPT * 4]
                stripped = text.strip()
                if stripped and self._looks_like_jsonrpc_body(ex, stripped):
                    if self._is_refusal_of_non_request(ex, stripped):
                        ex.messages.append(stripped)  # kept for the checks, not a JSON-RPC answer
                    else:
                        self._deliver(ex, stripped)
        except ValueError as e:
            ex.error = f"tester-side: could not send the request ({e})"
        except (OSError, http.client.HTTPException) as e:
            if ex.disconnected:
                ex.error = ex.error or "disconnected by the tester (simulated network failure)"
            elif ex.cancelled:
                ex.error = ex.error or "cancelled by the tester (stream closed)"
            else:
                ex.error = f"{e.__class__.__name__}: {e}"
        finally:
            ex.t_done = time.monotonic()
            with self._lock:
                self._socks.pop(ex.seq, None)
            try:
                hc.close()
            except Exception:
                pass
            self._after_done(ex)
            ex.done.set()

    @staticmethod
    def _is_refusal_of_non_request(ex: HttpExchange, text: str) -> bool:
        """2026-07-28 / 2025-11-25 sending-messages: a notification (or
        response) the server cannot accept gets an HTTP error status whose
        body MAY be a JSON-RPC error response that has no id."""
        if ex.msg_kind not in ("notification", "response") or ex.status is None or ex.status < 400:
            return False
        try:
            obj = json.loads(text)
        except (ValueError, RecursionError):
            return False
        return isinstance(obj, dict) and "error" in obj and obj.get("id") is None

    def _looks_like_jsonrpc_body(self, ex: HttpExchange, text: str) -> bool:
        """Push a non-SSE body to the JSON-RPC layer when it is (meant to be)
        JSON: declared as JSON, or parseable as JSON. Plain-text/HTML error
        pages are kept in the exchange only."""
        if ex.content_type in ("application/json",) or ex.content_type.endswith("+json"):
            return True
        try:
            json.loads(text)
            return True
        except (ValueError, RecursionError):
            return False

    def _read_sse(self, ex: HttpExchange, resp) -> None:
        parser = SSEParser()
        while True:
            line = resp.readline(MAX_BODY_BYTES)
            if not line:
                break
            text = line.decode("utf-8", "replace")
            if text.endswith("\n"):
                text = text[:-1]
            if text.endswith("\r"):
                text = text[:-1]
            ev = parser.feed(text)
            if ev is not None:
                kept = {k: ev[k] for k in ("event", "id", "id_field", "retry")} | {"data": ev["data"][:BODY_EXCERPT]}
                ex.events.append(kept)
                if ev["has_data"] and ev["data"].strip():
                    self._deliver(ex, ev["data"])
                if ex.cut is not None and ex.cut(kept):
                    ex.disconnected = True
                    self._close_socket(ex)
                    resp.close()
                    break
        ev = None if ex.disconnected else parser.feed("")
        # A final event without its blank line is dropped by browsers; we keep it.
        if ev is not None and ev["has_data"] and ev["data"].strip():
            parser.problems.append("stream ended without the blank line that terminates the last event")
            self._deliver(ex, ev["data"])
        ex.sse_comments = parser.comments
        for p in sorted(set(parser.problems)):
            self._anomaly("http-sse", f"malformed SSE stream: {p}", ex.summary())

    # 2025-11-25: give up polling a stream that brings nothing new for this long.
    POLL_IDLE = 10.0
    MAX_POLLS = 100

    def _should_poll(self, ex: HttpExchange) -> bool:
        """2025-11-25 sending-messages: after an SSE event with an id, the
        server MAY close the connection without ending the stream; the
        client SHOULD then "poll" it by reconnecting (GET + Last-Event-ID)."""
        return (self.era != "modern" and ex.method == "POST" and ex.msg_kind == "request" and _valid_id(ex.msg_id)
                and ex.status == 200 and not (ex.cancelled or ex.disconnected or ex.cancel_notified)
                and ex.last_event_id is not None and not self._carries_response(ex))

    @staticmethod
    def _retry_of(ex: HttpExchange, default: float) -> float:
        """The last SSE retry field of a stream, in seconds (the client MUST wait that long before reconnecting)."""
        retries = [ev["retry"] for ev in ex.events if (ev.get("retry") or "").isdigit()]
        return int(retries[-1]) / 1000 if retries else default

    def _poll(self, ex: HttpExchange) -> None:
        last, retry = ex.last_event_id, self._retry_of(ex, 0.1)
        t_new = time.monotonic()
        for _ in range(self.MAX_POLLS):
            time.sleep(min(retry, 5.0))
            try:
                gx = self.post(b"", method="GET", headers={"Last-Event-ID": last or ""})
            except TransportClosed:
                return
            ex.resumed.append(gx)
            seen = 0
            while not gx.done.wait(0.05):
                if len(gx.events) != seen:
                    seen, t_new = len(gx.events), time.monotonic()
                if self._carries_response(ex) or time.monotonic() - t_new > self.POLL_IDLE:
                    self.disconnect(gx)
                    gx.done.wait(2.0)
                    break
            if gx.events:
                t_new = time.monotonic()
            if self._carries_response(ex) or gx.disconnected or gx.status != 200 or not gx.is_sse \
                    or time.monotonic() - t_new > self.POLL_IDLE:
                return
            last, retry = gx.last_event_id or last, self._retry_of(gx, retry)

    def _after_headers(self, ex: HttpExchange) -> None:
        if self.era != "modern" and ex.msg_method == "initialize" and self.session_id is None:
            sid = ex.header("mcp-session-id")
            if sid:
                self.session_id = sid

    def _after_done(self, ex: HttpExchange) -> None:
        # Legacy: remember the negotiated version for MCP-Protocol-Version.
        if self.era != "modern" and ex.msg_method == "initialize":
            for raw in ex.messages:
                try:
                    obj = json.loads(raw)
                except ValueError:
                    continue
                if isinstance(obj, dict) and isinstance(obj.get("result"), dict):
                    v = obj["result"].get("protocolVersion")
                    if isinstance(v, str):
                        self.protocol_version = v
        if ex.cancelled or ex.disconnected:
            return
        # Credentials in HTTP headers or non-JSON bodies (JSON-RPC messages are checked by the client).
        for name, value in self.secrets:
            where = [f"header {k}" for k, v in ex.resp_headers if value in v]
            if ex.body_excerpt and value in ex.body_excerpt and not ex.messages:
                where.append("body")
            if where:
                self._anomaly("secret-leak", f"the value of {name} appears in the HTTP response ({', '.join(where)})",
                              ex.summary(300))
        if ex.status is None:
            if ex.msg_kind in ("request", "invalid") and _valid_id(ex.msg_id):
                self._inbox.put(TransportEvent("no-response", ex.msg_id, ex))
            return
        excerpt = ex.summary(400)
        if ex.status >= 500:
            self._anomaly("http-5xx", f"HTTP {ex.status} in answer to a {ex.msg_kind} "
                          f"({ex.msg_method or 'unparseable body'})", excerpt)
        if ex.msg_kind == "invalid" and _valid_id(ex.msg_id) and not self._carries(ex):
            self._inbox.put(TransportEvent("no-response", ex.msg_id, ex))
        if ex.msg_kind == "request" and _valid_id(ex.msg_id):
            carried = self._carries_response(ex)
            if not carried:
                if 200 <= ex.status < 300 and not ex.cancel_notified:
                    self._anomaly("http-no-response", f"HTTP {ex.status} for request id {ex.msg_id!r} "
                                  f"({ex.msg_method}) carried no JSON-RPC response for it", excerpt)
                self._inbox.put(TransportEvent("no-response", ex.msg_id, ex))
            # A request the client cancelled with notifications/cancelled, closed with
            # 202 and no body: the receiver "SHOULD ... not send a response for the
            # cancelled request" (2025-11-25 cancellation), and with JSON responses
            # there is no application/json answer that is not a response. A gap in
            # the spec, not a server bug (the Kotlin SDK does this in session mode).
            dropped = ex.cancel_notified and not carried and ex.status == 202 and not ex.body_len
            if 200 <= ex.status < 300 and ex.content_type not in ("application/json", "text/event-stream") \
                    and not dropped:
                self._anomaly("http-content-type", f"HTTP {ex.status} answer to a request has Content-Type "
                              f"{ex.header('content-type')!r} (expected application/json or text/event-stream)",
                              excerpt)
        elif ex.msg_kind in ("notification", "response") and ex.method == "POST":
            if 200 <= ex.status < 300 and (ex.status != 202 or ex.body_len > 0 or ex.events):
                self._anomaly("http-notification-status",
                              f"a JSON-RPC {ex.msg_kind} ({ex.msg_method or 'response'}) was answered with HTTP "
                              f"{ex.status}{' and a body' if ex.body_len or ex.events else ''} instead of 202 "
                              f"Accepted with no body", excerpt)

    @staticmethod
    def _carries_response(ex: HttpExchange) -> bool:
        """The exchange (or the GETs that resumed it) delivered a response to its request."""
        for raw in ex.all_messages():
            try:
                obj = json.loads(raw)
            except (ValueError, RecursionError):
                continue
            if isinstance(obj, dict) and "id" in obj and obj.get("id") == ex.msg_id \
                    and type(obj.get("id")) is type(ex.msg_id) and ("result" in obj or "error" in obj):
                return True
        return False

    @staticmethod
    def _carries(ex: HttpExchange) -> bool:
        for raw in ex.messages:
            try:
                obj = json.loads(raw)
            except (ValueError, RecursionError):
                continue
            if isinstance(obj, dict) and obj.get("id") == ex.msg_id and type(obj.get("id")) is type(ex.msg_id):
                return True
        return False

    # ------------------------------------------------------------ receiving
    def receive(self, timeout: float):
        try:
            item = self._inbox.get(timeout=max(timeout, 0))
        except queue.Empty:
            if self.server is not None and not self.server.alive() and self.idle():
                raise TransportClosed("server process gone")
            return None
        return item

    def idle(self) -> bool:
        with self._lock:
            return all(ex.done.is_set() for ex in self.exchanges) and self._inbox.empty()

    def wait_exchange(self, ex: HttpExchange, timeout: float) -> bool:
        return ex.done.wait(timeout)

    def last_request_exchange(self) -> HttpExchange | None:
        with self._lock:
            for ex in reversed(self.exchanges):
                if ex.method == "POST" and ex.msg_kind in ("request", "invalid") and ex.msg_id is not None:
                    return ex
        return None

    def exchange_for(self, request_id: Any) -> HttpExchange | None:
        """The POST that carried ``request_id``: a request, or an invalid body
        whose id is readable (e.g. no ``method``), so that an HTTP-level
        rejection of it is judged as such and not as a silent drop."""
        with self._lock:
            for ex in reversed(self.exchanges):
                if ex.msg_kind in ("request", "invalid") and ex.method == "POST" and ex.msg_id == request_id \
                        and type(ex.msg_id) is type(request_id):
                    return ex
        return None

    def _close_socket(self, ex: HttpExchange) -> None:
        with self._lock:
            sock = self._socks.get(ex.seq)
        if sock is not None:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                sock.close()
            except OSError:
                pass

    def cancel(self, request_id: Any) -> bool:
        """2026-07-28: closing the response stream cancels the request."""
        ex = self.exchange_for(request_id)
        if ex is None or ex.done.is_set():
            return False
        ex.cancelled = True
        self._close_socket(ex)
        return True

    def disconnect(self, ex: HttpExchange) -> bool:
        """Simulate a network failure: drop the connection of one exchange
        now. Unlike :meth:`cancel`, this is not meant as a cancellation
        (2025-11-25: "Disconnection SHOULD NOT be interpreted as the client
        cancelling its request"); the stream may be resumed with
        :meth:`open_stream`. To cut a stream after a given SSE event, pass
        ``cut=`` to :meth:`post` instead."""
        if ex.done.is_set():
            return False
        ex.disconnected = True
        self._close_socket(ex)
        return True

    def open_stream(self, last_event_id: str | None = None, headers: dict[str, str] | None = None,
                    cut: Callable[[dict], bool] | None = None) -> HttpExchange:
        """HTTP GET on the MCP endpoint (2025-11-25): the standalone SSE
        stream, or, with ``last_event_id``, the resumption of a broken stream
        (``Last-Event-ID``; resumability-and-redelivery). The session and
        version headers are added as for any GET."""
        h = dict(headers or {})
        if last_event_id is not None:
            h["Last-Event-ID"] = last_event_id
        return self.post(b"", method="GET", headers=h, cut=cut)

    # ------------------------------------------------------------ lifecycle
    def close_input(self) -> None:
        pass

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        with self._lock:
            socks = list(self._socks.values())
            pending = [ex for ex in self.exchanges if not ex.done.is_set()]
        for ex in pending:
            ex.cancelled = True
        for s in socks:
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                s.close()
            except OSError:
                pass
        if self.server is not None:
            self.server.unsubscribe(self.transcript)

    def mark_unhealthy(self) -> None:
        if self.server is not None:
            self.server.unhealthy = True

    def status(self) -> ProcessStatus:
        if self.server is not None:
            return self.server.status()
        u = urlsplit(self.url)
        try:
            with socket.create_connection((u.hostname or "127.0.0.1", u.port or 80), timeout=2.0):
                return ProcessStatus(alive=True)
        except ConnectionRefusedError:
            return ProcessStatus(alive=False, detail="connection refused (server down?)")
        except OSError:
            return ProcessStatus(alive=True)

    def describe(self) -> str:
        return self.config.describe()

    def curl(self, ex_headers: list[tuple[str, str]], body_text: str | None, method: str = "POST") -> str:
        parts = ["curl", "-sS", "-i", "-N", "-X", method, shlex.quote(self.url)]
        for k, v in ex_headers:
            parts += ["-H", shlex.quote(f"{k}: {v}")]
        if body_text is not None and method == "POST":
            parts += ["--data-binary", shlex.quote(body_text)]
        return " ".join(parts)
