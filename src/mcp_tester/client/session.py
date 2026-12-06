"""MCP layer on top of the raw JSON-RPC client.

``Connection`` = one fresh server process + raw client + era-aware helpers.
Every check opens its own connection(s): a fresh process per check isolates
failures (a crash in one check cannot contaminate the next) and makes every
reproducer self-contained — the exact sequence of messages from process
start.

Two protocol eras are supported (see :mod:`mcp_tester.spec`):

* ``modern`` (2026-07-28): stateless; each request carries
  ``params._meta["io.modelcontextprotocol/protocolVersion"]`` and
  ``...clientCapabilities``. Liveness probe: ``server/discover``.
* ``legacy`` (2025-11-25 and earlier): ``initialize`` request +
  ``notifications/initialized`` first. Liveness probe: ``ping``.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass, field
from typing import Any

from .. import spec
from ..transport.base import Transport
from ..transport.http import HttpConfig, HttpTransport
from ..transport.stdio import StdioConfig, StdioTransport
from .jsonrpc import JsonRpcClient, Message

CLIENT_INFO = {"name": "mcp-tester", "version": "0.1.0"}


@dataclass
class Target:
    """How to reach (and maybe start) the server under test, plus timing
    policy. Exactly one of ``stdio`` / ``http`` is set."""

    stdio: StdioConfig | None = None
    timeout: float = 10.0  # per request
    startup_timeout: float = 30.0  # extra patience until the first byte arrives
    quiet_period: float = 0.5  # how long to listen for unexpected extra messages
    http: HttpConfig | None = None
    # (name, value) of credentials given to the server: any appearance of a
    # value in what the server sends back is reported as a leak.
    secrets: list[tuple[str, str]] = field(default_factory=list)

    @property
    def kind(self) -> str:
        return "http" if self.http is not None else "stdio"

    def describe(self) -> str:
        if self.http is not None:
            return self.http.describe()
        return self.stdio.command_str()

    def process_config(self) -> StdioConfig | None:
        """The command that starts the server (None: external HTTP URL)."""
        return self.http.server if self.http is not None else self.stdio

    def new_transport(self) -> Transport:
        if self.http is not None:
            return HttpTransport(self.http, read_timeout=max(60.0, self.timeout * 6))
        return StdioTransport(self.stdio)

    def connect(self, era: str | None = None, version: str | None = None, handshake: bool = True) -> "Connection":
        conn = Connection(self, era=era, version=version)
        conn.open(handshake=handshake)
        return conn


class Connection:
    def __init__(self, target: Target, era: str | None, version: str | None = None, id_prefix: str | None = None):
        self.target = target
        self.era = era
        self.version = version or (spec.MODERN_VERSION if era == "modern" else spec.LEGACY_VERSION)
        self.transport = target.new_transport()
        self.client = JsonRpcClient(self.transport, id_prefix=id_prefix)
        self.client.secrets = list(target.secrets)
        if hasattr(self.transport, "secrets"):
            self.transport.secrets = list(target.secrets)
        self.initialize_response: Message | None = None
        self._opened = False
        self.closed_by_tester = False

    # ------------------------------------------------------------ lifecycle
    def open(self, handshake: bool = True) -> None:
        self.transport.set_era(self.era, self.version)
        self.transport.start()
        self._opened = True
        if self.era == "legacy" and handshake:
            self.initialize_response = self.initialize(self.version)
            self.client.notify("notifications/initialized")

    def close(self) -> None:
        if self._opened:
            self.closed_by_tester = True
            self.transport.close()
            self._opened = False

    def __enter__(self) -> "Connection":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    @property
    def transcript(self):
        return self.transport.transcript

    def status(self):
        return self.transport.status()

    # ------------------------------------------------------------- helpers
    def wait_timeout(self, timeout: float | None = None) -> float:
        t = self.target.timeout if timeout is None else timeout
        # A stdio server may still be starting up (HTTP servers are started
        # and waited for before the first request).
        if not self.client.messages and self.target.kind == "stdio":
            t = max(t, self.target.startup_timeout)
        return t

    @property
    def is_http(self) -> bool:
        return self.target.kind == "http"

    def exchange(self, request_id: Any):
        """HTTP: the exchange that carried request ``request_id``."""
        return self.transport.exchange_for(request_id) if self.is_http else None

    def cancel(self, request_id: Any, reason: str = "mcp-tester cancellation") -> None:
        """Cancel an in-flight request the way the transport/era defines it:
        2026-07-28 over HTTP closes the response stream; otherwise
        notifications/cancelled."""
        if self.is_http and self.era == "modern":
            self.transport.cancel(request_id)
        else:
            self.client.notify("notifications/cancelled", {"requestId": request_id, "reason": reason})

    def meta(self, version: str | None = None, capabilities: dict | None = None, **extra: Any) -> dict:
        m = {
            spec.META_PROTOCOL_VERSION: version or self.version,
            spec.META_CLIENT_INFO: dict(CLIENT_INFO),
            spec.META_CLIENT_CAPABILITIES: {} if capabilities is None else capabilities,
        }
        m.update(extra)
        return m

    def with_meta(self, params: dict | None) -> dict | None:
        """Add the per-request ``_meta`` envelope in the modern era."""
        if self.era != "modern":
            return params
        p = copy.deepcopy(params) if params else {}
        if isinstance(p, dict):
            meta = p.get("_meta") if isinstance(p.get("_meta"), dict) else {}
            p["_meta"] = {**self.meta(), **meta}
        return p

    def build(self, method: str, params: dict | None = None, id: Any = None, meta: bool = True) -> dict:
        return self.client.build_request(method, self.with_meta(params) if meta else params, id=id)

    def request(self, method: str, params: dict | None = None, timeout: float | None = None,
                meta: bool = True, id: Any = None) -> Message | None:
        msg = self.build(method, params, id=id, meta=meta)
        self.client.send(msg)
        return self.client.wait_response(msg["id"], self.wait_timeout(timeout))

    def send(self, obj: Any) -> None:
        self.client.send(obj)

    def send_raw(self, data: bytes | str) -> None:
        self.client.send_raw(data)

    def wait(self, id: Any, timeout: float | None = None) -> Message | None:
        return self.client.wait_response(id, self.wait_timeout(timeout))

    def initialize(self, version: str | None = None, params: dict | None = None,
                   timeout: float | None = None) -> Message | None:
        p = params if params is not None else {
            "protocolVersion": version or spec.LEGACY_VERSION,
            "capabilities": {},
            "clientInfo": dict(CLIENT_INFO),
        }
        msg = self.client.build_request("initialize", p)
        self.client.send(msg)
        return self.client.wait_response(msg["id"], self.wait_timeout(timeout))

    def liveness(self, timeout: float | None = None) -> tuple[bool, Message | None]:
        """Does the server still answer a well-formed request with a result?
        Modern: ``server/discover``; legacy: ``ping``."""
        if self.era == "legacy":
            msg = self.build("ping", None)
        else:
            msg = self.build("server/discover", {})
        self.client.send(msg)
        r = self.client.wait_response(msg["id"], self.wait_timeout(timeout))
        if r is None and self.is_http:
            # Over HTTP, any HTTP answer proves the server is alive (e.g. a
            # legacy session that was never established gets a 400).
            ex = self.transport.exchange_for(msg["id"])
            if ex is not None and ex.status is not None:
                return False, Message(-1, ex.summary(300), 0.0, None, "http-error", f"HTTP {ex.status}")
        return (r is not None and r.kind == "response"), r

    def settle(self, timeout: float | None = None) -> tuple[bool, Message | None]:
        """Synchronise with the server (liveness round-trip) and then listen a
        little longer, so that late or unexpected messages get recorded."""
        alive = self.liveness(timeout)
        self.client.collect(self.target.quiet_period)
        return alive

    def list_all(self, method: str, key: str, max_pages: int = 50,
                 timeout: float | None = None) -> tuple[list[dict], list[Message], str | None]:
        """Follow ``nextCursor`` until exhausted. Returns (items, pages, error)."""
        items: list[dict] = []
        pages: list[Message] = []
        cursor = None
        seen_cursors: set[str] = set()
        for _ in range(max_pages):
            params = {"cursor": cursor} if cursor is not None else {}
            r = self.request(method, params, timeout=timeout)
            if r is None:
                return items, pages, f"no response to {method}"
            pages.append(r)
            if r.kind != "response" or not isinstance(r.result, dict):
                return items, pages, f"{method} returned {r.summary(200)}"
            page = r.result.get(key)
            if not isinstance(page, list):
                return items, pages, f"{method} result has no '{key}' array"
            items.extend(x for x in page if isinstance(x, dict))
            nxt = r.result.get("nextCursor")
            if nxt is None:
                return items, pages, None
            if not isinstance(nxt, str):
                return items, pages, f"nextCursor is not a string ({nxt!r})"
            if nxt in seen_cursors:
                return items, pages, f"pagination loop: cursor {nxt!r} returned twice"
            seen_cursors.add(nxt)
            cursor = nxt
        return items, pages, f"more than {max_pages} pages"


# ---------------------------------------------------------------- discovery
@dataclass
class ServerProfile:
    """What we learned about the server before running checks."""

    modern: bool = False
    legacy: bool = False
    modern_versions: list[str] = field(default_factory=list)
    legacy_version: str | None = None
    capabilities: dict = field(default_factory=dict)
    legacy_capabilities: dict = field(default_factory=dict)
    server_info: dict | None = None
    instructions: str | None = None
    discover_result: dict | None = None
    initialize_result: dict | None = None
    tools: list[dict] = field(default_factory=list)
    prompts: list[dict] = field(default_factory=list)
    resources: list[dict] = field(default_factory=list)
    resource_templates: list[dict] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    startup_failed: bool = False

    @property
    def eras(self) -> list[str]:
        return [e for e, ok in (("modern", self.modern), ("legacy", self.legacy)) if ok]

    def caps(self, era: str) -> dict:
        return self.capabilities if era == "modern" else self.legacy_capabilities

    def to_dict(self) -> dict:
        return {
            "eras": self.eras,
            "modern_versions": self.modern_versions,
            "legacy_version": self.legacy_version,
            "capabilities": self.capabilities,
            "legacy_capabilities": self.legacy_capabilities,
            "server_info": self.server_info,
            "tools": [t.get("name") for t in self.tools],
            "prompts": [p.get("name") for p in self.prompts],
            "resources": [r.get("uri") for r in self.resources][:50],
            "resource_templates": [r.get("uriTemplate") for r in self.resource_templates][:50],
            "notes": self.notes,
        }


def discover_profile(target: Target, era: str = "auto") -> ServerProfile:
    """Detect the server era(s) following the spec's stdio
    backward-compatibility procedure, then take an inventory."""
    prof = ServerProfile()
    if era in ("auto", "modern", "both"):
        with target.connect(era="modern") as c:
            r = c.request("server/discover", {})
            if r is not None and r.kind == "response" and isinstance(r.result, dict) \
                    and isinstance(r.result.get("supportedVersions"), list):
                prof.discover_result = r.result
                prof.modern_versions = [v for v in r.result["supportedVersions"] if isinstance(v, str)]
                prof.capabilities = r.result.get("capabilities") or {}
                meta = r.result.get("_meta") or {}
                prof.server_info = meta.get(spec.META_SERVER_INFO) if isinstance(meta, dict) else None
                prof.instructions = r.result.get("instructions")
                prof.modern = True
                if spec.MODERN_VERSION not in prof.modern_versions:
                    prof.notes.append(
                        f"server/discover does not list {spec.MODERN_VERSION} "
                        f"(supportedVersions={prof.modern_versions}); modern checks still use it")
            elif r is not None and r.kind == "error" and isinstance(r.error, dict) \
                    and r.error.get("code") in spec.MODERN_RECOGNIZED_ERRORS:
                data = r.error.get("data") or {}
                supported = list(data.get("supported") or []) if isinstance(data, dict) else []
                if r.error.get("code") == spec.UNSUPPORTED_PROTOCOL_VERSION and supported and all(
                        isinstance(v, str) and v < spec.MODERN_VERSION for v in supported):
                    # A modern-aware server that does not serve the modern era
                    # (e.g. the C# SDK's Stateful HTTP mode): "the client retries
                    # with a supported version" (basic/versioning), and every
                    # supported version is a legacy one, i.e. initialize.
                    prof.notes.append(f"server/discover refused {spec.MODERN_VERSION} with -32022, supported="
                                      f"{supported}: only legacy versions, so the client retries with initialize")
                else:
                    prof.modern = True
                    prof.modern_versions = supported
                    prof.notes.append(f"server/discover answered with modern error {r.error.get('code')}")
            elif r is None:
                prof.notes.append(f"server/discover probe: no response ({c.status().describe()}"
                                  f"{'; ' + c.transport.exchanges[-1].summary(200) if c.is_http and c.transport.exchanges else ''})")
            else:
                prof.notes.append(f"server/discover probe: {r.summary(200)} -> treated as legacy")
    if era in ("auto", "legacy", "both"):
        with target.connect(era="legacy", handshake=False) as c:
            r = c.initialize(spec.LEGACY_VERSION)
            if r is not None and r.kind == "response" and isinstance(r.result, dict):
                prof.legacy = True
                prof.initialize_result = r.result
                prof.legacy_version = r.result.get("protocolVersion")
                prof.legacy_capabilities = r.result.get("capabilities") or {}
                if not prof.server_info:
                    prof.server_info = r.result.get("serverInfo")
                if prof.instructions is None:
                    prof.instructions = r.result.get("instructions")
            elif r is None:
                prof.notes.append(f"initialize: no response ({c.status().describe()}"
                                  f"{'; ' + c.transport.exchanges[-1].summary(200) if c.is_http and c.transport.exchanges else ''})")
            else:
                prof.notes.append(f"initialize rejected: {r.summary(200)}")
    if not prof.eras:
        prof.startup_failed = True
        return prof
    primary = "modern" if prof.modern else "legacy"
    caps = prof.caps(primary)
    with target.connect(era=primary, version=spec.MODERN_VERSION if primary == "modern"
                        else (prof.legacy_version or spec.LEGACY_VERSION)) as c:
        if "tools" in caps:
            prof.tools, _, err = c.list_all("tools/list", "tools")
            if err:
                prof.notes.append(f"inventory: {err}")
        if "prompts" in caps:
            prof.prompts, _, err = c.list_all("prompts/list", "prompts")
            if err:
                prof.notes.append(f"inventory: {err}")
        if "resources" in caps:
            prof.resources, _, err = c.list_all("resources/list", "resources")
            if err:
                prof.notes.append(f"inventory: {err}")
            prof.resource_templates, _, err = c.list_all("resources/templates/list", "resourceTemplates")
            if err:
                prof.notes.append(f"inventory: {err}")
    return prof
