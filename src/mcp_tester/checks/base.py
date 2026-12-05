"""Check registry and the context object handed to every check.

A check is a plain function decorated with :func:`check`, which attaches
metadata: identifier, the spec section and requirement it verifies, the
requirement level, the default severity of a failure, the protocol eras it
applies to and the server capabilities it needs.

Checks report problems through ``ctx.fail(...)``; each failure becomes a
:class:`Finding` that carries a reproducer built from the transcript of the
connection involved.
"""

from __future__ import annotations

import time
import traceback
from dataclasses import dataclass, field
from typing import Any, Callable

from ..client.jsonrpc import Message, error_object_problems
from ..client.session import Connection, ServerProfile, Target
from ..report.model import CheckResult, Finding, Severity, SpecRef, Status
from ..report.reproducer import from_connection


@dataclass
class CheckSpec:
    id: str
    title: str
    spec: SpecRef
    severity: Severity
    func: Callable[["CheckContext"], None]
    eras: tuple[str, ...] = ("modern", "legacy")
    requires: tuple[str, ...] = ()  # server capabilities, e.g. ("tools",)
    tags: tuple[str, ...] = ()
    description: str = ""
    transports: tuple[str, ...] = ("stdio", "http")


REGISTRY: dict[str, CheckSpec] = {}


def check(id: str, title: str, *, section: str, url: str, level: str, requirement: str,
          severity: Severity, eras: tuple[str, ...] = ("modern", "legacy"),
          requires: tuple[str, ...] = (), tags: tuple[str, ...] = (),
          transports: tuple[str, ...] = ("stdio", "http")):
    def deco(func):
        if id in REGISTRY:
            raise ValueError(f"duplicate check id {id}")
        REGISTRY[id] = CheckSpec(
            id=id, title=title,
            spec=SpecRef(section=section, url=url, level=level, requirement=requirement),
            severity=severity, func=func, eras=eras, requires=requires, tags=tags,
            description=(func.__doc__ or "").strip(), transports=transports,
        )
        return func
    return deco


class Skip(Exception):
    pass


@dataclass
class RunConfig:
    exclude_tools: list[str] = field(default_factory=list)
    slow_tool: tuple[str, dict] | None = None  # for cancellation checks
    large_message_mb: float = 4.0
    deep_nesting: int = 100_000
    public_server: bool = False  # auth-gated public deployment: Origin validation is advisory, not required
    # The target is an intermediary with the tester's spy server behind it
    # (mcp_tester.intermediary.spy.SpyBackend), for the cancel.through-intermediary checks.
    spy: Any = None


class CheckContext:
    def __init__(self, spec: CheckSpec, target: Target, profile: ServerProfile, era: str,
                 config: RunConfig):
        self.spec = spec
        self.target = target
        self.profile = profile
        self.era = era
        self.config = config
        self.connections: list[Connection] = []
        self.findings: list[Finding] = []
        self.notes: list[str] = []
        self.expected_exit: set[int] = set()  # ids of connections allowed to die
        self.suppressed_anomalies: set[str] = set()

    # --------------------------------------------------------- connections
    @property
    def version(self) -> str:
        from .. import spec as s
        if self.era == "modern":
            return s.MODERN_VERSION
        return self.profile.legacy_version or s.LEGACY_VERSION

    @property
    def caps(self) -> dict:
        return self.profile.caps(self.era)

    def params(self, params: dict | None = None) -> dict | None:
        """``params`` plus the per-request ``_meta`` envelope (modern era)."""
        if self.era != "modern":
            return params
        from ..client.session import CLIENT_INFO
        from .. import spec as s
        p = dict(params or {})
        p["_meta"] = {s.META_PROTOCOL_VERSION: self.version, s.META_CLIENT_INFO: dict(CLIENT_INFO),
                      s.META_CLIENT_CAPABILITIES: {}, **(p.get("_meta") or {})}
        return p

    def connect(self, handshake: bool = True, era: str | None = None) -> Connection:
        conn = self.target.connect(era=era or self.era, version=self.version, handshake=handshake)
        self.connections.append(conn)
        return conn

    def close_all(self) -> None:
        for c in self.connections:
            c.close()

    # ------------------------------------------------------------ verdicts
    def fail(self, message: str, *, severity: Severity | None = None, conn: Connection | None = None,
             expected: str | None = None, observed: str | None = None, spec: SpecRef | None = None,
             check_id: str | None = None) -> Finding:
        conn = conn or (self.connections[-1] if self.connections else None)
        f = Finding(
            check_id=check_id or self.spec.id,
            title=self.spec.title,
            severity=severity or self.spec.severity,
            era=self.era,
            message=message,
            spec=spec or self.spec.spec,
            expected=expected,
            observed=observed,
            reproducer=from_connection(conn) if conn else None,
        )
        self.findings.append(f)
        return f

    def note(self, text: str) -> None:
        self.notes.append(text)

    def skip(self, reason: str):
        raise Skip(reason)

    def tools(self) -> list[dict]:
        import fnmatch
        out = []
        for t in self.profile.tools:
            name = t.get("name", "")
            if any(fnmatch.fnmatch(name, pat) for pat in self.config.exclude_tools):
                continue
            out.append(t)
        return out

    # -------------------------------------------------------------- helpers
    def expect_response(self, conn: Connection, msg: dict, what: str,
                        timeout: float | None = None) -> Message | None:
        """Send ``msg`` (a request) and wait for its response. If none
        arrives, classify why: the process died (crash), stopped answering
        anything (hang), or silently dropped this one request (JSON-RPC 2.0
        §5: "the Server MUST reply with a Response")."""
        conn.send(msg)
        r = conn.wait(msg["id"], timeout)
        if r is not None:
            return r
        self.diagnose_silence(conn, what, request_id=msg["id"])
        return None

    def diagnose_silence(self, conn: Connection, what: str, request_id=None) -> str:
        """Called when an expected response did not arrive."""
        st = conn.status()
        if not st.alive:
            self.fail(f"Server process {st.describe()} after {what}.", severity=Severity.CRASH, conn=conn,
                      expected="a JSON-RPC response; the server keeps running",
                      observed=f"no response; process {st.describe()}")
            return "crash"
        if conn.is_http:
            ex = conn.exchange(request_id) if request_id is not None else conn.transport.last_request_exchange()
            if ex is not None and ex.done.is_set() and ex.status is not None:
                return self._http_rejected(conn, what, ex.msg_id, ex)
        ok, r = conn.liveness(timeout=self.target.timeout)
        if r is None:
            st = conn.status()
            conn.transport.mark_unhealthy()
            self.fail(f"Server stopped responding after {what} (no answer to the request nor to a "
                      f"subsequent liveness probe within {self.target.timeout:.0f}s; process {st.describe()}).",
                      severity=Severity.CRASH, conn=conn,
                      expected="a JSON-RPC response", observed="silence (hang)")
            return "hang"
        if request_id is not None:
            # The server is alive: maybe the request is just slow. Give it
            # one more timeout period before calling it dropped.
            late = conn.client.wait_response(request_id, self.target.timeout * 2)
            if late is not None:
                self.note(f"slow response to {what}: answered after more than {self.target.timeout:.0f}s")
                return "slow"
        self.fail(f"No response to {what} (request id {request_id!r}) although the server keeps answering "
                  f"other requests.",
                  severity=Severity.MUST, conn=conn,
                  expected="exactly one response carrying the request id",
                  observed="the request was silently dropped",
                  spec=SpecRef("JSON-RPC 2.0 §5 Response object", "https://www.jsonrpc.org/specification#response_object",
                               "MUST", "When a rpc call is made, the Server MUST reply with a Response, except "
                               "for in the case of Notifications."))
        return "dropped"

    def _http_rejected(self, conn: Connection, what: str, request_id, ex) -> str:
        """HTTP: the POST carrying the request was answered, but without a
        JSON-RPC response for it (an HTML/text error page, an empty 4xx,
        a 5xx...)."""
        from .refs import HTTP_REQUEST_RESPONSE
        if ex.status == 413:
            self.note(f"{what}: rejected with HTTP 413 (payload too large) without a JSON-RPC body")
            return "rejected"
        sev = Severity.MUST if (ex.status < 400 or ex.status >= 500) else Severity.SHOULD
        null_id = any('"id":null' in m.replace(" ", "") for m in ex.messages)
        detail = " (a JSON-RPC error with id null although the id was readable)" if null_id else ""
        self.fail(f"The HTTP request carrying {what} (id {request_id!r}) was answered with HTTP {ex.status} "
                  f"but no JSON-RPC response for that id{detail}.", severity=sev, conn=conn,
                  expected="a JSON-RPC response (application/json or text/event-stream) carrying the request id",
                  observed=ex.summary(400), spec=HTTP_REQUEST_RESPONSE)
        return "http-rejected"

    def http_exchange(self, conn: Connection, request_id):
        return conn.exchange(request_id)

    def check_alive_after(self, conn: Connection, what: str) -> bool:
        """Property: after any input, the server still answers a well-formed
        request (liveness probe)."""
        st = conn.status()
        if not st.alive:
            self.fail(f"Server process {st.describe()} after {what}.", severity=Severity.CRASH, conn=conn,
                      expected="server keeps running", observed=st.describe())
            return False
        ok, r = conn.liveness()
        if r is None:
            st = conn.status()
            if st.alive:
                conn.transport.mark_unhealthy()
            sev = Severity.CRASH
            self.fail(f"Server no longer answers after {what} (liveness probe got no response; process "
                      f"{st.describe()}).", severity=sev, conn=conn,
                      expected="liveness probe answered", observed="no response")
            return False
        if not ok:
            self.fail(f"After {what}, a well-formed liveness probe gets an error: {r.summary(300)}",
                      severity=Severity.SUSPICIOUS, conn=conn,
                      expected="a result", observed=r.summary(300))
            return False
        return True

    def error_shape_ok(self, conn: Connection, r: Message, what: str) -> bool:
        problems = error_object_problems(r.error)
        if problems:
            self.fail(f"Malformed error object in response to {what}: {'; '.join(problems)}.",
                      severity=Severity.MUST, conn=conn, observed=r.summary(400),
                      expected="error: {code: integer, message: string, data?: any}",
                      spec=SpecRef("2026-07-28 basic/index#error-responses",
                                   "https://modelcontextprotocol.io/specification/2026-07-28/basic#error-responses",
                                   "MUST", "Error responses MUST include an error field with a code and message. "
                                   "Error codes MUST be integers."))
            return False
        return True


# ------------------------------------------------------------------ running
def applicable(spec: CheckSpec, profile: ServerProfile, era: str, transport: str = "stdio") -> str | None:
    """Return a skip reason, or None if the check applies."""
    if era not in spec.eras:
        return f"not applicable to the {era} era"
    if transport not in spec.transports:
        return f"not applicable to the {transport} transport"
    caps = profile.caps(era)
    for cap in spec.requires:
        if cap not in caps:
            return f"server does not advertise the '{cap}' capability"
    return None


def run_check(spec: CheckSpec, target: Target, profile: ServerProfile, era: str,
              config: RunConfig) -> tuple[CheckResult, list[Finding]]:
    """Run one check. Returns its result plus findings for the global
    invariants observed passively on its connections."""
    t0 = time.monotonic()
    reason = applicable(spec, profile, era, target.kind)
    if reason:
        return CheckResult(spec.id, spec.title, era, Status.SKIP, notes=[reason], spec=spec.spec), []
    ctx = CheckContext(spec, target, profile, era, config)
    status = Status.PASS
    try:
        spec.func(ctx)
    except Skip as s:
        status = Status.SKIP
        ctx.notes.append(str(s))
    except Exception as e:  # a bug in the tester, not in the server
        status = Status.ERROR
        ctx.notes.append(f"tester error: {e.__class__.__name__}: {e}")
        ctx.notes.append(traceback.format_exc(limit=6))
    finally:
        # Unexpected deaths not already reported by the check itself.
        for i, conn in enumerate(ctx.connections):
            st = conn.status()
            if not st.alive and i not in ctx.expected_exit and not conn.closed_by_tester and \
                    not any(f.severity is Severity.CRASH for f in ctx.findings):
                ctx.fail(f"Server process {st.describe()} during this check.", severity=Severity.CRASH,
                         conn=conn, expected="server keeps running", observed=st.describe())
        from .invariants import invariant_findings
        inv = invariant_findings(ctx)
        ctx.close_all()
    if ctx.findings and status is not Status.ERROR:
        status = Status.FAIL
    res = CheckResult(spec.id, spec.title, era, status, ctx.findings, ctx.notes,
                      time.monotonic() - t0, spec.spec)
    return res, inv
