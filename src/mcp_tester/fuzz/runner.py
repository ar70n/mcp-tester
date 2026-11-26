"""Property-based fuzzing driver.

For each fuzz target, Hypothesis generates :class:`Case` objects; each case
is executed against a (shared, restarted when needed) server process and
four invariants are checked:

P1  the server neither dies nor hangs (per-request timeout);
P2  every request with a valid id (string or integer) gets exactly one
    response, carrying that id;
P3  everything the server writes is well-formed JSON-RPC; every error is a
    well-formed error object;
P4  after the case, the server still answers a well-formed liveness probe
    (``server/discover`` in the modern era, ``ping`` in the legacy era) with
    a *result*.

A violation raises a property-specific exception; Hypothesis then shrinks
the case to a minimal one. The minimal case is finally re-executed on a
fresh process (prelude + case + probe) and that transcript becomes the
reproducer, flagged ``verified_fresh``.
"""

from __future__ import annotations

import fnmatch
import time
from dataclasses import dataclass

from hypothesis import HealthCheck, Phase, given, seed as hyp_seed, settings
from hypothesis.errors import Flaky, HypothesisException

from .. import spec
from ..checks.base import RunConfig
from ..checks.invariants import lookup
from ..client.jsonrpc import id_key
from ..client.session import Connection, ServerProfile, Target
from ..report.model import Finding, Severity, SpecRef
from ..report.reproducer import from_connection
from .strategies import Case, case_strategies

P_REFS = {
    "died": SpecRef("Fuzz property P1 (no crash)", spec.url("basic/transports/stdio"), "-",
                    "The server must not die on any input."),
    "hung": SpecRef("Fuzz property P1 (no hang)", spec.url("basic/patterns/cancellation#timeouts"), "-",
                    "The server must keep answering; requests are bounded by a timeout."),
    "dropped": SpecRef("JSON-RPC 2.0 §5 / Fuzz property P2", spec.JSONRPC_SPEC + "#response_object", "MUST",
                       "When a rpc call is made, the Server MUST reply with a Response [carrying the same id]."),
    "unhealthy": SpecRef("Fuzz property P4 (still healthy)", spec.url("basic/index#statelessness"), "MUST NOT",
                         "Servers MUST NOT rely on prior requests over the same connection to establish context; "
                         "a well-formed liveness probe must keep getting a result after any input."),
}


# Methods whose handlers run server code that may do slow I/O.
HANDLER_METHODS = {"tools/call", "resources/read", "prompts/get", "completion/complete", "subscriptions/listen"}
QUICK_FIRST_WAIT = 1.0  # seconds, for protocol-only cases

# Ids of the tester's own requests (prelude, liveness probes) in fuzzing:
# distinctive strings, so that they never collide with generated ids (which
# Hypothesis shrinks towards 0/1/"0") and every reproducer stays unambiguous.
TESTER_ID_PREFIX = "mcpt-"


class PropertyViolation(AssertionError):
    kind = "violation"

    def __init__(self, message: str, case: Case, detail: str = "", sub: str | None = None):
        super().__init__(message)
        self.message = message
        self.case = case
        self.detail = detail
        self.sub = sub


class ServerDied(PropertyViolation):
    kind = "died"


class ServerHung(PropertyViolation):
    kind = "hung"


class ResponseDropped(PropertyViolation):
    kind = "dropped"


class ProtocolAnomaly(PropertyViolation):
    kind = "anomaly"


class Unhealthy(PropertyViolation):
    kind = "unhealthy"


def _valid_request_ids(messages: list) -> list:
    """Ids that MUST be answered: requests (dict with method + id) whose id
    is a string or a (non-boolean) integer."""
    out = []
    for m in messages:
        if isinstance(m, dict) and "method" in m and "id" in m:
            i = m["id"]
            if isinstance(i, str) or (isinstance(i, int) and not isinstance(i, bool)):
                if isinstance(m.get("method"), str):
                    out.append(i)
    return out


def execute(conn: Connection, case: Case, timeout: float, era: str) -> None:
    """Run ``case`` on ``conn`` and raise a PropertyViolation if any
    invariant breaks."""
    client = conn.client
    client.requests.clear()
    start_msg = len(client.messages)
    start_anom = len(client.anomalies)
    for m in case.messages:
        if isinstance(m, bytes):
            client.send_raw(m)
        else:
            client.send(m)
    ids = _valid_request_ids(case.messages)
    # Adaptive wait: requests that only touch the protocol layer (no tool,
    # resource or prompt code, which may do slow I/O) are answered in
    # milliseconds by any healthy server. Waiting the full timeout for each
    # dropped one made shrinking cost ~10 s per example on servers that drop
    # invalid messages. For those, probe early and judge against the measured
    # round trip instead (see the "slow" branch below for the margin).
    protocol_only = all(not (isinstance(m, dict) and m.get("method") in HANDLER_METHODS) for m in case.messages)
    first_wait = min(timeout, QUICK_FIRST_WAIT) if protocol_only else timeout
    deadline = time.monotonic() + first_wait
    for i in ids:
        client.wait_response(i, max(0.0, deadline - time.monotonic()))
    missing = [i for i in ids if not client.responses_for(i)]
    wrong = [a for a in client.anomalies[start_anom:] if a.kind == "unexpected-response"]
    if missing and wrong:
        raise ProtocolAnomaly(f"request id {missing[0]!r} answered with another id ({wrong[0].detail})", case,
                              detail=wrong[0].raw or "", sub="unexpected-response")
    if missing:
        st = conn.status()
        if not st.alive:
            raise ServerDied(f"server process {st.describe()}", case)
        t_probe = time.monotonic()
        ok, r = conn.liveness(timeout)
        rtt = time.monotonic() - t_probe
        if r is None:
            st = conn.status()
            if not st.alive:
                raise ServerDied(f"server process {st.describe()}", case)
            conn.transport.mark_unhealthy()
            raise ServerHung("server stopped answering (request and liveness probe timed out)", case)
        # Alive: give the original request a little longer before calling it
        # dropped (protocol-only cases: 1 s + 10 round trips; others: a full timeout).
        grace = min(timeout, 1.0 + 10 * rtt) if protocol_only else timeout
        for i in missing:
            client.wait_response(i, grace)
        missing = [i for i in ids if not client.responses_for(i)]
        if missing:
            raise ResponseDropped(f"no response to request id {missing[0]!r} (server still alive)", case)
    else:
        ok, r = conn.liveness(timeout)
        if r is None:
            st = conn.status()
            if not st.alive:
                raise ServerDied(f"server process {st.describe()}", case)
            conn.transport.mark_unhealthy()
            raise ServerHung("liveness probe timed out after the case", case)
    # P3: anything malformed on the wire (duplicates, unknown ids, bad errors...)
    for a in client.anomalies[start_anom:]:
        if a.kind == "server-request" and era != "modern":
            continue
        raise ProtocolAnomaly(f"{a.kind}: {a.detail}", case, detail=a.raw or "", sub=a.kind)
    # P4: the liveness probe got a result, not an error.
    if not ok:
        raise Unhealthy(f"after the case, the liveness probe gets an error: {r.summary(200)}", case,
                        detail=r.summary(400))


@dataclass
class FuzzStats:
    era: str
    target: str
    examples: int = 0
    failures: int = 0
    restarts: int = 0
    seconds: float = 0.0
    note: str = ""

    def to_dict(self) -> dict:
        return {"era": self.era, "target": self.target, "examples": self.examples, "failures": self.failures,
                "restarts": self.restarts, "seconds": round(self.seconds, 1), "note": self.note}


class ServerPool:
    """One shared server process for a fuzz target, restarted on demand."""

    def __init__(self, target: Target, era: str, version: str, stats: FuzzStats):
        self.target, self.era, self.version, self.stats = target, era, version, stats
        self.conn: Connection | None = None
        self.dirty = False

    def prelude(self, conn: Connection) -> None:
        # Pin the connection to its era the way a real client would.
        if self.era == "modern":
            conn.request("server/discover", {})
        # legacy: the initialize handshake already happened in Connection.open()

    def get(self) -> Connection:
        if self.conn is not None and (self.dirty or not self.conn.status().alive):
            self.conn.close()
            self.conn = None
            self.stats.restarts += 1
        if self.conn is None:
            self.conn = Connection(self.target, era=self.era, version=self.version, id_prefix=TESTER_ID_PREFIX)
            self.conn.open()
            self.prelude(self.conn)
            self.dirty = False
        return self.conn

    def fresh(self) -> Connection:
        c = Connection(self.target, era=self.era, version=self.version, id_prefix=TESTER_ID_PREFIX)
        c.open()
        self.prelude(c)
        return c

    def close(self) -> None:
        if self.conn:
            self.conn.close()
            self.conn = None


def _finding(exc: PropertyViolation, era: str, repro, verified: bool | None, transport: str = "stdio") -> Finding:
    inv = lookup(exc.sub, transport) if isinstance(exc, ProtocolAnomaly) and exc.sub else None
    if inv is not None:
        cid, ref, sev = inv
        check_id = f"fuzz.{exc.case.target}.{cid}"
    else:
        sev = {"died": Severity.CRASH, "hung": Severity.CRASH, "dropped": Severity.MUST,
               "unhealthy": Severity.MUST}.get(exc.kind, Severity.SUSPICIOUS)
        ref = P_REFS.get(exc.kind)
        check_id = f"fuzz.{exc.case.target}.{exc.kind}"
    if repro is not None:
        repro.verified_fresh = verified
    return Finding(
        check_id=check_id,
        title=f"Fuzzing ({exc.case.target}): {exc.kind}",
        severity=sev,
        era=era,
        message=f"Minimal case: {exc.message}.",
        spec=ref,
        expected="the four fuzz invariants hold (alive, one response per id, well-formed messages, healthy)",
        observed=(exc.detail or exc.message)[:500],
        reproducer=repro,
        source="fuzz",
        extra={"case": exc.case.describe()[:2000]},
    )


def _unwrap(exc: BaseException) -> list[BaseException]:
    if isinstance(exc, BaseExceptionGroup):
        out = []
        for e in exc.exceptions:
            out.extend(_unwrap(e))
        return out
    return [exc]


def run_fuzz(target: Target, profile: ServerProfile, era: str, config: RunConfig, *, examples: int = 60,
             seed: int | None = 0, targets: list[str] | None = None, timeout: float | None = None,
             log=print) -> tuple[list[Finding], list[dict]]:
    version = spec.MODERN_VERSION if era == "modern" else (profile.legacy_version or spec.LEGACY_VERSION)
    from ..checks.cancellation import SLOW_HINTS
    tools = [t for t in profile.tools
             if not any(fnmatch.fnmatch(t.get("name", ""), p) for p in config.exclude_tools)]
    # Tools that sleep on purpose would look like dropped requests under a
    # short fuzz timeout; they are exercised by the cancellation checks.
    slow = [t["name"] for t in tools if any(h in str(t.get("name", "")).lower() for h in SLOW_HINTS)]
    tools = [t for t in tools if t.get("name") not in slow]
    if slow:
        log(f"  [{era}] fuzz: not calling slow-looking tools {slow}")
    strategies = case_strategies(profile, era, version, tools)
    if targets:
        strategies = {k: v for k, v in strategies.items() if any(fnmatch.fnmatch(k, p) for p in targets)}
    tmo = timeout if timeout is not None else min(target.timeout, 5.0)
    findings: list[Finding] = []
    all_stats: list[dict] = []
    for name, strategy in strategies.items():
        stats = FuzzStats(era, name)
        pool = ServerPool(target, era, version, stats)
        t0 = time.monotonic()
        log(f"  [{era}] fuzz {name}: up to {examples} examples")

        @settings(max_examples=examples, deadline=None, database=None, derandomize=False,
                  suppress_health_check=list(HealthCheck), report_multiple_bugs=True,
                  phases=[Phase.explicit, Phase.reuse, Phase.generate, Phase.target, Phase.shrink],
                  print_blob=False)
        @given(strategy)
        def prop(case: Case) -> None:
            stats.examples += 1
            conn = pool.get()
            try:
                execute(conn, case, tmo, era)
            except PropertyViolation:
                pool.dirty = True  # next example starts on a fresh process
                raise

        if seed is not None:
            prop = hyp_seed(seed)(prop)
        raised: list[BaseException] = []
        try:
            prop()
        except (PropertyViolation, BaseExceptionGroup) as e:
            raised = _unwrap(e)
        except Flaky as e:
            stats.note = f"flaky: {e.__class__.__name__}"
            raised = [x for x in _unwrap(e) if isinstance(x, PropertyViolation)]
            if not raised and getattr(e, "__cause__", None) is not None:
                raised = [x for x in _unwrap(e.__cause__) if isinstance(x, PropertyViolation)]
        except HypothesisException as e:
            stats.note = f"hypothesis: {e.__class__.__name__}: {str(e)[:200]}"
        finally:
            pool.close()
        seen = set()
        for exc in raised:
            if not isinstance(exc, PropertyViolation):
                stats.note += f" unexpected {exc.__class__.__name__}: {str(exc)[:200]}"
                continue
            key = (exc.kind, exc.sub)
            if key in seen:
                continue
            seen.add(key)
            stats.failures += 1
            # Re-run the minimal case on a fresh process for an exact reproducer.
            c = pool.fresh()
            verified = False
            try:
                execute(c, exc.case, tmo, era)
            except PropertyViolation as again:
                verified = type(again) is type(exc)
            repro = from_connection(c)
            c.close()
            findings.append(_finding(exc, era, repro, verified, target.kind))
            log(f"  [{era}] fuzz {name}: {exc.kind} -> {exc.message[:120]} "
                f"({'reproduced on a fresh process' if verified else 'NOT reproduced on a fresh process'})")
        stats.seconds = time.monotonic() - t0
        all_stats.append(stats.to_dict())
    return findings, all_stats
