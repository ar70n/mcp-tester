"""Global invariants, checked passively on every connection of every check.

The JSON-RPC client records anomalies in whatever the server sends; here
they are turned into findings with their own identifiers, so a violation
seen while running *any* check is reported once, with a reproducer.
"""

from __future__ import annotations

from .. import spec
from ..report.model import Finding, Severity, SpecRef
from ..report.reproducer import from_connection
from . import refs

INVARIANTS: dict[str, tuple[str, SpecRef, Severity]] = {
    "invalid-message": (
        "stdio.stdout-only-mcp",
        SpecRef("2026-07-28 basic/transports/stdio", spec.url("basic/transports/stdio"), "MUST NOT",
                "The server MUST NOT write anything to its stdout that is not a valid MCP message."),
        Severity.MUST,
    ),
    "server-request": (
        "stdio.no-server-requests",
        SpecRef("2026-07-28 basic/transports/stdio#receiving-messages",
                spec.url("basic/transports/stdio#receiving-messages"), "MUST NOT",
                "The server MUST NOT write JSON-RPC requests to stdout."),
        Severity.MUST,
    ),
    "unexpected-response": (
        "jsonrpc.response-id-matches",
        SpecRef("2026-07-28 basic/index#responses", spec.url("basic/index#responses"), "MUST",
                "Responses MUST include the same ID as the request they correspond to."),
        Severity.MUST,
    ),
    "duplicate-response": (
        "jsonrpc.single-response",
        SpecRef("JSON-RPC 2.0 §5 Response object", spec.JSONRPC_SPEC + "#response_object", "MUST",
                "When a rpc call is made, the Server MUST reply with a Response (one per request; "
                "the id MUST be the same as the id of the request)."),
        Severity.MUST,
    ),
    "malformed": (
        "jsonrpc.message-shape",
        SpecRef("2026-07-28 basic/index#messages", spec.url("basic/index#messages"), "MUST",
                "All messages between MCP clients and servers MUST follow the JSON-RPC 2.0 specification "
                "(jsonrpc: \"2.0\"; error objects with integer code and string message)."),
        Severity.MUST,
    ),
}

# Over Streamable HTTP the same anomalies map to HTTP-specific ids, plus the
# anomalies only the HTTP transport can observe.
HTTP_INVARIANTS: dict[str, tuple[str, SpecRef, Severity]] = {
    "invalid-message": ("http.messages-valid", refs.HTTP_MESSAGES, Severity.MUST),
    "server-request": ("http.no-server-requests", refs.HTTP_NO_SERVER_REQUESTS, Severity.MUST),
    "http-no-response": ("http.request-gets-response", refs.HTTP_REQUEST_RESPONSE, Severity.MUST),
    "http-content-type": ("http.response-content-type", refs.HTTP_REQUEST_RESPONSE, Severity.MUST),
    "http-notification-status": ("http.notification-202", refs.HTTP_NOTIFICATION_202, Severity.MUST),
    "http-sse": ("http.sse-well-formed", refs.HTTP_SSE, Severity.SHOULD),
    "http-5xx": ("http.no-5xx", refs.HTTP_NO_5XX, Severity.SUSPICIOUS),
}


def lookup(kind: str, transport: str = "stdio") -> tuple[str, SpecRef, Severity] | None:
    """Invariant (check id, spec reference, severity) for an anomaly kind."""
    if transport == "http" and kind in HTTP_INVARIANTS:
        return HTTP_INVARIANTS[kind]
    return INVARIANTS.get(kind)


SECRET_LEAK = (
    "security.no-secret-leak",
    SpecRef("2026-07-28 security best practices (credential handling)",
            "https://modelcontextprotocol.io/specification/2026-07-28/basic/security_best_practices", "-",
            "A server must not disclose the credentials it was configured with (API keys, tokens) to clients: not "
            "in results, error messages, log notifications or HTTP headers. Security issue: report privately."),
    Severity.MUST,
)
INVARIANTS["secret-leak"] = SECRET_LEAK
HTTP_INVARIANTS["secret-leak"] = SECRET_LEAK

INVARIANT_TITLES = {
    "security.no-secret-leak": "Configured credentials never appear in what the server sends",
    "security.secret-in-stderr": "Configured credentials are not written to stderr",
    "http.messages-valid": "HTTP bodies and SSE events carry only valid JSON-RPC messages",
    "http.no-server-requests": "Server does not send JSON-RPC requests on response streams (2026-07-28)",
    "http.request-gets-response": "Every request POST is answered with a JSON-RPC response",
    "http.response-content-type": "Responses to requests are application/json or text/event-stream",
    "http.notification-202": "Accepted notifications are answered 202 with no body",
    "http.sse-well-formed": "SSE streams are well-formed",
    "http.no-5xx": "No HTTP 5xx in answer to client input",
    "stdio.stdout-only-mcp": "stdout carries only valid MCP messages",
    "stdio.no-server-requests": "Server does not send JSON-RPC requests (modern stdio)",
    "jsonrpc.response-id-matches": "Every response carries the id of a request that was sent",
    "jsonrpc.single-response": "Each request receives exactly one response",
    "jsonrpc.message-shape": "Messages are well-formed JSON-RPC 2.0",
}


EVENT_ID_CHECK = "resume.event-id-unique"
INVARIANT_TITLES[EVENT_ID_CHECK] = "SSE event ids are unique across all streams of a session"


def event_id_findings(ctx) -> list[Finding]:
    """resume.event-id-unique, passively: on every HTTP connection of a
    2025-11-25 run, an SSE event id the server gave to two events of the same
    session (2025-11-25 resumability-and-redelivery: if present, the id MUST
    be globally unique across all streams within that session). Resumption
    GETs (Last-Event-ID) are left out, as in the active check: what they
    replay is judged by the resume.* checks."""
    if ctx.target.kind != "http" or ctx.era == "modern" or ctx.spec.id == EVENT_ID_CHECK:
        return []
    out: list[Finding] = []
    for conn in ctx.connections:
        seen: dict[tuple, list[tuple]] = {}
        for ex in list(getattr(conn.transport, "exchanges", [])):
            if ex.req_header("Last-Event-ID") is not None:
                continue
            session = ex.req_header("Mcp-Session-Id")
            for i, ev in enumerate(list(ex.events)):
                if ev.get("id_field") and ev.get("id"):
                    seen.setdefault((session, ev["id"]), []).append((ex, i))
        dups = [(key, occ) for key, occ in seen.items() if len(occ) > 1]
        if not dups:
            continue
        (_, eid), occ = dups[0]
        where = "; ".join(f"{ex.method} stream #{ex.seq}, event {i + 1}: "
                          f"{ex.events[i].get('data', '')[:100] or '(no data)'}" for ex, i in occ[:3])
        out.append(Finding(
            check_id=EVENT_ID_CHECK, title=INVARIANT_TITLES[EVENT_ID_CHECK], severity=Severity.MUST, era=ctx.era,
            message="An SSE event id was given to more than one event of the same session (seen passively): a "
                    "client resuming with that Last-Event-ID cannot say where it stopped.",
            spec=refs.RESUME_EVENT_IDS, expected="every event id used once in the session",
            observed=f"{len(dups)} repeated id(s); e.g. {eid!r} on {len(occ)} events: {where}",
            reproducer=from_connection(conn), source="invariant", extra={"observed_during": ctx.spec.id}))
    return out


def invariant_findings(ctx) -> list[Finding]:
    out: list[Finding] = event_id_findings(ctx)
    for conn in ctx.connections:
        for name, value in ctx.target.secrets:
            lines = [l for l in conn.transcript.stderr() if value in l]
            if lines:
                out.append(Finding(
                    check_id="security.secret-in-stderr", title=INVARIANT_TITLES["security.secret-in-stderr"],
                    severity=Severity.SUSPICIOUS, era=ctx.era,
                    message=f"The value of {name} is written to the server's stderr (client logs).",
                    spec=SECRET_LEAK[1], observed=lines[0][:300], reproducer=from_connection(conn),
                    source="invariant", extra={"observed_during": ctx.spec.id}))
        for a in conn.client.anomalies:
            if a.kind in ctx.suppressed_anomalies:
                continue
            if a.kind == "server-request" and ctx.era != "modern":
                continue  # legacy servers may legitimately send requests (sampling, roots, ping...)
            inv = lookup(a.kind, ctx.target.kind)
            if inv is None:
                continue
            cid, ref, sev = inv
            n_sent = None
            if a.message_index is not None:
                # Cut the reproducer at the point the anomaly was observed.
                n_sent = None
            out.append(Finding(
                check_id=cid,
                title=INVARIANT_TITLES[cid],
                severity=sev,
                era=ctx.era,
                message=a.detail,
                spec=ref,
                observed=a.raw,
                reproducer=from_connection(conn, upto_sent=n_sent),
                source="invariant",
                extra={"observed_during": ctx.spec.id},
            ))
    return out
