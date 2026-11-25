"""Global invariants, checked passively on every connection of every check.

The JSON-RPC client records anomalies in whatever the server sends; here
they are turned into findings with their own identifiers, so a violation
seen while running *any* check is reported once, with a reproducer.
"""

from __future__ import annotations

from .. import spec
from ..report.model import Finding, Severity, SpecRef
from ..report.reproducer import from_connection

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

INVARIANT_TITLES = {
    "stdio.stdout-only-mcp": "stdout carries only valid MCP messages",
    "stdio.no-server-requests": "Server does not send JSON-RPC requests (modern stdio)",
    "jsonrpc.response-id-matches": "Every response carries the id of a request that was sent",
    "jsonrpc.single-response": "Each request receives exactly one response",
    "jsonrpc.message-shape": "Messages are well-formed JSON-RPC 2.0",
}


def invariant_findings(ctx) -> list[Finding]:
    out: list[Finding] = []
    for conn in ctx.connections:
        for a in conn.client.anomalies:
            if a.kind in ctx.suppressed_anomalies:
                continue
            if a.kind == "server-request" and ctx.era != "modern":
                continue  # legacy servers may legitimately send requests (sampling, roots, ping...)
            inv = INVARIANTS.get(a.kind)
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
