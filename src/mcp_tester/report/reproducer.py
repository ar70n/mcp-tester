"""Build reproducers from connection transcripts, and replay them."""

from __future__ import annotations

import base64
import time

from ..client.jsonrpc import JsonRpcClient, classify, id_key
from ..client.session import Connection, Target
from ..transport.base import TransportClosed
from .model import Reproducer, SentMessage

MAX_RECEIVED_IN_REPRO = 40
MAX_RECEIVED_CHARS = 4000


def _clip(s: str, n: int = MAX_RECEIVED_CHARS) -> str:
    return s if len(s) <= n else s[:n] + f"... [{len(s) - n} more chars]"


def from_connection(conn: Connection, upto_sent: int | None = None) -> Reproducer:
    """Reproducer with the exact bytes sent on ``conn`` (optionally only the
    first ``upto_sent`` messages) and what the server answered."""
    cfg = conn.target.process_config()
    sent_events = conn.transcript.sent_events()
    if upto_sent is not None:
        sent_events = sent_events[:upto_sent]
    sent = []
    for ev in sent_events:
        data = ev.data if ev.data is not None else ev.raw.encode("utf-8", "surrogatepass")
        try:
            text = data.decode("utf-8")
            sent.append(SentMessage(t=round(ev.t, 3), text=text, framed=ev.framed, http=ev.http))
        except UnicodeDecodeError:
            sent.append(SentMessage(t=round(ev.t, 3), b64=base64.b64encode(data).decode("ascii"), framed=ev.framed,
                                    http=ev.http))
    received = [_clip(r) for r in conn.transcript.received()[:MAX_RECEIVED_IN_REPRO]]
    stderr = [_clip(s, 500) for s in conn.transcript.stderr()[-15:]]
    is_http = conn.target.kind == "http"
    return Reproducer(
        command=cfg.command_str() if cfg else "",
        cwd=cfg.cwd if cfg else None,
        env=dict(cfg.env) if cfg else {},
        sent=sent,
        received=received,
        stderr_tail=stderr,
        process_status=conn.status().describe(),
        wait_after=max(2.0, min(conn.target.timeout, 10.0)),
        transport="http" if is_http else "stdio",
        url=getattr(conn.transport, "url", None) if is_http else None,
    )


def reproducer_from_dict(d: dict) -> Reproducer:
    sent = [SentMessage(**m) for m in d["sent"]]
    keys = {"command", "cwd", "env", "received", "stderr_tail", "process_status", "wait_after",
            "file", "verified_fresh", "transport", "url"}
    return Reproducer(sent=sent, **{k: d.get(k) for k in keys if k in d})


def replay(repro: Reproducer, target: Target, wait_after: float | None = None,
           keep_timing: bool = True) -> dict:
    """Send the recorded messages to a fresh server and observe.

    Returns a dict with the transcript and generic verdicts (did the server
    die/hang, did every request get exactly one response with its id)."""
    conn = Connection(target, era=None)
    conn.open(handshake=False)
    client: JsonRpcClient = conn.client
    t_prev = repro.sent[0].t if repro.sent else 0.0
    expected_ids = []  # one entry per request sent (an id may legally be reused)
    try:
        for m in repro.sent:
            if keep_timing:
                gap = m.t - t_prev
                if gap > 0:
                    # drain while waiting, so we do not miss anything
                    client.collect(min(gap, 30.0))
            t_prev = m.t
            data = m.to_bytes()
            obj, kind, _ = classify(data.decode("utf-8", "replace"))
            if kind == "request" and isinstance(obj, dict) and id_key(obj.get("id")) is not None:
                expected_ids.append(obj.get("id"))
            try:
                if m.http is not None and conn.is_http:
                    # Same headers as recorded, except the session id, which
                    # is the one this replay's initialize obtained.
                    sid = conn.transport.session_id
                    hdrs = [(k, sid if (k.lower() == "mcp-session-id" and sid) else v)
                            for k, v in m.http.get("headers", [])]
                    client.track_raw(data)
                    conn.transport.post(data, method=m.http.get("method", "POST"), replace_headers=hdrs)
                    if obj is not None and isinstance(obj, dict) and obj.get("method") == "initialize":
                        client.wait_response(obj.get("id"), target.timeout)
                elif m.framed:
                    client.send_raw(data, track=True)
                else:
                    conn.transport.send_raw(data, framed=False)
            except TransportClosed:
                break
        # Wait for responses (startup can be slow), then a quiet period.
        deadline = time.monotonic() + max(target.startup_timeout, 5.0)
        for i in expected_ids:
            client.wait_response(i, max(0.0, deadline - time.monotonic()))
        client.collect(repro.wait_after if wait_after is None else wait_after)
        status = conn.status()
        sent_count: dict = {}
        for i in expected_ids:
            sent_count[id_key(i)] = sent_count.get(id_key(i), 0) + 1
        got_count: dict = {}
        for m in client.messages:
            if m.kind in ("response", "error") and m.has_id and m.id is not None:
                got_count[id_key(m.id)] = got_count.get(id_key(m.id), 0) + 1
        missing, dup = [], []
        for i in dict.fromkeys(expected_ids):
            k = id_key(i)
            if got_count.get(k, 0) < sent_count[k]:
                missing.append(i)
            elif got_count.get(k, 0) > sent_count[k]:
                dup.append(i)
        return {
            "received": [m.raw for m in client.messages],
            "stderr_tail": conn.transcript.stderr()[-20:],
            "process": status.describe(),
            "alive": status.alive,
            "requests": len(expected_ids),
            "missing_responses": missing,
            "duplicate_responses": dup,
            # duplicates are recomputed above per request sent (ids may be reused)
            "anomalies": [a.__dict__ for a in client.anomalies if a.kind != "duplicate-response"],
        }
    finally:
        conn.close()
