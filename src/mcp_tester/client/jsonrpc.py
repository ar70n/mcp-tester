"""A deliberately low-level JSON-RPC 2.0 client.

It does not use any MCP SDK: we need to send messages no SDK would let us
build (wrong types, missing fields, broken JSON, invalid UTF-8...) and we do
not want to inherit the bugs of the SDKs we are testing.

Besides sending and correlating, the client keeps a log of *anomalies*:
protocol violations it observes passively in whatever the server sends
(non-JSON on stdout, responses to ids never sent, duplicated responses,
server-to-client requests, malformed error objects...). Every check gets
these for free, which turns each check into an extra source of evidence for
the global invariants.
"""

from __future__ import annotations

import itertools
import json
import re
import time
from dataclasses import dataclass, field
from typing import Any

from ..transport.base import Transport, TransportClosed

Json = Any


_LEADING_ID = re.compile(r'\{"jsonrpc":"2\.0","id":(?:(-?\d+|"[^"\\]*")),"method":"([^"\\]*)"')


def encode(obj: Json) -> bytes:
    """Compact UTF-8 JSON. Falls back to ``\\u`` escapes when the object holds
    strings that cannot be encoded as UTF-8 (lone surrogates), so that we can
    still send them as valid JSON text."""
    text = json.dumps(obj, ensure_ascii=False, separators=(",", ":"))
    try:
        return text.encode("utf-8")
    except UnicodeEncodeError:
        return json.dumps(obj, ensure_ascii=True, separators=(",", ":")).encode("ascii")


def id_key(value: Json) -> tuple[str, Json] | None:
    """Hashable identity of a JSON-RPC id that respects JSON types:
    ``1`` and ``"1"`` are different ids; ``1`` and ``1.0`` are the same JSON
    number; ``true`` is not a number."""
    if isinstance(value, bool):
        return ("bool", value)
    if isinstance(value, (int, float)):
        return ("num", value)
    if isinstance(value, str):
        return ("str", value)
    if value is None:
        return ("null", None)
    try:
        return ("other", json.dumps(value, sort_keys=True))
    except (TypeError, ValueError):
        return None


@dataclass
class Message:
    """One inbound line, parsed and classified."""

    index: int
    raw: str
    t: float
    obj: Json = None
    kind: str = "invalid"  # response | error | notification | request | invalid
    problem: str | None = None

    @property
    def id(self) -> Json:
        return self.obj.get("id") if isinstance(self.obj, dict) else None

    @property
    def has_id(self) -> bool:
        return isinstance(self.obj, dict) and "id" in self.obj

    @property
    def result(self) -> Json:
        return self.obj.get("result") if isinstance(self.obj, dict) else None

    @property
    def error(self) -> Json:
        return self.obj.get("error") if isinstance(self.obj, dict) else None

    @property
    def method(self) -> str | None:
        m = self.obj.get("method") if isinstance(self.obj, dict) else None
        return m if isinstance(m, str) else None

    def summary(self, limit: int = 300) -> str:
        return self.raw if len(self.raw) <= limit else self.raw[:limit] + f"... ({len(self.raw)} chars)"


def classify(raw: str) -> tuple[Json, str, str | None]:
    """Return (parsed object, kind, problem) for one inbound line."""
    try:
        obj = json.loads(raw)
    except (ValueError, RecursionError) as e:
        return None, "invalid", f"not valid JSON ({e.__class__.__name__}: {e})"
    if not isinstance(obj, dict):
        return obj, "invalid", f"not a JSON object (got {type(obj).__name__})"
    problems = []
    if obj.get("jsonrpc") != "2.0":
        problems.append('missing or wrong "jsonrpc": "2.0" member')
    has_id = "id" in obj
    if "method" in obj:
        if not isinstance(obj["method"], str):
            problems.append("method is not a string")
        kind = "request" if has_id else "notification"
    elif "result" in obj and "error" in obj:
        kind = "invalid"
        problems.append("response has both result and error")
    elif "result" in obj:
        kind = "response"
        if not has_id:
            problems.append("result response without id")
    elif "error" in obj:
        kind = "error"
        problems.extend(error_object_problems(obj["error"]))
    else:
        kind = "invalid"
        problems.append("neither request, notification nor response")
    return obj, kind, "; ".join(problems) or None


def error_object_problems(err: Json) -> list[str]:
    """JSON-RPC 2.0 §5.1 + MCP basic/index#error-responses."""
    if not isinstance(err, dict):
        return ["error member is not an object"]
    out = []
    code = err.get("code")
    if "code" not in err:
        out.append("error object has no code")
    elif isinstance(code, bool) or not isinstance(code, int):
        # MCP: "Error codes MUST be integers"; Python json gives int for 1, float for 1.0
        out.append(f"error code is not an integer ({code!r})")
    if "message" not in err:
        out.append("error object has no message")
    elif not isinstance(err.get("message"), str):
        out.append("error message is not a string")
    return out


@dataclass
class Anomaly:
    kind: str  # invalid-message | unexpected-response | duplicate-response | server-request | malformed
    detail: str
    message_index: int | None = None
    raw: str | None = None


@dataclass
class PendingRequest:
    id: Json
    method: str | None
    sent_at: float
    responses: list[Message] = field(default_factory=list)


class JsonRpcClient:
    """Synchronous raw JSON-RPC client over a :class:`Transport`."""

    def __init__(self, transport: Transport, id_prefix: str | None = None):
        self.transport = transport
        self._ids = itertools.count(1)
        self.id_prefix = id_prefix
        self.messages: list[Message] = []
        self.anomalies: list[Anomaly] = []
        self.requests: dict[tuple, PendingRequest] = {}
        self.closed = False
        self._t0 = time.monotonic()
        # HTTP: requests whose exchange ended without a JSON-RPC response for
        # them (id key -> the HttpExchange); waiting longer is pointless.
        self.finished_without_response: dict[tuple, Any] = {}
        self.secrets: list[tuple[str, str]] = []  # (name, value) that must never come back
        if hasattr(transport, "anomaly_sink"):
            transport.anomaly_sink = self._transport_anomaly

    # ----------------------------------------------------------------- ids
    def next_id(self) -> Json:
        n = next(self._ids)
        return f"{self.id_prefix}{n}" if self.id_prefix else n

    # ----------------------------------------------------------------- send
    def send_raw(self, data: bytes | str, track: bool = True) -> None:
        """Send bytes verbatim. If they happen to parse as a request with an
        id, register it so its response is correlated (and not flagged)."""
        if isinstance(data, str):
            data = data.encode("utf-8", errors="surrogatepass")
        if track:
            self.track_raw(data)
        self.transport.send_raw(data)

    def track_raw(self, data: bytes) -> None:
        """Register ``data`` as a pending request if it parses as one."""
        try:
            obj = json.loads(data)
        except (ValueError, RecursionError):
            # Too deep for our own parser (or broken on purpose): still
            # try to read a leading id so that its answer is correlated.
            m = _LEADING_ID.match(data[:200].decode("utf-8", "replace"))
            obj = {"id": json.loads(m.group(1)), "method": m.group(2)} if m else None
        # A batch (not MCP, but sent on purpose by some checks): its members' ids were sent too.
        for o in (obj if isinstance(obj, list) else [obj]):
            if isinstance(o, dict) and "id" in o and "method" in o:
                key = id_key(o["id"])
                if key is not None and key != ("null", None):
                    m = o["method"] if isinstance(o["method"], str) else None
                    self.requests.setdefault(key, PendingRequest(o["id"], m, time.monotonic()))

    def send(self, obj: Json, track: bool = True) -> None:
        """Send any JSON value. If it looks like a request (dict with an id),
        register it so that its responses are correlated."""
        if track and isinstance(obj, dict) and "id" in obj:
            key = id_key(obj["id"])
            # A null id is not a valid MCP id: an error with id null is the
            # "id could not be read" answer, never a response to *that* request.
            if key is not None and key != ("null", None):
                method = obj.get("method") if isinstance(obj.get("method"), str) else None
                self.requests[key] = PendingRequest(obj["id"], method, time.monotonic())
        self.send_raw(encode(obj), track=False)

    def build_request(self, method: str, params: Json = None, id: Json = None, omit_params: bool = False) -> dict:
        msg: dict = {"jsonrpc": "2.0", "id": self.next_id() if id is None else id, "method": method}
        if not omit_params and params is not None:
            msg["params"] = params
        return msg

    def notify(self, method: str, params: Json = None) -> None:
        msg: dict = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            msg["params"] = params
        self.send(msg)

    # -------------------------------------------------------------- receive
    def _transport_anomaly(self, kind: str, detail: str, raw: str | None) -> None:
        self.anomalies.append(Anomaly(kind, detail, None, raw))

    def _ingest(self, raw: str) -> Message:
        obj, kind, problem = classify(raw)
        msg = Message(len(self.messages), raw, time.monotonic() - self._t0, obj, kind, problem)
        self.messages.append(msg)
        for name, value in self.secrets:
            if value in raw or json.dumps(value)[1:-1] in raw:
                self.anomalies.append(Anomaly("secret-leak", f"the value of {name} (a credential given to the "
                                              f"server) appears in a message sent to the client",
                                              msg.index, msg.summary()))
        if kind == "invalid":
            self.anomalies.append(Anomaly("invalid-message", problem or "invalid", msg.index, msg.summary()))
            return msg
        if problem:
            self.anomalies.append(Anomaly("malformed", problem, msg.index, msg.summary()))
        if kind == "request":
            self.anomalies.append(
                Anomaly("server-request", f"server sent a request ({msg.method})", msg.index, msg.summary())
            )
        if kind in ("response", "error"):
            key = id_key(msg.id) if msg.has_id else None
            pending = self.requests.get(key) if key else None
            if pending is None:
                if kind == "error" and (not msg.has_id or msg.id is None):
                    # Error for a message whose id could not be read; legal.
                    pass
                else:
                    self.anomalies.append(
                        Anomaly("unexpected-response", f"response with id {msg.id!r} matches no request sent",
                                msg.index, msg.summary())
                    )
            else:
                pending.responses.append(msg)
                if len(pending.responses) > 1:
                    self.anomalies.append(
                        Anomaly("duplicate-response",
                                f"request id {pending.id!r} received {len(pending.responses)} responses",
                                msg.index, msg.summary())
                    )
        return msg

    def poll(self, timeout: float) -> Message | None:
        """Read one message (or None on timeout)."""
        if self.closed:
            return None
        try:
            raw = self.transport.receive(timeout)
        except TransportClosed:
            self.closed = True
            return None
        if raw is None:
            return None
        if not isinstance(raw, str):  # transport event (HTTP exchange finished without a response)
            key = id_key(getattr(raw, "request_id", None))
            if key is not None:
                self.finished_without_response[key] = getattr(raw, "exchange", None)
            return None
        return self._ingest(raw)

    def collect(self, duration: float) -> list[Message]:
        """Read everything that arrives during ``duration`` seconds."""
        out = []
        end = time.monotonic() + duration
        while True:
            left = end - time.monotonic()
            if left <= 0:
                break
            m = self.poll(left)
            if m is None:
                if self.closed:
                    break
                continue
            out.append(m)
        return out

    def wait_response(self, id: Json, timeout: float) -> Message | None:
        """Wait for the first response to request ``id``. Other messages that
        arrive meanwhile are recorded (and checked for anomalies)."""
        key = id_key(id)
        pending = self.requests.get(key)
        if pending and pending.responses:
            return pending.responses[0]
        end = time.monotonic() + timeout
        while True:
            left = end - time.monotonic()
            if left <= 0:
                return None
            m = self.poll(left)
            if m is None:
                if self.closed:
                    return None
                if key in self.finished_without_response:
                    # The exchange is over; give in-flight messages a moment.
                    return self._late(key, 0.05)
                continue
            if m.kind in ("response", "error") and m.has_id and id_key(m.id) == key:
                return m

    def _late(self, key, grace: float) -> Message | None:
        for m in self.collect(grace):
            if m.kind in ("response", "error") and m.has_id and id_key(m.id) == key:
                return m
        p = self.requests.get(key)
        return p.responses[0] if p and p.responses else None

    def wait_all(self, ids: list[Json], timeout: float) -> dict[tuple, Message | None]:
        end = time.monotonic() + timeout
        for i in ids:
            self.wait_response(i, max(0.0, end - time.monotonic()))
        return {id_key(i): (self.requests[id_key(i)].responses[0] if self.requests[id_key(i)].responses else None)
                for i in ids}

    def request(self, method: str, params: Json = None, timeout: float = 10.0, id: Json = None) -> Message | None:
        msg = self.build_request(method, params, id=id)
        self.send(msg)
        return self.wait_response(msg["id"], timeout)

    def responses_for(self, id: Json) -> list[Message]:
        p = self.requests.get(id_key(id))
        return list(p.responses) if p else []
