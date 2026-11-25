"""Transport abstraction.

A transport moves *raw* messages between the tester and the server under test.
It deliberately knows nothing about JSON-RPC: the tester must be able to send
bytes that are not valid JSON (or not even valid UTF-8), so the unit of
exchange is ``bytes`` going out and decoded lines coming in.

Two implementations: stdio (:mod:`.stdio`) and Streamable HTTP
(:mod:`.http`), where ``send_raw`` is an HTTP POST and every message found
in the response body / SSE stream is pushed into the same inbound queue.
"""

from __future__ import annotations

import abc
import time
from dataclasses import dataclass, field
from enum import Enum


class Direction(str, Enum):
    SENT = "sent"
    RECEIVED = "received"
    STDERR = "stderr"


@dataclass
class WireEvent:
    """One message (or stderr line) observed on the wire, with a timestamp
    relative to the start of the transport."""

    direction: Direction
    raw: str  # what was sent / received, without the trailing newline
    t: float  # seconds since transport start
    data: bytes | None = None  # exact bytes, for sent messages
    framed: bool = True  # False: written without the trailing newline
    http: dict | None = None  # HTTP transport: {"method": ..., "headers": [[k, v], ...]}

    def to_dict(self) -> dict:
        return {"direction": self.direction.value, "raw": self.raw, "t": round(self.t, 4)}


@dataclass
class ProcessStatus:
    alive: bool
    exit_code: int | None = None
    signal: int | None = None
    detail: str | None = None  # e.g. "connection refused" for an external HTTP server

    def describe(self) -> str:
        if self.detail:
            return self.detail
        if self.alive:
            return "running"
        if self.signal is not None:
            return f"killed by signal {self.signal}"
        return f"exited with code {self.exit_code}"


@dataclass
class Transcript:
    """Everything that happened on one transport instance."""

    events: list[WireEvent] = field(default_factory=list)
    _t0: float = field(default_factory=time.monotonic)

    def add(self, direction: Direction, raw: str, data: bytes | None = None, framed: bool = True) -> WireEvent:
        ev = WireEvent(direction, raw, time.monotonic() - self._t0, data, framed)
        self.events.append(ev)
        return ev

    def sent_events(self) -> list[WireEvent]:
        return [e for e in self.events if e.direction is Direction.SENT]

    def sent(self) -> list[str]:
        return [e.raw for e in self.events if e.direction is Direction.SENT]

    def received(self) -> list[str]:
        return [e.raw for e in self.events if e.direction is Direction.RECEIVED]

    def stderr(self) -> list[str]:
        return [e.raw for e in self.events if e.direction is Direction.STDERR]


class TransportClosed(Exception):
    """Raised when reading from a transport whose peer has gone away."""


class Transport(abc.ABC):
    """Raw, message-oriented, bidirectional channel to one server instance."""

    transcript: Transcript

    @abc.abstractmethod
    def start(self) -> None: ...

    @abc.abstractmethod
    def send_raw(self, data: bytes, framed: bool = True) -> None:
        """Send one message. ``data`` must not include the framing newline;
        the transport adds framing unless ``framed`` is False (used to split
        a message across writes). May contain anything (invalid JSON,
        invalid UTF-8...)."""

    @abc.abstractmethod
    def receive(self, timeout: float) -> str | None:
        """Return the next inbound message (one line, decoded), or ``None`` on
        timeout. Raises :class:`TransportClosed` if the peer is gone and no
        buffered messages remain."""

    @abc.abstractmethod
    def close_input(self) -> None:
        """Signal end of input to the server (stdio: close its stdin)."""

    @abc.abstractmethod
    def close(self) -> None:
        """Tear the server down (gracefully, then forcibly)."""

    @abc.abstractmethod
    def status(self) -> ProcessStatus: ...

    def describe(self) -> str:
        return self.__class__.__name__

    kind = "stdio"

    def mark_unhealthy(self) -> None:
        """A hang was diagnosed: a shared server must be restarted before it
        is used again (no-op for per-connection processes)."""

    def set_era(self, era: str | None, version: str | None) -> None:
        """Tell the transport which era the connection speaks (HTTP derives
        request headers from it)."""
