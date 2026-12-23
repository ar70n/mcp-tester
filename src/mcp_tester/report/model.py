"""Data model shared by checks, fuzzing and reporting."""

from __future__ import annotations

import base64
import shlex
from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    """How bad a finding is. Ordered from worst to mildest."""

    CRASH = "crash"  # server died or hung
    MUST = "must"  # violates a MUST / MUST NOT of the spec (or JSON-RPC 2.0)
    SHOULD = "should"  # violates a SHOULD / SHOULD NOT
    SUSPICIOUS = "suspicious"  # not forbidden, but likely a bug

    @property
    def rank(self) -> int:
        return list(Severity).index(self)


class Status(str, Enum):
    PASS = "pass"
    FAIL = "fail"
    SKIP = "skip"
    ERROR = "error"  # the *tester* failed; not a verdict on the server


@dataclass
class SpecRef:
    section: str  # e.g. "2026-07-28 basic/index#requests"
    url: str
    level: str  # MUST | MUST NOT | SHOULD | SHOULD NOT | MAY | -
    requirement: str  # quoted/paraphrased normative text


@dataclass
class SentMessage:
    t: float
    text: str | None = None  # when valid UTF-8
    b64: str | None = None  # exact bytes otherwise
    framed: bool = True  # False: sent without the trailing newline
    http: dict | None = None  # HTTP: {"method": "POST", "headers": [[name, value], ...]}

    MAX_EMBED = 8192  # bytes of a message embedded in report.json; longer ones are clipped there

    def to_bytes(self) -> bytes:
        if self.b64 is not None:
            return base64.b64decode(self.b64)
        return (self.text or "").encode("utf-8", errors="surrogatepass")

    def to_dict(self) -> dict:
        """Clipped view for the embedded reproducer (the repro/*.json file
        keeps the exact bytes). A 4 MiB fuzz payload must not bloat the
        report by being duplicated in every finding."""
        return self._dict(clip=True)

    def exact_dict(self) -> dict:
        """Full, replayable view (for the repro/*.json file)."""
        return self._dict(clip=False)

    def _dict(self, clip: bool) -> dict:
        d = {"t": self.t, "framed": self.framed}
        if self.http is not None:
            d["http"] = self.http
        if not clip:
            if self.b64 is not None:
                d["b64"] = self.b64
            else:
                d["text"] = self.text
            return d
        if self.b64 is not None:
            raw = base64.b64decode(self.b64)
            d["b64"] = self.b64 if len(raw) <= self.MAX_EMBED else None
            if d["b64"] is None:
                d["b64_clipped"] = base64.b64encode(raw[:self.MAX_EMBED]).decode()
                d["bytes"] = len(raw)
        else:
            t = self.text or ""
            if len(t) <= self.MAX_EMBED:
                d["text"] = t
            else:
                d["text_clipped"] = t[:self.MAX_EMBED]
                d["chars"] = len(t)
        return d


@dataclass
class Reproducer:
    """Everything needed to replay a failure from a fresh server process."""

    command: str
    cwd: str | None
    env: dict[str, str]
    sent: list[SentMessage]
    received: list[str]
    stderr_tail: list[str]
    process_status: str
    wait_after: float = 2.0
    file: str | None = None  # path of the .json written by the reporter
    verified_fresh: bool | None = None  # fuzz: re-checked on a fresh process?
    transport: str = "stdio"  # stdio | http
    url: str | None = None  # http: MCP endpoint used

    def shell(self, max_chars: int = 6000) -> str | None:
        """A plain-shell one-liner (no tester needed), when practical."""
        if self.transport == "http":
            return self.curl(max_chars)
        parts: list[str] = []
        last_t = self.sent[0].t if self.sent else 0.0
        total = 0
        for m in self.sent:
            if m.text is None:
                return None
            gap = m.t - last_t
            if gap >= 0.1:
                parts.append(f"sleep {round(gap, 1)}")
            last_t = m.t
            fmt = "%s\\n" if m.framed else "%s"
            parts.append(f"printf '{fmt}' {shlex.quote(m.text)}")
            total += len(m.text)
            if total > max_chars:
                return None
        parts.append(f"sleep {round(self.wait_after, 1)}")
        env = " ".join(f"{k}={shlex.quote(v)}" for k, v in self.env.items())
        cd = f"cd {shlex.quote(self.cwd)} && " if self.cwd else ""
        return f"{cd}({'; '.join(parts)}) | {env + ' ' if env else ''}{self.command}"

    def curl(self, max_chars: int = 6000) -> str | None:
        """curl commands, one per HTTP request (the server must be running;
        legacy sessions: replace the Mcp-Session-Id by the one the
        initialize response returns)."""
        lines = []
        if self.command:
            lines.append(f"# start the server first: {self.command}")
        total = 0
        for m in self.sent:
            if m.text is None:
                return None
            h = m.http or {}
            method = h.get("method", "POST")
            parts = ["curl", "-sS", "-i", "-N", "-X", method, shlex.quote(self.url or "URL")]
            for k, v in h.get("headers", []):
                parts += ["-H", shlex.quote(f"{k}: {v}")]
            if method == "POST":
                parts += ["--data-binary", shlex.quote(m.text)]
            total += len(m.text)
            if total > max_chars:
                return None
            lines.append(" ".join(parts))
        return "\n".join(lines)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["sent"] = [m.to_dict() for m in self.sent]  # clipped embedding (repro/*.json keeps exact bytes)
        d["shell"] = self.shell()
        return d

    def exact_dict(self) -> dict:
        d = asdict(self)
        d["sent"] = [m.exact_dict() for m in self.sent]
        d["shell"] = self.shell()
        return d


@dataclass
class Finding:
    check_id: str
    title: str
    severity: Severity
    era: str | None
    message: str  # what went wrong, one or two sentences
    spec: SpecRef | None = None
    expected: str | None = None
    observed: str | None = None
    reproducer: Reproducer | None = None
    source: str = "check"  # check | invariant | fuzz
    origin: str = "server"  # server | sdk (a minimal server on the same SDK gives it too, see origin.py)
    extra: dict[str, Any] = field(default_factory=dict)

    @property
    def key(self) -> tuple:
        return (self.check_id, self.era, self.message)

    def to_dict(self) -> dict:
        return {
            "check_id": self.check_id,
            "title": self.title,
            "severity": self.severity.value,
            "era": self.era,
            "message": self.message,
            "spec": asdict(self.spec) if self.spec else None,
            "expected": self.expected,
            "observed": self.observed,
            "source": self.source,
            "origin": self.origin,
            "extra": self.extra,
            "reproducer": self.reproducer.to_dict() if self.reproducer else None,
        }


@dataclass
class CheckResult:
    check_id: str
    title: str
    era: str | None
    status: Status
    findings: list[Finding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    duration: float = 0.0
    spec: SpecRef | None = None

    def to_dict(self) -> dict:
        return {
            "check_id": self.check_id,
            "title": self.title,
            "era": self.era,
            "status": self.status.value,
            "duration_s": round(self.duration, 3),
            "notes": self.notes,
            "spec": asdict(self.spec) if self.spec else None,
            "findings": [f.to_dict() for f in self.findings],
        }
