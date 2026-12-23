"""Whose bug is it: the server's, or that of the SDK it is built on?

Most conformance findings on a server come from its MCP SDK: every server on
the same SDK shows the same twenty, and its authors cannot fix them. A
*baseline* is what the tester finds on a minimal server built with an SDK
(``examples/sdk-baselines``): any finding that the minimal server also gives
is attributed to the SDK, the rest are the server's own.

Findings are compared by (era, check, severity, normalised message), the same
key that groups them by root cause, so a server that fails a check in a way
the SDK alone does not keeps that finding.

The SDK is recognised from the findings themselves, since a black-box tester
cannot look at the server's dependencies: nearly all the checks that fail on
the minimal server must fail here too. ``--sdk`` names it explicitly.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path

from .model import Finding
from .writers import finding_key

MIN_COVERAGE = 0.8  # of the baseline's failed checks that ran, how many fail here too
# Checks a baseline never explains: the SDKs ship the guard, and turning it on
# (or putting it in front of the endpoint) is up to the server.
SERVERS_JOB = {"http.origin"}
MIN_CHECKS = 3  # fewer than this say nothing about the SDK


@dataclass
class Baseline:
    name: str  # e.g. typescript-v1
    sdk: str  # e.g. @modelcontextprotocol/sdk
    version: str
    transport: str
    keys: set[tuple[str, str, str, str]] = field(default_factory=set)

    def failed_checks(self) -> set[tuple[str, str]]:
        return {(era, check) for era, check, _, _ in self.keys}

    def to_dict(self) -> dict:
        return {"name": self.name, "sdk": self.sdk, "version": self.version, "transport": self.transport,
                "findings": [list(k) for k in sorted(self.keys)]}

    @classmethod
    def from_dict(cls, d: dict) -> "Baseline":
        if "root_causes" in d:  # a report.json of any reference server
            info = (d.get("server") or {}).get("server_info") or {}
            return cls(info.get("name", "baseline"), info.get("name", "baseline"), str(info.get("version", "?")),
                       d.get("transport", "stdio"), report_keys(d))
        return cls(d["name"], d["sdk"], d["version"], d["transport"], {tuple(k) for k in d["findings"]})


def report_keys(data: dict) -> set[tuple[str, str, str, str]]:
    return {(era, g["check_id"], g["severity"], g["pattern"]) for g in data["root_causes"] for era in g["eras"]
            if g["check_id"] not in SERVERS_JOB}


def key(f: Finding) -> tuple[str, str, str, str]:
    check, pattern, severity = finding_key(f)
    return (f.era or "", check, severity, pattern)


def shipped() -> list[Baseline]:
    d = resources.files("mcp_tester") / "baselines"
    return [Baseline.from_dict(json.loads(p.read_text("utf-8")))
            for p in sorted(d.iterdir(), key=lambda p: p.name) if p.name.endswith(".json")]


def coverage(b: Baseline, findings: list[Finding], ran: set[tuple[str, str]]) -> tuple[float, int, int]:
    """(share of the baseline's failed checks that fail here too, how many
    checks that is, how many findings the baseline explains)."""
    expected = b.failed_checks() & ran
    mine = {key(f) for f in findings}
    hit = {(era, check) for era, check, _, _ in b.keys & mine} & expected
    return (len(hit) / len(expected) if expected else 0.0), len(hit), len(b.keys & mine)


def detect(baselines: list[Baseline], findings: list[Finding], ran: set[tuple[str, str]]) -> Baseline | None:
    best = None
    for b in baselines:
        share, checks, explained = coverage(b, findings, ran)
        # Versions and languages share defects: the baseline that explains most findings wins.
        if share >= MIN_COVERAGE and checks >= MIN_CHECKS and (best is None or (explained, share) > best[0]):
            best = ((explained, share), b)
    return best[1] if best else None


def choose(option: str, transport: str) -> list[Baseline]:
    """The candidates for ``--sdk``: ``auto``, a shipped name or a JSON file."""
    if Path(option).suffix == ".json":
        return [Baseline.from_dict(json.loads(Path(option).read_text("utf-8")))]
    every = shipped()
    if option == "auto":
        return [b for b in every if b.transport == transport]
    named = [b for b in every if b.name == option and b.transport == transport]
    if not named:
        raise SystemExit(f"--sdk {option}: no baseline for {transport}; use auto, none, a JSON file or one of "
                         f"{', '.join(sorted({b.name for b in every}))}")
    return named


def attribute(report, baselines: list[Baseline], explicit: bool = False) -> Baseline | None:
    """Mark the findings of ``report`` that its SDK explains (``Finding.origin``)."""
    findings = report.all_findings()
    ran = {(r.era, r.check_id) for r in report.results if r.status.value in ("pass", "fail")}
    b = baselines[0] if explicit and baselines else detect(baselines, findings, ran)
    if b is None:
        return None
    for f in findings:
        if key(f) in b.keys:
            f.origin = "sdk"
    report.sdk = {"name": b.name, "sdk": b.sdk, "version": b.version, "how": "given" if explicit else "recognised"}
    return b
