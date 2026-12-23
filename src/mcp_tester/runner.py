"""Orchestration: discover the server, run checks per era, run fuzzing,
collect everything into a :class:`RunReport`."""

from __future__ import annotations

import fnmatch
import re
import sys
import time
from dataclasses import dataclass, field

from . import __version__, spec
from .checks import REGISTRY, RunConfig, run_check
from .client.session import ServerProfile, Target, discover_profile
from .report.model import CheckResult, Finding, Severity, Status


@dataclass
class RunReport:
    target: str
    started: str
    duration: float = 0.0
    profile: ServerProfile | None = None
    results: list[CheckResult] = field(default_factory=list)
    invariant_findings: list[Finding] = field(default_factory=list)
    fuzz_findings: list[Finding] = field(default_factory=list)
    fuzz_stats: list[dict] = field(default_factory=list)
    tester_version: str = __version__
    spec_version: str = spec.MODERN_VERSION
    options: dict = field(default_factory=dict)
    transport: str = "stdio"
    sdk: dict | None = None  # the SDK some findings come from (report/origin.py)

    def all_findings(self) -> list[Finding]:
        out = [f for r in self.results for f in r.findings] + self.invariant_findings + self.fuzz_findings
        return sorted(out, key=lambda f: (f.severity.rank, f.check_id))

    def counts(self, origin: str | None = None) -> dict[str, int]:
        c = {s.value: 0 for s in Severity}
        for f in self.all_findings():
            if origin in (None, f.origin):
                c[f.severity.value] += 1
        return c


def _norm(msg: str) -> str:
    msg = re.sub(r"'[^']*'|\"[^\"]*\"", "<s>", msg)
    return re.sub(r"-?\d+(\.\d+)?", "<n>", msg)


def dedupe_invariants(findings: list[Finding], per_id: int = 3) -> list[Finding]:
    seen: set = set()
    count: dict = {}
    out = []
    for f in findings:
        key = (f.check_id, f.era, _norm(f.message))
        if key in seen:
            continue
        seen.add(key)
        count[(f.check_id, f.era)] = count.get((f.check_id, f.era), 0) + 1
        if count[(f.check_id, f.era)] > per_id:
            continue
        out.append(f)
    return out


def select_checks(patterns: list[str] | None, skip: list[str] | None) -> list[str]:
    ids = list(REGISTRY)
    if patterns:
        ids = [i for i in ids if any(fnmatch.fnmatch(i, p) for p in patterns)]
    if skip:
        ids = [i for i in ids if not any(fnmatch.fnmatch(i, p) for p in skip)]
    return ids


def log(msg: str, quiet: bool = False) -> None:
    if not quiet:
        print(msg, file=sys.stderr, flush=True)


def run(target: Target, config: RunConfig, *, era: str = "auto", checks: list[str] | None = None,
        skip: list[str] | None = None, fuzz: bool = True, fuzz_examples: int = 60, fuzz_seed: int | None = 0,
        fuzz_targets: list[str] | None = None, quiet: bool = False) -> RunReport:
    t0 = time.monotonic()
    report = RunReport(target=target.describe(), started=time.strftime("%Y-%m-%dT%H:%M:%S%z"),
                       transport=target.kind)
    report.options = {"era": era, "checks": checks, "skip": skip, "fuzz": fuzz, "fuzz_examples": fuzz_examples,
                      "fuzz_seed": fuzz_seed, "timeout": target.timeout,
                      "exclude_tools": config.exclude_tools}
    log(f"[mcp-tester] discovering {target.describe()}", quiet)
    profile = discover_profile(target, era)
    report.profile = profile
    if profile.startup_failed:
        log("[mcp-tester] could not talk to the server in any era: " + "; ".join(profile.notes), quiet)
        report.duration = time.monotonic() - t0
        return report
    log(f"[mcp-tester] eras: {profile.eras}; tools={len(profile.tools)} prompts={len(profile.prompts)} "
        f"resources={len(profile.resources)}", quiet)
    eras = profile.eras if era in ("auto", "both") else [e for e in profile.eras if e == era]
    inv: list[Finding] = []
    for e in eras:
        for cid in select_checks(checks, skip):
            spec_ = REGISTRY[cid]
            res, inv_f = run_check(spec_, target, profile, e, config)
            report.results.append(res)
            inv.extend(inv_f)
            mark = {"pass": "ok", "fail": "FAIL", "skip": "skip", "error": "ERROR"}[res.status.value]
            extra = f" ({len(res.findings)} finding(s))" if res.findings else ""
            log(f"  [{e}] {mark:5} {cid}{extra}  {res.duration:.1f}s", quiet)
    report.invariant_findings = dedupe_invariants(inv)
    if fuzz:
        from .fuzz.runner import run_fuzz
        for e in eras:
            findings, stats = run_fuzz(target, profile, e, config, examples=fuzz_examples, seed=fuzz_seed,
                                       targets=fuzz_targets, log=lambda m: log(m, quiet))
            report.fuzz_findings.extend(findings)
            report.fuzz_stats.extend(stats)
    report.duration = time.monotonic() - t0
    return report


def exit_code(report: RunReport, fail_on: str) -> int:
    if report.profile is None or report.profile.startup_failed:
        return 3
    if any(r.status is Status.ERROR for r in report.results):
        code_err = 2
    else:
        code_err = 0
    order = [s.value for s in Severity]
    if fail_on == "never":
        return code_err
    worst = order.index(fail_on)
    if any(order.index(f.severity.value) <= worst for f in report.all_findings()):
        return 1
    return code_err
