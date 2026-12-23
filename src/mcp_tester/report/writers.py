"""JSON and Markdown report writers (with secret redaction)."""

from __future__ import annotations

import json
import os
import re
from pathlib import Path

from ..report.model import Finding, Severity, Status

SECRET_NAME = re.compile(r"(TOKEN|SECRET|PASSWORD|PASSWD|API_?KEY|ACCESS_?KEY|PRIVATE|CREDENTIAL|AUTH)", re.I)


_EXTRA: dict[str, str] = {}


def register_secret(name: str, value: str) -> None:
    """Also redact a credential handed to the server (``--env``)."""
    _EXTRA[name] = value


def secret_values() -> list[tuple[str, str]]:
    out = [(k, v) for k, v in _EXTRA.items() if v]
    for k, v in os.environ.items():
        if SECRET_NAME.search(k) and v and len(v) >= 8:
            out.append((k, v))
    return sorted(out, key=lambda kv: -len(kv[1]))


def redact(text: str) -> str:
    """Replace the values of secret-looking environment variables of the
    tester. Defence in depth: servers do not get these variables (see
    ``StdioConfig.inherit_env``), but a report must never leak them."""
    for k, v in secret_values():
        if v in text:
            text = text.replace(v, f"<redacted:{k}>")
        jv = json.dumps(v)[1:-1]
        if jv != v and jv in text:
            text = text.replace(jv, f"<redacted:{k}>")
    return text


def slug(s: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "-", s).strip("-")[:60]


def write_reproducers(findings: list[Finding], out: Path) -> None:
    d = out / "repro"
    d.mkdir(parents=True, exist_ok=True)
    for i, f in enumerate(findings, 1):
        if not f.reproducer:
            continue
        name = f"{i:03d}-{f.era or 'any'}-{slug(f.check_id)}.json"
        path = d / name
        f.reproducer.file = str(Path("repro") / name)
        payload = {"finding": {k: v for k, v in f.to_dict().items() if k != "reproducer"},
                   **f.reproducer.exact_dict()}
        path.write_text(redact(json.dumps(payload, indent=2, ensure_ascii=False)), "utf-8")


def _norm_msg(msg: str) -> str:
    """A finding message with ids, numbers and quoted strings blanked, so
    that the same defect seen on different inputs collapses to one key."""
    msg = re.sub(r"'[^']*'|\"[^\"]*\"", "<s>", msg)
    msg = re.sub(r"-?\d+(\.\d+)?", "<n>", msg)
    return msg.strip()


def finding_key(f: Finding) -> tuple[str, str, str]:
    """What makes two findings the same defect: check, normalised message, severity."""
    base = f.check_id.split(".fuzz.")[0]
    return (base.rsplit(".", 1)[0] if base.startswith("fuzz.") else base, _norm_msg(f.message), f.severity.value)


def root_cause_groups(findings: list) -> list[dict]:
    """Group raw findings by (check id, normalised message): one defect shows
    up as many raw findings (per variant, per era, per fuzz target). The
    report keeps every finding, and this gives the deduplicated view."""
    groups: dict = {}
    order: list = []
    for f in findings:
        key = finding_key(f)
        if key not in groups:
            groups[key] = {"check_id": key[0], "severity": f.severity.value, "pattern": key[1],
                           "count": 0, "eras": set(), "examples": [], "origin": f.origin}
            order.append(key)
        g = groups[key]
        g["count"] += 1
        if f.origin == "server":  # attributed in one era only: still to be looked at
            g["origin"] = "server"
        g["eras"].add(f.era)
        if len(g["examples"]) < 3:
            g["examples"].append(f.message)
    out = []
    for key in order:
        g = groups[key]
        g["eras"] = sorted(e for e in g["eras"] if e)
        out.append(g)
    out.sort(key=lambda g: (list(Severity).index(Severity(g["severity"])), -g["count"]))
    return out


def to_json(report) -> dict:
    findings = report.all_findings()
    return {
        "tool": {"name": "mcp-tester", "version": report.tester_version},
        "spec_version": report.spec_version,
        "target": report.target,
        "started": report.started,
        "duration_s": round(report.duration, 2),
        "options": report.options,
        "transport": report.transport,
        "server": report.profile.to_dict() if report.profile else None,
        "sdk": report.sdk,
        "summary": {
            "findings": report.counts(),
            "findings_from_sdk": report.counts("sdk"),
            "checks": {s.value: sum(1 for r in report.results if r.status is s) for s in Status},
            "root_causes": len(root_cause_groups(findings)),
        },
        "root_causes": root_cause_groups(findings),
        "findings": [f.to_dict() for f in findings],
        "checks": [r.to_dict() for r in report.results],
        "fuzz": report.fuzz_stats,
    }


SEV_LABEL = {
    Severity.CRASH: "crash / hang",
    Severity.MUST: "MUST violation",
    Severity.SHOULD: "SHOULD violation",
    Severity.SUSPICIOUS: "suspicious",
}


def _code(s: str | None, lang: str = "") -> str:
    if s is None:
        return ""
    fence = "```"
    while fence in s:
        fence += "`"
    return f"{fence}{lang}\n{s}\n{fence}\n"


def to_markdown(report) -> str:
    p = report.profile
    lines = [f"# mcp-tester report", "",
             f"- **Target:** `{report.target}`",
             f"- **Date:** {report.started} — duration {report.duration:.1f}s",
             f"- **Specification:** MCP {report.spec_version} (modern) / 2025-11-25 (legacy)",
             f"- **Tester:** mcp-tester {report.tester_version}"]
    if p:
        info = p.server_info or {}
        lines += [f"- **Server:** {info.get('name', '?')} {info.get('version', '')}",
                  f"- **Protocol eras:** {', '.join(p.eras) or 'none detected'}"
                  + (f" (modern versions: {', '.join(p.modern_versions)})" if p.modern_versions else "")
                  + (f" (legacy: {p.legacy_version})" if p.legacy_version else ""),
                  f"- **Inventory:** {len(p.tools)} tools, {len(p.prompts)} prompts, {len(p.resources)} resources, "
                  f"{len(p.resource_templates)} resource templates"]
        for n in p.notes:
            lines.append(f"- Note: {n}")
    c = report.counts()
    sdk = report.sdk
    if sdk:
        from_sdk = report.counts("sdk")
        lines += [f"- **SDK:** behaves like `{sdk['sdk']}` {sdk['version']} ({sdk['how']})",
                  "", "## Summary", "",
                  "| Severity | The server's own | From its SDK |", "|---|---|---|"]
        lines += [f"| {SEV_LABEL[s]} | {c[s.value] - from_sdk[s.value]} | {from_sdk[s.value]} |" for s in Severity]
    else:
        lines += ["", "## Summary", "",
                  "| Severity | Findings |", "|---|---|"]
        lines += [f"| {SEV_LABEL[s]} | {c[s.value]} |" for s in Severity]
    st = {s: sum(1 for r in report.results if r.status is s) for s in Status}
    lines += ["", f"Checks: {st[Status.PASS]} passed, {st[Status.FAIL]} failed, {st[Status.SKIP]} skipped, "
                  f"{st[Status.ERROR]} tester errors."]
    if report.fuzz_stats:
        lines += ["", "Fuzzing: " + "; ".join(
            f"{s['era']}/{s['target']}: {s['examples']} examples, {s['failures']} failure(s)"
            for s in report.fuzz_stats)]
    findings = report.all_findings()
    sdk_groups = root_cause_groups([f for f in findings if f.origin == "sdk"])
    n_sdk = sum(g["count"] for g in sdk_groups)
    findings = [f for f in findings if f.origin != "sdk"]
    groups = root_cause_groups(findings)
    if groups:
        lines += ["", "## Findings grouped by root cause", "",
                  f"{len(findings)} raw finding(s) collapse to {len(groups)} distinct issue(s):", "",
                  "| # | Severity | Check | Eras | Raw | Pattern |", "|---|---|---|---|---|---|"]
        for i, g in enumerate(groups, 1):
            lines.append(f"| {i} | {g['severity']} | `{g['check_id']}` | {', '.join(g['eras'])} | {g['count']} | "
                         f"{g['pattern'][:80].replace('|', '/')} |")
    if sdk_groups:
        lines += ["", f"## From the SDK (`{sdk['sdk']}`)", "",
                  f"{n_sdk} finding(s) that a minimal server on version {sdk['version']} of the SDK gives too. They "
                  "are not the server's to fix: report them to the SDK, if at all. Details and reproducers are in "
                  "`report.json` and `repro/`.", "",
                  "| Severity | Check | Eras | Raw | Pattern |", "|---|---|---|---|---|"]
        lines += [f"| {g['severity']} | `{g['check_id']}` | {', '.join(g['eras'])} | {g['count']} | "
                  f"{g['pattern'][:110].replace('|', '/')} |" for g in sdk_groups]
    lines += ["", "## Findings", ""]
    if not findings:
        lines.append("No findings of the server's own." if sdk_groups else "No findings.")
    for i, f in enumerate(findings, 1):
        lines += [f"### {i}. [{SEV_LABEL[f.severity]}] `{f.check_id}` ({f.era}) — {f.title}", "",
                  f.message, ""]
        if f.spec:
            lines += [f"- **Spec:** [{f.spec.section}]({f.spec.url}) — {f.spec.level}: “{f.spec.requirement}”"]
            if f.era == "legacy" and f.spec.section.startswith("2026-07-28"):
                lines.append("  (legacy era: the equivalent requirement of the 2025-11-25 revision applies)")
        if f.expected:
            lines.append(f"- **Expected:** {f.expected}")
        if f.observed:
            obs = f.observed if len(f.observed) < 300 else f.observed[:300] + "…"
            lines.append(f"- **Observed:** `{obs.replace('`', chr(39))}`")
        if f.source != "check":
            lines.append(f"- **Source:** {f.source}"
                         + (f" (seen while running `{f.extra.get('observed_during')}`)"
                            if f.extra.get("observed_during") else ""))
        r = f.reproducer
        if r:
            lines.append(f"- **Process after the sequence:** {r.process_status}")
            if r.verified_fresh is not None:
                lines.append(f"- **Reproduced on a fresh process:** {'yes' if r.verified_fresh else 'no (flaky)'}")
            lines += ["", "<details><summary>Reproducer</summary>", "",
                      f"Messages sent ({len(r.sent)}):", ""]
            shown = []
            for m in r.sent[:20]:
                t = m.text if m.text is not None else f"<{len(m.to_bytes())} raw bytes, base64 in the JSON file>"
                shown.append(t if len(t) < 500 else t[:500] + f"… [{len(t)} chars]")
            if len(r.sent) > 20:
                shown.append(f"... {len(r.sent) - 20} more")
            lines.append(_code("\n".join(shown), "jsonl"))
            if r.received:
                rec = [x if len(x) < 500 else x[:500] + "…" for x in r.received[:12]]
                lines += ["Server output:", "", _code("\n".join(rec), "jsonl")]
            if r.stderr_tail:
                lines += ["stderr (tail):", "", _code("\n".join(r.stderr_tail[-8:]), "text")]
            sh = r.shell()
            if sh:
                lines += ["Replay with plain shell:", "", _code(sh, "sh")]
            if r.file:
                lines += ["Replay with the tester:", "", _code(f"mcp-tester replay {r.file}", "sh")]
            lines += ["</details>", ""]
        lines.append("")
    lines += ["## Checks", "", "| Era | Check | Status | Findings | Spec |", "|---|---|---|---|---|"]
    for r in report.results:
        sp = f"[{r.spec.section}]({r.spec.url})" if r.spec else ""
        note = f" — {r.notes[0][:80]}" if r.status in (Status.SKIP, Status.ERROR) and r.notes else ""
        lines.append(f"| {r.era} | `{r.check_id}` | {r.status.value}{note} | {len(r.findings)} | {sp} |")
    return "\n".join(lines) + "\n"


def write_report(report, out_dir: str | Path) -> tuple[Path, Path]:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    findings = report.all_findings()
    write_reproducers(findings, out)
    jp, mp = out / "report.json", out / "report.md"
    jp.write_text(redact(json.dumps(to_json(report), indent=2, ensure_ascii=False)), "utf-8")
    mp.write_text(redact(to_markdown(report)), "utf-8")
    return jp, mp
