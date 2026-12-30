#!/usr/bin/env python3
"""Does the tester still find the bugs it found before?

Tests released servers with known bugs (targets.toml), in both modes, with
every fault scenario. Needs Docker, npm and uv.

    run.py check   [TARGET ...]             fail if a known bug is not found
    run.py compare --base REF [TARGET ...]  run an older tester too, and list
                                            every finding that was lost or added

A finding that `compare` lists as lost is either a regression or a deliberate
change that the pull request has to explain. The full findings stay in the
work directory (--work); nothing but the known, public bugs goes to the output
of `check`.
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import shutil
import subprocess
import sys
import time
import tomllib
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
HANG_TIMEOUT = "20"
JOB_TIMEOUT = 3600


def sh(*cmd: str, cwd: Path | None = None) -> str:
    p = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True)
    if p.returncode:
        raise SystemExit(f"{' '.join(cmd)} failed:\n{p.stdout[-2000:]}{p.stderr[-2000:]}")
    return p.stdout.strip()


def install(name: str, t: dict, work: Path) -> None:
    """Installs the pinned package once in work/apps/NAME/app, and builds its image."""
    d = work / "apps" / name
    app, stamp, want = d / "app", d / "installed", json.dumps(t, sort_keys=True)
    if stamp.exists() and stamp.read_text() == want:
        return
    shutil.rmtree(d, ignore_errors=True)
    app.mkdir(parents=True)
    if "npm" in t:
        (app / "package.json").write_text('{"private": true}')
        sh("npm", "install", "--silent", "--no-audit", "--no-fund", "--ignore-scripts", *t["npm"].split(), cwd=app)
        docker = "FROM node:22-slim\nCOPY app /app\n"
    else:
        sh("uv", "pip", "install", "-q", "--target", str(app), "--python", sys.executable, "--only-binary", ":all:",
           *t["pypi"].split())
        v = f"{sys.version_info.major}.{sys.version_info.minor}"
        docker = f"FROM python:{v}-slim\nCOPY app /app\nENV PYTHONPATH=/app PATH=/app/bin:/usr/local/bin:/usr/bin:/bin\n"
    if "copy" in t:
        shutil.copy(HERE / t["copy"], app)
    if "cmd" in t:
        (d / "Dockerfile").write_text(docker)
        sh("docker", "build", "-q", "-t", image(name), str(d))
    stamp.write_text(want)


def image(name: str) -> str:
    return f"mcpt-regression/{name}"


def command(name: str, t: dict, mode: str, work: Path) -> list[str]:
    if mode == "upstream":
        return ["upstream", "--image", image(name), "--cmd", t["cmd"], "--hang-timeout", HANG_TIMEOUT, *t["upstream"]]
    # Plain replace: {spy}, {spy_url} and {port} are for the tester.
    fill = {"{app}": str(work / "apps" / name / "app"), "{servers}": str(HERE / "servers"), "{python}": sys.executable}
    args = []
    for a in t["run"]:
        for k, v in fill.items():
            a = a.replace(k, v)
        args.append(a)
    server = ["--docker", image(name), "--stdio", t["cmd"]] if "cmd" in t else []
    return ["run", *server, *args, "--fail-on", "never", "-q"]


def findings(report: dict, mode: str) -> set[tuple[str, ...]]:
    """What a report says, without the parts that change between two runs."""
    if mode == "run":
        return {(g["check_id"], era, g["severity"], g["pattern"]) for g in report["root_causes"]
                for era in g["eras"] or ["-"]}
    out = {(p["kind"], s["scenario"], "*") for s in report["scenarios"] for p in s["problems"]}
    # An older tester does not tell the operations of a tool apart (tool:operation).
    out |= {(p["kind"], s["scenario"], c["tool"].split(":")[0]) for s in report["scenarios"] for c in s["calls"]
            for p in c["problems"]}
    return out | {(p["kind"], f"audit/{c['round']}", c["tool"].split(":")[0]) for c in report["audit"]
                  for p in c["problems"]}


def started(report: dict, mode: str) -> bool:
    """A server that does not even start would look like a server without bugs."""
    return any(s["calls"] for s in report["scenarios"]) if mode == "upstream" else bool(report["server"])


def missing(t: dict, mode: str, found: set[tuple[str, ...]]) -> list[str]:
    known = t.get("known", {}).get(mode, [])
    if mode == "run":
        return [k for k in known if not any(f[0] == k for f in found)]
    return [" ".join(k) for k in known if not any(all(map(fnmatch.fnmatchcase, f, k)) for f in found)]


def job(name: str, t: dict, mode: str, tester: Path, label: str, work: Path) -> set[tuple[str, ...]] | None:
    out = work / "reports" / label / f"{name}-{mode}"
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir(parents=True)
    start = time.monotonic()
    with (out / "log.txt").open("w") as log:
        try:
            subprocess.run(["uv", "run", "-q", "--project", str(tester), "mcp-tester", *command(name, t, mode, work),
                            "--out", str(out)], stdout=log, stderr=log, timeout=JOB_TIMEOUT)
        except subprocess.TimeoutExpired:
            log.write(f"\nstopped after {JOB_TIMEOUT} s\n")
    report = out / ("upstream.json" if mode == "upstream" else "report.json")
    data = json.loads(report.read_text("utf-8")) if report.exists() else None
    found = findings(data, mode) if data and started(data, mode) else None
    print(f"  {label:7} {name:15} {mode:8} {time.monotonic() - start:5.0f} s  "
          + ("THE SERVER DID NOT RUN" if found is None else f"{len(found)} findings") + "\n", end="", flush=True)
    return found


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("action", choices=["check", "compare", "list"])
    ap.add_argument("targets", nargs="*")
    ap.add_argument("--base", default="origin/main", help="git ref of the older tester (compare)")
    ap.add_argument("--mode", choices=["upstream", "run"])
    ap.add_argument("--work", type=Path, default=Path("/tmp/mcpt-regression"))
    ap.add_argument("--jobs", type=int, default=4)
    a = ap.parse_args()
    targets = tomllib.loads((HERE / "targets.toml").read_text("utf-8"))
    if a.action == "list":
        print(json.dumps(list(targets)))
        return 0
    if unknown := set(a.targets) - set(targets):
        ap.error(f"unknown target: {', '.join(sorted(unknown))}")
    names = a.targets or list(targets)
    work = a.work.resolve()
    testers = {"new": REPO}
    if a.action == "compare":
        base = work / "base"
        if base.exists():
            sh("git", "worktree", "remove", "--force", str(base), cwd=REPO)
        sh("git", "worktree", "prune", cwd=REPO)
        sh("git", "worktree", "add", "--detach", str(base), a.base, cwd=REPO)
        testers = {"base": base, "new": REPO}
    for path in testers.values():
        sh("uv", "sync", "-q", "--locked", "--project", str(path))
    with ThreadPoolExecutor(a.jobs) as pool:
        list(pool.map(lambda n: install(n, targets[n], work), names))
        jobs = {(n, m, label): pool.submit(job, n, targets[n], m, path, label, work)
                for n in names for m in ("upstream", "run") if m in targets[n] and a.mode in (None, m)
                for label, path in testers.items()}
        got = {k: f.result() for k, f in jobs.items()}

    failed = False
    print()
    for (name, mode, label), found in got.items():
        if label != "new":
            continue
        gone = ["anything: the server did not run, see log.txt"] if found is None else missing(targets[name], mode, found)
        failed |= bool(gone)
        print(f"{'FAIL' if gone else 'ok':5}{name} {mode}" + "".join(f"\n       not found: {g}" for g in gone))
        before = got.get((name, mode, "base"))
        if a.action == "compare" and before is not None and found is not None:
            for sign, diff in (("lost ", before - found), ("added", found - before)):
                for f in sorted(diff):
                    print(f"       {sign}  {' | '.join(f)}")
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
