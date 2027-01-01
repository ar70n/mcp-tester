"""Command-line interface.

    mcp-tester run --stdio "<command>" [options]
    mcp-tester run --http http://127.0.0.1:3000/mcp [options]
    mcp-tester run --http-cmd "<command that starts an HTTP server>" [--port N] [options]
    mcp-tester run --worker <directory of a Cloudflare Worker> [options]
    mcp-tester run --stdio|--http-cmd "<intermediary command with {spy} or {spy_url}>" [--spy-era E] [options]
    mcp-tester replay <repro.json> [--stdio "<command>" | --http URL | --http-cmd CMD]
    mcp-tester list-checks [--markdown]
    mcp-tester baseline <report.json> --name N --sdk PACKAGE --sdk-version V [--out FILE]
    mcp-tester upstream --image IMG --cmd "<command>" --profile P --host api.vendor.com [options]
    mcp-tester upstream --worker DIR --profile P --host api.vendor.com [options]
"""

from __future__ import annotations

import argparse
import json
import signal
import sys
from pathlib import Path

from . import __version__


def _kv(s: str) -> tuple[str, str]:
    if "=" not in s:
        raise argparse.ArgumentTypeError(f"expected KEY=VALUE, got {s!r}")
    k, v = s.split("=", 1)
    return k, v


def _slow(s: str) -> tuple[str, dict]:
    name, _, args = s.partition(":")
    try:
        return name, json.loads(args) if args else {}
    except json.JSONDecodeError as e:
        raise argparse.ArgumentTypeError(f"--slow-tool arguments must be JSON: {e}")


def _worker_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--worker", metavar="DIR",
                   help="Cloudflare Worker: directory with its wrangler.jsonc and installed node_modules. The tester "
                        "runs the project's own 'wrangler dev --local' in Docker, without Internet access, with "
                        "--env as its variables and secrets (.dev.vars and .env are not read) and without writing "
                        "to the project")
    p.add_argument("--worker-config", action="append", default=[], metavar="FILE",
                   help="wrangler configuration, relative to DIR (repeatable: with several, the first is the Worker "
                        "under test and the others are reached through its service bindings)")
    p.add_argument("--worker-env", metavar="NAME", help="environment of the wrangler configuration (wrangler --env)")
    p.add_argument("--worker-arg", action="append", default=[], metavar="ARG",
                   help="extra argument for 'wrangler dev' (repeatable), e.g. --worker-arg=src/other-entry.ts")
    p.add_argument("--worker-with", action="append", default=[], metavar="CMD",
                   help="command to start first in the same container (repeatable), e.g. the backend the Worker "
                        "forwards to; it gets the --env variables, and DIR is its working directory")


def _fake_api_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--fake-api", action="append", default=[], metavar="HOST",
                   help="with --worker: a fake API answers for this vendor host (repeatable), always normally. For "
                        "servers that check the caller's key with the vendor before they answer anything; fault "
                        "injection is the 'upstream' command")
    p.add_argument("--fake-api-profile", default="generic", metavar="NAME",
                   help="answers of the --fake-api hosts (same profiles as 'upstream --profile')")
    p.add_argument("--fake-api-openapi", metavar="SPEC",
                   help="build the answers of the --fake-api hosts from this OpenAPI document instead")


def _start_fake_api(a):
    """The API behind ``run --worker``, in its control scenario."""
    import tempfile

    from .upstream.runner import FakeApiContainer
    routes = None
    if a.fake_api_openapi:
        from .upstream.openapi import load_spec
        from .upstream.openapi import routes as spec_routes
        routes = spec_routes(load_spec(a.fake_api_openapi))
    work = tempfile.TemporaryDirectory(prefix="mcpt-upstream-")
    api = FakeApiContainer(a.fake_api, Path(work.name))
    a.fake_api_dir = work  # its certificates are mounted: keep them until the end of the run
    api.start()
    if routes is not None:
        api.control("POST", "/openapi", {"routes": routes})
    api.configure("ok", "openapi" if routes is not None else a.fake_api_profile)
    return api


def _worker_project(a):
    from .transport.workers import WorkerOptions, WorkerProject
    return WorkerProject(WorkerOptions(a.worker, configs=a.worker_config, environment=a.worker_env,
                                       args=a.worker_arg, background=a.worker_with))


def _target_args(p: argparse.ArgumentParser, required: bool = True) -> None:
    p.add_argument("--stdio", metavar="CMD", help="command that starts the server (stdio transport)")
    p.add_argument("--http", metavar="URL",
                   help="MCP endpoint of a running Streamable HTTP server (with --http-cmd: URL template, "
                        "may contain {port}; default http://127.0.0.1:{port}/mcp)")
    p.add_argument("--http-cmd", metavar="CMD",
                   help="command that starts a Streamable HTTP server; the tester starts it, waits until the "
                        "port accepts connections, restarts it if it dies, and stops it at the end. {port} in "
                        "the command is replaced, and PORT is exported")
    p.add_argument("--port", type=int, help="port of the --http-cmd server (default: a free port)")
    p.add_argument("--path", default="/mcp", help="MCP endpoint path for --http-cmd (default /mcp)")
    p.add_argument("--origin", help="send this Origin header on every HTTP request (default: none)")
    p.add_argument("--public-server", action="store_true",
                   help="the server under test is a public, auth-gated deployment (not a localhost binding): "
                        "treat Origin validation (DNS-rebinding protection) as advisory rather than required. "
                        "Auto-enabled when an Authorization header is set.")
    p.add_argument("--header", action="append", default=[], metavar="'NAME: VALUE'",
                   help="extra HTTP header on every request (repeatable), e.g. 'Authorization: Bearer x' or "
                        "'Host: localhost:3111'; credential-like values are treated as secrets")
    p.add_argument("--ready-timeout", type=float, default=60.0,
                   help="seconds to wait for the --http-cmd server to accept connections (default 60)")
    p.add_argument("--docker", metavar="IMAGE",
                   help="run the server command inside this Docker image, isolated: no network for stdio, an "
                        "internal network without Internet access for HTTP, memory/CPU limits, read-only root")
    p.add_argument("--docker-arg", action="append", default=[], metavar="ARG",
                   help="extra argument for 'docker run' (repeatable), e.g. --docker-arg=--tmpfs=/data")
    p.add_argument("--docker-memory", metavar="SIZE",
                   help="container memory (and swap) cap in --docker mode (default 1g; 3g with --worker)")
    _worker_args(p)
    _fake_api_args(p)
    p.add_argument("--cwd", help="working directory for the server")
    p.add_argument("--env", action="append", type=_kv, default=[], metavar="KEY=VALUE",
                   help="environment variable for the server (repeatable)")
    p.add_argument("--inherit-env", action="store_true",
                   help="pass the tester's whole environment to the server (default: a minimal allowlist, "
                        "so that secrets are not exposed to the server under test)")
    p.add_argument("--timeout", type=float, default=10.0, help="per-request timeout in seconds (default 10)")
    p.add_argument("--startup-timeout", type=float, default=30.0,
                   help="patience for the first response after start (default 30)")
    p.add_argument("--memory-max", default="1G",
                   help="memory cap per server process via systemd-run (e.g. 512M; 'none' to disable)")
    p.add_argument("--nice", type=int, default=10, help="nice level for the server (default 10)")
    p.add_argument("--spy-era", choices=["dual", "modern", "legacy"], default="dual",
                   help="intermediary testing: protocol era(s) the spy server behind the intermediary speaks "
                        "(default dual). The spy is put behind the target when its command (or an --env value) "
                        "contains {spy} (a shell command that starts the spy over stdio), {spy_url} (the "
                        "Streamable HTTP endpoint of a spy the tester starts) or {spy_log} (its event log)")


def _spy_for(a):
    """A spy backend when the target command names one (intermediary testing)."""
    from .intermediary.spy import SpyBackend, uses_spy

    command = a.stdio or a.http_cmd
    if not uses_spy(command, *(v for _, v in a.env)):
        return None
    if getattr(a, "docker", None):
        raise SystemExit("{spy}/{spy_url} cannot be combined with --docker yet: run the intermediary without "
                         "--docker (it only talks to the local spy) or isolate it yourself")
    return SpyBackend(era=a.spy_era)


def _make_target(a):
    a.spy = _spy_for(a)
    try:
        return _build_target(a)
    except BaseException:
        if a.spy is not None:
            a.spy.stop()  # e.g. an invalid option after the HTTP spy was started
        raise


def _build_target(a):
    from .client.session import Target
    from .transport.http import HttpConfig
    from .transport.stdio import StdioConfig

    given = [x for x in ("stdio", "http_cmd", "worker") if getattr(a, x, None)]
    if len(given) > 1:
        raise SystemExit("use only one of --stdio / --http-cmd / --worker")
    if not given and not getattr(a, "http", None):
        raise SystemExit("one of --stdio CMD, --http URL, --http-cmd CMD or --worker DIR is required")
    if a.fake_api and not a.worker:
        raise SystemExit("--fake-api needs --worker")
    if not a.fake_api and (a.fake_api_openapi or a.fake_api_profile != "generic"):
        raise SystemExit("--fake-api-profile and --fake-api-openapi need --fake-api HOST")
    memory_max = None if str(a.memory_max).lower() == "none" else a.memory_max
    command = a.stdio or a.http_cmd
    cfg = None
    if command:
        env = dict(a.env)
        display = None
        if a.spy is not None:
            display = command  # reports and reproducers keep the placeholders; replay fills them again
            command = a.spy.substitute(command)
            env = {k: a.spy.substitute(v) for k, v in env.items()}
        cfg = StdioConfig(command=command, cwd=a.cwd, env=env, nice=a.nice, memory_max=memory_max,
                          inherit_env=a.inherit_env, display=display)
    if getattr(a, "docker", None) and cfg is not None:
        from .transport.docker import DockerOptions, dockerize
        opts = DockerOptions(image=a.docker, network="none" if a.stdio else "internal", memory=a.docker_memory or "1g",
                             extra=list(a.docker_arg))
        cfg = dockerize(cfg, opts, http=not a.stdio)
    from .report.writers import SECRET_NAME, register_secret
    secrets = [(k, v) for k, v in a.env if SECRET_NAME.search(k) and len(v) >= 6]
    for k, v in secrets:
        register_secret(k, v)
    if a.stdio:
        return Target(cfg, timeout=a.timeout, startup_timeout=a.startup_timeout, secrets=secrets)
    url = a.http or f"http://127.0.0.1:{{port}}{a.path}"
    extra = {}
    for h in a.header:
        name, sep, value = h.partition(":")
        if not sep:
            raise SystemExit(f"--header expects 'NAME: VALUE', got {h!r}")
        extra[name.strip()] = value.strip()
        if SECRET_NAME.search(name) and len(value.strip()) >= 6:
            token = value.strip().split(" ", 1)[-1]  # 'Bearer xyz' -> 'xyz'
            secrets.append((f"header {name.strip()}", token))
            register_secret(f"header {name.strip()}", token)
    if a.worker:
        from .transport.docker import DockerOptions
        from .transport.workers import DEFAULT_CPUS, DEFAULT_IMAGE, DEFAULT_MEMORY, worker_http
        opts = DockerOptions(image=a.docker or DEFAULT_IMAGE, memory=a.docker_memory or DEFAULT_MEMORY,
                             cpus=DEFAULT_CPUS, extra=list(a.docker_arg))
        project = _worker_project(a)
        api = _start_fake_api(a) if a.fake_api else None
        http = worker_http(project, dict(a.env), opts, a.port, a.path, extra, ca=api.ca if api else None)
        http.origin, http.ready_timeout = a.origin, max(a.ready_timeout, http.ready_timeout)
        return Target(None, timeout=a.timeout, startup_timeout=a.startup_timeout, http=http, secrets=secrets)
    http = HttpConfig(url=url, server=cfg, port=a.port, ready_timeout=a.ready_timeout, origin=a.origin,
                      extra_headers=extra)
    if getattr(a, "docker", None) and cfg is not None:
        from .transport.docker import attach_http
        attach_http(http, cfg, a.port or 8080, a.path)
    return Target(None, timeout=a.timeout, startup_timeout=a.startup_timeout, http=http, secrets=secrets)


def cmd_run(a) -> int:
    from .checks import RunConfig
    from .report.writers import write_report
    from .runner import exit_code, run

    from .transport.http import stop_all_servers

    from .report.origin import attribute, choose
    baselines = [] if a.sdk == "none" else choose(a.sdk, "stdio" if a.stdio else "http")
    target = _make_target(a)
    if a.spy is not None and not a.checks:
        # The spy is deliberately lenient (it must take whatever an intermediary forwards, to observe it), so
        # the conformance checks would judge the spy rather than the intermediary: opt in with --checks.
        a.checks = ["cancel.through-intermediary*"]
        if not a.quiet:
            print("[mcp-tester] spy server behind the target: running the intermediary checks "
                  "(cancel.through-intermediary*); use --checks to choose others", file=sys.stderr)
    config = RunConfig(exclude_tools=a.exclude_tool, slow_tool=a.slow_tool, large_message_mb=a.large_message_mb,
                       public_server=a.public_server or bool(a.worker), spy=a.spy)
    try:
        report = run(target, config, era=a.era, checks=a.checks, skip=a.skip, fuzz=not a.no_fuzz,
                     fuzz_examples=a.fuzz_examples, fuzz_seed=a.seed, fuzz_targets=a.fuzz_target, quiet=a.quiet)
    finally:
        stop_all_servers()
        if a.spy is not None:
            a.spy.stop()
        if a.docker or a.worker:
            from .transport.docker import cleanup_run
            cleanup_run()
    report.options["docker"] = a.docker
    if a.spy is not None:
        report.options["spy"] = a.spy.describe()
    attribute(report, baselines, explicit=a.sdk != "auto")
    jp, mp = write_report(report, a.out)
    c = report.counts()
    print(f"findings: crash={c['crash']} must={c['must']} should={c['should']} suspicious={c['suspicious']}")
    if report.sdk:
        own = sum(1 for f in report.all_findings() if f.origin == "server")
        print(f"{own} of the server's own, {sum(c.values()) - own} from its SDK ({report.sdk['sdk']} "
              f"{report.sdk['version']})")
    print(f"report: {mp}\n        {jp}")
    return exit_code(report, a.fail_on)


def cmd_replay(a) -> int:
    from .report.reproducer import replay, reproducer_from_dict

    path = Path(a.file)
    data = json.loads(path.read_text("utf-8"))
    repro = reproducer_from_dict(data)
    if not (a.stdio or a.http or a.http_cmd or a.worker):
        if repro.transport == "http":
            if repro.command:
                a.http_cmd = repro.command
            else:
                a.http = repro.url
        else:
            a.stdio = repro.command
        if a.cwd is None:
            a.cwd = repro.cwd
        a.env = list((repro.env or {}).items()) + list(a.env)
    from .transport.http import stop_all_servers
    target = _make_target(a)
    finding = data.get("finding") or {}
    if finding:
        print(f"# {finding.get('check_id')}: {finding.get('message')}")
        if finding.get("expected"):
            print(f"# expected: {finding['expected']}")
    print(f"# replaying {len(repro.sent)} message(s) against: {target.describe()}")
    for m in repro.sent:
        t = m.text if m.text is not None else f"<{len(m.to_bytes())} raw bytes>"
        print(">>", t if len(t) < 400 else t[:400] + f"... [{len(t)} chars]")
    try:
        out = replay(repro, target, wait_after=a.wait)
    finally:
        stop_all_servers()
        if a.spy is not None:
            a.spy.stop()
        if a.docker or a.worker:
            from .transport.docker import cleanup_run
            cleanup_run()
    for r in out["received"]:
        print("<<", r if len(r) < 400 else r[:400] + f"... [{len(r)} chars]")
    print(f"# process: {out['process']}")
    if out["stderr_tail"]:
        print("# stderr (tail):")
        for s in out["stderr_tail"][-8:]:
            print("#   " + s[:300])
    problems = []
    if not out["alive"]:
        problems.append(f"server process {out['process']}")
    if out["missing_responses"]:
        problems.append(f"no response for request id(s) {out['missing_responses']}")
    if out["duplicate_responses"]:
        problems.append(f"several responses for id(s) {out['duplicate_responses']}")
    for an in out["anomalies"]:
        problems.append(f"{an['kind']}: {an['detail']}")
    if problems:
        print("# generic invariant violations reproduced:")
        for p in problems:
            print("#  - " + p)
        return 1
    print("# no generic invariant violation (crash, hang, missing/duplicate response) reproduced; "
          "compare the output above with the finding's 'expected'.")
    return 0


def cmd_list_checks(a) -> int:
    from .checks import REGISTRY

    if a.markdown:
        print("| Check | Eras | Severity | Level | Spec section |\n|---|---|---|---|---|")
        for c in REGISTRY.values():
            print(f"| `{c.id}` — {c.title} | {', '.join(c.eras)} | {c.severity.value} | {c.spec.level} | "
                  f"[{c.spec.section}]({c.spec.url}) |")
        return 0
    for c in REGISTRY.values():
        print(f"{c.id:42} {c.severity.value:10} {'/'.join(c.eras):13} {c.title}")
        print(f"{'':42} {c.spec.section}")
    return 0


def cmd_baseline(a) -> int:
    from .report.origin import Baseline, report_keys

    d = json.loads(Path(a.report).read_text("utf-8"))
    b = Baseline(a.name, a.sdk, a.sdk_version, d["transport"], report_keys(d))
    out = Path(a.out or f"{a.name}-{b.transport}.json")
    out.write_text(json.dumps(b.to_dict(), indent=1) + "\n", "utf-8")
    print(f"{out}: {len(b.keys)} findings of {a.sdk} {a.sdk_version} over {b.transport}")
    return 0


def cmd_summarize(a) -> int:
    """One Markdown table row per report.json (for comparing servers)."""
    print("| Server | Version | Eras | Checks pass/fail/skip/err | crash | must | should | suspicious "
          "| Fuzz examples (failures) | Time |")
    print("|---|---|---|---|---|---|---|---|---|---|")
    for path in a.reports:
        d = json.loads(Path(path).read_text("utf-8"))
        srv = d.get("server") or {}
        info = srv.get("server_info") or {}
        ch, fi = d["summary"]["checks"], d["summary"]["findings"]
        fz = d.get("fuzz") or []
        ex = sum(s["examples"] for s in fz)
        fails = sum(s["failures"] for s in fz)
        print(f"| {info.get('name', Path(path).parent.name)} | {info.get('version', '?')} | "
              f"{', '.join(srv.get('eras') or [])} | {ch['pass']}/{ch['fail']}/{ch['skip']}/{ch['error']} | "
              f"{fi['crash']} | {fi['must']} | {fi['should']} | {fi['suspicious']} | {ex} ({fails}) | "
              f"{d['duration_s'] / 60:.0f} min |")
    return 0


def _canary(prefix: str, length: int | None) -> str:
    """A made-up API key: ``length`` characters after the prefix."""
    import secrets
    if length is None:
        return prefix + "MCPTCANARY" + secrets.token_hex(12)
    if length < 16:
        raise SystemExit("--secret-length: at least 16, or the key could be mistaken for other text")
    return prefix + "mcpt" + secrets.token_hex(length)[: length - 4]


def cmd_upstream(a) -> int:
    import shlex

    from .transport.docker import cleanup_run
    from .upstream.runner import UpstreamConfig, run_all

    worker = None
    if a.worker:
        from .transport.workers import DEFAULT_IMAGE, DEFAULT_MEMORY
        if a.cmd:
            raise SystemExit("use only one of --cmd / --worker")
        worker = _worker_project(a)
        a.image, a.cmd = a.image or DEFAULT_IMAGE, ""
        a.docker_memory = a.docker_memory or DEFAULT_MEMORY
        a.http_port = a.http_port or worker.port
    elif not (a.image and a.cmd):
        raise SystemExit("--image IMG and --cmd CMD, or --worker DIR, are required")
    env = dict(a.env)
    secret = None
    if a.secret_env:
        secret = _canary(a.secret_prefix, a.secret_length)
        env[a.secret_env] = secret
    tool_args = json.loads(Path(a.tool_args).read_text("utf-8")) if a.tool_args else {}
    headers = {}
    for h in a.header:
        hname, sep, value = h.partition(":")
        if not sep:
            raise SystemExit(f"--header expects 'NAME: VALUE', got {h!r}")
        headers[hname.strip()] = value.strip()
    if secret is None and any("{secret}" in v for v in headers.values()):
        secret = _canary(a.secret_prefix, a.secret_length)
    profile, openapi_routes, openapi_ops = a.profile, None, None
    if a.openapi:
        from .upstream.audit import operations
        from .upstream.openapi import load_spec, routes
        spec = load_spec(a.openapi)
        openapi_routes, openapi_ops = routes(spec), operations(spec)
        if profile == "generic":
            profile = "openapi"
    cfg = UpstreamConfig(image=a.image, command=shlex.split(a.cmd), profile=profile, env=env, secret=secret,
                         hosts=list(a.host), base_url_env=dict(a.base_url_env), scenarios=a.scenario or None,
                         tools=a.tool or None, exclude_tools=list(a.exclude_tool), tool_args=tool_args,
                         hang_timeout=a.hang_timeout, memory=a.docker_memory or "1g", worker=worker, extra_docker=list(a.docker_arg),
                         http_port=a.http_port, http_path=a.path, headers=headers,
                         openapi_routes=openapi_routes, openapi_source=a.openapi,
                         healthy=list(a.healthy_path), missing_status=list(a.missing_status), fixed=list(a.fixed_response), audit=not a.no_audit, openapi_ops=openapi_ops, read_only=a.read_only)
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))  # e.g. `timeout`: the containers must not stay behind
    try:
        results = run_all(cfg, Path(a.out))
    finally:
        cleanup_run()
    n = sum(len(c.problems) for r in results for c in r.calls) + sum(len(r.problems) for r in results)
    by = {v: sum(g.count for g in cfg.triage if g.verdict == v) for v in ("report", "check", "theoretical")}
    n += cfg.audit_problems
    if cfg.not_started:
        print(f"NOTHING TESTED: {cfg.not_started}\n"
              f"report: {Path(a.out) / 'upstream.md'}")
        return 2
    untested = sum(r.untested for r in cfg.reach)
    if untested:
        print(f"not tested: {untested} of {len(cfg.reach)} tools never called the API (see the report)")
    print(f"violations: {n} (audit: {cfg.audit_problems}); worth reporting: {by['report']}, to check first: "
          f"{by['check']}, theoretical: {by['theoretical']}\nreport: {Path(a.out) / 'upstream.md'}")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="mcp-tester", description="Black-box conformance and fuzz testing for MCP "
                                 "servers (spec 2026-07-28, legacy 2025-11-25).")
    ap.add_argument("--version", action="version", version=f"mcp-tester {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    r = sub.add_parser("run", help="run conformance checks and fuzzing against a server")
    _target_args(r)
    r.add_argument("--out", default="mcp-tester-report", help="output directory (default ./mcp-tester-report)")
    r.add_argument("--era", choices=["auto", "modern", "legacy"], default="auto",
                   help="protocol era(s) to test (default: every era the server supports)")
    r.add_argument("--checks", nargs="*", metavar="GLOB", help="only run checks matching these patterns")
    r.add_argument("--skip", nargs="*", metavar="GLOB", help="skip checks matching these patterns")
    r.add_argument("--exclude-tool", action="append", default=[], metavar="GLOB",
                   help="never call tools whose name matches (repeatable); use for tools with side effects "
                        "outside the sandbox or network access")
    r.add_argument("--slow-tool", type=_slow, metavar="NAME:JSON",
                   help='a tool call that takes a few seconds, for cancellation checks, e.g. sleep:{"s":5}')
    r.add_argument("--large-message-mb", type=float, default=4.0)
    r.add_argument("--no-fuzz", action="store_true", help="skip property-based fuzzing")
    r.add_argument("--fuzz-examples", type=int, default=60, help="examples per fuzz target (default 60)")
    r.add_argument("--fuzz-target", action="append", metavar="NAME", help="only these fuzz targets")
    r.add_argument("--seed", type=int, default=0, help="fuzzing seed (default 0; -1 for random)")
    r.add_argument("--fail-on", choices=["crash", "must", "should", "suspicious", "never"], default="must",
                   help="exit with status 1 if there are findings this severe or worse (default must)")
    r.add_argument("--sdk", default="auto", metavar="NAME|FILE",
                   help="set apart the findings that a minimal server on the same MCP SDK gives too: auto "
                        "(default: recognise the SDK from the findings), none, a shipped baseline (typescript-v1, "
                        "typescript-v2, python), or a file: a baseline or the report.json of a "
                        "reference server")
    r.add_argument("-q", "--quiet", action="store_true")
    r.set_defaults(func=cmd_run)

    rp = sub.add_parser("replay", help="replay a reproducer file against a fresh server")
    rp.add_argument("file")
    _target_args(rp, required=False)
    rp.add_argument("--wait", type=float, default=None, help="seconds to listen after the last message")
    rp.set_defaults(func=cmd_replay)

    sm = sub.add_parser("summarize", help="Markdown table summarising several report.json files")
    sm.add_argument("reports", nargs="+")
    sm.set_defaults(func=cmd_summarize)

    bl = sub.add_parser("baseline", help="turn the report.json of a minimal server into an SDK baseline for "
                        "'run --sdk'")
    bl.add_argument("report")
    bl.add_argument("--name", required=True, help="short name, e.g. typescript-v1")
    bl.add_argument("--sdk", required=True, help="package name of the SDK")
    bl.add_argument("--sdk-version", required=True)
    bl.add_argument("--out", help="default: NAME-TRANSPORT.json")
    bl.set_defaults(func=cmd_baseline)

    up = sub.add_parser("upstream", help="fault injection at the API boundary: a fake vendor API answers the "
                        "server's outbound calls with malformed, huge, failing or stalled responses")
    up.add_argument("--image", help="Docker image of the server under test (with --worker: the Node image it runs "
                    "in, default node:22-slim)")
    up.add_argument("--cmd", help="stdio command inside the image (with --http-port: the command that listens)")
    _worker_args(up)
    up.add_argument("--profile", default="generic", help="fake API profile for plausible answers "
                    "(tavily, exa, supabase, neon, firecrawl, perplexity, posthog, openapi, generic)")
    up.add_argument("--openapi", metavar="SPEC", help="OpenAPI 3.x document (file or URL) of the vendor API: "
                    "the control answer of each operation is generated from it (profile openapi)")
    up.add_argument("--host", action="append", default=[], metavar="NAME",
                    help="vendor host name to impersonate (DNS alias + TLS certificate), repeatable")
    up.add_argument("--base-url-env", action="append", type=_kv, default=[], metavar="VAR=URL",
                    help="instead of (or besides) DNS: base-URL variable of the server, e.g. "
                         "EXA_API_BASE_URL=http://api.exa.ai")
    up.add_argument("--secret-env", metavar="VAR", help="variable that holds the API key: a random canary is "
                    "put there and must never come back")
    up.add_argument("--secret-prefix", default="", help="prefix for the canary (e.g. tvly-) so that it looks "
                    "like a real key")
    up.add_argument("--secret-length", type=int, metavar="N", help="characters of the canary after the prefix "
                    "(default 34), for servers that check the length of the key")
    up.add_argument("--env", action="append", type=_kv, default=[], metavar="KEY=VALUE")
    up.add_argument("--scenario", action="append", metavar="NAME", help="only these scenarios (repeatable)")
    up.add_argument("--missing-status", type=int, choices=[401, 403], action="append", default=[], metavar="STATUS",
                    help="the API answers 401 or 403, not 404, when something does not exist (repeatable). An error that "
                         "only blames the key is then a misleading-error, and \"not found\" is not")
    up.add_argument("--healthy-path", action="append", default=[], metavar="GLOB",
                    help="API path that keeps its normal answer in every scenario (repeatable), e.g. "
                         "'/client/v4/user' for a server that checks the caller's key before each request: otherwise "
                         "the fault stops at that check and never reaches the tools. Start it with a host name to match "
                         "only that host: 'auth.example.com/*'")
    up.add_argument("--fixed-response", action="append", type=_kv, default=[], metavar="GLOB=BODY",
                    help="like --healthy-path, but with this answer (repeatable), for a login or licence check that "
                         "expects a given body, e.g. 'auth.example.com/check={\"allowed\": true}'. GLOB~TEXT is only for the "
                         "requests with TEXT in their body: '/graphql~viewer={\"data\": ...}'")
    up.add_argument("--tool", action="append", metavar="NAME", help="only these tools, or operations of a tool "
                    "(tool:operation) (repeatable)")
    up.add_argument("--exclude-tool", action="append", default=[], metavar="NAME")
    up.add_argument("--tool-args", metavar="FILE", help='JSON {"tool": {"arg": value}} overriding minimal args; '
                    '"tool:operation" for one operation')
    up.add_argument("--hang-timeout", type=float, default=90.0, help="seconds before a call counts as hung "
                    "(default 90)")
    up.add_argument("--docker-memory", help="default 1g; 3g with --worker")
    up.add_argument("--docker-arg", action="append", default=[])
    up.add_argument("--http-port", type=int, metavar="PORT",
                    help="Streamable HTTP mode: the server listens on PORT inside its container (PORT/HOST exported)")
    up.add_argument("--path", default="/mcp", help="HTTP mode: endpoint path (default /mcp)")
    up.add_argument("--header", action="append", default=[], metavar="'NAME: VALUE'",
                    help="HTTP mode: header sent on every request; {secret} in the value is replaced by the API "
                         "key canary (e.g. 'Authorization: Bearer {secret}')")
    up.add_argument("--no-audit", action="store_true", help="skip the audit pass (each tool alone, checking the "
                    "requests it sends: read-only writes, path injection, key in URL, OpenAPI conformance)")
    up.add_argument("--read-only", action="store_true", help="the server runs in a read-only mode: no tool may "
                    "send PUT, PATCH, DELETE or a non-reading POST")
    up.add_argument("--out", default="mcp-tester-upstream")
    up.set_defaults(func=cmd_upstream)

    lc = sub.add_parser("list-checks", help="list the registered checks")
    lc.add_argument("--markdown", action="store_true")
    lc.set_defaults(func=cmd_list_checks)

    a = ap.parse_args(argv)
    if getattr(a, "seed", 0) == -1:
        a.seed = None
    return a.func(a)


if __name__ == "__main__":
    sys.exit(main())
