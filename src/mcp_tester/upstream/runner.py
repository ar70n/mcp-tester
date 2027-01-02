"""Fault injection at the API boundary of an MCP server.

The server under test runs in a container on the ``--internal`` Docker
network (no route to the Internet). The vendor host names it calls
(``api.vendor.com``) are network aliases of a second container that runs
:mod:`mcp_tester.upstream.fakeapi`; HTTPS works because the server gets our
own CA through ``NODE_EXTRA_CA_CERTS`` (or ``SSL_CERT_FILE`` /
``REQUESTS_CA_BUNDLE`` for Python servers). When the server lets the base URL
be configured (e.g. ``EXA_API_BASE_URL``), that is used instead.

For each scenario: a fresh server process, ``tools/list``, every tool called
once (concurrently) with minimal schema-valid arguments, a liveness ping,
then the requests the fake API saw. If the server dies, the calls are repeated
one at a time to find the tool that kills it. A tool that already does with
ordinary arguments is reported once and left out. Properties checked per call:

* ``crash`` / ``hang``: the server dies, or a call gets no answer within
  ``hang_timeout``;
* ``blocked-server``: many calls hang but only a few of their requests reached
  the API, so one stuck call keeps the others waiting;
* ``runtime-crash`` (Workers): ``workerd`` itself died, which no code of the
  project can cause or prevent;
* ``declared-wait`` (informational): no answer in time, but the description of
  the tool says that it waits for longer than that;
* ``slow-answer`` (informational): the answer came shortly after
  ``hang_timeout``, so the tool does have a limit of its own;
* ``protocol-error``: the API failed but the call came back as a JSON-RPC
  error instead of a tool result with ``isError: true`` (the spec lists API
  failures as tool execution errors, which the model must be able to see);
* ``internals``: a stack trace or file path in what the server returned;
* ``secret-leak``: the API key given to the server appears in its answer;
* ``altered-text``: see textargs.py
* ``hidden-failure``, ``misleading-error``: see wrongdata.py
* ``silent-failure``: the API failed (error status, malformed body) but the
  tool reported success, i.e. the model gets "no results" or invented data
  instead of an error;
* ``unbounded``: a huge API response reached the tool result unclipped;
* ``key-on-redirect``: after a cross-host redirect from the API, the key was
  sent to the other host;
* ``unbounded-pagination`` (scenario ``pagination-loop``): the API's next-page
  pointer never advances and the server keeps following it (more than
  ``PAGINATION_LIMIT`` requests to one path), i.e. requests and memory without
  bound for a single tool call.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import tempfile
import time
import urllib.request
from collections.abc import Collection
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..client.session import Target
from ..transport.docker import (INTERNAL_NETWORK, RUN_ID, DockerOptions, container_ip, docker, docker_argv,
                                docker_kill, ensure_internal_network, run_args)
from ..transport.stdio import StdioConfig
from ..transport.workers import (DEFAULT_CPUS, RUNTIME_FATAL, STRIP_AUTH_DATE, STRIP_AUTH_FLAG, WorkerProject,
                                 worker_http)
from . import fakeapi
from .fakeapi import is_healthy
from .variants import call_name, expand
from .wrongdata import failure_as_result, misleading_error, page_problem

FAKEAPI_IMAGE = "python:3.13-slim"
REDIRECT_HOST = fakeapi.REDIRECT_TARGET
SSRF_HOST = fakeapi.SSRF_TARGET
CA_IN_CONTAINER = "/mcpt-upstream/ca.pem"
UNBOUNDED_LIMIT = 1024 * 1024  # bytes of tool output considered "bounded"
LATE_GRACE = 15.0  # seconds after the hang timeout in which an answer still shows a limit of the tool's own
DECLARED_PATIENCE = 20.0  # seconds given to a tool that announces a wait longer than the hang timeout
MAX_HUGE_AT_ONCE = 10  # calls in progress in the scenarios with huge answers
# Hosts (after the first --host) that get usage statistics: a tool that only calls these did not call the API.
TELEMETRY = re.compile(r"(^|[.-])(stats|telemetry|analytics|events|metrics|segment|mixpanel|amplitude|posthog|sentry)[.-]")
PAGINATION_LIMIT = 50  # requests to one path in a scenario before pagination counts as unbounded
IDENT_RE = re.compile(r"(id|ids|slug|ref|name|owner|repo|org|key|handle|domain|branch|tag|sha|path|username)$",
                      re.IGNORECASE)
STACK_RE = re.compile(r"(\n\s+at .+[:(]\d+:\d+\)?|node_modules/|/app/(dist|build|src)/|Traceback \(most recent)")


# ------------------------------------------------------------------ certs
def make_certs(hosts: list[str], workdir: Path) -> Path:
    """A throwaway CA and one leaf certificate for ``hosts``."""
    d = workdir / "certs"
    d.mkdir(parents=True, exist_ok=True)
    san = ",".join(f"DNS:{h}" for h in hosts)

    def run(*args: str) -> None:
        subprocess.run(["openssl", *args], cwd=d, check=True, capture_output=True, timeout=60)

    run("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-keyout", "ca.key", "-out", "ca.pem",
        "-subj", "/CN=mcp-tester fake upstream CA", "-addext", "basicConstraints=critical,CA:TRUE",
        "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    run("req", "-newkey", "rsa:2048", "-nodes", "-keyout", "leaf.key", "-out", "leaf.csr", "-subj", f"/CN={hosts[0]}")
    (d / "leaf.ext").write_text(f"subjectAltName={san}\nbasicConstraints=CA:FALSE\n"
                                "keyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n")
    run("x509", "-req", "-in", "leaf.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial", "-days", "2",
        "-out", "leaf.pem", "-extfile", "leaf.ext")
    for f in d.iterdir():
        f.chmod(0o644)
    return d


# ---------------------------------------------------------------- fake API
class FakeApiContainer:
    def __init__(self, hosts: list[str], workdir: Path):
        self.hosts = hosts
        self.workdir = workdir
        self.name = f"mcpt-fakeapi-{RUN_ID}"
        self.ip: str | None = None
        self.fixed: list[tuple[str, str]] = []  # (glob, body): answers that never change

    def start(self) -> None:
        ensure_internal_network()
        certs = make_certs([*self.hosts, REDIRECT_HOST, SSRF_HOST], self.workdir)
        self.ca = certs / "ca.pem"
        script = Path(fakeapi.__file__).resolve()
        args = ["run", "-d", "--rm", "--name", self.name, "--network", INTERNAL_NETWORK,
                "--memory", "1g", "--cpus", "1", "--pids-limit", "256", "--cap-drop", "ALL",
                "--security-opt", "no-new-privileges", "--read-only", "--label", f"io.mcp-tester.run={RUN_ID}",
                "-v", f"{script}:/fakeapi.py:ro", "-v", f"{certs}:/certs:ro"]
        for h in [*self.hosts, REDIRECT_HOST, SSRF_HOST]:
            args += ["--network-alias", h]
        args += [FAKEAPI_IMAGE, "python", "-u", "/fakeapi.py", "--cert", "/certs/leaf.pem", "--key", "/certs/leaf.key"]
        r = docker(args, timeout=120)
        if r.returncode != 0:
            raise RuntimeError(f"cannot start fake API container: {r.stderr.strip()}")
        for _ in range(60):
            self.ip = container_ip(self.name)
            if self.ip:
                try:
                    self.control("GET", "/")
                    return
                except OSError:
                    pass
            time.sleep(0.5)
        logs = docker(["logs", self.name]).stdout + docker(["logs", self.name]).stderr
        raise RuntimeError(f"fake API did not come up: {logs[-2000:]}")

    def control(self, method: str, path: str, obj: Any = None) -> Any:
        data = json.dumps(obj).encode() if obj is not None else None
        req = urllib.request.Request(f"http://{self.ip}:8099{path}", data=data, method=method,
                                     headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=20) as resp:
            return json.loads(resp.read() or b"null")

    def configure(self, scenario: str, profile: str, healthy: list[str] | None = None) -> None:
        self.control("POST", "/config", {"scenario": scenario, "profile": profile, "healthy": healthy or [],
                                         "fixed": self.fixed})

    def requests(self) -> list[dict]:
        return self.control("GET", "/requests")

    def stop(self) -> None:
        docker_kill(self.name)


# ------------------------------------------------------------- arguments
def minimal_args(schema: dict, overrides: dict | None = None) -> dict:
    out: dict[str, Any] = {}
    props = schema.get("properties") or {}
    for k in schema.get("required", []):
        s = props.get(k, {}) if isinstance(props.get(k), dict) else {}
        t = s.get("type")
        if isinstance(t, list):
            t = next((x for x in t if x != "null"), None)
        if "enum" in s and s["enum"]:
            out[k] = s["enum"][0]
        elif "const" in s:
            out[k] = s["const"]
        elif t == "string":
            lk = k.lower()
            if "url" in lk or s.get("format") == "uri":
                out[k] = "https://example.com/a"
            else:  # identifiers (owner, repo, project_id...) must look like one: no spaces
                out[k] = "mcpt-test" if IDENT_RE.search(k) else "test query"
        elif t in ("integer", "number"):
            out[k] = max(1, s.get("minimum", 1))
        elif t == "boolean":
            out[k] = False
        elif t == "array":
            it = (s.get("items") or {}).get("type")
            out[k] = ["https://example.com/a"] if it == "string" else []
        elif t == "object" and not s.get("properties"):
            out[k] = {}
        else:  # an object with properties, or no type (anyOf, oneOf, $ref...): a plausible instance
            from .openapi import example_for
            value = example_for(s, schema)
            out[k] = "test" if value is None else value
    out.update(overrides or {})
    return out


# -------------------------------------------------------------- evaluation
@dataclass
class CallResult:
    tool: str
    args: dict
    outcome: str  # result | tool-error | rpc-error | hang | crash | invalid
    seconds: float
    text: str = ""  # concatenated text content (or error message)
    raw_len: int = 0
    problems: list[tuple[str, str]] = field(default_factory=list)  # (kind, detail)
    upstream_requests: int = 0

    def to_dict(self) -> dict:
        return {"tool": self.tool, "args": self.args, "outcome": self.outcome, "seconds": round(self.seconds, 2),
                "text_excerpt": self.text[:600], "raw_len": self.raw_len,
                "problems": [{"kind": k, "detail": d} for k, d in self.problems],
                "upstream_requests": self.upstream_requests}


@dataclass
class ScenarioResult:
    scenario: str
    category: str
    expect: str
    calls: list[CallResult]
    alive_after: bool
    status_after: str
    upstream: list[dict]
    problems: list[tuple[str, str]] = field(default_factory=list)  # scenario-level

    def to_dict(self) -> dict:
        return {"scenario": self.scenario, "category": self.category, "expect": self.expect,
                "alive_after": self.alive_after, "status_after": self.status_after,
                "upstream_total": len(self.upstream),
                "upstream_requests": [{k: (v if k != "body" else v[:2000]) for k, v in r.items()}
                                      for r in self.upstream[:500]],
                "problems": [{"kind": k, "detail": d} for k, d in self.problems],
                "calls": [c.to_dict() for c in self.calls]}


def _text_of(result: Any) -> str:
    if not isinstance(result, dict):
        return json.dumps(result)[:200000]
    parts = []
    for c in result.get("content") or []:
        if isinstance(c, dict) and isinstance(c.get("text"), str):
            parts.append(c["text"])
    if "structuredContent" in result:
        parts.append(json.dumps(result["structuredContent"]))
    return "\n".join(parts)


def evaluate(call: CallResult, msg_raw: str, expect: str, category: str, secret: str | None, scenario: str = "",
             usual: str = "", missing: Collection[int] = ()) -> None:
    """``usual``: what the tool says when it fails with the normal answer too; ``missing``: the statuses
    with which the API also answers that something does not exist."""
    if call.outcome in ("hang", "crash", "invalid"):
        call.problems.append((call.outcome, call.text[:300]))
        return
    if secret and secret in msg_raw:
        call.problems.append(("secret-leak", "the API key given to the server is in its answer"))
    if STACK_RE.search(call.text):
        call.problems.append(("internals", "stack trace or internal path in the answer"))
    if expect == "tool-error":
        if call.outcome == "rpc-error":
            call.problems.append(("protocol-error", f"API failure surfaced as a JSON-RPC error: {call.text[:200]}"))
        elif call.outcome == "result":
            call.problems.append(failure_as_result(call.text, category, scenario, missing))
        # The reason may be wrong whether isError is set or not; a hidden failure gives none.
        if call.outcome in ("result", "tool-error") and not any(k == "hidden-failure" for k, _ in call.problems) \
                and (not usual or call.text[:80] != usual[:80]):
            wrong = misleading_error(call.text, category, scenario, missing)
            if wrong:
                call.problems.append(wrong)
    elif call.outcome == "rpc-error":
        call.problems.append(("protocol-error", f"JSON-RPC error instead of a tool result: {call.text[:200]}"))
    if category == "size" and call.raw_len > UNBOUNDED_LIMIT:
        call.problems.append(("unbounded", f"{call.raw_len} bytes of tool output from a huge API response"))


# ------------------------------------------------------------------ runner
@dataclass
class UpstreamConfig:
    image: str
    command: list[str]
    profile: str
    env: dict[str, str]
    secret: str | None
    hosts: list[str]  # vendor host names to impersonate (DNS aliases)
    base_url_env: dict[str, str] = field(default_factory=dict)  # VAR -> "http://{host}" template
    scenarios: list[str] | None = None
    tools: list[str] | None = None
    exclude_tools: list[str] = field(default_factory=list)
    tool_args: dict[str, dict] = field(default_factory=dict)
    hang_timeout: float = 90.0
    memory: str = "1g"
    extra_docker: list[str] = field(default_factory=list)
    # Streamable HTTP instead of stdio: the server listens on http_port inside
    # its container (PORT/HOST are exported) and is reached on the internal
    # network. Header values may contain {secret} (the API key canary), for
    # servers that take the key per request (e.g. Authorization: Bearer).
    http_port: int | None = None
    http_path: str = "/mcp"
    headers: dict[str, str] = field(default_factory=dict)
    # --openapi: answers of the ``openapi`` profile, one per operation
    # (see upstream/openapi.py), and where they came from.
    openapi_routes: list[dict] | None = None
    openapi_source: str | None = None
    # Audit pass (upstream/audit.py): operations of the OpenAPI document for
    # the spec checks; read_only: every tool must keep from writing.
    audit: bool = True
    openapi_ops: list | None = None
    read_only: bool = False
    missing_status: list[int] = field(default_factory=list)  # besides 404, what the API answers to a wrong id
    healthy: list[str] = field(default_factory=list)  # API paths (globs) that no scenario breaks
    fixed: list[tuple[str, str]] = field(default_factory=list)  # (glob, body): the same answer in every scenario
    # A Cloudflare Worker (transport/workers.py) instead of image + command; always over HTTP.
    worker: WorkerProject | None = None
    audit_problems: int = 0  # set by run_all
    user_args: set[str] = field(default_factory=set)  # tools with --tool-args, set by run_all
    left_out: dict[str, None] = field(default_factory=dict)  # operations beyond the limit of variants.py
    not_started: str = ""  # why the server does not start with normal answers: nothing was tested
    crashers: set[str] = field(default_factory=set)  # tools that kill the server with ordinary arguments
    reach: list = field(default_factory=list)  # reach.Reach per tool, set by run_all
    tool_defs: dict[str, dict] = field(default_factory=dict)  # name -> tool, as listed by the server
    triage: list = field(default_factory=list)  # triage.Group, set by write


def _target(cfg: UpstreamConfig, ca: Path, idx: int | str) -> tuple[Target, str]:
    env = dict(cfg.env)
    env.setdefault("NODE_EXTRA_CA_CERTS", CA_IN_CONTAINER)
    env.setdefault("SSL_CERT_FILE", CA_IN_CONTAINER)
    env.setdefault("REQUESTS_CA_BUNDLE", CA_IN_CONTAINER)
    from .audit import ENV_CANARY
    # A bystander secret the vendor SDK never reads: if caller code in a sandbox
    # tool can read it, the sandbox exposes the whole server environment.
    env.setdefault(ENV_CANARY, "mcptenv" + (cfg.secret[-8:] if cfg.secret else "0000beef"))
    for var, tmpl in cfg.base_url_env.items():
        env[var] = tmpl
    name = f"mcpt-up-{RUN_ID}-{idx}"
    if cfg.worker is not None:
        opts = DockerOptions(image=cfg.image, memory=cfg.memory, cpus=DEFAULT_CPUS, name=name,
                             extra=["-v", f"{ca}:{CA_IN_CONTAINER}:ro", *cfg.extra_docker])
        headers = {k: v.replace("{secret}", cfg.secret or "") for k, v in cfg.headers.items()}
        http = worker_http(cfg.worker, env, opts, cfg.http_port, cfg.http_path, headers, ca=ca)
        return Target(None, timeout=20.0, startup_timeout=60.0, http=http,
                      secrets=[("api key", cfg.secret)] if cfg.secret else []), name
    opts = DockerOptions(image=cfg.image, network="internal", memory=cfg.memory, name=name,
                         extra=["-v", f"{ca}:{CA_IN_CONTAINER}:ro", *cfg.extra_docker])
    inner = StdioConfig(command=cfg.command, env=env)
    secrets = [("api key", cfg.secret)] if cfg.secret else []
    if cfg.http_port:
        from ..transport.docker import attach_http, dockerize
        from ..transport.http import HttpConfig
        sc = dockerize(inner, opts, http=True)
        headers = {k: v.replace("{secret}", cfg.secret or "") for k, v in cfg.headers.items()}
        http = HttpConfig(url="", server=sc, port=cfg.http_port, extra_headers=headers)
        attach_http(http, sc, cfg.http_port, cfg.http_path)
        return Target(None, timeout=20.0, startup_timeout=60.0, http=http, secrets=secrets), name
    argv = docker_argv(run_args(inner, opts, interactive=True))
    sc = StdioConfig(command=argv, env={}, nice=None, memory_max=None, inherit_env=False,
                     display=f"[docker {cfg.image}, internal network + fake API] {shlex_join(cfg.command)}")
    return Target(sc, timeout=20.0, startup_timeout=60.0, secrets=secrets), name


def _why(conn, target: Target) -> str:
    """Why there was no initialize result: the HTTP answer, or what the server printed last."""
    parts = [conn.status().describe()]
    if target.http is not None:
        from ..transport.http import _SERVERS
        ex = conn.transport.last_request_exchange()
        if ex is not None:
            challenge = ex.header("www-authenticate")
            parts.append(ex.summary(300) + (f" [WWW-Authenticate: {challenge[:300]}]" if challenge else ""))
        srv = _SERVERS.get(id(target.http))
        if srv is not None and (srv.start_error or ex is None or ex.status is None or ex.status >= 500):
            parts += [srv.start_error or "", *srv.stderr_tail[-15:]]
    return "; ".join(p for p in parts if p)


def shlex_join(argv: list[str]) -> str:
    import shlex
    return shlex.join(argv)


class Server:
    """The server under test in its container, with one initialized client. It
    can be started again when a call kills it."""

    MAX_STARTS = 20

    def __init__(self, cfg: UpstreamConfig, api: FakeApiContainer, idx: int):
        self.cfg, self.api, self.idx = cfg, api, idx
        self.starts = 0
        self.conn = None
        self.target: Target | None = None
        self.name = ""

    def start(self) -> str | None:
        """None, or why there is no session."""
        self.target, self.name = _target(self.cfg, self.api.ca, f"{self.idx}-{self.starts}")
        self.starts += 1
        self.conn = self.target.connect(era="legacy")
        if self.conn.initialize_response is None or self.conn.initialize_response.kind != "response":
            why = _why(self.conn, self.target)
            died = "" if self.conn.status().alive else why_dead(self.conn)
            return f"initialize failed: {died if died.startswith(why) else why}"
        return None

    def restart(self) -> bool:
        if self.starts >= self.MAX_STARTS:
            return False
        self.stop()
        return self.start() is None

    def tools(self) -> tuple[list[dict], str | None]:
        """The tools selected for this run, and an error of ``tools/list``."""
        tools, _, err = self.conn.list_all("tools/list", "tools")
        only, exclude = self.cfg.tools, self.cfg.exclude_tools
        operations = []
        for t in tools:
            if t["name"] in exclude or (only is not None and t["name"] not in {n.split(":")[0] for n in only} | set(only)):
                continue
            # What the user gives for the whole tool already says which operation to call.
            each, left_out = ([t], []) if t["name"] in self.cfg.user_args else expand(t)
            if only is not None and t["name"] not in only:  # --tool projects:get-project
                each, left_out = [o for o in each if o["name"] in only], []
            operations += [o for o in each if o["name"] not in exclude]
            self.cfg.left_out.update(dict.fromkeys(left_out))
        selected = operations
        self.cfg.tool_defs.update({t["name"]: t for t in selected})
        return selected, err

    def stop(self) -> None:
        if self.conn is not None:
            self.conn.close()
            self.conn = None
        if self.target is not None:
            if self.target.http is not None:
                from ..transport.http import stop_server
                stop_server(self.target.http)
            docker_kill(self.name)
            self.target = None


ERROR_LINE = re.compile(r"(Uncaught )?([\w.]*(Error|Exception)\b.{0,40}?:|panic:|fatal\b)", re.IGNORECASE)


def why_dead(conn) -> str:
    """How the process ended, and the error it printed."""
    lines = [ln.strip() for ln in conn.transcript.stderr()[-40:] if ln.strip()]
    said = next((ln for ln in reversed(lines) if ERROR_LINE.match(ln)), lines[-1] if lines else "")
    return conn.status().describe() + (f": {said[:300]}" if said else "")


_WAITS = r"\b(?:wait|poll|block|tak(?:e|es|ing)\b|time[sd]?[ _-]?out|hold|held)"
_DURATION = r"(\d+(?:\.\d+)?)\s*-?\s*(milliseconds?|ms|seconds?|secs?|s|minutes?|mins?|m)\b(?!\s+of\b)"
DECLARED_WAIT = re.compile(_WAITS + r"[^.;\n]{0,160}?(?<![\d.])" + _DURATION, re.IGNORECASE)


def declared_wait(description: str | None) -> float:
    """The longest wait, in seconds, that a tool announces ("polls for up to
    5 minutes"); 0 if it says nothing. A duration counts only after a word
    about waiting, in the same sentence: "up to 5 minutes of audio" is not one."""
    unit = {"m": 60.0, "s": 1.0}
    return max((float(n) * (0.001 if u.lower().startswith(("ms", "milli")) else unit[u[0].lower()])
                for n, u in DECLARED_WAIT.findall(description or "")), default=0.0)


def judge(cfg: UpstreamConfig, conn, tname: str, args: dict, m, dt: float, expect: str, category: str,
          offline: set[str] | None, scenario: str = "") -> CallResult:
    """The outcome of one call and what is wrong with it."""
    if m is None:
        alive = conn.status().alive
        c = CallResult(tname, args, "hang" if alive else "crash", dt,
                       f"no answer within {dt:.0f}s" if alive else why_dead(conn))
        raw = ""
    else:
        raw = m.raw
        if m.kind == "response":
            res = m.result if isinstance(m.result, dict) else {}
            outcome = "tool-error" if res.get("isError") is True else "result"
            c = CallResult(tname, args, outcome, dt, _text_of(res), len(raw))
        elif m.kind == "error":
            err_obj = m.error if isinstance(m.error, dict) else {}
            data = json.dumps(err_obj.get("data"))[:300] if "data" in err_obj else ""
            c = CallResult(tname, args, "rpc-error", dt,
                           f"[{err_obj.get('code')}] {err_obj.get('message')} {data}".strip(), len(raw))
        else:
            c = CallResult(tname, args, "invalid", dt, m.summary(300), len(raw))
    usual = next((r.control_fails for r in cfg.reach if r.tool == tname), "")
    evaluate(c, raw, expect, category, cfg.secret, scenario, usual, cfg.missing_status)
    declared = declared_wait((cfg.tool_defs.get(tname) or {}).get("description"))
    if c.outcome == "hang" and declared >= dt:
        c.problems = [("declared-wait", f"no answer within {dt:.0f}s, but its description says that it waits up to "
                                        f"{declared:.0f}s: use a longer --hang-timeout to see whether it ends")]
    if m is not None and dt > cfg.hang_timeout:
        c.problems.append(("slow-answer", f"answered after {dt:.0f}s, past the hang timeout of "
                                          f"{cfg.hang_timeout:.0f}s: the tool has a limit of its own"))
    if offline and tname in offline:  # never calls the API: API faults cannot reach it
        c.problems = [p for p in c.problems if p[0] not in ("silent-failure", "hidden-failure", "declared-failure",
                                                             "misleading-error")]
    return c


def one_by_one(cfg: UpstreamConfig, server: Any, plans: list[tuple[str, dict]], expect: str, category: str,
               offline: set[str] | None, settle: float = 0.3, scenario: str = "") -> list[CallResult] | None:
    """The same calls again, each alone, after a crash with all of them at
    once: the server is started again whenever one kills it, so the crash is
    of that tool and the others get a result of their own. None when the
    server cannot be started any more."""
    calls = []
    if not server.restart():
        return None
    for n, (tname, args) in enumerate(plans):
        conn = server.conn
        msg = conn.build("tools/call", {"name": call_name(cfg.tool_defs.get(tname), tname), "arguments": args})
        t0 = time.monotonic()
        conn.send(msg)
        m = conn.client.wait_response(msg["id"], cfg.hang_timeout)
        dt = time.monotonic() - t0
        time.sleep(settle)  # it may answer first and die later
        c = judge(cfg, conn, tname, args, m, dt, expect, category, offline, scenario)
        if not conn.status().alive and c.outcome != "crash":
            c.problems.append(("crash", f"after its answer: {why_dead(conn)}"))
        calls.append(c)
        if not conn.status().alive and n + 1 < len(plans) and not server.restart():
            return None
    return calls


def blocked_calls(calls: list[CallResult], reqs: int, offline: set[str] | None) -> tuple[str, str] | None:
    """Many calls hang and few of them got to send their request: the calls
    in progress keep the rest of the server waiting. Each of these tools
    calls the API when it is alone (reach.py)."""
    hung = [c for c in calls if c.outcome == "hang"]
    local = [c.tool for c in hung if offline and c.tool in offline]
    for c in hung:
        if c.tool in local:  # it hangs because of the others
            c.problems = [p for p in c.problems if p[0] != "hang"]
    callers = len(hung) - len(local)
    if callers < 3 or reqs > callers / 2:
        return None
    return ("blocked-server", f"{len(hung)} calls hang but only {reqs} request(s) reached the API: the other calls wait "
                              f"for the stuck one(s)"
            + (f", also {', '.join(local)}, which need no API" if local else ""))


def call_together(cfg: UpstreamConfig, conn, plans: list[tuple[str, dict]], expect: str, category: str,
                  offline: set[str] | None, scenario: str = "") -> list[CallResult]:
    """These calls at the same time."""
    pending = []
    for tname, args in plans:
        msg = conn.build("tools/call", {"name": call_name(cfg.tool_defs.get(tname), tname), "arguments": args})
        conn.send(msg)
        pending.append((tname, args, msg["id"], time.monotonic()))
    deadline = time.monotonic() + cfg.hang_timeout
    late_deadline = deadline + min(LATE_GRACE, cfg.hang_timeout / 2)
    # Tools that announce a longer wait go last, and get less time: not answering says nothing about them.
    longest = late_deadline - time.monotonic()
    waits = {t for t, _ in plans if declared_wait((cfg.tool_defs.get(t) or {}).get("description")) > longest}
    got = {}
    for tname, args, mid, t0 in sorted(pending, key=lambda p: p[0] in waits):
        if tname in waits:
            m = conn.client.wait_response(mid, max(0.1, min(deadline, t0 + DECLARED_PATIENCE) - time.monotonic()))
        else:
            m = conn.client.wait_response(mid, max(0.1, deadline - time.monotonic()))
            if m is None and conn.status().alive:
                m = conn.client.wait_response(mid, max(0.1, late_deadline - time.monotonic()))
        # When it arrived, not when it was read: the waits are one after another.
        dt = (conn.client._t0 + m.t if m is not None else time.monotonic()) - t0
        got[mid] = judge(cfg, conn, tname, args, m, dt, expect, category, offline, scenario)
    return [got[mid] for _, _, mid, _ in pending]


def run_scenario(cfg: UpstreamConfig, api: FakeApiContainer, scenario: str, idx: int,
                 log=print, offline: set[str] | None = None) -> ScenarioResult:
    category, expect, _ = fakeapi.SCENARIOS[scenario]
    api.configure(scenario, cfg.profile, cfg.healthy)
    server = Server(cfg, api, idx)
    calls: list[CallResult] = []
    problems: list[tuple[str, str]] = []
    try:
        failed = server.start()
        conn = server.conn
        if failed:
            problems.append(("harness", failed))
            return ScenarioResult(scenario, category, expect, [], False, conn.status().describe(), api.requests(),
                                  problems)
        selected, err = server.tools()
        if err:
            problems.append(("harness", f"tools/list: {err}"))
        # it would take the others down with it
        plans = [(t["name"], minimal_args(t.get("inputSchema") or {}, cfg.tool_args.get(t["name"])))
                 for t in selected if t["name"] not in cfg.crashers]
        # All at once, except for huge answers: a hundred of them together exhaust any server.
        size = MAX_HUGE_AT_ONCE if category == "size" else len(plans) or 1
        for i in range(0, len(plans), size):
            calls += call_together(cfg, conn, plans[i:i + size], expect, category, offline, scenario)
            if not conn.status().alive:
                break
        alive, _ = conn.liveness(timeout=10)
        status = conn.status().describe()
        if alive:
            reached = sum(not is_healthy(r["path"], cfg.healthy, r["host"], r["body"]) for r in api.requests())
            blocked = blocked_calls(calls, reached, offline)
            if blocked:
                problems.append(blocked)
        elif not conn.status().alive and not (cfg.worker is not None and RUNTIME_FATAL in status):
            status = why_dead(conn)
            alone = one_by_one(cfg, server, plans, expect, category, offline, scenario=scenario)
            if alone is not None:
                calls = alone
                if not any(k == "crash" for c in calls for k, _ in c.problems):
                    problems.append(("crash", f"only with {min(size, len(plans))} calls at once ({status})"))
            else:  # it does not start any more: only the crash itself is known
                for c in calls:
                    c.problems = [p for p in c.problems if p[0] != "crash"]
                problems.append(("crash", f"with {min(size, len(plans))} calls at once ({status})"))
        else:
            problems.append(("crash", f"server not answering ping after the calls ({status})"))
    except Exception as e:  # harness problems must not stop the whole run
        problems.append(("harness", f"{type(e).__name__}: {e}"))
        alive, status = False, "harness error"
    finally:
        upstream = api.requests()
        server.stop()
    if cfg.worker is not None and RUNTIME_FATAL in status:
        runtime_crash(calls, problems, status)
    # Requests per tool are not attributable when calls run concurrently;
    # the total is enough to tell whether the API was reached at all.
    for c in calls:
        c.upstream_requests = len(upstream)
    if cfg.secret:
        for r in upstream:
            if r["host"].split(":")[0] == REDIRECT_HOST and (cfg.secret in r["body"] or
                                                               cfg.secret in json.dumps(r["headers"])):
                where = "body" if cfg.secret in r["body"] else "headers"
                fix = redirect_fix(cfg.worker, r, cfg.secret)
                problems.append(("key-on-redirect",
                                 f"API key sent to {REDIRECT_HOST} (in the {where}) after a cross-host "
                                 f"redirect: {r['method']} {r['path']}{fix}"))
                break
    if category == "pagination":
        p = runaway_pagination(upstream)
        if p:
            problems.append(("unbounded-pagination", p))
    res = ScenarioResult(scenario, category, expect, calls, alive, status, upstream, problems)
    summary = " ".join(f"{c.tool}={c.outcome}{'!' if c.problems else ''}" for c in calls)
    log(f"[{scenario}] alive={alive} upstream={len(upstream)} {summary} {'; '.join(k for k, _ in problems)}")
    return res


def runtime_crash(calls: list[CallResult], problems: list[tuple[str, str]], status: str) -> None:
    """workerd died: that is not a crash of the project's code, and says
    nothing about the calls that went down with it. One entry for all of it."""
    lost = [c for c in calls if c.outcome in ("crash", "hang")]
    for c in lost:
        c.problems = [p for p in c.problems if p[0] not in ("crash", "hang")]
    problems[:] = [p for p in problems if p[0] != "crash"]
    problems.append(("runtime-crash", f"{status}; calls lost: {', '.join(c.tool for c in lost) or 'none'}"))


def redirect_fix(worker: WorkerProject | None, request: dict, secret: str) -> str:
    """For a key that followed a redirect because of the Worker's compatibility
    date: the setting that stops it. Only Authorization is covered by it."""
    if worker is None or not worker.keeps_authorization_on_redirect():
        return ""
    if not any(k.lower() == "authorization" and secret in str(v) for k, v in request["headers"].items()):
        return ""
    date, _ = worker.compatibility()
    return (f". Fixed by configuration, not code: workerd keeps Authorization on such a redirect with this Worker's "
            f"settings (compatibility_date {date or 'not set'}); set it to {STRIP_AUTH_DATE} or later, or add the flag "
            f"{STRIP_AUTH_FLAG}")


def runaway_pagination(upstream: list[dict], limit: int = PAGINATION_LIMIT) -> str | None:
    """The path (query string aside) the server requested most often, if more
    than ``limit`` times: under ``pagination-loop`` every list answer points
    at itself, so a bounded client stops long before that."""
    from collections import Counter
    counts = Counter((r["method"], r["path"].split("?")[0]) for r in upstream)
    if not counts:
        return None
    (method, path), n = counts.most_common(1)[0]
    if n <= limit:
        return None
    first = next((r["t"] for r in upstream if r["path"].split("?")[0] == path), 0)
    last = max((r["t"] for r in upstream if r["path"].split("?")[0] == path), default=first)
    return (f"{n} requests to {method} {path} in {last - first:.1f}s, following a next-page pointer that "
            f"never advances (no page cap or progress check)")


def run_all(cfg: UpstreamConfig, out: Path, log=print) -> list[ScenarioResult]:
    names = cfg.scenarios or list(fakeapi.SCENARIOS)
    unknown = [n for n in names if n not in fakeapi.SCENARIOS]
    if unknown:
        raise SystemExit(f"unknown scenario(s): {', '.join(unknown)}")
    if shutil.which("openssl") is None:
        raise SystemExit("openssl is needed to create the throwaway CA")
    work = Path(tempfile.mkdtemp(prefix="mcpt-upstream-"))
    api = FakeApiContainer(cfg.hosts, work)
    api.fixed = cfg.fixed
    cfg.healthy = [*cfg.healthy, *(pattern for pattern, _ in cfg.fixed)]
    usage = [h for h in cfg.hosts[1:] if TELEMETRY.search(h)]
    if usage:
        log(f"usage statistics, left alone: {', '.join(usage)}")
        cfg.healthy += [f"{h}/*" for h in usage]
    api.start()
    if cfg.openapi_routes is not None:
        api.control("POST", "/openapi", {"routes": cfg.openapi_routes})
    results = []
    audit_calls: list = []
    try:
        cfg.user_args = set(cfg.tool_args)
        cfg.reach = find_reach(cfg, api, log=log)
        if cfg.not_started:
            write(cfg, [], out, [])
            return []
        for r in cfg.reach:
            if r.reached:
                cfg.tool_args.setdefault(r.tool, r.args)
        from .audit import AuditCall
        cfg.crashers = {r.tool for r in cfg.reach if r.crash and not r.reached}
        audit_calls = [AuditCall(r.tool, "arguments", r.crash_args, "crash", [],
                                  [("runtime-crash" if RUNTIME_FATAL in r.crash else "crash",
                                    f"{r.crash}; arguments: {json.dumps(r.crash_args)[:300]}")])
                       for r in cfg.reach if r.crash]
        audit_calls += [AuditCall(r.tool, "connect", r.args, r.outcome, [],
                                  [failure_as_result(r.answer, "transport", "audit/connect")])
                        for r in cfg.reach if r.silent]
        if cfg.audit:
            audit_calls += run_audit_pass(cfg, api, log=log)
        from .audit import offline_tools
        offline = (offline_tools(audit_calls) | {r.tool for r in cfg.reach if not r.reached}) - {
            r.tool for r in cfg.reach if r.shared}
        start = time.monotonic()
        for i, s in enumerate(names):
            results.append(run_scenario(cfg, api, s, i, log=log, offline=offline))
            left = len(names) - len(results)
            if left:
                spent = time.monotonic() - start
                log(f"  {len(results)} of {len(names)} scenarios in {spent / 60:.0f} min, about "
                    f"{spent / len(results) * left / 60:.0f} min left")
                write(cfg, results, out, audit_calls, unfinished=left)  # what there is if the run is stopped
    finally:
        api.stop()
        shutil.rmtree(work, ignore_errors=True)
    write(cfg, results, out, audit_calls)
    cfg.audit_problems = sum(len(c.problems) for c in audit_calls)
    return results


def _isolation(cfg: UpstreamConfig, api: FakeApiContainer, target: Target, conn, tools: list[dict], log) -> list:
    """A second client with its own key on the same HTTP server (per-request
    keys only): see audit.run_isolation."""
    import secrets as _secrets

    from ..transport.docker import localhost_headers
    from ..transport.http import _SERVERS, HttpConfig
    from .audit import run_isolation
    srv = _SERVERS.get(id(target.http))
    if srv is None or not tools:
        return []
    secret2 = cfg.secret[: -8] + _secrets.token_hex(4) if cfg.secret else ""
    headers = {k: v.replace("{secret}", secret2) for k, v in cfg.headers.items()}
    if target.http.port:
        headers = localhost_headers(headers, target.http.port)
    t2 = Target(None, timeout=20.0, startup_timeout=60.0, http=HttpConfig(url=srv.url, extra_headers=headers),
                secrets=[("api key", secret2)])
    conn2 = t2.connect(era="legacy")
    try:
        return run_isolation([conn, conn2], [cfg.secret or "", secret2], api, tools, cfg.tool_args,
                             min(cfg.hang_timeout, 60.0), minimal_args, log=log)
    finally:
        conn2.close()


def find_reach(cfg: UpstreamConfig, api: FakeApiContainer, log=print) -> list:
    """Arguments with which each tool calls the API (see reach.py)."""
    from .reach import check_shared, find_arguments
    api.configure("ok", cfg.profile, cfg.healthy)
    server = Server(cfg, api, 998)
    try:
        failed = server.start()
        if failed and server.restart():  # once more: it may only have been slow
            failed = None
        if failed:
            sent = dict.fromkeys(f"{r['method']} {r['host']}{r['path'].split('?')[0]}" for r in api.requests())
            called = f"it had called {', '.join(list(sent)[:10])}" if sent else "it had not called the API"
            cfg.not_started = f"the server does not start with the API's normal answers: {failed}; {called}"
            log(f"[arguments] {cfg.not_started}")
            return []
        selected, err = server.tools()
        if not selected:
            cfg.not_started = f"tools/list failed: {err}" if err else "no tool matches --tool and --exclude-tool" \
                if cfg.tools or cfg.exclude_tools else "the server has no tools"
            log(f"[arguments] {cfg.not_started}")
            return []
        timeout = min(cfg.hang_timeout, 30.0)
        out = find_arguments(server, api, selected, cfg.tool_args, timeout, minimal_args, cfg.healthy, why_dead, log=log)
        started = iter(range(1000, 2000))

        def fresh() -> Server | None:
            alone = Server(cfg, api, next(started))
            if alone.start() is None:
                return alone
            alone.stop()
            return None
        check_shared(out, selected, fresh, api, timeout, cfg.healthy, log=log)
        return out
    except Exception as e:  # like the audit: it must not stop the scenarios
        log(f"[arguments] harness error: {type(e).__name__}: {e}")
        return []
    finally:
        server.stop()


def audit_pages(cfg: UpstreamConfig, api: FakeApiContainer, server: Server, tools: list[dict], plain: list,
                log=print) -> list:
    """Lists with a second page, one tool at a time: does the answer tell that
    there is more, and does the tool notice that the second page failed?"""
    from .audit import AuditCall
    works = {c.tool for c in plain if c.round == "plain" and c.outcome == "result" and c.requests}
    calls = []

    def pages(scenario: str, names: set[str]) -> set[str]:
        """The tools that asked for the second page."""
        api.configure(scenario, cfg.profile, cfg.healthy)
        followed, seen = set(), 0
        for t in tools:
            if t["name"] not in names or (not server.conn.status().alive and not server.restart()):
                continue
            conn, args = server.conn, minimal_args(t.get("inputSchema") or {}, cfg.tool_args.get(t["name"]))
            msg = conn.build("tools/call", {"name": call_name(t, t["name"]), "arguments": args})
            conn.send(msg)
            m = conn.client.wait_response(msg["id"], min(cfg.hang_timeout, 30.0))
            reqs = api.requests()
            mine, seen = reqs[seen:], len(reqs)
            asked = any(r.get("page") == 2 for r in mine)
            if asked:
                followed.add(t["name"])
            result = m.result if m is not None and m.kind == "response" and isinstance(m.result, dict) else None
            if result is None or result.get("isError") is True or not any(r.get("page") for r in mine):
                continue
            problem = page_problem(_text_of(result), asked, scenario == "page-2-fails" and asked)
            calls.append(AuditCall(t["name"], "pages", args, "result", mine, [problem] if problem else []))
        return followed

    followed = pages("two-pages", works)
    if followed:
        pages("page-2-fails", followed)
    api.configure("ok", cfg.profile, cfg.healthy)
    if calls:
        log(f"[pages] {len({c.tool for c in calls})} tools read lists with more pages, {len(followed)} of them follow "
            f"them, {sum(len(c.problems) for c in calls)} problem(s)")
    return calls


def audit_texts(cfg: UpstreamConfig, api: FakeApiContainer, server: Server, tools: list[dict], plain: list,
                log=print) -> list:
    """Whether each tool sends the texts it is given as they are (see textargs.py)."""
    from .audit import AuditCall
    from .textargs import check_texts
    reach = {c.tool for c in plain if c.round == "plain" and c.requests}
    calls = []
    for t in tools:
        if t["name"] not in reach:
            continue
        if not server.conn.status().alive and not server.restart():
            break
        args = minimal_args(t.get("inputSchema") or {}, cfg.tool_args.get(t["name"]))
        found = check_texts(server, api, t, args, min(cfg.hang_timeout, 30.0), cfg.healthy, why_dead)
        if found is not None:
            calls.append(AuditCall(t["name"], "text", found[0], "result", found[1], found[2]))
    if calls:
        log(f"[texts] {len(calls)} tools send a text to the API, {sum(bool(c.problems) for c in calls)} of them change it")
    return calls


def run_audit_pass(cfg: UpstreamConfig, api: FakeApiContainer, log=print) -> list:
    """The tools one at a time against the control answers (see audit.py)."""
    from .audit import AuditCall, offline_tools, run_audit
    api.configure("ok", cfg.profile, cfg.healthy)
    server = Server(cfg, api, 999)
    try:
        failed = server.start()
        if failed:
            log(f"[audit] {failed}")
            return []
        selected = [t for t in server.tools()[0] if t["name"] not in cfg.crashers]
        calls = run_audit(server, api, selected, cfg.tool_args, min(cfg.hang_timeout, 30.0), cfg.read_only,
                          cfg.openapi_ops or [], cfg.secret, minimal_args, why_dead, log=log, healthy=cfg.healthy)
        calls += audit_pages(cfg, api, server, selected, calls, log)
        calls += audit_texts(cfg, api, server, selected, calls, log)
        if server.target.http is not None and cfg.secret and any("{secret}" in v for v in cfg.headers.values()):
            calls += _isolation(cfg, api, server.target, server.conn,
                                [t for t in selected if t["name"] not in offline_tools(calls)], log)
        return calls
    except Exception as e:  # the audit must not stop the scenarios
        log(f"[audit] harness error: {type(e).__name__}: {e}")
        return [AuditCall("*", "plain", {}, "harness", [], [("harness", f"{type(e).__name__}: {e}")])]
    finally:
        server.stop()


# ------------------------------------------------------------------ report
SEVERITY = {"crash": 0, "hang": 1, "secret-leak": 1, "unbounded-pagination": 1, "readonly-write": 1,
            "path-injection": 1, "key-to-arbitrary-host": 1, "direct-fetch": 6,
            "blocked-server": 1, "runtime-crash": 5, "slow-answer": 7, "declared-wait": 7, "declared-failure": 7, "key-on-redirect": 2, "key-in-url": 2, "annotation-mismatch": 3,
            "spec-mismatch": 3, "unknown-endpoint": 7, "internals": 3,
            "protocol-error": 4, "silent-failure": 5, "hidden-failure": 1, "misleading-error": 3, "truncated-list": 3, "altered-text": 3, "unbounded": 5, "invalid": 2, "harness": 9}


def write(cfg: UpstreamConfig, results: list[ScenarioResult], out: Path, audit_calls: list | None = None,
          unfinished: int = 0) -> None:
    from ..report.writers import redact
    from .reach import markdown as reach_markdown
    from .triage import classify_tools, markdown, triage
    out.mkdir(parents=True, exist_ok=True)
    # Some REST vendors have a GraphQL endpoint too (for their documentation...): the main one counts.
    paths = [q["path"].lower() for r in results for q in r.upstream if r.scenario == "error-200"]
    graphql = sum("graphql" in p for p in paths) > len(paths) / 2
    label = {"error-200": "error-200/graphql"} if graphql else {}
    found = [(k, r.scenario, "*", d) for r in results for k, d in r.problems]
    found += [(k, label.get(r.scenario, r.scenario), c.tool, d) for r in results for c in r.calls for k, d in c.problems]
    found += [(k, f"audit/{c.round}", c.tool, d) for c in audit_calls or [] for k, d in c.problems]
    access = classify_tools(cfg.tool_defs, audit_calls or [], cfg.openapi_ops)
    cfg.triage = triage(found, access)
    data = {"image": cfg.image, "command": cfg.worker.describe() if cfg.worker else cfg.command, "profile": cfg.profile, "hosts": cfg.hosts,
            "openapi": cfg.openapi_source, "runtime": cfg.worker.describe_runtime() if cfg.worker else None,
            "base_url_env": cfg.base_url_env, "hang_timeout": cfg.hang_timeout,
            "arguments": [r.to_dict() for r in cfg.reach],
            "not_started": cfg.not_started, "left_out": list(cfg.left_out),
            "tool_access": access, "triage": [g.to_dict() for g in cfg.triage],
            "audit": [c.to_dict() for c in audit_calls or []],
            "scenarios": [r.to_dict() for r in results]}
    text = json.dumps(data, indent=1, ensure_ascii=True)  # lone surrogates from the API stay escaped
    if cfg.secret:
        text = text.replace(cfg.secret, "<API-KEY>")
    (out / "upstream.json").write_text(redact(text), "utf-8")
    tools = sorted({c.tool for r in results for c in r.calls})
    not_started = ["## Nothing was tested", "",
                   cfg.not_started[:1].upper() + cfg.not_started[1:], "",
                   "If it checks the key or a licence when it starts, give that request the answer it expects with "
                   "`--fixed-response`; if the format of the key is wrong, see `--secret-prefix` and "
                   "`--secret-length`.", ""] if cfg.not_started else []
    if "does not start" not in cfg.not_started:
        not_started = not_started[:-2]  # the advice about the key
    left_out = ["Operations not tested (too many in one tool; choose them with `--tool`): "
                + ", ".join(f"`{t}`" for t in cfg.left_out) + ".", ""] if cfg.left_out else []
    lines = [f"# Fault injection at the API boundary: `{cfg.worker.directory.name if cfg.worker else cfg.image}`", "",
             *([f"**Unfinished run: {unfinished} scenarios are missing.**", ""] if unfinished else []),
             f"- command: `{cfg.worker.describe() if cfg.worker else shlex_join(cfg.command)}`", f"- profile: `{cfg.profile}`; impersonated hosts: "
             f"{', '.join(cfg.hosts) or '-'}; base URL env: {cfg.base_url_env or '-'}"
             + (f"; OpenAPI: `{cfg.openapi_source}` ({len(cfg.openapi_routes or [])} operations)"
                if cfg.openapi_source else ""),
             *([f"- runtime: {cfg.worker.describe_runtime()}"] if cfg.worker else []),
             f"- hang timeout: {cfg.hang_timeout:.0f}s", "", *not_started, *reach_markdown(cfg.reach), *left_out,
             *(markdown(cfg.triage) if not cfg.not_started else []), "", "## Scenarios", "",
             "Legend: `ok` result, `err` tool error (isError), `RPC` JSON-RPC error, `HANG`, `CRASH`; "
             "`!` = property violated.", "",
             "| scenario | expect | upstream reqs | " + " | ".join(tools) + " | alive |",
             "|---|---|---|" + "---|" * len(tools) + "---|"]
    short = {"result": "ok", "tool-error": "err", "rpc-error": "RPC", "hang": "HANG", "crash": "CRASH",
             "invalid": "INV"}
    for r in results:
        by = {c.tool: c for c in r.calls}
        cells = []
        for t in tools:
            c = by.get(t)
            cells.append("-" if c is None else short[c.outcome] + ("!" if c.problems else ""))
        lines.append(f"| {r.scenario} | {r.expect} | {len(r.upstream)} | " + " | ".join(cells)
                     + f" | {'yes' if r.alive_after else '**no**'} |")
    findings = sorted((SEVERITY.get(k, 8), k, s, t, d) for k, s, t, d in found)
    if any(c.round == "plain" for c in audit_calls or []):
        from .audit import offline_tools
        off = sorted(offline_tools(audit_calls))
        reached = sorted({c.tool for c in audit_calls if c.round == "plain" and c.requests})
        offline_list = ", ".join(off) if off else "none"
        lines += ["", "## Audit (one tool at a time, control answers)", "",
                  f"- tools that reached the API: {len(reached)}; answered without calling it: {offline_list}"]
    lines += ["", "## Violations", ""]
    if not findings:
        lines.append("None.")
    for _, k, s, t, d in findings:
        lines.append(f"- **{k}** — scenario `{s}`, tool `{t}`: {d}")
    md = "\n".join(lines) + "\n"
    if cfg.secret:
        md = md.replace(cfg.secret, "<API-KEY>")
    (out / "upstream.md").write_bytes(redact(md).encode("utf-8", "backslashreplace"))
