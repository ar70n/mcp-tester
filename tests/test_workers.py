"""Cloudflare Workers: `wrangler dev` in a container as an HTTP target."""

from __future__ import annotations

import http.client
import http.server
import json
import shutil
import subprocess
import sys
import threading
from pathlib import Path

import pytest

from mcp_tester import cli
from mcp_tester.transport import workers as w
from mcp_tester.transport.docker import DockerOptions, attach_http, localhost_headers
from mcp_tester.transport.http import HttpConfig, HttpServerProcess
from mcp_tester.transport.stdio import StdioConfig
from mcp_tester.upstream import fakeapi

EXAMPLE = Path(__file__).parent.parent / "examples" / "sdk-baselines" / "typescript-v2-worker"


@pytest.fixture
def project(tmp_path):
    """A monorepo with one Worker in apps/mcp; wrangler hoisted to the root."""
    app = tmp_path / "repo" / "apps" / "mcp"
    app.mkdir(parents=True)
    root = tmp_path / "repo"
    (root / "pnpm-lock.yaml").write_text("")
    (root / w.WRANGLER_JS).parent.mkdir(parents=True)
    (root / w.WRANGLER_JS).write_text("")
    (app / "wrangler.jsonc").write_text('{"name": "mcp", "dev": {"port": 2529,},}')
    return app


@pytest.fixture
def docker_calls(monkeypatch):
    calls = []

    def fake(args, timeout=60.0):
        calls.append(args)
        return subprocess.CompletedProcess(args, 0, "true\n" if args[:2] == ["network", "inspect"] else "", "")

    monkeypatch.setattr(w, "docker", fake)
    monkeypatch.setattr("mcp_tester.transport.docker.docker", fake)
    monkeypatch.setattr("mcp_tester.transport.docker._prefix", ["docker"])
    return calls


# ------------------------------------------------------------ the project
def test_config_with_comments_and_trailing_commas(tmp_path):
    p = tmp_path / "wrangler.jsonc"
    p.write_text('{\n // a comment\n "vars": {"URL": "https://x.test/a", /* , */ "Q": "a \\" // b, }",},\n "l": [1, 2, ],\n}')
    assert w.load_config(p) == {"vars": {"URL": "https://x.test/a", "Q": 'a " // b, }'}, "l": [1, 2]}
    t = tmp_path / "wrangler.toml"
    t.write_text("name = 'x'\n[dev]\nport = 99\n")
    assert w.load_config(t)["dev"]["port"] == 99
    p.write_text("{nope")
    with pytest.raises(SystemExit, match="cannot be parsed"):
        w.load_config(p)


def test_finds_the_workspace_wrangler_and_port(project):
    p = w.WorkerProject(w.WorkerOptions(str(project)))
    assert p.root == project.parent.parent
    assert p.wrangler == p.root / w.WRANGLER_JS
    assert p.port == 2529
    (project / "wrangler.jsonc").write_text("{}")
    assert w.WorkerProject(w.WorkerOptions(str(project))).port == w.DEFAULT_PORT


def test_a_project_that_cannot_run_says_what_to_do(project, tmp_path):
    with pytest.raises(SystemExit, match="not a directory"):
        w.WorkerProject(w.WorkerOptions(str(tmp_path / "nowhere")))
    with pytest.raises(SystemExit, match="--worker-config"):
        w.WorkerProject(w.WorkerOptions(str(project.parent)))
    with pytest.raises(SystemExit, match="other.jsonc"):
        w.WorkerProject(w.WorkerOptions(str(project), configs=["other.jsonc"]))
    shutil.rmtree(project.parent.parent / "node_modules")
    with pytest.raises(SystemExit, match="install the project's dependencies"):
        w.WorkerProject(w.WorkerOptions(str(project)))


def _worker(project, config: str, **kw) -> w.WorkerProject:
    (project / "wrangler.jsonc").write_text(config)
    return w.WorkerProject(w.WorkerOptions(str(project), **kw))


def test_compatibility_date_and_flags_decide_the_redirect_behaviour(project):
    old = '"compatibility_date": "2025-03-10"'
    assert _worker(project, f"{{{old}}}").keeps_authorization_on_redirect()
    assert not _worker(project, '{"compatibility_date": "2025-09-01"}').keeps_authorization_on_redirect()
    assert not _worker(project, "{}").keeps_authorization_on_redirect()  # wrangler picks a recent date
    flag = f'"compatibility_flags": ["{w.STRIP_AUTH_FLAG}"]'
    assert not _worker(project, f"{{{old}, {flag}}}").keeps_authorization_on_redirect()
    retain = f'"compatibility_flags": ["{w.RETAIN_AUTH_FLAG}"]'
    assert _worker(project, f'{{"compatibility_date": "2026-01-01", {retain}}}').keeps_authorization_on_redirect()
    # what is given for the environment, or to wrangler dev, wins
    env = f'{{{old}, "env": {{"prod": {{"compatibility_date": "2026-01-01"}}}}}}'
    assert not _worker(project, env, environment="prod").keeps_authorization_on_redirect()
    for args in (["--compatibility-date=2026-01-01"], ["--compatibility-date", "2026-01-01"]):
        assert not _worker(project, f"{{{old}}}", args=args).keeps_authorization_on_redirect()


def test_the_report_names_the_runtime(project):
    p = _worker(project, '{"compatibility_date": "2025-03-10", "compatibility_flags": ["nodejs_compat"]}')
    assert p.workerd_version() is None
    pkg = project.parents[1] / "node_modules" / "workerd" / "package.json"
    pkg.parent.mkdir(parents=True)
    pkg.write_text('{"version": "1.20260116.0"}')
    assert p.describe_runtime() == "workerd 1.20260116.0; compatibility date 2025-03-10; flags: nodejs_compat"


def test_workerd_of_a_pnpm_store(project):
    root = project.parents[1]
    store = root / "node_modules" / ".pnpm" / "wrangler@4" / "node_modules"
    (store / "workerd").mkdir(parents=True)
    (store / "workerd" / "package.json").write_text('{"version": "1.2"}')
    shutil.move(root / "node_modules" / "wrangler", store / "wrangler")
    (root / "node_modules" / "wrangler").symlink_to(store / "wrangler")
    assert _worker(project, "{}").workerd_version() == "1.2"


def test_redirect_fix_names_the_setting_only_when_it_is_the_cause(project):
    from mcp_tester.upstream.runner import redirect_fix
    old = _worker(project, '{"compatibility_date": "2025-03-10"}')
    auth = {"headers": {"Authorization": "Bearer k3y"}}
    fix = redirect_fix(old, auth, "k3y")
    assert "2025-03-10" in fix and w.STRIP_AUTH_DATE in fix and w.STRIP_AUTH_FLAG in fix
    assert redirect_fix(old, {"headers": {"x-api-key": "k3y"}}, "k3y") == ""  # the flag does not cover it
    assert redirect_fix(_worker(project, '{"compatibility_date": "2026-01-01"}'), auth, "k3y") == ""
    assert redirect_fix(None, auth, "k3y") == ""


def test_env_file_quotes_every_value():
    assert w.dotenv({"A": "x # y", "B": "it's", "C": "'`"}) == "A='x # y'\nB=`it's`\nC=\"'`\"\n"
    with pytest.raises(SystemExit, match="--env D"):
        w.dotenv({"D": "'`\""})


def test_ca_bundle_when_python_only_knows_a_directory(monkeypatch, tmp_path):
    bundle = tmp_path / "bundle.crt"
    bundle.write_text("-----BEGIN CERTIFICATE-----\nx\n")
    paths = w.ssl.get_default_verify_paths()
    monkeypatch.setattr(w.ssl, "get_default_verify_paths", lambda: paths._replace(cafile=None))
    monkeypatch.setattr(w, "CA_FILES", (str(tmp_path / "missing"), str(bundle)))
    assert w.system_ca_pem() == bundle.read_text()
    monkeypatch.setattr(w, "CA_FILES", ())
    with pytest.raises(SystemExit, match="no system CA"):
        w.system_ca_pem()


# ---------------------------------------------------------- the container
def test_container_is_isolated_and_keeps_secrets_off_the_command_line(project, docker_calls):
    p = w.WorkerProject(w.WorkerOptions(str(project), configs=["wrangler.jsonc"], environment="staging",
                                        args=["src/entry.ts"]))
    http = w.worker_http(p, {"API_KEY": "s3cret-value"}, DockerOptions(image="img", memory="3g"), None, "/mcp", {})
    argv = http.server.argv()
    assert "s3cret-value" not in " ".join(argv) + http.describe()
    assert (p.scratch / "0-files" / "vars.env").read_text() == "API_KEY='s3cret-value'\n"
    assert argv[argv.index("--network") + 1].startswith("mcpt-internal-")
    stat = p.root.stat()
    assert argv[argv.index("--user") + 1] == f"{stat.st_uid}:{stat.st_gid}"
    assert argv[argv.index("-w") + 1] == str(project)
    assert any(a.endswith(f":{w.SYSTEM_CA}:ro") for a in argv)
    # the project itself is only the overlay's lower layer
    volume = next(c for c in docker_calls if c[:2] == ["volume", "create"])
    assert f"lowerdir={p.root}," in volume[-2]
    assert not any(a.startswith(f"{p.root}:") for a in argv)

    script = (p.scratch / "0-files" / "start.sh").read_text()
    dev = script.splitlines()[-1]
    assert "dev -c wrangler.jsonc --env staging --local --ip 0.0.0.0 --port 2529" in dev
    assert f"--env-file {w.FILES_IN_CONTAINER}/vars.env" in dev  # so .dev.vars and .env are not read
    assert dev.endswith(" src/entry.ts")
    assert "s3cret-value" not in script
    assert http.port == 2529 and http.ready_http and not http.ready_below_500
    assert http.extra_headers == {"Host": "localhost:2529"}

    p.cleanup()
    assert not p.scratch.exists()
    assert ["volume", "rm", "-f", volume[-1]] in docker_calls


def test_background_commands_get_the_variables_and_wrangler_does_not(project, docker_calls):
    p = w.WorkerProject(w.WorkerOptions(str(project), background=["node backend.js"]))
    http = w.worker_http(p, {"CLOUDFLARE_API_TOKEN": "a b"}, DockerOptions(image="img"), None, "/mcp", {})
    lines = (p.scratch / "0-files" / "start.sh").read_text().splitlines()
    assert lines[1] == "env 'CLOUDFLARE_API_TOKEN=a b' sh -c 'node backend.js' &"
    assert "CLOUDFLARE_API_TOKEN" not in lines[2]
    assert http.ready_below_500
    p.cleanup()


def test_host_header_given_by_the_user_wins():
    assert localhost_headers({"X": "1"}, 5) == {"Host": "localhost:5", "X": "1"}
    assert localhost_headers({"host": "mcp.example.com"}, 5) == {"host": "mcp.example.com"}


def test_fake_api_needs_a_worker_and_a_host(project):
    for argv in (["run", "--stdio", "x", "--fake-api", "api.test"],
                 ["run", "--worker", str(project), "--fake-api-profile", "exa"]):
        with pytest.raises(SystemExit, match="--fake-api"):
            cli.main(argv)


def test_cli_rejects_two_targets(project):
    for argv in (["run", "--worker", str(project), "--stdio", "x"],
                 ["upstream", "--worker", str(project), "--cmd", "x"], ["upstream", "--image", "img"]):
        with pytest.raises(SystemExit) as e:
            cli.main(argv)
        assert "--worker" in str(e.value)


# ---------------------------------------------- readiness, crash, healthy
SLOW_START = """
import http.server, sys
n = 0
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        global n
        n += 1
        self.send_response(500 if n < 4 else 405); self.send_header("Content-Length", "0"); self.end_headers()
    def log_message(self, *a): print("request", n, "RUNTIME CRASHED" if n == int(sys.argv[2]) else "", flush=True)
http.server.HTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
"""


def _slow_server(tmp_path, crash_at=0, **kw):
    script = tmp_path / "slow.py"
    script.write_text(SLOW_START)
    return HttpServerProcess(HttpConfig(
        url="http://127.0.0.1:{port}/mcp", ready_http=True, ready_timeout=20.0,
        server=StdioConfig(command=[sys.executable, str(script), "{port}", str(crash_at)], memory_max=None), **kw))


def test_ready_waits_for_a_backend_behind_the_worker(tmp_path):
    srv = _slow_server(tmp_path, ready_below_500=True)
    try:
        srv.start()
        assert srv.start_error is None
        assert srv._answers_http("127.0.0.1", srv.port, 5.0)  # past the three 500s
    finally:
        srv.stop()


def test_a_runtime_restarted_by_its_supervisor_is_a_crash(tmp_path):
    srv = _slow_server(tmp_path, crash_at=2, crash_markers=("another", "RUNTIME CRASHED"))
    try:
        srv.start()
        assert srv.alive()
        srv._answers_http("127.0.0.1", srv.port, 5.0)
        for _ in range(100):
            if srv.crashed:
                break
            threading.Event().wait(0.05)
        assert not srv.alive() and srv.proc.poll() is None
        assert "RUNTIME CRASHED" in srv.status().describe()
        srv.config.server.command[-1] = "0"
        srv.ensure()  # like any dead server, it is started again
        assert srv.alive() and srv.starts == 2
    finally:
        srv.stop()


def test_healthy_paths_keep_their_answer_in_a_fault_scenario():
    state = fakeapi.STATE
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), fakeapi.DataHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        state.configure("503-json", "posthog", ["/api/users/*"])

        def status(path):
            c = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=5)
            c.request("GET", path)
            r = c.getresponse()
            return r.status, json.loads(r.read())

        code, me = status("/api/users/@me/?x=1")
        assert code == 200 and me["team"]["id"] == 1
        assert status("/api/projects/1/feature_flags/")[0] == 503

        # a pattern with a host is only for that host; a fixed answer wins
        state.configure("503-json", "generic", ["127.0.0.1/me"],
                        [["127.0.0.1/check", '{"allowed": true}'], ["auth.example.com/*", "{}"]])
        assert status("/me")[0] == 200
        assert status("/check?x=1") == (200, {"allowed": True})
        assert status("/other")[0] == 503
        c = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=5)
        for method, path, code in (("HEAD", "/me", 200), ("HEAD", "/other", 503), ("GET", "/me", 200)):
            c.request(method, path)  # on one connection: a HEAD answer must not carry a body
            r = c.getresponse()
            assert r.status == code and bool(r.read()) == (method == "GET")
        assert fakeapi.is_healthy("/a", ["auth.example.com/*"], "auth.example.com:443")
        assert not fakeapi.is_healthy("/a", ["auth.example.com/*"], "api.example.com")
    finally:
        server.shutdown()
        state.configure("ok", "generic")


# ------------------------------------------------------------ end to end
def _docker_works() -> bool:
    try:
        r = subprocess.run(["docker", "version", "--format", "{{.Server.Os}}"], capture_output=True, text=True, timeout=20)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return r.stdout.strip() == "linux" and sys.platform == "linux"


@pytest.mark.skipif(not (shutil.which("npm") and _docker_works()), reason="needs npm and Docker on Linux")
def test_a_minimal_worker_shows_only_its_sdk(tmp_path):
    """wrangler dev must not add findings of its own: the baseline server gives,
    as a Worker, what it gives in Node (a foreign Origin aside, which is advisory
    for a public deployment)."""
    app = tmp_path / "worker"
    shutil.copytree(EXAMPLE, app)
    r = subprocess.run(["npm", "install", "--no-audit", "--no-fund"], cwd=app, capture_output=True, text=True, timeout=300)
    assert r.returncode == 0, r.stderr
    before = sorted(p.name for p in app.iterdir())
    out = tmp_path / "report"
    cli.main(["run", "--worker", str(app), "--sdk", "typescript-v2", "--no-fuzz", "--fail-on", "never", "-q", "--checks",
              "jsonrpc.*", "http.*", "tools.*", "--out", str(out)])
    data = json.loads((out / "report.json").read_text())
    assert data["summary"]["checks"]["pass"] > 20
    own = {(g["check_id"], g["severity"]) for g in data["root_causes"] if g["origin"] != "sdk"}
    assert own <= {("http.origin", "suspicious")}
    assert sorted(p.name for p in app.iterdir()) == before  # nothing written to the project


def test_a_container_is_asked_as_localhost():
    """A server with a list of allowed hosts answers 421 to its own container IP."""
    def host(headers):
        http = HttpConfig(url="", extra_headers=headers)
        attach_http(http, StdioConfig(command=["docker", "run", "--name", "c", "image"]), 8080, "/mcp")
        return http.extra_headers
    assert host({"X": "1"}) == {"Host": "localhost:8080", "X": "1"}
    assert host({"Host": "mcp.example.com"}) == {"Host": "mcp.example.com"}
