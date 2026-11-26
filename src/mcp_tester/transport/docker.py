"""Run the server under test inside a Docker container, isolated.

This is what makes it safe to test third-party servers (whose tools call
their company's API) without ever touching production: there is no route
to the Internet, so every outbound call fails locally.

* stdio: ``docker run -i --network none``: no network at all; one container
  per connection (like one process per connection without Docker).
* HTTP: a user-defined bridge network created with ``--internal`` (no
  gateway, no NAT: containers cannot reach the outside world, but the host
  can reach them on the bridge); one shared container, reached at its IP.

Always: memory and CPU caps, a PID limit, all capabilities dropped,
``no-new-privileges``, read-only root filesystem with a tmpfs on /tmp, and
only the environment variables given explicitly (``--env``) — never the
tester's environment. Containers carry a label with the run id so that
stragglers are removed at the end.

If the current login session does not have the ``docker`` group yet (user
just added to it), commands go through ``sg docker -c``.
"""

from __future__ import annotations

import os
import shlex
import subprocess
import time
import uuid
from dataclasses import dataclass, field

from .stdio import StdioConfig

INTERNAL_NETWORK = "mcpt-internal"
RUN_ID = f"{os.getpid()}-{uuid.uuid4().hex[:6]}"
LABEL = "io.mcp-tester.run"

_prefix: list[str] | None = None


def _docker_prefix() -> list[str]:
    """``["docker"]``, or a ``sg docker -c`` wrapper marker when the session
    lacks the docker group."""
    global _prefix
    if _prefix is None:
        try:
            ok = subprocess.run(["docker", "info", "--format", "{{.ServerVersion}}"], capture_output=True,
                                timeout=20).returncode == 0
        except (OSError, subprocess.TimeoutExpired):
            ok = False
        _prefix = ["docker"] if ok else ["sg", "docker", "-c"]
    return _prefix


def docker_argv(args: list[str]) -> list[str]:
    p = _docker_prefix()
    if p == ["docker"]:
        return ["docker", *args]
    return ["sg", "docker", "-c", shlex.join(["docker", *args])]


def docker(args: list[str], timeout: float = 60.0) -> subprocess.CompletedProcess:
    return subprocess.run(docker_argv(args), capture_output=True, text=True, timeout=timeout)


def docker_kill(name: str) -> None:
    try:
        docker(["rm", "-f", name], timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        pass


def cleanup_run() -> None:
    """Remove every container started by this tester process."""
    try:
        r = docker(["ps", "-aq", "--filter", f"label={LABEL}={RUN_ID}"], timeout=30)
        ids = r.stdout.split()
        if ids:
            docker(["rm", "-f", *ids], timeout=60)
    except (OSError, subprocess.TimeoutExpired):
        pass


def ensure_internal_network(name: str = INTERNAL_NETWORK) -> None:
    r = docker(["network", "inspect", name, "--format", "{{.Internal}}"], timeout=30)
    if r.returncode == 0:
        if r.stdout.strip() != "true":
            raise RuntimeError(f"docker network {name!r} exists but is not --internal; refusing to use it")
        return
    r = docker(["network", "create", "--internal", "--label", "io.mcp-tester=1", name], timeout=30)
    if r.returncode != 0:
        raise RuntimeError(f"cannot create docker network {name}: {r.stderr.strip()}")


@dataclass
class DockerOptions:
    image: str
    network: str = "none"  # "none" (stdio) | "internal" (HTTP)
    memory: str = "1g"
    cpus: str = "1"
    pids: int = 256
    read_only: bool = True
    tmpfs: list[str] = field(default_factory=lambda: ["/tmp:rw,size=256m"])
    extra: list[str] = field(default_factory=list)  # raw extra `docker run` arguments
    name: str | None = None  # fixed container name (HTTP: needed to find its IP)


def run_args(cfg: StdioConfig, opts: DockerOptions, interactive: bool) -> list[str]:
    args = ["run", "--rm", "--init"]
    if interactive:
        args.append("-i")
    if opts.name:
        args += ["--name", opts.name]
    net = INTERNAL_NETWORK if opts.network == "internal" else opts.network
    mem = opts.memory.lower().replace("ib", "").rstrip("b") if opts.memory else "1g"
    args += ["--network", net, "--memory", mem, "--memory-swap", mem, "--cpus", opts.cpus,
             "--pids-limit", str(opts.pids), "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
             "--label", f"{LABEL}={RUN_ID}"]
    if opts.read_only:
        args.append("--read-only")
    for t in opts.tmpfs:
        args += ["--tmpfs", t]
    args += ["-e", "HOME=/tmp"]
    for k, v in cfg.env.items():
        args += ["-e", f"{k}={v}"]
    args += list(opts.extra)
    args.append(opts.image)
    args += cfg.argv()
    return args


def dockerize(cfg: StdioConfig, opts: DockerOptions, http: bool = False) -> StdioConfig:
    """A StdioConfig that runs ``cfg``'s command inside a container. The
    docker client itself gets no resource wrappers: the container is
    limited by Docker."""
    if http:
        ensure_internal_network()
        opts.network = "internal"
        if not opts.name:
            opts.name = f"mcpt-http-{RUN_ID}"
        env = dict(cfg.env)
        env.setdefault("PORT", "{port}")
        env.setdefault("HOST", "0.0.0.0")
        inner = StdioConfig(command=cfg.command, env=env)
    else:
        inner = cfg
    argv = docker_argv(run_args(inner, opts, interactive=not http))
    return StdioConfig(command=argv, cwd=None, env={}, nice=None, memory_max=None, inherit_env=False)


def container_ip(name: str, network: str = INTERNAL_NETWORK) -> str | None:
    fmt = "{{with index .NetworkSettings.Networks \"%s\"}}{{.IPAddress}}{{end}}" % network
    r = docker(["inspect", "-f", fmt, name], timeout=20)
    ip = r.stdout.strip()
    return ip or None


def attach_http(http_cfg, cfg: StdioConfig, port: int, path: str) -> None:
    """Point an HttpConfig at the container started by ``cfg`` (a dockerized
    command): URL from the container IP on the internal network."""
    argv = cfg.argv()
    name = None
    joined = " ".join(argv)
    toks = shlex.split(argv[-1]) if argv[:3] == ["sg", "docker", "-c"] else argv
    if "--name" in toks:
        name = toks[toks.index("--name") + 1]
    if name is None:
        raise ValueError(f"dockerized HTTP command has no --name: {joined}")
    http_cfg.port = port
    http_cfg.docker_container = name
    http_cfg.url = "http://{ip}:" + str(port) + path

    def resolve(c, _name=name, _port=port, _path=path) -> str:
        ip = None
        for _ in range(3):
            ip = container_ip(_name)
            if ip:
                break
            time.sleep(0.3)
        return f"http://{ip or ''}:{_port}{_path}" if ip else "http://{ip}:" + str(_port) + _path

    http_cfg.resolve_url = resolve
