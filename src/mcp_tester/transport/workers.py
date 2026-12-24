"""Run an MCP server written as a Cloudflare Worker, locally and isolated.

A Worker has no command to start: it is a module that ``workerd`` loads, with
bindings (KV, R2, Durable Objects...) declared in ``wrangler.jsonc``. This
module turns a Worker project into something the rest of the tester already
knows how to test, a Streamable HTTP server in a container on the
``--internal`` Docker network, by running the project's *own* ``wrangler dev``
(the version it pins) with local simulations of every binding.

What it takes to do that safely and without touching the project:

* **No Cloudflare account and no Internet.** ``--local`` turns remote bindings
  off, and the network has no way out. Bindings that only exist remotely (AI,
  AI Search, Vectorize...) fail when they are used; wrangler lists them at
  startup.
* **The project is not modified.** Wrangler writes ``.wrangler/`` next to its
  configuration, and custom build commands write into the source tree, so a
  read-only mount is not enough. The project is mounted through an overlay:
  the container sees a writable copy, the writes land in a scratch directory
  that is deleted at the end. The whole workspace is mounted (the closest
  directory upwards with a lockfile), because the ``node_modules`` of a
  monorepo package are links into the root's.
* **The developer's own secrets are not used.** Wrangler reads ``.dev.vars``
  and ``.env`` from the project unless it gets ``--env-file``; it always gets
  one here, with the variables given with ``--env`` and nothing else.
* **TLS.** ``workerd`` refuses to start without system CA certificates, which
  slim images lack; and it must trust the fake API's CA in ``upstream``. One
  bundle is mounted where it looks for both.
* **Host.** Workers often allow only their own host names and ``localhost``.
  The container is reached by IP, so requests carry ``Host: localhost`` (as
  from a developer's machine) unless ``--header 'Host: ...'`` says otherwise.

``wrangler dev`` accepts connections before the Worker is up and holds the
requests, so readiness is "an HTTP request was answered", not "the port is
open".

Some Workers are only the edge of a service, and forward ``/mcp`` to a backend
that runs elsewhere. ``--worker-with CMD`` starts that backend in the same
container, so that the Worker reaches it on ``localhost``.

Linux only: the project's ``workerd`` binary has to run in the container, and
the overlay needs the Docker daemon to share the host's file system.
"""

from __future__ import annotations

import atexit
import json
import os
import re
import shlex
import shutil
import ssl
import tempfile
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

from .docker import LABEL, RUN_ID, DockerOptions, attach_http, docker, docker_kill, dockerize
from .http import HttpConfig
from .stdio import StdioConfig

DEFAULT_IMAGE = "node:22-slim"
DEFAULT_PORT = 8787  # wrangler's own, for a configuration without dev.port
DEFAULT_MEMORY = "3g"  # bundling a large Worker takes more than 1 GB
DEFAULT_CPUS = "2"
CONFIG_NAMES = ("wrangler.jsonc", "wrangler.json", "wrangler.toml")
LOCKFILES = ("pnpm-lock.yaml", "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "bun.lock", "bun.lockb")
WRANGLER_JS = Path("node_modules/wrangler/bin/wrangler.js")
SYSTEM_CA = "/etc/ssl/certs/ca-certificates.crt"
FILES_IN_CONTAINER = "/mcpt-worker"
# wrangler restarts a workerd that died and goes on; for the tester that is a crash of the server.
CRASH_MARKER = "The Workers runtime crashed unexpectedly"
# What workerd itself prints when it dies of an uncaught C++ exception. Older wranglers print nothing of their own.
RUNTIME_FATAL = "Fatal uncaught kj::Exception"
# workerd keeps the Authorization header on a redirect to another origin, unless the project opts in to
# removing it with a compatibility date or flag (workerd's compatibility-date.capnp).
STRIP_AUTH_DATE = "2025-09-01"
STRIP_AUTH_FLAG = "strip_authorization_on_cross_origin_redirect"
RETAIN_AUTH_FLAG = "retain_authorization_on_cross_origin_redirect"


@dataclass
class WorkerOptions:
    directory: str
    configs: list[str] = field(default_factory=list)  # wrangler -c (repeatable: the first is the one served)
    environment: str | None = None  # wrangler --env
    args: list[str] = field(default_factory=list)  # extra `wrangler dev` arguments
    background: list[str] = field(default_factory=list)  # commands started before wrangler, same container


class WorkerError(SystemExit):
    """The project cannot be run; the message says what to do."""


def workspace_root(directory: Path) -> Path:
    """The closest directory upwards with a lockfile: where the package
    manager put the real ``node_modules``."""
    for d in (directory, *directory.parents):
        if any((d / name).is_file() for name in LOCKFILES):
            return d
        if (d / ".git").exists():
            break
    return directory


def find_wrangler(directory: Path, root: Path) -> Path:
    for d in (directory, *directory.parents):
        if (d / WRANGLER_JS).is_file():
            return d / WRANGLER_JS
        if d == root:
            break
    raise WorkerError(f"--worker {directory}: no wrangler in node_modules; install the project's dependencies first "
                      f"(npm install, pnpm install...), or add wrangler to them")


_JSONC = re.compile(r'("(?:[^"\\]|\\.)*")|//[^\n]*|/\*.*?\*/', re.DOTALL)
_TRAILING_COMMA = re.compile(r'("(?:[^"\\]|\\.)*")|,(?=\s*[}\]])', re.DOTALL)


def load_config(path: Path) -> dict:
    """A wrangler configuration: TOML, or JSON with comments and trailing commas."""
    text = path.read_text("utf-8")
    try:
        if path.suffix == ".toml":
            return tomllib.loads(text)
        for noise in (_JSONC, _TRAILING_COMMA):
            text = noise.sub(lambda m: m.group(1) or "", text)
        return json.loads(text)
    except ValueError as e:
        raise WorkerError(f"{path}: cannot be parsed ({e})")


def dotenv(env: dict[str, str]) -> str:
    """``env`` in the .env syntax wrangler reads. Values are quoted with a
    character they do not contain, since .env has no escapes for quotes."""
    lines = []
    for k, v in env.items():
        # Only double quotes interpret backslashes, and unquoted values lose '#' and spaces.
        quote = next((q for q in "'`\"" if q not in v and not (q == '"' and "\\" in v)), None)
        if quote is None:
            raise WorkerError(f"--env {k}: a value with every kind of quote cannot be passed to a Worker")
        lines.append(f"{k}={quote}{v}{quote}")
    return "\n".join(lines) + "\n"


def _long_options(args: list[str]) -> list[tuple[str, str]]:
    """``--name value`` and ``--name=value`` pairs."""
    out = []
    for i, a in enumerate(args):
        if a.startswith("--"):
            name, eq, value = a.partition("=")
            out.append((name, value if eq else args[i + 1] if i + 1 < len(args) else ""))
    return out


CA_FILES = ("/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt", "/etc/ssl/ca-bundle.pem",
            "/etc/ssl/cert.pem")


def system_ca_pem() -> str:
    """This machine's CA bundle. It is read from the file, not from an SSLContext: a context does not list
    the certificates of a directory, which is all that some Python builds are configured with."""
    paths = ssl.get_default_verify_paths()
    for f in (paths.cafile, *CA_FILES):
        if f and os.path.isfile(f):
            pem = Path(f).read_text("utf-8", errors="replace")
            if "BEGIN CERTIFICATE" in pem:
                return pem
    raise WorkerError("no system CA certificates found on this machine (workerd does not start without them)")


class WorkerProject:
    """A Worker project, ready to be started any number of times in containers."""

    def __init__(self, opts: WorkerOptions):
        self.opts = opts
        self.directory = Path(opts.directory).resolve()
        if not self.directory.is_dir():
            raise WorkerError(f"--worker {opts.directory}: not a directory")
        for c in opts.configs:
            if not (self.directory / c).is_file():
                raise WorkerError(f"--worker-config {c}: not found in {self.directory}")
        if not opts.configs and not any((self.directory / n).is_file() for n in CONFIG_NAMES):
            raise WorkerError(f"--worker {opts.directory}: no {', '.join(CONFIG_NAMES)} there; point it at the "
                              f"directory of the Worker, or name its configuration with --worker-config")
        config = opts.configs[0] if opts.configs else next(n for n in CONFIG_NAMES if (self.directory / n).is_file())
        # The project's own port: OAuth resource URLs and Host allowlists of a development setup name it.
        self.config = load_config(self.directory / config)
        port = (self.config.get("dev") or {}).get("port")
        self.port = port if isinstance(port, int) and port > 0 else DEFAULT_PORT
        self.root = workspace_root(self.directory)
        if any(c in str(self.root) for c in ',:"\\'):  # separators of overlay's mount options
            raise WorkerError(f"--worker: the path {self.root} contains one of , : \" \\, which an overlay mount "
                              f"cannot express")
        self.wrangler = find_wrangler(self.directory, self.root)
        # Mode 0700: other users of this machine cannot read the variables; Docker mounts what is inside as root.
        self.scratch = Path(tempfile.mkdtemp(prefix="mcpt-worker-"))
        self.volumes: list[str] = []
        self._image = DEFAULT_IMAGE
        atexit.register(self.cleanup)

    def compatibility(self) -> tuple[str | None, list[str]]:
        """Compatibility date and flags the Worker runs with: ``wrangler dev``
        arguments, then the environment's section, then the top level."""
        env = (self.config.get("env") or {}).get(self.opts.environment) or {}
        date = env.get("compatibility_date", self.config.get("compatibility_date"))
        flags = list(env.get("compatibility_flags", self.config.get("compatibility_flags")) or [])
        for name, value in _long_options(self.opts.args):
            if name == "--compatibility-date":
                date = value
            elif name in ("--compatibility-flags", "--compatibility-flag"):
                flags.append(value)
        return (str(date) if date else None), flags

    def keeps_authorization_on_redirect(self) -> bool:
        date, flags = self.compatibility()
        if STRIP_AUTH_FLAG in flags:
            return False
        return RETAIN_AUTH_FLAG in flags or (date is not None and date < STRIP_AUTH_DATE)

    def workerd_version(self) -> str | None:
        """The runtime the project's wrangler starts."""
        home = self.wrangler.resolve().parents[1]  # node_modules/wrangler; pnpm links it into its store
        for d in (home, *home.parents):
            f = d / "node_modules" / "workerd" / "package.json"
            if f.is_file():
                return json.loads(f.read_text("utf-8")).get("version")
            if d == self.root:
                break
        return None

    def describe_runtime(self) -> str:
        date, flags = self.compatibility()
        return (f"workerd {self.workerd_version() or 'unknown version'}; compatibility date {date or 'not set'}"
                + (f"; flags: {', '.join(flags)}" if flags else ""))

    def dev_argv(self, port: int) -> list[str]:
        argv = ["node", str(self.wrangler), "dev"]
        for c in self.opts.configs:
            argv += ["-c", c]
        if self.opts.environment is not None:
            argv += ["--env", self.opts.environment]
        return [*argv, "--local", "--ip", "0.0.0.0", "--port", str(port), "--persist-to", "/tmp/wrangler-state",
                "--env-file", f"{FILES_IN_CONTAINER}/vars.env", "--show-interactive-dev-session=false",
                *self.opts.args]

    def start_script(self, env: dict[str, str], port: int) -> str:
        """Background commands get the variables in their environment; wrangler
        does not (it would take e.g. CLOUDFLARE_API_TOKEN for its own login)."""
        lines = ["#!/bin/sh"]
        exports = " ".join(shlex.quote(f"{k}={v}") for k, v in env.items())
        for cmd in self.opts.background:
            lines.append(f"env {exports} sh -c {shlex.quote(cmd)} &".replace("env  sh", "env sh"))
        lines.append("exec " + shlex.join(self.dev_argv(port)))
        return "\n".join(lines) + "\n"

    def container(self, env: dict[str, str], port: int, image: str, ca: Path | None = None) -> tuple[StdioConfig, list[str]]:
        """The command to run in the container, and the ``docker run`` arguments it needs. Each
        call prepares a new overlay: what one server process wrote, the next does not see."""
        self._image = image
        n = len(self.volumes)
        name = f"mcpt-worker-{RUN_ID}-{self.scratch.name[-8:]}-{n}".lower()
        files, upper, work = (self.scratch / f"{n}-{d}" for d in ("files", "upper", "work"))
        for d in (files, upper, work):
            d.mkdir()
        owner = self.root.stat()
        shutil.copymode(self.root, upper)  # the overlay's root directory takes its owner and mode from here
        if os.geteuid() == 0:
            for d in (upper, work):
                os.chown(d, owner.st_uid, owner.st_gid)
        (files / "vars.env").write_text(dotenv(env), "utf-8")
        (files / "start.sh").write_text(self.start_script(env, port), "utf-8")
        if ca is None:
            ca = files / "ca.pem"
            ca.write_text(system_ca_pem(), "utf-8")
        r = docker(["volume", "create", "--driver", "local", "--label", f"{LABEL}={RUN_ID}", "--opt", "type=overlay",
                    "--opt", "device=overlay", "--opt",
                    f"o=lowerdir={self.root},upperdir={upper},workdir={work}", name])
        if r.returncode != 0:
            raise WorkerError(f"cannot create the overlay volume: {r.stderr.strip()}")
        self.volumes.append(name)
        extra = ["-v", f"{name}:{self.root}", "-v", f"{files}:{FILES_IN_CONTAINER}:ro", "-v", f"{ca}:{SYSTEM_CA}:ro",
                 "-w", str(self.directory),
                 # Without capabilities, root cannot write to files of another user: run as the project's owner.
                 "--user", f"{owner.st_uid}:{owner.st_gid}"]
        plumbing = {"WRANGLER_SEND_METRICS": "false", "WRANGLER_HIDE_BANNER": "true", "NO_COLOR": "1", "CI": "1",
                    "NODE_EXTRA_CA_CERTS": SYSTEM_CA}
        return StdioConfig(command=["sh", f"{FILES_IN_CONTAINER}/start.sh"], env=plumbing), extra

    def describe(self) -> str:
        """The wrangler command a person would type (reports and reproducers)."""
        argv = ["wrangler", "dev"]
        for c in self.opts.configs:
            argv += ["-c", c]
        if self.opts.environment is not None:
            argv += ["--env", self.opts.environment]
        return f"[worker {self.directory.name}, internal network] {shlex.join([*argv, '--local', *self.opts.args])}"

    def cleanup(self) -> None:
        if not self.scratch.exists():
            return
        if self.volumes:
            docker(["volume", "rm", "-f", *self.volumes])
            self.volumes.clear()
        shutil.rmtree(self.scratch, ignore_errors=True)
        if self.scratch.exists():
            # The kernel leaves a root-owned directory inside an overlay's workdir.
            name = f"mcpt-clean-{RUN_ID}"
            docker(["run", "--rm", "--name", name, "--network", "none", "-v", f"{self.scratch}:/scratch",
                    "--entrypoint", "sh", self._image, "-c", "rm -rf /scratch/*"])
            docker_kill(name)
            shutil.rmtree(self.scratch, ignore_errors=True)


def localhost_headers(headers: dict[str, str], port: int) -> dict[str, str]:
    """``headers`` with ``Host: localhost:PORT`` unless they name a host."""
    if any(k.lower() == "host" for k in headers):
        return headers
    return {"Host": f"localhost:{port}", **headers}


def worker_http(project: WorkerProject, env: dict[str, str], opts: DockerOptions, port: int | None, path: str,
                headers: dict[str, str], ca: Path | None = None) -> HttpConfig:
    """The HTTP target of a Worker: ``wrangler dev`` in a container on the internal network. ``env`` is
    what the Worker sees; ``opts.extra`` keeps the caller's ``docker run`` arguments."""
    port = port or project.port
    inner, extra = project.container(env, port, opts.image, ca)
    opts.extra = [*extra, *opts.extra]
    server = dockerize(inner, opts, http=True)
    server.display = project.describe()
    http = HttpConfig(url="", server=server, ready_timeout=120.0, ready_http=True,
                      crash_markers=(RUNTIME_FATAL, CRASH_MARKER),
                      ready_below_500=bool(project.opts.background),
                      extra_headers=localhost_headers(headers, port))
    attach_http(http, server, port, path)
    return http
