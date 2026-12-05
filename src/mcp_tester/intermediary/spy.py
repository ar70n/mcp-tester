"""The spy backend: a server the tester controls and can inspect, placed
behind the intermediary under test.

The tester is a client; pointed at a proxy it only sees the proxy's side.
To know what the proxy really does with a request (did a cancellation reach
the server behind it, with an id that server knows?), the server behind it
must be ours. The command that starts the intermediary names it with a
placeholder, and the tester fills it in:

* ``{spy}``: a shell command that starts the spy over stdio, for
  intermediaries that spawn their backend (``supergateway --stdio '{spy}'``,
  ``mcp-proxy -- {spy}``). Quote it where the intermediary expects the
  command as one argument.
* ``{spy_url}``: the Streamable HTTP endpoint of a spy the tester starts
  (``mcp-remote {spy_url}``, ``supergateway --streamableHttp {spy_url}``).
* ``{spy_log}``: the path of the event log (e.g. to mount it elsewhere).
* ``{spy_image}``: a Docker image (built on first use, from ``python:3.13-slim``)
  whose entrypoint runs the spy over stdio, logging to ``/mcpt-spy/spy.jsonl``:
  for intermediaries that run their backend as a container, e.g.
  ``thv run --volume {spy_log}:/mcpt-spy/spy.jsonl {spy_image}``.

The spy (:mod:`.spy_server`) appends one JSON line per event to the log;
checks read it with :meth:`SpyBackend.events`. Several spy processes (one per
session, for bridges that spawn one each) share the log.
"""

from __future__ import annotations

import hashlib
import json
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

from . import spy_server

SCRIPT = Path(spy_server.__file__).resolve()
PLACEHOLDERS = ("{spy}", "{spy_url}", "{spy_log}", "{spy_image}")
IMAGE_BASE = "python:3.13-slim"
IMAGE_LOG = "/mcpt-spy/spy.jsonl"


def uses_spy(*texts: str | None) -> bool:
    return any(t and any(p in t for p in PLACEHOLDERS) for t in texts)


def _free_port(host: str) -> int:
    with socket.socket() as s:
        s.bind((host, 0))
        return s.getsockname()[1]


class SpyBackend:
    """One spy setup for a whole run: a log file, the stdio command and,
    when ``{spy_url}`` is used, a Streamable HTTP spy process."""

    def __init__(self, era: str = "dual", python: str | None = None, host: str = "127.0.0.1"):
        self.era = era
        self.python = python or sys.executable
        self.host = host
        self.workdir = Path(tempfile.mkdtemp(prefix="mcpt-spy-"))
        self.log_path = self.workdir / "spy.jsonl"
        self.log_path.touch()
        self.log_path.chmod(0o666)  # writable from a container too (the directory itself stays private)
        self.http_proc: subprocess.Popen | None = None
        self.port: int | None = None
        self.transport: str | None = None  # how the intermediary reaches the spy (stdio | http)
        self._lock = threading.Lock()
        self._pos = 0
        self._partial = b""
        self._events: list[dict] = []

    # ------------------------------------------------------------ commands
    def stdio_argv(self) -> list[str]:
        return [self.python, "-I", str(SCRIPT), "--transport", "stdio", "--era", self.era,
                "--log", str(self.log_path)]

    def stdio_command(self) -> str:
        return shlex.join(self.stdio_argv())

    @property
    def url(self) -> str:
        if self.port is None:
            self.start_http()
        return f"http://{self.host}:{self.port}/mcp"

    def substitute(self, text: str) -> str:
        """Fill the placeholders of an intermediary command (or env value)."""
        if "{spy_url}" in text:
            text = text.replace("{spy_url}", self.url)
            self.transport = self.transport or "http"
        if "{spy}" in text:
            text = text.replace("{spy}", self.stdio_command())
            self.transport = self.transport or "stdio"
        if "{spy_image}" in text:
            text = text.replace("{spy_image}", self.image())
            self.transport = self.transport or "stdio"
        return text.replace("{spy_log}", str(self.log_path))

    def image(self) -> str:
        """A Docker image running the spy over stdio (tagged by the script's
        hash, built once)."""
        from ..transport.docker import docker
        script = SCRIPT.read_bytes()
        tag = f"mcpt-spy:{hashlib.sha256(script + self.era.encode()).hexdigest()[:12]}"
        if docker(["image", "inspect", tag], timeout=30).returncode == 0:
            return tag
        ctx = self.workdir / "image"
        ctx.mkdir(exist_ok=True)
        (ctx / "spy_server.py").write_bytes(script)
        (ctx / "Dockerfile").write_text(
            f"FROM {IMAGE_BASE}\nCOPY spy_server.py /mcpt-spy/spy_server.py\n"
            f'ENTRYPOINT ["python", "-u", "/mcpt-spy/spy_server.py", "--transport", "stdio", '
            f'"--era", "{self.era}", "--log", "{IMAGE_LOG}"]\n')
        r = docker(["build", "-q", "--label", "io.mcp-tester=1", "-t", tag, str(ctx)], timeout=300)
        if r.returncode != 0:
            raise RuntimeError(f"cannot build the spy image: {r.stderr.strip()[-500:]}")
        return tag

    # ---------------------------------------------------------------- HTTP
    def start_http(self, ready_timeout: float = 15.0) -> None:
        if self.http_proc is not None and self.http_proc.poll() is None:
            return
        self.port = self.port or _free_port(self.host)
        argv = [self.python, "-I", str(SCRIPT), "--transport", "http", "--era", self.era, "--host", self.host,
                "--port", str(self.port), "--log", str(self.log_path)]
        self.http_proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                          stderr=subprocess.DEVNULL, start_new_session=True)
        end = time.monotonic() + ready_timeout
        while time.monotonic() < end:
            if self.http_proc.poll() is not None:
                raise RuntimeError(f"the HTTP spy exited with status {self.http_proc.returncode}")
            try:
                with socket.create_connection((self.host, self.port), timeout=1.0):
                    return
            except OSError:
                time.sleep(0.05)
        raise RuntimeError(f"the HTTP spy did not listen on {self.host}:{self.port}")

    def stop(self) -> None:
        if self.http_proc is not None and self.http_proc.poll() is None:
            self.http_proc.send_signal(signal.SIGTERM)
            try:
                self.http_proc.wait(3)
            except subprocess.TimeoutExpired:
                self.http_proc.kill()
                self.http_proc.wait(3)
        shutil.rmtree(self.workdir, ignore_errors=True)

    # ----------------------------------------------------------------- log
    def events(self) -> list[dict]:
        """Every event logged so far (read incrementally; a line still being
        written is kept for the next call)."""
        with self._lock:
            try:
                with open(self.log_path, "rb") as f:
                    f.seek(self._pos)
                    data = f.read()
            except OSError:
                return list(self._events)
            self._pos += len(data)
            lines = (self._partial + data).split(b"\n")
            self._partial = lines.pop()
            for line in lines:
                try:
                    ev = json.loads(line)
                except ValueError:
                    continue
                if isinstance(ev, dict):
                    self._events.append(ev)
            return list(self._events)

    # -------------------------------------------------------------- control
    def direct_target(self, timeout: float):
        """A target that talks to the spy directly (no intermediary), over the
        transport the intermediary uses to reach it: the control experiment."""
        from ..client.session import Target
        from ..transport.http import HttpConfig
        from ..transport.stdio import StdioConfig
        if self.transport == "http":
            return Target(None, timeout=timeout, startup_timeout=10.0, quiet_period=0.3,
                          http=HttpConfig(url=self.url))
        return Target(StdioConfig(command=self.stdio_argv(), nice=None, memory_max=None),
                      timeout=timeout, startup_timeout=10.0, quiet_period=0.3)

    def describe(self) -> str:
        how = {"http": f"Streamable HTTP at {self.url}" if self.port else "Streamable HTTP",
               "stdio": "stdio"}.get(self.transport or "", "-")
        return f"spy server ({how}, era {self.era})"
