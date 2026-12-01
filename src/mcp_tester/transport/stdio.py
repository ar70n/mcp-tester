"""stdio transport: the server is a child process; one JSON-RPC message per
line on its stdin/stdout (MCP spec, basic/transports/stdio).

Design notes
------------
* Threads, not asyncio. A reader thread per output stream pushes lines into a
  queue and a writer thread drains an outbound queue. The rest of the tester
  is synchronous, which keeps Hypothesis (synchronous by nature) simple and
  makes the code easy to follow. Writing happens in its own thread because a
  server that stops reading its stdin would otherwise block the tester once
  the pipe buffer (64 KiB on Linux) fills up: that is a hang we want to
  *detect*, not suffer.
* The child runs in its own session (process group) so that wrappers such as
  ``npx``/``uvx``/``systemd-run`` and their children are torn down together.
* Optional resource limits: ``nice`` and a cgroup memory cap through
  ``systemd-run --user --scope`` (preferred: it caps resident memory, which
  is what matters; ``prlimit --as`` caps *virtual* memory and breaks Node.js).
"""

from __future__ import annotations

import os
import queue
import shlex
import shutil
import signal
import subprocess
import threading
import time
import uuid
from dataclasses import dataclass, field
from typing import Callable

from .base import Direction, ProcessStatus, Transcript, Transport, TransportClosed

_EOF = object()
MAX_LINE_BYTES = 64 * 1024 * 1024  # protect the tester from runaway output
# How long status() waits for a server whose stdout hit EOF to finish exiting.
EXIT_GRACE_S = 2.0
MAX_STDERR_LINES = 2000


# Environment variables passed through to the server by default. Anything else
# (API keys, tokens...) is withheld: a server under test must not see the
# tester's secrets, and some servers echo their environment back (e.g. the
# reference "everything" server has a get-env tool), which would leak them
# into reports.
ENV_ALLOWLIST = (
    "PATH", "HOME", "USER", "LOGNAME", "LANG", "LC_ALL", "LC_CTYPE", "TERM",
    "TMPDIR", "SHELL", "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS",
    "XDG_CACHE_HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME",
    "NODE_PATH", "NVM_DIR", "UV_CACHE_DIR", "UV_PYTHON", "VIRTUAL_ENV",
)


@dataclass
class StdioConfig:
    command: str | list[str]
    cwd: str | None = None
    env: dict[str, str] = field(default_factory=dict)
    nice: int | None = 10
    memory_max: str | None = "1G"  # systemd MemoryMax syntax; None disables
    inherit_env: bool = False  # True: pass the full environment (unsafe)
    # Hooks (Docker): prestart() before each process; cleanup(conn_id) after a
    # process that had to be killed. "{mcpt_conn}" in the argv is replaced by
    # a fresh id per process.
    prestart: Callable[[], None] | None = field(default=None, compare=False, repr=False)
    cleanup: Callable[[str], None] | None = field(default=None, compare=False, repr=False)
    display: str | None = None  # how to show the command in reports (default: the command itself)

    def argv(self) -> list[str]:
        return shlex.split(self.command) if isinstance(self.command, str) else list(self.command)

    def command_str(self) -> str:
        if self.display:
            return self.display
        return self.command if isinstance(self.command, str) else shlex.join(self.command)

    def wrapped_argv(self) -> list[str]:
        """The argv actually executed, with resource-limiting wrappers."""
        argv = self.argv()
        if self.nice is not None and shutil.which("nice"):
            argv = ["nice", "-n", str(self.nice), *argv]
        if self.memory_max and _systemd_scope_available():
            argv = [
                "systemd-run", "--user", "--scope", "--quiet", "--collect",
                "-p", f"MemoryMax={self.memory_max}",
                "-p", "MemorySwapMax=0",
                "--", *argv,
            ]
        return argv


_scope_ok: bool | None = None


def _systemd_scope_available() -> bool:
    global _scope_ok
    if _scope_ok is None:
        if not shutil.which("systemd-run"):
            _scope_ok = False
        else:
            try:
                r = subprocess.run(
                    ["systemd-run", "--user", "--scope", "--quiet", "--collect", "true"],
                    capture_output=True, timeout=10,
                )
                _scope_ok = r.returncode == 0
            except Exception:
                _scope_ok = False
    return _scope_ok


class StdioTransport(Transport):
    def __init__(self, config: StdioConfig):
        self.config = config
        self.transcript = Transcript()
        self._proc: subprocess.Popen | None = None
        self._inbox: queue.Queue = queue.Queue()
        self._outbox: queue.Queue = queue.Queue()
        self._threads: list[threading.Thread] = []
        self._stdout_eof = False
        self._exit_waited = False
        self._stderr_lines = 0
        self._input_closed = False

    # ------------------------------------------------------------------ setup
    def start(self) -> None:
        if self.config.inherit_env:
            env = dict(os.environ)
        else:
            env = {k: v for k, v in os.environ.items() if k in ENV_ALLOWLIST}
        env.update(self.config.env)
        if self.config.prestart:
            self.config.prestart()
        self.conn_id = uuid.uuid4().hex[:12]
        argv = [a.replace("{mcpt_conn}", self.conn_id) for a in self.config.wrapped_argv()]
        self._proc = subprocess.Popen(
            argv,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=self.config.cwd,
            env=env,
            bufsize=0,
            start_new_session=True,
        )
        for target in (self._read_stdout, self._read_stderr, self._write_stdin):
            t = threading.Thread(target=target, daemon=True, name=f"stdio-{target.__name__}")
            t.start()
            self._threads.append(t)

    # ---------------------------------------------------------------- threads
    def _read_stdout(self) -> None:
        assert self._proc and self._proc.stdout
        out = self._proc.stdout
        try:
            while True:
                line = out.readline(MAX_LINE_BYTES)
                if not line:
                    break
                text = line.decode("utf-8", errors="replace")
                if text.endswith("\n"):
                    text = text[:-1]
                self.transcript.add(Direction.RECEIVED, text)
                self._inbox.put(text)
        except (OSError, ValueError):
            pass
        finally:
            self._inbox.put(_EOF)

    def _read_stderr(self) -> None:
        assert self._proc and self._proc.stderr
        err = self._proc.stderr
        try:
            while True:
                line = err.readline(1024 * 1024)
                if not line:
                    break
                if self._stderr_lines < MAX_STDERR_LINES:
                    self.transcript.add(Direction.STDERR, line.decode("utf-8", "replace").rstrip("\n"))
                self._stderr_lines += 1
        except (OSError, ValueError):
            pass

    def _write_stdin(self) -> None:
        assert self._proc and self._proc.stdin
        inp = self._proc.stdin
        while True:
            item = self._outbox.get()
            if item is _EOF:
                try:
                    inp.close()
                except OSError:
                    pass
                return
            try:
                inp.write(item)
                inp.flush()
            except (BrokenPipeError, OSError, ValueError):
                # Server closed its stdin (or died). Keep draining so senders
                # never block; the failure shows up as missing responses.
                continue

    # ------------------------------------------------------------- interface
    def send_raw(self, data: bytes, framed: bool = True) -> None:
        if self._input_closed:
            raise TransportClosed("stdin already closed")
        self.transcript.add(Direction.SENT, data.decode("utf-8", errors="backslashreplace"), data, framed)
        self._outbox.put(data + b"\n" if framed else data)

    def receive(self, timeout: float) -> str | None:
        if self._stdout_eof:
            # Drain anything that might still be buffered.
            try:
                item = self._inbox.get_nowait()
            except queue.Empty:
                raise TransportClosed("server stdout closed")
            if item is _EOF:
                raise TransportClosed("server stdout closed")
            return item
        try:
            item = self._inbox.get(timeout=max(timeout, 0))
        except queue.Empty:
            return None
        if item is _EOF:
            self._stdout_eof = True
            raise TransportClosed("server stdout closed")
        return item

    def close_input(self) -> None:
        if not self._input_closed:
            self._input_closed = True
            self._outbox.put(_EOF)

    def wait_exit(self, timeout: float) -> ProcessStatus:
        assert self._proc
        try:
            self._proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            pass
        return self.status()

    def close(self) -> None:
        if self._proc is None:
            return
        self.close_input()
        if self._proc.poll() is None:
            self.wait_exit(1.5)
        for sig, grace in ((signal.SIGTERM, 2.0), (signal.SIGKILL, 2.0)):
            if self._proc.poll() is not None:
                break
            try:
                os.killpg(self._proc.pid, sig)
            except (ProcessLookupError, PermissionError):
                try:
                    self._proc.send_signal(sig)
                except ProcessLookupError:
                    pass
            self.wait_exit(grace)
        # Make sure stray grandchildren in the group are gone too.
        try:
            os.killpg(self._proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass
        if self.config.cleanup and getattr(self, "conn_id", None):
            self.config.cleanup(self.conn_id)
        for stream in (self._proc.stdout, self._proc.stderr):
            try:
                if stream:
                    stream.close()
            except OSError:
                pass

    def status(self) -> ProcessStatus:
        if self._proc is None:
            return ProcessStatus(alive=False)
        rc = self._proc.poll()
        if rc is None and self._stdout_eof and not self._exit_waited:
            # stdout reached EOF, so the server is most likely exiting. The
            # kernel closes a dying process's descriptors before the process
            # can be reaped, so poll() can still say "running" for a moment
            # (long enough to matter on a loaded machine: a crash then read
            # as "alive"). Give it a short grace period, once.
            self._exit_waited = True
            try:
                rc = self._proc.wait(timeout=EXIT_GRACE_S)
            except subprocess.TimeoutExpired:
                rc = None
        if rc is None:
            return ProcessStatus(alive=True)
        if rc < 0:
            return ProcessStatus(alive=False, exit_code=rc, signal=-rc)
        return ProcessStatus(alive=False, exit_code=rc)

    def describe(self) -> str:
        return f"stdio: {self.config.command_str()}"

    @property
    def pid(self) -> int | None:
        return self._proc.pid if self._proc else None


def wait_until(pred, timeout: float, step: float = 0.02) -> bool:
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if pred():
            return True
        time.sleep(step)
    return pred()
