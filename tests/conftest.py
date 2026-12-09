"""Shared helpers: run mcp-tester in-process against the buggy mock server."""

from __future__ import annotations

import os
import shlex
import sys
from pathlib import Path

import pytest

from mcp_tester.checks import RunConfig
from mcp_tester.client.session import Target
from mcp_tester.runner import run
from mcp_tester.transport.http import HttpConfig
from mcp_tester.transport.stdio import StdioConfig

MOCK = Path(__file__).parent / "mock_server" / "buggy_server.py"


def mock_command(era: str = "modern", bugs: list[str] | tuple[str, ...] = (), resumable: str | None = None) -> str:
    cmd = [sys.executable, "-I", str(MOCK), "--era", era]
    if bugs:
        cmd += ["--bugs", ",".join(bugs)]
    if resumable:
        cmd += ["--resumable", resumable]
    return shlex.join(cmd)


def mock_target(era: str = "modern", bugs=(), timeout: float = 2.0) -> Target:
    # No systemd scope / nice in tests: faster and works in CI containers.
    cfg = StdioConfig(command=mock_command(era, bugs), nice=None, memory_max=None)
    return Target(cfg, timeout=timeout, startup_timeout=10.0, quiet_period=0.3)


def mock_http_target(era: str = "modern", bugs=(), timeout: float = 2.0, resumable: str | None = None) -> Target:
    cmd = mock_command(era, bugs, resumable) + " --transport http --port {port}"
    srv = StdioConfig(command=cmd, nice=None, memory_max=None,
                      env={k: v for k, v in os.environ.items() if k == "MOCK_HTTP_BACKLOG"})
    http = HttpConfig(url="http://127.0.0.1:{port}/mcp", server=srv, ready_timeout=20.0)
    return Target(None, timeout=timeout, startup_timeout=10.0, quiet_period=0.3, http=http)


def run_mock(era="modern", bugs=(), checks=None, fuzz=False, fuzz_examples=30, fuzz_targets=None,
             timeout=2.0, config: RunConfig | None = None, run_era="auto", transport="stdio", resumable=None):
    from mcp_tester.transport.http import stop_all_servers
    if transport == "http":
        target = mock_http_target(era, bugs, timeout, resumable)
    else:
        target = mock_target(era, bugs, timeout)
    try:
        return run(target, config or RunConfig(), era=run_era, checks=checks, fuzz=fuzz,
                   fuzz_examples=fuzz_examples, fuzz_seed=0, fuzz_targets=fuzz_targets, quiet=True)
    finally:
        stop_all_servers()


def finding_ids(report) -> set[str]:
    return {f.check_id for f in report.all_findings()}


@pytest.fixture
def mock():
    return run_mock
