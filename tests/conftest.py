"""Shared helpers: run mcp-tester in-process against the buggy mock server."""

from __future__ import annotations

import shlex
import sys
from pathlib import Path

import pytest

from mcp_tester.checks import RunConfig
from mcp_tester.client.session import Target
from mcp_tester.runner import run
from mcp_tester.transport.stdio import StdioConfig

MOCK = Path(__file__).parent / "mock_server" / "buggy_server.py"


def mock_command(era: str = "modern", bugs: list[str] | tuple[str, ...] = ()) -> str:
    cmd = [sys.executable, "-I", str(MOCK), "--era", era]
    if bugs:
        cmd += ["--bugs", ",".join(bugs)]
    return shlex.join(cmd)


def mock_target(era: str = "modern", bugs=(), timeout: float = 2.0) -> Target:
    # No systemd scope / nice in tests: faster and works in CI containers.
    cfg = StdioConfig(command=mock_command(era, bugs), nice=None, memory_max=None)
    return Target(cfg, timeout=timeout, startup_timeout=10.0, quiet_period=0.3)


def run_mock(era="modern", bugs=(), checks=None, fuzz=False, fuzz_examples=30, fuzz_targets=None,
             timeout=2.0, config: RunConfig | None = None, run_era="auto"):
    return run(mock_target(era, bugs, timeout), config or RunConfig(), era=run_era, checks=checks, fuzz=fuzz,
               fuzz_examples=fuzz_examples, fuzz_seed=0, fuzz_targets=fuzz_targets, quiet=True)


def finding_ids(report) -> set[str]:
    return {f.check_id for f in report.all_findings()}


@pytest.fixture
def mock():
    return run_mock
