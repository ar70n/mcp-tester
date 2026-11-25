"""Property-based fuzzing finds bugs and Hypothesis shrinks them to a minimal case."""

import json

from conftest import mock_target, run_mock
from mcp_tester.report.model import Severity
from mcp_tester.report.reproducer import replay


def _case_msgs(finding):
    return [json.loads(m.text) for m in finding.reproducer.sent if m.text and m.text.startswith("{")]


def test_hang_is_found_and_shrunk_to_the_boundary():
    """'add' hangs the whole server when a >= 1000. The minimal case must be
    exactly a == 1000 (Hypothesis shrinks integers towards 0, so the
    smallest failing value is the boundary itself)."""
    report = run_mock(bugs=["hang-on-big-int"], checks=["none"], fuzz=True, fuzz_examples=150,
                      fuzz_targets=["tools-call-valid-args"])
    hangs = [f for f in report.fuzz_findings if f.severity is Severity.CRASH]
    assert hangs, [f.message for f in report.all_findings()]
    f = hangs[0]
    calls = [m for m in _case_msgs(f) if m.get("method") == "tools/call"]
    assert calls[-1]["params"]["name"] == "add"
    assert calls[-1]["params"]["arguments"]["a"] == 1000
    assert f.reproducer.verified_fresh is True


def test_dropped_request_with_extra_member_is_shrunk():
    report = run_mock(bugs=["drop-extra-fields"], checks=["none"], fuzz=True, fuzz_examples=150,
                      fuzz_targets=["envelope"])
    dropped = [f for f in report.fuzz_findings if f.check_id.endswith(".dropped")]
    assert dropped, [f.message for f in report.all_findings()]
    case = [m for m in _case_msgs(dropped[0]) if m.get("method") != "server/discover"]
    extra = set(case[0]) - {"jsonrpc", "id", "method", "params"}
    assert len(extra) == 1  # one superfluous member is enough, and that is what remains


def test_crash_on_surrogate_found_by_raw_or_envelope_fuzzing():
    report = run_mock(bugs=["crash-on-surrogate"], checks=["none"], fuzz=True, fuzz_examples=150,
                      fuzz_targets=["envelope", "tools-call-invalid-args", "raw-lines"])
    assert any(f.severity is Severity.CRASH for f in report.fuzz_findings)


def test_reproducer_replays_the_failure():
    report = run_mock(bugs=["cancel-crash"], checks=["cancel.ignored-when-invalid"])
    f = next(f for f in report.all_findings() if f.severity is Severity.CRASH)
    out = replay(f.reproducer, mock_target(bugs=["cancel-crash"]), wait_after=0.5)
    assert out["alive"] is False
    shell = f.reproducer.shell()
    assert shell and "notifications/cancelled" in shell
