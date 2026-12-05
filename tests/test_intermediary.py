"""Intermediaries: the spy server, and the cancel.through-intermediary checks
against a fake proxy that cancels correctly (no false positives) and against
the same proxy with each seeded cancellation bug (no false negatives)."""

from __future__ import annotations

import json
import shlex
import sys
from pathlib import Path

import pytest

from mcp_tester.checks import RunConfig
from mcp_tester.checks import intermediary as inter
from mcp_tester.client.session import Target
from mcp_tester.intermediary.spy import SpyBackend
from mcp_tester.report.model import Severity, Status
from mcp_tester.runner import run
from mcp_tester.transport.http import HttpConfig, stop_all_servers
from mcp_tester.transport.stdio import StdioConfig

from conftest import run_mock

PROXY = Path(__file__).parent / "mock_server" / "fake_proxy.py"
CHECKS = ["cancel.through-intermediary*"]


@pytest.fixture(autouse=True)
def shorter_calls(monkeypatch):
    # A failing case waits for the backend to complete the call; 4 s still
    # leaves 3.5 s after the cancellation for a correct proxy to pass it on.
    monkeypatch.setattr(inter, "SLOW_SECONDS", 4.0)


def proxy_command(front: str, back: str, bugs=(), int_ids=False) -> str:
    cmd = [sys.executable, "-I", str(PROXY), "--front", front]
    cmd += ["--back-cmd", "{spy}"] if back == "stdio" else ["--back-url", "{spy_url}"]
    if bugs:
        cmd += ["--bugs", ",".join(bugs)]
    if int_ids:
        cmd += ["--int-ids"]
    return shlex.join(cmd)  # '{spy}' ends up quoted: one argument once filled in


def run_proxy(front="stdio", back="stdio", bugs=(), era="auto", checks=CHECKS, spy_era="dual", int_ids=False):
    spy = SpyBackend(era=spy_era)
    cmd = spy.substitute(proxy_command(front, back, bugs, int_ids))
    if front == "stdio":
        target = Target(StdioConfig(command=cmd, nice=None, memory_max=None), timeout=3.0, startup_timeout=10.0,
                        quiet_period=0.3)
    else:
        srv = StdioConfig(command=cmd + " --port {port}", nice=None, memory_max=None)
        target = Target(None, timeout=3.0, startup_timeout=10.0, quiet_period=0.3,
                        http=HttpConfig(url="http://127.0.0.1:{port}/mcp", server=srv, ready_timeout=20.0))
    try:
        return run(target, RunConfig(spy=spy), era=era, checks=checks, fuzz=False, quiet=True)
    finally:
        stop_all_servers()
        spy.stop()


def results(report, check_id="cancel.through-intermediary"):
    return {r.era: r for r in report.results if r.check_id == check_id}


# ------------------------------------------------------------------ the spy
@pytest.mark.parametrize("transport", ["stdio", "http"])
@pytest.mark.parametrize("era", ["modern", "legacy"])
def test_spy_stops_when_cancelled_the_spec_way(transport, era):
    """The control path: directly against the spy, every transport and era."""
    spy = SpyBackend()
    spy.transport = transport
    try:
        conn = spy.direct_target(3.0).connect(era=era)
        try:
            a = inter.run_attempt(conn, spy, "slow", inter._natural_cancel, "-", 10.0)
        finally:
            conn.close()
    finally:
        spy.stop()
    assert a.outcome == "cancelled", a
    assert a.start["era"] == era and a.start["transport"] == transport
    assert [c["effective"] for c in a.cancels if c["tag"] == a.tag] == [True]
    assert a.answer is None


@pytest.mark.parametrize("era, wrong_signal", [("legacy", "close"), ("modern", "notify")])
def test_spy_ignores_what_the_era_does_not_define(era, wrong_signal):
    """2025-11-25 HTTP: a closed stream is not a cancellation; 2026-07-28 HTTP:
    a POSTed notifications/cancelled is not either."""
    spy = SpyBackend()
    spy.transport = "http"

    def wrong(conn, rid):
        if wrong_signal == "close":
            conn.transport.cancel(rid)
        else:
            conn.client.notify("notifications/cancelled", {"requestId": rid})
    try:
        conn = spy.direct_target(3.0).connect(era=era)
        try:
            a = inter.run_attempt(conn, spy, "slow", wrong, "-", 10.0)
        finally:
            conn.close()
    finally:
        spy.stop()
    assert a.outcome == "completed"
    mine = [c for c in a.cancels if c["tag"] == a.tag]
    assert mine and not mine[0]["effective"] and mine[0]["why"]


def test_spy_log_is_read_incrementally(tmp_path):
    spy = SpyBackend()
    try:
        with open(spy.log_path, "ab") as f:
            f.write(b'{"ev":"a","t":1}\n{"ev":"b",')
        assert [e["ev"] for e in spy.events()] == ["a"]
        with open(spy.log_path, "ab") as f:
            f.write(b'"t":2}\nnot json\n')
        assert [e["ev"] for e in spy.events()] == ["a", "b"]
    finally:
        spy.stop()
    assert not spy.workdir.exists()


# ----------------------------------------------------- no false positives
@pytest.mark.parametrize("front, back", [("stdio", "stdio"), ("http", "stdio"), ("stdio", "http"), ("http", "http")])
def test_correct_proxy_passes(front, back):
    report = run_proxy(front, back)
    assert report.profile.eras == ["modern", "legacy"]
    res = results(report)
    assert set(res) == {"modern", "legacy"}
    for era, r in res.items():
        assert r.status is Status.PASS, (era, r.notes, [f.message for f in r.findings])
        assert any("knew the call as 'fp-" in n and "stopped" in n for n in r.notes), r.notes
    if front == "http":
        ctc = results(report, "cancel.through-intermediary.close-then-cancel")
        assert ctc["legacy"].status is Status.PASS, ctc["legacy"].notes
    assert not report.all_findings(), [(f.check_id, f.message) for f in report.all_findings()]


def test_stopping_the_backend_process_counts_as_stopping_the_call():
    report = run_proxy("stdio", "stdio", bugs=["kill-backend"], era="modern")
    r = results(report)["modern"]
    assert r.status is Status.PASS and any("instead of cancelling" in n for n in r.notes), r.notes


def test_skipped_without_a_spy():
    report = run_mock(checks=CHECKS)
    assert {r.status for r in report.results} == {Status.SKIP}


# ----------------------------------------------------- no false negatives
# bug -> (front, back, era, check, severity, words in the message)
BAD = {
    "untranslated-cancel/http-front": ("http", "stdio", "legacy", "cancel.through-intermediary", Severity.MUST,
                                       "the client's own id, not translated"),
    "untranslated-cancel/stdio-front": ("stdio", "stdio", "modern", "cancel.through-intermediary", Severity.MUST,
                                        "the client's own id, not translated"),
    "drop-cancel/http-front": ("http", "stdio", "modern", "cancel.through-intermediary", Severity.SHOULD,
                               "Nothing reached the backend"),
    "drop-cancel/http-back": ("stdio", "http", "legacy", "cancel.through-intermediary", Severity.SHOULD,
                              "Nothing reached the backend"),
    "notify-modern-http": ("stdio", "http", "modern", "cancel.through-intermediary", Severity.SHOULD,
                           "instead of closing the call's response stream"),
    "close-only-legacy": ("http", "http", "legacy", "cancel.through-intermediary", Severity.SHOULD,
                          "sent no notifications/cancelled"),
    "forget-on-close": ("http", "stdio", "legacy", "cancel.through-intermediary.close-then-cancel", Severity.SHOULD,
                        "Nothing reached the backend"),
    "cancel-to-new-backend": ("http", "stdio", "modern", "cancel.through-intermediary", Severity.SHOULD,
                              "to a different backend process"),
}


@pytest.mark.parametrize("case", sorted(BAD))
def test_proxy_bug_is_detected(case):
    front, back, era, check_id, severity, words = BAD[case]
    report = run_proxy(front, back, bugs=[case.split("/")[0]], era=era, checks=[check_id])
    r = results(report, check_id)[era]
    assert r.status is Status.FAIL, (r.notes, r.findings)
    (f,) = r.findings
    assert f.severity is severity and words in f.message, f.message
    assert "Control without the intermediary" in f.message and "stopped" in f.message
    assert f.reproducer is not None and f.reproducer.sent


@pytest.mark.parametrize("era", ["modern", "legacy"])
def test_untranslated_cancel_is_caught_when_the_proxy_numbers_backend_requests_from_1(era):
    """A proxy that numbers its backend requests 1, 2, 3... per connection
    (as FastMCP does) can give the cancelled call the same number the client
    gave it; a client id from the client's own small counter would then make an
    untranslated cancellation look correct. The check's call id must not
    collide with an intermediary's counter."""
    report = run_proxy("stdio", "stdio", bugs=["untranslated-cancel"], era=era, int_ids=True)
    r = results(report)[era]
    assert r.status is Status.FAIL, (r.notes, r.findings)
    (f,) = r.findings
    assert f.severity is Severity.MUST and "the client's own id, not translated" in f.message, f.message


def test_correct_proxy_numbering_backend_requests_from_1_passes():
    report = run_proxy("stdio", "stdio", int_ids=True, era="legacy")
    r = results(report)["legacy"]
    assert r.status is Status.PASS, (r.notes, [f.message for f in r.findings])


def test_a_probe_error_present_before_cancelling_is_not_blamed_on_the_cancellation():
    report = run_proxy("http", "stdio", bugs=["ping-error"], era="legacy")
    for check_id in CHECKS[0][:-1], "cancel.through-intermediary.close-then-cancel":
        r = results(report, check_id)["legacy"]
        assert r.status is Status.PASS, (check_id, r.notes, [f.message for f in r.findings])
        assert any("even before any cancellation" in n for n in r.notes), r.notes


def test_forget_on_close_only_breaks_close_then_cancel():
    report = run_proxy("http", "stdio", bugs=["forget-on-close"], era="legacy")
    assert results(report)["legacy"].status is Status.PASS
    assert results(report, "cancel.through-intermediary.close-then-cancel")["legacy"].status is Status.FAIL


# ---------------------------------------------------------------- the CLI
def test_cli_fills_the_placeholders_and_cleans_up(tmp_path, capsys):
    from mcp_tester.cli import main
    out = tmp_path / "report"
    code = main(["run", "--stdio", proxy_command("stdio", "http"), "--era", "modern", "--no-fuzz",
                 "--out", str(out), "--memory-max", "none", "--timeout", "3", "-q"])
    assert code == 0
    data = json.loads((out / "report.json").read_text())
    assert "{spy_url}" in data["target"]  # the report keeps the placeholder, so replay starts a new spy
    assert data["options"]["spy"].startswith("spy server (Streamable HTTP at http://127.0.0.1:")
    # Without --checks, only the intermediary checks run (the spy is lenient about the rest).
    assert {r["check_id"] for r in data["checks"]} == {"cancel.through-intermediary",
                                                       "cancel.through-intermediary.close-then-cancel"}
    (r,) = [r for r in data["checks"] if r["check_id"] == "cancel.through-intermediary"]
    assert r["status"] == "pass", r


def test_spy_rejects_malformed_envelopes_and_survives_deep_nesting(tmp_path):
    from mcp_tester.cli import main
    out = tmp_path / "report"
    code = main(["run", "--stdio", "{spy}", "--checks", "robust.deep-nesting", "jsonrpc.invalid-request*",
                 "jsonrpc.parse-error", "--no-fuzz", "--out", str(out), "--memory-max", "none", "-q"])
    data = json.loads((out / "report.json").read_text())
    assert not data["findings"], [(f["check_id"], f["message"]) for f in data["findings"]]
    assert code == 0
