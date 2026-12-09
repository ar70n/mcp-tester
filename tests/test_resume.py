"""Reconnection and resumability (2025-11-25 Streamable HTTP): the resume.*
checks against the mock with resumable streams (no false positives), against
the conformant ways of not resuming (skipped, never failed), against a server
that closes the connection after each event (the client polls), and against
each seeded resumability bug (exactly its check fails)."""

from __future__ import annotations

import importlib.util

import pytest

from mcp_tester.checks import RunConfig
from mcp_tester.report.model import Severity, Status
from mcp_tester.transport.http import SSEParser

from conftest import MOCK, run_mock

CHECKS = ["resume.*"]
IDS = ["resume.replay-after-last-event-id", "resume.no-cross-stream-replay", "resume.no-reroute-while-broken",
       "resume.no-cross-session-replay", "resume.event-id-unique", "resume.session-terminated-404"]
# The mock's sleep tool reports progress every 0.4 s: 2 s gives five events.
CONFIG = RunConfig(slow_tool=("sleep", {"seconds": 2}))


def run(era="legacy", resumable="full", bugs=(), checks=CHECKS):
    return run_mock(era=era, bugs=bugs, checks=checks, transport="http", resumable=resumable, config=CONFIG)


def statuses(report, era="legacy") -> dict[str, Status]:
    return {r.check_id: r.status for r in report.results if r.era == era}


def no_findings(report):
    findings = [(f.check_id, f.era, f.message) for f in report.all_findings()]
    assert not findings, findings
    errors = [(r.check_id, r.notes) for r in report.results if r.status is Status.ERROR]
    assert not errors, errors


# ----------------------------------------------------- no false positives
@pytest.mark.parametrize("era", ["legacy", "dual"])
def test_resumable_mock_passes(era):
    report = run(era)
    no_findings(report)
    assert statuses(report) == dict.fromkeys(IDS, Status.PASS), [(r.check_id, r.notes) for r in report.results]
    if era == "dual":
        # 2026-07-28 has no resumability (nor GET, nor sessions): legacy era only.
        assert set(statuses(report, "modern").values()) == {Status.SKIP}


def test_polling_server_passes():
    """2025-11-25: the server closes the connection after its first events
    (with a retry field) and the client reconnects with Last-Event-ID until
    the response; the cut stream is then cut after its priming event."""
    report = run(resumable="poll")
    no_findings(report)
    assert statuses(report) == dict.fromkeys(IDS, Status.PASS)
    replay = next(r for r in report.results if r.check_id == IDS[0])
    assert any("(a priming event)" in n for n in replay.notes), replay.notes


@pytest.mark.parametrize("resumable, why", [
    (None, "attaches no id"),  # no event ids at all
    ("ids-only", "replayed nothing"),  # ids, but GET + Last-Event-ID opens a new stream
    ("no-get", "got HTTP 405"),  # ids, but GET is not offered
])
def test_servers_that_do_not_resume_are_skipped(resumable, why):
    report = run(resumable=resumable)
    no_findings(report)
    st = statuses(report)
    for check_id in [c for c in IDS if c != "resume.event-id-unique"]:
        assert st[check_id] is Status.SKIP, (check_id, st)
        notes = next(r.notes for r in report.results if r.check_id == check_id)
        assert any(why in n or "does not replay" in n for n in notes), notes
    # Unique ids are checked whenever there are ids, resumption or not.
    assert st["resume.event-id-unique"] is (Status.SKIP if resumable is None else Status.PASS)


def test_polling_server_passes_every_check():
    """The transport polls a stream the server closed after an event with an
    id (2025-11-25), so no check mistakes that for an unanswered request."""
    report = run_mock(era="legacy", transport="http", resumable="poll", config=CONFIG)
    no_findings(report)
    assert sum(r.status is Status.PASS for r in report.results) > 20


# ----------------------------------------------------- no false negatives
# bug -> (the check that must fail, severity, words in its message)
RESUME_CASES = {
    "resume-ignore-last-event-id": ("resume.replay-after-last-event-id", Severity.SHOULD,
                                    "1 notification(s) again"),
    "resume-replay-gap": ("resume.replay-after-last-event-id", Severity.SHOULD, "lost 1 progress notification"),
    "resume-no-live-after-replay": ("resume.replay-after-last-event-id", Severity.MUST,
                                    "never delivered the response"),
    "resume-duplicate-event-id": ("resume.event-id-unique", Severity.MUST, "given to more than one event"),
    "resume-cross-stream": ("resume.no-cross-stream-replay", Severity.MUST, "B is answered twice"),
    "resume-serve-terminated-session": ("resume.session-terminated-404", Severity.MUST,
                                        "instead of 404, while POSTs on that session do get 404"),
    "resume-shared-store-by-request-id": ("resume.no-cross-session-replay", Severity.MUST,
                                          "progress notification(s) of client B"),
    "resume-cancel-on-disconnect": ("resume.replay-after-last-event-id", Severity.SHOULD,
                                    "treated the disconnection as the client cancelling the call"),
    "resume-reroute-while-broken": ("resume.no-reroute-while-broken", Severity.SHOULD,
                                    "never reached A's resumed stream"),
}


@pytest.mark.parametrize("bug", sorted(RESUME_CASES))
def test_resume_bug_is_detected(bug):
    check_id, severity, words = RESUME_CASES[bug]
    report = run(bugs=[bug])
    st = statuses(report)
    assert st[check_id] is Status.FAIL, [(r.check_id, r.notes) for r in report.results]
    others = {c: s for c, s in st.items() if c != check_id}
    assert set(others.values()) == {Status.PASS}, others
    findings = report.all_findings()
    assert {f.check_id for f in findings} == {check_id}, [(f.check_id, f.message) for f in findings]
    # The passive form of resume.event-id-unique may echo it from other checks.
    (f,) = [f for f in findings if f.source != "invariant"]
    assert f.severity is severity and words in f.message, (f.severity, f.message)
    assert f.reproducer is not None and f.reproducer.transport == "http"
    resumes = [s for s in f.reproducer.sent if s.http and s.http["method"] == "GET"
               and any(k.lower() == "last-event-id" for k, _ in s.http["headers"])]
    if check_id != "resume.event-id-unique":
        assert resumes, "the reproducer must contain the GET with Last-Event-ID"


def test_every_resume_bug_is_covered():
    spec = importlib.util.spec_from_file_location("buggy_server", MOCK)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert set(RESUME_CASES) == {b for b in mod.BUGS if b.startswith("resume-")}


# ------------------------------------------------------------- SSE parsing
def feed(lines):
    p = SSEParser()
    return [ev for ev in (p.feed(line) for line in lines) if ev is not None]


def test_sse_last_event_id_persists_and_id_field_marks_own_ids():
    evs = feed(["id: a-1", "data: x", "", "data: y", "", "id: a-2", "data: z", ""])
    assert [(e["id"], e["id_field"]) for e in evs] == [("a-1", True), ("a-1", False), ("a-2", True)]


def test_sse_priming_event_and_comments():
    # A priming event (id and empty data) is an event; comments and lone blank
    # lines after it are not (they used to produce empty events once an id was seen).
    evs = feed(["id: p-1", "data: ", "", ": keep-alive", "", "", "retry: 200", ""])
    assert [(e["id"], e["id_field"], e["has_data"], e["retry"]) for e in evs] == [
        ("p-1", True, True, None), ("p-1", False, False, "200")]


def test_sse_id_with_null_is_ignored():
    evs = feed(["id: ok", "data: 1", "", "id: bad\x00", "data: 2", ""])
    assert [(e["id"], e["id_field"]) for e in evs] == [("ok", True), ("ok", False)]


def test_event_id_uniqueness_is_checked_passively():
    """resume.event-id-unique also runs as a global invariant: repeated event
    ids are reported while running any other check over HTTP (here, the
    control call of the replay check), with no extra requests."""
    report = run(bugs=["resume-duplicate-event-id"], checks=["resume.replay-after-last-event-id"])
    assert statuses(report) == {"resume.replay-after-last-event-id": Status.PASS}
    (f,) = report.all_findings()
    assert (f.check_id, f.source, f.severity) == ("resume.event-id-unique", "invariant", Severity.MUST)
    assert f.extra["observed_during"] == "resume.replay-after-last-event-id"
    assert "on 2 events" in f.observed, f.observed

