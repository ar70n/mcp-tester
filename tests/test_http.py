"""Streamable HTTP: no false positives on the clean mock (checks and fuzzing,
every era) and no false negatives on its HTTP-specific seeded bugs, plus the
generic bugs that make sense over HTTP."""

import importlib.util

import pytest

from mcp_tester.report.model import Severity, Status
from mcp_tester.report.reproducer import replay
from mcp_tester.transport.http import stop_all_servers

from conftest import MOCK, finding_ids, mock_http_target, run_mock


@pytest.mark.parametrize("era", ["modern", "legacy", "dual"])
def test_http_clean_mock_passes_all_checks(era):
    report = run_mock(era=era, transport="http")
    expected_eras = {"modern": ["modern"], "legacy": ["legacy"], "dual": ["modern", "legacy"]}[era]
    assert report.profile.eras == expected_eras
    errors = [(r.check_id, r.era, r.notes) for r in report.results if r.status is Status.ERROR]
    assert not errors, errors
    ran = {r.check_id for r in report.results if r.status is Status.PASS}
    assert any(c.startswith("http.") for c in ran)
    findings = [(f.check_id, f.era, f.message) for f in report.all_findings()]
    assert not findings, findings


@pytest.mark.parametrize("era", ["modern", "legacy"])
def test_http_clean_mock_survives_fuzzing(era):
    report = run_mock(era=era, checks=["none"], fuzz=True, fuzz_examples=40, transport="http")
    findings = [(f.check_id, f.message, f.extra.get("case")) for f in report.all_findings()]
    assert not findings, findings
    assert report.fuzz_stats and all(s["examples"] > 0 for s in report.fuzz_stats)


# bug -> (era of the mock, checks to run, check ids of which at least one must fail)
HTTP_CASES = {
    "http-no-origin-check": ("modern", ["http.origin"], {"http.origin"}),
    "http-no-header-validation": ("modern", ["http.header-mismatch"], {"http.header-mismatch"}),
    "http-mismatch-200": ("modern", ["http.header-mismatch"], {"http.header-mismatch"}),
    "http-base64-literal": ("modern", ["http.name-header-base64"], {"http.name-header-base64"}),
    "http-version-header-optional": ("modern", ["http.version-header-missing"], {"http.version-header-missing"}),
    "http-unsupported-version-200": ("modern", ["http.unsupported-version"], {"http.unsupported-version"}),
    "http-method-not-found-200": ("modern", ["http.method-not-found-404"], {"http.method-not-found-404"}),
    "http-removed-methods-served": ("modern", ["http.removed-methods-404"], {"http.removed-methods-404"}),
    "http-notification-200": ("modern", ["http.notification-accepted"], {"http.notification-accepted"}),
    "http-500-on-bad-json": ("modern", ["http.malformed-body"], {"http.malformed-body", "http.no-5xx"}),
    "http-batch": ("modern", ["http.batch"], {"http.batch"}),
    "http-wrong-content-type": ("modern", ["tools.list-shape"], {"http.response-content-type"}),
    "http-sse-malformed": ("modern", ["tools.list-shape"], {"http.sse-well-formed"}),
    "http-empty-200": ("modern", ["tools.list-shape"], {"http.request-gets-response"}),
    "http-sse-when-json-only": ("modern", ["http.request-content-type"], {"http.request-content-type"}),
    "http-get-200": ("modern", ["http.old-traffic"], {"http.old-traffic"}),
    "http-session-mint-modern": ("modern", ["http.old-traffic"], {"http.old-traffic"}),
    "http-crash-on-huge-body": ("modern", ["http.huge-body"], {"http.huge-body"}),
    "http-legacy-unknown-session-200": ("legacy", ["http.legacy-session"], {"http.legacy-session"}),
    "http-legacy-no-delete": ("legacy", ["http.legacy-session"], {"http.legacy-session"}),
    "http-legacy-version-ignored": ("legacy", ["http.legacy-version-header"], {"http.legacy-version-header"}),
    "http-legacy-get-404": ("legacy", ["http.legacy-get"], {"http.legacy-get"}),
    "http-cross-client-cancel": ("modern", ["cancel.cross-client"], {"cancel.cross-client"}),
}

# Generic (transport-independent) bugs, detected over HTTP too.
GENERIC_CASES = {
    "wrong-code-unknown-method": ("modern", ["jsonrpc.method-not-found"], {"jsonrpc.method-not-found"}),
    "malformed-error": ("modern", ["jsonrpc.method-not-found"], {"jsonrpc.message-shape", "jsonrpc.method-not-found"}),
    "wrong-id": ("modern", ["tools.list-shape"], {"jsonrpc.response-id-matches"}),
    "duplicate-response": ("modern", ["tools.list-shape"], {"jsonrpc.single-response"}),
    "server-request": ("modern", ["tools.list-shape"], {"http.no-server-requests"}),
    "respond-to-notifications": ("modern", ["jsonrpc.notifications-no-response"],
                                 {"jsonrpc.notifications-no-response", "http.notification-202"}),
    "drop-extra-fields": ("modern", ["robust.extra-fields"], {"robust.extra-fields"}),
    "crash-on-surrogate": ("modern", ["robust.unicode"], {"robust.unicode"}),
    "crash-on-deep-nesting": ("modern", ["robust.deep-nesting"], {"robust.deep-nesting"}),
    "crash-on-invalid-args": ("modern", ["tools.call-schema-violations"], {"tools.call-schema-violations"}),
    "bad-pagination": ("modern", ["pagination.invalid-cursor"], {"pagination.invalid-cursor"}),
    "cancel-crash": ("modern", ["cancel.ignored-when-invalid"], {"cancel.ignored-when-invalid"}),
    "missing-result-type": ("modern", ["result.result-type"], {"result.result-type"}),
    "missing-cache-hints": ("modern", ["cache.hints"], {"cache.hints"}),
    "accept-unsupported-version": ("modern", ["version.unsupported"], {"version.unsupported"}),
    "accept-missing-meta": ("modern", ["meta.required-fields"], {"meta.required-fields"}),
    "invalid-input-schema": ("modern", ["tools.input-schema-valid"], {"tools.input-schema-valid"}),
    "invalid-output": ("modern", ["tools.call-valid"], {"tools.call-valid"}),
    "unknown-tool-success": ("modern", ["tools.call-unknown"], {"tools.call-unknown"}),
    "head-of-line": ("modern", ["concurrency.no-head-of-line-blocking"], {"concurrency.no-head-of-line-blocking"}),
    "legacy-echo-version": ("legacy", ["legacy.version-negotiation"], {"legacy.version-negotiation"}),
    "crash-before-initialized": ("legacy", ["legacy.request-before-initialized"],
                                 {"legacy.request-before-initialized"}),
}
# Not meaningful over HTTP: stdio framing/stdout/EOF, per-process era pinning,
# shared-state races and notification-based cancellation of a closed stream.
NOT_HTTP = {"stdout-pollution", "split-read", "no-exit-on-eof", "no-parse-error", "era-flip", "concurrency-mixup",
            "ignore-cancel", "hang-on-big-int"}
CRASHES = {"crash-on-surrogate", "crash-on-deep-nesting", "crash-on-invalid-args", "bad-pagination", "cancel-crash",
           "crash-before-initialized", "http-crash-on-huge-body"}


@pytest.mark.parametrize("bug", sorted(HTTP_CASES) + sorted(GENERIC_CASES))
def test_http_bug_is_detected(bug):
    era, checks, expected = HTTP_CASES.get(bug) or GENERIC_CASES[bug]
    report = run_mock(era=era, bugs=[bug], checks=checks, transport="http")
    found = finding_ids(report)
    assert found & expected, f"{bug}: expected one of {expected}, got {found}"
    for f in report.all_findings():
        if f.check_id in expected:
            assert f.reproducer is not None and f.reproducer.sent and f.reproducer.transport == "http"
    if bug in CRASHES:
        assert any(f.severity is Severity.CRASH for f in report.all_findings()), "crash must be graded as crash"


def test_every_mock_bug_is_classified_for_http():
    spec = importlib.util.spec_from_file_location("buggy_server", MOCK)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert set(mod.BUGS) == set(HTTP_CASES) | set(GENERIC_CASES) | NOT_HTTP


def test_http_reproducer_replays_a_crash():
    report = run_mock(bugs=["cancel-crash"], checks=["cancel.ignored-when-invalid"], transport="http")
    f = next(f for f in report.all_findings() if f.severity is Severity.CRASH)
    assert f.reproducer.transport == "http" and "curl" in (f.reproducer.shell() or "")
    try:
        out = replay(f.reproducer, mock_http_target(bugs=["cancel-crash"]), wait_after=0.5)
    finally:
        stop_all_servers()
    assert out["alive"] is False
