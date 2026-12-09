"""No false negatives: every deliberate bug of the mock is detected by the
check(s) designed for it. Each case runs only the relevant checks."""

import pytest

from mcp_tester.checks import RunConfig
from mcp_tester.report.model import Severity

from conftest import finding_ids, run_mock

# bug -> (era of the mock, checks to run, check ids of which at least one must fail)
CASES = {
    "stdout-pollution": ("modern", ["discover.result"], {"stdio.stdout-only-mcp"}),
    "split-read": ("modern", ["stdio.framing"], {"stdio.framing"}),
    "no-exit-on-eof": ("modern", ["stdio.exit-on-eof"], {"stdio.exit-on-eof"}),
    "server-request": ("modern", ["tools.list-shape"], {"stdio.no-server-requests"}),
    "no-parse-error": ("modern", ["jsonrpc.parse-error"], {"jsonrpc.parse-error"}),
    "wrong-code-unknown-method": ("modern", ["jsonrpc.method-not-found"], {"jsonrpc.method-not-found"}),
    "malformed-error": ("modern", ["jsonrpc.method-not-found"], {"jsonrpc.message-shape", "jsonrpc.method-not-found"}),
    "wrong-id": ("modern", ["tools.list-shape"], {"jsonrpc.response-id-matches"}),
    "duplicate-response": ("modern", ["tools.list-shape"], {"jsonrpc.single-response"}),
    "respond-to-notifications": ("modern", ["jsonrpc.notifications-no-response"],
                                 {"jsonrpc.notifications-no-response"}),
    "drop-extra-fields": ("modern", ["robust.extra-fields"], {"robust.extra-fields"}),
    "concurrency-mixup": ("modern", ["jsonrpc.concurrent-requests"],
                          {"jsonrpc.concurrent-requests", "jsonrpc.single-response", "jsonrpc.response-id-matches"}),
    "crash-on-surrogate": ("modern", ["robust.unicode"], {"robust.unicode"}),
    "crash-on-deep-nesting": ("modern", ["robust.deep-nesting"], {"robust.deep-nesting"}),
    "crash-on-invalid-args": ("modern", ["tools.call-schema-violations"], {"tools.call-schema-violations"}),
    "bad-pagination": ("modern", ["pagination.invalid-cursor"], {"pagination.invalid-cursor"}),
    "cancel-crash": ("modern", ["cancel.ignored-when-invalid"], {"cancel.ignored-when-invalid"}),
    "missing-result-type": ("modern", ["result.result-type"], {"result.result-type"}),
    "missing-cache-hints": ("modern", ["cache.hints"], {"cache.hints"}),
    "accept-unsupported-version": ("modern", ["version.unsupported"], {"version.unsupported"}),
    "accept-missing-meta": ("modern", ["meta.required-fields"], {"meta.required-fields"}),
    "era-flip": ("dual", ["era.notification-keeps-era"], {"era.notification-keeps-era"}),
    "invalid-input-schema": ("modern", ["tools.input-schema-valid"], {"tools.input-schema-valid"}),
    "invalid-output": ("modern", ["tools.call-valid"], {"tools.call-valid"}),
    "unknown-tool-success": ("modern", ["tools.call-unknown"], {"tools.call-unknown"}),
    "ignore-cancel": ("modern", ["cancel.in-flight"], {"cancel.in-flight"}),
    "head-of-line": ("modern", ["concurrency.no-head-of-line-blocking"], {"concurrency.no-head-of-line-blocking"}),
    "legacy-echo-version": ("legacy", ["legacy.version-negotiation"], {"legacy.version-negotiation"}),
    "crash-before-initialized": ("legacy", ["legacy.request-before-initialized"],
                                 {"legacy.request-before-initialized"}),
}

CRASHES = {"crash-on-surrogate", "crash-on-deep-nesting", "crash-on-invalid-args", "bad-pagination", "cancel-crash",
           "crash-before-initialized"}


@pytest.mark.parametrize("bug", sorted(CASES))
def test_bug_is_detected(bug):
    era, checks, expected = CASES[bug]
    report = run_mock(era=era, bugs=[bug], checks=checks, run_era="auto")
    found = finding_ids(report)
    assert found & expected, f"{bug}: expected one of {expected}, got {found}"
    for f in report.all_findings():
        if f.check_id in expected:
            assert f.reproducer is not None and f.reproducer.sent, "every finding carries a reproducer"
    if bug in CRASHES:
        assert any(f.severity is Severity.CRASH for f in report.all_findings()), "crash must be graded as crash"


def test_all_mock_bugs_are_covered():
    import importlib.util
    from conftest import MOCK
    spec = importlib.util.spec_from_file_location("buggy_server", MOCK)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    # http-*: tests/test_http.py; resume-* (HTTP only): tests/test_resume.py
    stdio_bugs = {b for b in mod.BUGS if not b.startswith(("http-", "resume-"))}
    assert stdio_bugs == set(CASES) | {"hang-on-big-int"}  # the hang is covered by the fuzz test


def test_excluded_tools_are_never_called():
    report = run_mock(bugs=["crash-on-invalid-args"], checks=["tools.call-schema-violations"],
                      config=RunConfig(exclude_tools=["add"]))
    assert "tools.call-schema-violations" not in finding_ids(report)
