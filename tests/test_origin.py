"""Telling the findings of an SDK from those of the server built on it."""

from __future__ import annotations

import json

import pytest

from conftest import run_mock
from mcp_tester.report.model import CheckResult, Finding, Severity, Status
from mcp_tester.report.origin import Baseline, attribute, choose, report_keys, shipped
from mcp_tester.report.writers import to_json, to_markdown, write_report
from mcp_tester.runner import RunReport


def _report(findings: list[tuple[str, str]], passed: tuple[str, ...] = ()) -> RunReport:
    report = RunReport(target="x", started="now")
    for check, message in findings:
        f = Finding(check, "t", Severity.SHOULD, "legacy", message)
        report.results.append(CheckResult(check, "t", "legacy", Status.FAIL, [f]))
    report.results += [CheckResult(c, "t", "legacy", Status.PASS) for c in passed]
    return report


SDK_FINDINGS = [("a.one", "tools/list returned code -32603 instead of -32602"), ("b.two", "ignored 'x'"),
                ("c.three", "ignored"), ("d.four", "wrong")]


def _baseline() -> Baseline:
    return Baseline("demo", "demo-sdk", "1.0", "stdio", report_keys(to_json(_report(SDK_FINDINGS))))


def test_findings_of_the_sdk_are_set_apart():
    own = ("c.three", "the server's own way to fail this check")
    report = _report([("a.one", "tools/list returned code -1 instead of -32602"), ("b.two", "ignored 'y'"),
                      *SDK_FINDINGS[2:], own])
    b = attribute(report, [_baseline()])
    assert b is not None and report.sdk["sdk"] == "demo-sdk"
    # another code or another quoted value is the same defect; another message is not
    assert [f.message for f in report.all_findings() if f.origin == "server"] == [own[1]]
    assert report.counts("sdk")["should"] == 4 and report.counts()["should"] == 5
    data = to_json(report)
    assert data["summary"]["findings_from_sdk"]["should"] == 4 and data["sdk"]["version"] == "1.0"
    md = to_markdown(report)
    assert "| SHOULD violation | 1 | 4 |" in md and "## From the SDK (`demo-sdk`)" in md
    assert "### 1. [SHOULD violation] `c.three`" in md and "### 2." not in md


def test_another_sdk_is_not_recognised():
    # half of the baseline's checks pass here: this is not that SDK
    report = _report(SDK_FINDINGS[:2], passed=("c.three", "d.four"))
    assert attribute(report, [_baseline()]) is None
    assert report.sdk is None and all(f.origin == "server" for f in report.all_findings())
    # ...and two checks are too few to tell, unless the user says so
    report = _report(SDK_FINDINGS[:2])
    assert attribute(report, [_baseline()]) is None
    assert attribute(report, [_baseline()], explicit=True) is not None
    assert all(f.origin == "sdk" for f in report.all_findings())


def test_the_baseline_that_explains_most_wins():
    small = Baseline("small", "small-sdk", "1", "stdio", report_keys(to_json(_report(SDK_FINDINGS[:3]))))
    report = _report(SDK_FINDINGS)
    assert attribute(report, [small, _baseline()]).name == "demo"


def test_origin_validation_is_the_servers_job():
    data = to_json(_report([("http.origin", "no DNS-rebinding protection"), *SDK_FINDINGS]))
    assert "http.origin" not in {k[1] for k in report_keys(data)}


def test_shipped_baselines_load():
    from mcp_tester.checks import REGISTRY
    names = {(b.name, b.transport) for b in shipped()}
    assert names == {(n, t) for n in ("typescript-v1", "typescript-v2", "python") for t in ("stdio", "http")}
    for b in shipped():
        assert len(b.failed_checks()) >= 3
        for _, check in b.failed_checks():
            assert check in REGISTRY or check.startswith(("fuzz.", "jsonrpc.", "http.", "stdio.")), check


def test_choose(tmp_path):
    assert {b.name for b in choose("auto", "http")} == {"typescript-v1", "typescript-v2", "python"}
    assert [b.name for b in choose("python", "stdio")] == ["python"]
    with pytest.raises(SystemExit):
        choose("cobol", "stdio")
    report = _report(SDK_FINDINGS)
    write_report(report, tmp_path)  # the report.json of any reference server will do
    (b,) = choose(str(tmp_path / "report.json"), "stdio")
    assert b.keys == _baseline().keys
    (tmp_path / "b.json").write_text(json.dumps(b.to_dict()))
    assert choose(str(tmp_path / "b.json"), "stdio")[0].keys == b.keys


@pytest.mark.parametrize("bugs", [["no-parse-error"], ["no-parse-error", "unknown-tool-success", "bad-pagination"]])
def test_a_server_without_sdk_keeps_its_findings(bugs):
    report = run_mock(era="legacy", bugs=bugs)
    assert report.all_findings()
    assert attribute(report, choose("auto", "stdio")) is None
