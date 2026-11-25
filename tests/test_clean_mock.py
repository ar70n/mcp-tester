"""No false positives: the mock without bugs must pass every check, in every era."""

import pytest

from mcp_tester.report.model import Status

from conftest import run_mock


@pytest.mark.parametrize("era", ["modern", "legacy", "dual"])
def test_clean_mock_passes_all_checks(era):
    report = run_mock(era=era)
    expected_eras = {"modern": ["modern"], "legacy": ["legacy"], "dual": ["modern", "legacy"]}[era]
    assert report.profile.eras == expected_eras
    errors = [(r.check_id, r.era, r.notes) for r in report.results if r.status is Status.ERROR]
    assert not errors, errors
    findings = [(f.check_id, f.era, f.message) for f in report.all_findings()]
    assert not findings, findings


@pytest.mark.parametrize("era", ["modern", "legacy"])
def test_clean_mock_survives_fuzzing(era):
    report = run_mock(era=era, checks=["none"], fuzz=True, fuzz_examples=40)
    findings = [(f.check_id, f.message, f.extra.get("case")) for f in report.all_findings()]
    assert not findings, findings
    assert report.fuzz_stats and all(s["examples"] > 0 for s in report.fuzz_stats)
