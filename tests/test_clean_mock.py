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


_DOWNGRADE_SERVER = r'''
import json, sys
SUPPORTED = json.loads(sys.argv[1])
for line in sys.stdin:
    m = json.loads(line)
    if "id" not in m:
        continue
    def out(**kw):
        print(json.dumps({"jsonrpc": "2.0", "id": m["id"], **kw}), flush=True)
    if m["method"] == "server/discover":
        out(error={"code": -32022, "message": "Unsupported protocol version",
                   "data": {"supported": SUPPORTED, "requested": "2026-07-28"}})
    elif m["method"] == "initialize":
        out(result={"protocolVersion": "2025-11-25", "capabilities": {"tools": {}},
                    "serverInfo": {"name": "downgrade", "version": "0"}})
    elif m["method"] == "tools/list":
        out(result={"tools": [{"name": "slow", "inputSchema": {"type": "object"}}]})
    else:
        out(result={})
'''


@pytest.mark.parametrize("supported, eras", [
    (["2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25"], ["legacy"]),  # C# SDK, Stateful mode
    (["2026-07-28", "2025-11-25"], ["modern", "legacy"]),
])
def test_discover_downgrades_on_unsupported_version_with_only_legacy_versions(tmp_path, supported, eras):
    # -32022 to server/discover identifies a modern-aware server, but when every
    # version it supports is a legacy one the client retries with initialize:
    # the modern era is not served and the inventory comes from the legacy one.
    import json as _json
    import sys as _sys
    from mcp_tester.client.session import Target, discover_profile
    from mcp_tester.transport.stdio import StdioConfig
    script = tmp_path / "downgrade.py"
    script.write_text(_DOWNGRADE_SERVER)
    cmd = [_sys.executable, "-I", str(script), _json.dumps(supported)]
    prof = discover_profile(Target(StdioConfig(command=cmd, nice=None, memory_max=None), timeout=3.0,
                                   startup_timeout=10.0, quiet_period=0.3))
    assert prof.eras == eras
    if eras == ["legacy"]:
        assert [t["name"] for t in prof.tools] == ["slow"]
        assert any("retries with initialize" in n for n in prof.notes)
