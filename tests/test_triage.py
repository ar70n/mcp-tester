"""Scoring of upstream violations: how likely, how bad, read or write."""

from __future__ import annotations

import json

from mcp_tester.upstream import fakeapi
from mcp_tester.upstream.audit import AuditCall, operations
from mcp_tester.upstream.runner import CallResult, ScenarioResult, UpstreamConfig, write
from mcp_tester.upstream.triage import LIKELIHOOD, classify_tools, score, tool_access, triage, verdict


def _req(method: str, path: str) -> dict:
    return {"method": method, "path": path, "host": "api.test", "headers": {}, "body": ""}


def test_every_scenario_has_a_likelihood():
    assert {s for s in LIKELIHOOD if not s.startswith("audit/")} == set(fakeapi.SCENARIOS)


def test_access_comes_from_what_the_tool_sends():
    assert tool_access({"name": "x"}, [_req("GET", "/emails")], []) == "read"
    # one write among reads is a write, and the request beats the annotation
    lying = {"name": "get-thing", "annotations": {"readOnlyHint": True}}
    assert tool_access(lying, [_req("GET", "/a"), _req("DELETE", "/a/1")], []) == "write"


def test_a_tool_that_only_got_to_read_is_still_a_write():
    lookup = [_req("GET", "/agents/1")]
    assert tool_access({"name": "detach_agent_tool"}, lookup, []) == "write"
    assert tool_access({"name": "send-stats", "annotations": {"readOnlyHint": True}}, lookup, []) == "read"


def test_access_of_a_post():
    assert tool_access({"name": "web_search"}, [_req("POST", "/search")], []) == "read"
    assert tool_access({"name": "send-email"}, [_req("POST", "/emails")], []) == "write"
    assert tool_access({"name": "emails"}, [_req("POST", "/v1/emails")], []) == "write"  # nothing says it reads
    assert tool_access({"name": "acme"}, [_req("POST", "/v1/query")], []) == "read"
    # "account" contains "count" and "widget" contains "get": whole words only
    assert tool_access({"name": "account_widget"}, [_req("POST", "/v1/accounts")], []) == "write"
    ops = operations({"paths": {"/things": {"post": {"operationId": "listThings"}}}})
    assert tool_access({"name": "things"}, [_req("POST", "/things")], ops) == "read"


def test_access_without_requests():
    assert tool_access({"name": "x", "annotations": {"readOnlyHint": False}}, [], []) == "write"
    assert tool_access({"name": "listDomains"}, [], []) == "read"
    assert tool_access({"name": "frobnicate"}, [], []) == "unknown"


def test_scores_put_ordinary_failures_first():
    assert verdict(score("crash", "500-html", "read")) == "report"
    assert verdict(score("silent-failure", "503-json", "write")) == "report"
    assert verdict(score("silent-failure", "503-json", "read")) == "check"
    assert verdict(score("hang", "stall", "write")) == "check"
    assert verdict(score("hang", "trickle", "read")) == "theoretical"
    assert verdict(score("silent-failure", "json-empty-object", "write")) == "theoretical"
    assert verdict(score("silent-failure", "empty-body", "write")) == "theoretical"
    assert verdict(score("cross-session-credential", "audit/isolation", "-")) == "report"
    assert verdict(score("direct-fetch", "audit/ssrf", "read")) == "info"


def test_hangs_are_split_by_access_with_different_advice():
    found = [("hang", "stall", t, "no answer within 60s") for t in ("list-emails", "get-email", "send-email")]
    groups = triage(found, {"list-emails": "read", "get-email": "read", "send-email": "write"})
    by = {g.access: g.to_dict() for g in groups}
    assert by["read"]["tools"] == ["list-emails", "get-email"] and by["read"]["count"] == 2
    assert "idempotency" in by["write"]["advice"] and "safe to time out" in by["read"]["advice"]


def test_load_scenarios_ask_for_a_single_tool():
    (g,) = triage([("crash", "many-results", "*", "server not answering ping")], {})
    assert g.verdict == "check" and "--tool" in g.to_dict()["advice"]


def test_report_has_the_triage(tmp_path):
    send = {"name": "send-email"}
    call = CallResult("send-email", {}, "result", 0.1, "sent", problems=[("silent-failure", "reported as success")])
    cfg = UpstreamConfig(image="img", command=["x"], profile="generic", env={}, secret=None, hosts=[],
                         tool_defs={"send-email": send})
    audit = [AuditCall("send-email", "plain", {}, "result", [_req("POST", "/emails")])]
    write(cfg, [ScenarioResult("500-html", "status", "tool-error", [call], True, "running", [])], tmp_path, audit)
    data = json.loads((tmp_path / "upstream.json").read_text("utf-8"))
    assert data["tool_access"] == {"send-email": "write"}
    assert data["triage"][0]["verdict"] == "report" and data["triage"][0]["score"] == 6
    md = (tmp_path / "upstream.md").read_text("utf-8")
    assert "| 6 | report | silent-failure (1) | write | `send-email` |" in md
    assert classify_tools({"send-email": send}, audit, None) == {"send-email": "write"}


def test_a_dead_workers_runtime_is_not_a_crash_of_the_project():
    from mcp_tester.upstream.runner import runtime_crash
    calls = [CallResult("a", {}, "crash", 1.0, problems=[("crash", "x")]),
             CallResult("b", {}, "result", 1.0, problems=[("silent-failure", "y")])]
    problems = [("crash", "x"), ("key-on-redirect", "z")]
    runtime_crash(calls, problems, "Fatal uncaught")
    assert problems == [("key-on-redirect", "z"), ("runtime-crash", "Fatal uncaught; calls lost: a")]
    assert [c.problems for c in calls] == [[], [("silent-failure", "y")]]
    assert verdict(score("runtime-crash", "gzip-garbage", "read")) == "theoretical"
    assert verdict(score("runtime-crash", "500-html", "read")) == "check"  # an ordinary answer: worth a second run


def test_a_slow_answer_is_only_informational():
    g = triage([("slow-answer", "stall", "t", "answered after 60s")], {"t": "read"})[0]
    assert g.verdict == "info" and "--hang-timeout" in g.to_dict()["advice"]
