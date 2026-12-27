"""Scoring of upstream violations: how likely, how bad, read or write."""

from __future__ import annotations

import json
import time
import types

import pytest

from mcp_tester.upstream import fakeapi, runner
from mcp_tester.upstream.audit import AuditCall, operations
from mcp_tester.upstream.runner import CallResult, ScenarioResult, UpstreamConfig, declared_wait, write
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


@pytest.mark.parametrize("text, seconds", [
    ("Streams a job. Polls for up to 5 minutes.", 300),
    ("Polls /stream/{jobId} and collects chunks until the status is COMPLETED, FAILED, CANCELLED, or TIMED_OUT, "
     "for up to 5 minutes. If the budget expires first, returns the chunks collected so far", 300),
    ("Waits at most 25 seconds, then returns", 25),
    ("Run and wait. Timeout is 90000 ms by default", 90),
    ("Blocks until the job ends (max 2 min). Keeps 10 minutes of logs.", 120),
    ("Transcribe up to 5 minutes of audio", 0),
    ("Refreshes tokens that expire within 5 minutes", 0),
    ("Wait for the job. Results are kept for 30 minutes", 0),
    ("List pods created in the last 10 minutes", 0),
    (None, 0),
])
def test_the_wait_that_a_description_announces(text, seconds):
    assert declared_wait(text) == seconds


class _Conn:
    """Answers the tools in ``answers`` when they are waited for; never the others."""

    def __init__(self, answers=()):
        self.answers, self.sent, self.most, self.client = answers, {}, 0, self
        self._t0, self.start = 0.0, time.monotonic()

    def build(self, method, params):
        return {"id": len(self.sent), "tool": params["name"]}

    def send(self, msg):
        self.sent[msg["id"]] = msg["tool"]

    def wait_response(self, mid, timeout):
        if self.sent[mid] not in self.answers:
            time.sleep(timeout)
            return None
        return types.SimpleNamespace(kind="response", result={"content": []}, raw="{}", t=self.start)

    def status(self):
        return types.SimpleNamespace(alive=True)


def test_an_announced_wait_is_not_a_hang(monkeypatch):
    monkeypatch.setattr(runner, "DECLARED_PATIENCE", 0.1)
    cfg = UpstreamConfig("i", [], "generic", {}, None, [], hang_timeout=0.4)
    cfg.tool_defs = {"stream": {"description": "Polls for up to 5 minutes"}, "stuck": {"description": "Gets a job"}}
    calls = runner.call_together(cfg, _Conn(["ok"]), [("stream", {}), ("stuck", {}), ("ok", {})], "success", "control", None)
    assert [(c.tool, [k for k, _ in c.problems]) for c in calls] == [
        ("stream", ["declared-wait"]), ("stuck", ["hang"]), ("ok", [])]
    assert triage([("declared-wait", "stall", "t", "x")], {"t": "read"})[0].verdict == "info"
    start = time.monotonic()  # alone, it does not make the scenario wait for the hang timeout
    runner.call_together(cfg, _Conn(), [("stream", {})], "success", "control", None)
    assert time.monotonic() - start < 0.3


def test_a_server_blocked_by_one_call_is_told_from_tools_that_hang():
    from mcp_tester.upstream.runner import blocked_calls

    def hung(*names):
        return [CallResult(n, {}, "hang", 20.0, problems=[("hang", "x")]) for n in names]
    kind, detail = blocked_calls(hung("a", "b", "c", "d"), 1, set())
    assert kind == "blocked-server" and "4 calls hang but only 1 request" in detail
    assert blocked_calls(hung("a", "b", "c", "d"), 4, set()) is None  # each sent its request
    assert blocked_calls(hung("a", "b"), 1, set()) is None  # too few to tell
    calls = hung("a", "b", "c", "local")
    assert "also local" in blocked_calls(calls, 1, {"local"})[1]
    assert calls[-1].problems == []  # it waits for the others: not a hang of its own
    assert verdict(score("blocked-server", "stall", "-")) == "report"


def test_a_crash_is_of_the_tool_that_causes_it():
    from types import SimpleNamespace

    from mcp_tester.upstream.runner import one_by_one

    class Server:
        """Tool "bad" kills it; the rest answer."""
        starts = 0

        def restart(self):
            self.starts, self.dead, self.conn = self.starts + 1, False, self
            self.client = self
            self.transcript = SimpleNamespace(stderr=lambda: ["node:events:485", "Error: ENOENT: no such file", "  at x"])
            return True

        def status(self):
            return SimpleNamespace(alive=not self.dead, describe=lambda: "exited with code 1")

        def build(self, method, params):
            return {"id": 1, **params}

        def send(self, msg):
            self.dead = msg["name"] == "bad"

        def wait_response(self, mid, timeout):
            if self.dead:
                return None
            return SimpleNamespace(kind="response", raw="{}", result={"isError": True, "content": []})

    server = Server()
    cfg = UpstreamConfig(image="x", command=[], profile="generic", env={}, secret=None, hosts=[])
    calls = one_by_one(cfg, server, [("a", {}), ("bad", {}), ("b", {})], "tool-error", "status", None, settle=0)
    assert [(c.tool, c.outcome, [k for k, _ in c.problems]) for c in calls] == [
        ("a", "tool-error", []), ("bad", "crash", ["crash"]), ("b", "tool-error", [])]
    assert "ENOENT" in calls[1].text and server.starts == 2
