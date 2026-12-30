"""Arguments that get a tool past its own validation, up to the API."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from mcp_tester.upstream.audit import INJECT, SSRF_URL, injected_args, ssrf_args
from mcp_tester.upstream.reach import Reach, candidates, check_shared, described_value, envelope, find_arguments, markdown
from mcp_tester.upstream.runner import minimal_args

SLUG = {"type": "string", "description": 'The project slug from the list tool (e.g., "gh/organization/project").'}
URL = {"type": "string", "description": "Any of these formats:\n- By name: https://app.vendor.test/:org/:project\n"
                                        "- Project URL: https://app.vendor.test/gh/organization/project?branch=b\n"}
EITHER = {"type": "object", "properties": {"projectSlug": SLUG, "projectURL": URL, "branch": {"type": "string"}}}
WRAPPED = {"type": "object", "properties": {"params": EITHER}}


@pytest.mark.parametrize("name,schema,value", [
    ("projectSlug", SLUG, "gh/organization/project"),
    ("projectURL", URL, "https://app.vendor.test/gh/organization/project?branch=b"),
    ("workflowId", {"description": "An UUID. An example workflowId is a12145c5-90f8-4cc9-98f2-36cb85db9e4b"},
     "a12145c5-90f8-4cc9-98f2-36cb85db9e4b"),
    ("startDate", {"description": 'YYYY-MM-DD or natural language. For example: "yesterday"'}, "2026-01-01"),
    ("projectID", {"format": "uuid"}, "123e4567-e89b-12d3-a456-426614174000"),
    ("region", {"examples": ["us-east-1"], "description": "x"}, "us-east-1"),
    ("outputDir", {"description": 'Must be inside the home. System paths (e.g. "/etc", "~/.ssh") are rejected.'}, "/tmp"),
    ("root", {"description": 'For example: "/home/user/x". Hidden ones are rejected.'}, "/home/user/x"),
    ("note", {"description": "A note, like the user's own words, isn't 'special'"}, None),
    ("query", {"description": "What to search"}, None),
])
def test_values_come_from_descriptions(name, schema, value):
    assert described_value(name, schema) == value


def test_candidates_fill_optional_arguments_inside_an_envelope():
    assert envelope(WRAPPED) == "params" and envelope(EITHER) is None
    assert minimal_args(WRAPPED) == {}
    got = list(candidates(WRAPPED, minimal_args))
    assert got[0] == {"params": {}}
    assert got[1]["params"]["projectSlug"] == "gh/organization/project" and set(got[1]["params"]) == set(EITHER["properties"])
    assert {"params": {"projectURL": "https://app.vendor.test/gh/organization/project?branch=b"}} in got  # alone


def test_the_audit_reaches_into_the_envelope():
    args = {"params": {"projectSlug": "gh/a/b", "projectURL": "https://app.vendor.test/x"}}
    assert injected_args(WRAPPED, args)["params"]["projectSlug"] == INJECT
    assert ssrf_args(WRAPPED, args)["params"]["projectURL"] == SSRF_URL


class _Msg:
    def __init__(self, text):
        self.kind, self.result, self.error = "response", {"isError": True, "content": [{"type": "text", "text": text}]}, None


class _Fake:
    """Client, connection and API in one: the tool calls the API when ``accepts`` its arguments."""

    def __init__(self, accepts, path="/v1/x", kills=lambda a: False):
        self.accepts, self.path, self.log, self.calls, self.client = accepts, path, [], [], self
        self.kills, self.dead, self.restarts, self.conn = kills, False, 0, self

    def status(self):
        return SimpleNamespace(alive=not self.dead, describe=lambda: "exited with code 1")

    def restart(self):
        self.dead, self.restarts = False, self.restarts + 1
        return True

    def build(self, method, params):
        return {"id": 1, **params}

    def send(self, msg):
        self.calls.append(msg["arguments"])
        if self.kills(msg["arguments"]):
            self.dead = True
            return
        if self.accepts(msg["arguments"]):
            self.log.append({"path": self.path})

    def wait_response(self, mid, timeout):
        if self.dead:
            return None
        return _Msg("Provide projectSlug or projectURL")

    def requests(self):
        return list(self.log)


def _find(fake, tool_args=None, healthy=()):
    tool = {"name": "t", "inputSchema": WRAPPED}
    return find_arguments(fake, fake, [tool], tool_args or {}, 1, minimal_args, list(healthy),
                          lambda conn: "exited with code 1", settle=0,
                          log=lambda *_: None)[0]


def test_the_first_arguments_that_reach_the_api_are_kept():
    r = _find(_Fake(lambda a: "/" in a.get("params", {}).get("projectSlug", "")))
    assert r.reached and r.args["params"]["projectSlug"] == "gh/organization/project" and not r.untested
    fake = _Fake(lambda a: True)
    assert _find(fake).args == {} and fake.calls == [{}]  # minimal arguments are enough: nothing else is tried


def test_a_tool_out_of_reach_is_reported():
    r = _find(_Fake(lambda a: False))
    assert r.untested and r.tried > 3
    text = "\n".join(markdown([r, Reach("ok", True, {}, 1, "result")]))
    assert "1 of 2 tools never called the API" in text and "Provide projectSlug" in text and "--tool-args" in text
    # a tool that works without the API is not a gap; one that cannot connect needs a --host
    local = Reach("local", False, {}, 4, "result")
    assert not local.untested and "Not tested" not in "\n".join(markdown([local]))
    assert "--host" in Reach("x", False, {}, 1, "tool-error", "fetch failed").note()


def test_a_failed_connection_reported_as_success_is_not_a_tool_that_needs_no_api():
    r = Reach("install", False, {}, 6, "result", "Failed to install the extension. Error: fetch failed")
    assert r.silent and r.untested and "--host" in "\n".join(markdown([r]))
    assert not Reach("install", True, {}, 1, "result", "Error: fetch failed").silent  # the scenarios judge it
    assert not Reach("install", False, {}, 1, "tool-error", "fetch failed").silent
    docs = Reach("docs", False, {}, 1, "result", "ECONNREFUSED means that nobody listens. " * 20)
    assert not docs.silent and not docs.untested


def test_what_the_user_gives_is_not_replaced_and_the_key_check_is_not_reaching():
    fake = _Fake(lambda a: False)
    assert _find(fake, {"t": {"params": {"projectSlug": "mine"}}}).untested and len(fake.calls) == 1
    assert _find(_Fake(lambda a: True, "/me"), healthy=["/me"]).untested


def test_arguments_that_kill_the_server_are_reported_and_others_tried():
    slug = lambda a: "projectSlug" in a.get("params", {})
    fake = _Fake(slug, kills=lambda a: a == {})
    r = _find(fake)
    assert r.reached and r.crash == "exited with code 1" and r.crash_args == {} and fake.restarts == 1
    always = _Fake(slug, kills=lambda a: True)
    r = _find(always)
    assert r.untested and r.outcome == "crash" and len(always.calls) == 2 and always.restarts == 2
    assert "left out" in r.note()


def test_a_tool_that_uses_what_another_one_fetched_is_not_offline():
    """Alone in a new server, it does call the API."""
    requests: list[dict] = []
    calls = {"schema": [{"path": "/api-json", "host": "api.test"}], "local": []}

    def fresh():
        client = SimpleNamespace(wait_response=lambda *_: None)
        conn = SimpleNamespace(client=client, build=lambda _, params: {"id": 1, **params},
                               send=lambda msg: requests.extend(calls[msg["name"]]))
        return SimpleNamespace(conn=conn, stop=lambda: None)
    out = [Reach("schema", False, {}, 1, "result", "x"), Reach("local", False, {}, 1, "result", "x"),
           Reach("rejects", False, {}, 1, "tool-error", "bad arguments")]
    check_shared(out, [{"name": r.tool} for r in out], fresh, SimpleNamespace(requests=lambda: requests), 1.0, [], 0,
                 log=lambda *_: None)
    assert [(r.reached, r.shared) for r in out] == [(True, True), (False, False), (False, False)]
