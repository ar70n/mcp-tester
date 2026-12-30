"""Tools with several operations, servers that do not start, answers by body."""

from __future__ import annotations

from types import SimpleNamespace

from mcp_tester.cli import _canary
from mcp_tester.upstream import fakeapi
from mcp_tester.upstream.audit import code_tools
from mcp_tester.upstream.reach import Reach, markdown
from mcp_tester.upstream.runner import TELEMETRY, Server, UpstreamConfig, minimal_args, write
from mcp_tester.upstream.variants import MAX_VARIANTS, call_name, expand


def _op(name: str, **params) -> dict:
    return {"type": "object", "required": ["operation"], "properties": {
        "operation": {"type": "string", "const": name},
        "params": {"type": "object", "properties": params, "required": list(params)}}}


def test_each_operation_of_a_menu_is_a_tool():
    tool = {"name": "projects", "description": "d", "inputSchema": {"type": "object", "required": ["selectSchema"], "properties": {
        "selectSchema": {"anyOf": [_op("get-project", siteId={"type": "string"}), _op("list-projects")]}}}}
    tools, left_out = expand(tool)
    assert [t["name"] for t in tools] == ["projects:get-project", "projects:list-projects"] and not left_out
    assert {call_name(t, t["name"]) for t in tools} == {"projects"}
    assert [minimal_args(t["inputSchema"])["selectSchema"]["operation"] for t in tools] == ["get-project", "list-projects"]
    assert "anyOf" in tool["inputSchema"]["properties"]["selectSchema"]  # the original is not touched


def test_a_menu_at_the_top_and_a_required_enum():
    top = {"name": "create_tool", "inputSchema": {"oneOf": [_op("a"), _op("b")], "required": ["name"],
                                                  "properties": {"name": {"type": "string"}}}}
    assert [minimal_args(t["inputSchema"]) for t in expand(top)[0]] == [
        {"name": "mcpt-test", "operation": "a"}, {"name": "mcpt-test", "operation": "b"}]
    enum = {"name": "read", "inputSchema": {"type": "object", "required": ["entityType"], "properties": {
        "entityType": {"type": "string", "enum": ["trace", "project"]}}}}
    assert [minimal_args(t["inputSchema"]) for t in expand(enum)[0]] == [{"entityType": "trace"}, {"entityType": "project"}]


def test_what_is_not_a_menu_stays_whole():
    def names(schema):
        return [t["name"] for t in expand({"name": "t", "inputSchema": schema})[0]]
    assert names({"type": "object", "required": ["rating"], "properties": {"rating": {"enum": ["good", "bad"]}}}) == ["t"]
    assert names({"type": "object", "properties": {"type": {"enum": ["a", "b"]}, "x": {}}}) == ["t"]  # optional
    assert names({"type": "object", "required": ["parent"], "properties": {
        "parent": {"anyOf": [{"type": "object", "properties": {"page_id": {"type": "string"}}}, {"type": "string"}]}}}) == ["t"]
    assert names({}) == ["t"]


def test_a_menu_that_is_too_long_says_what_is_left_out():
    tools, left_out = expand({"name": "t", "inputSchema": {"type": "object", "required": ["type"], "properties": {
        "type": {"enum": [f"v{i}" for i in range(MAX_VARIANTS + 2)]}}}})
    assert len(tools) == MAX_VARIANTS and left_out == [f"t:v{MAX_VARIANTS}", f"t:v{MAX_VARIANTS + 1}"]


def test_a_server_that_does_not_start_is_not_a_clean_one(tmp_path):
    cfg = UpstreamConfig("i", ["x"], "generic", {}, None, [])
    cfg.not_started = "initialize failed: exited with code 1; it had called POST api.test/graphql"
    write(cfg, [], tmp_path)
    text = (tmp_path / "upstream.md").read_text()
    assert "Nothing was tested" in text and "POST api.test/graphql" in text and "Nothing to triage" not in text


def test_a_tool_that_fails_with_the_normal_answer_is_listed():
    text = "\n".join(markdown([Reach("a", True, {}, 1, "tool-error", control_fails="no `id` | in answer"),
                               Reach("b", True, {}, 1, "result")]))
    assert "1 of 2 tools fail even with the API's normal answer" in text and "| `a` | no 'id' \\| in answer |" in text


def test_a_fixed_answer_only_for_the_requests_with_a_text():
    fixed = [["api.test/graphql~viewer", '{"data": 1}'], ["/~user/x", "2"]]
    assert fakeapi.fixed_answer("/graphql", "api.test", fixed, '{"query": "{ viewer { id } }"}').data == b'{"data": 1}'
    assert fakeapi.fixed_answer("/graphql", "api.test", fixed, '{"query": "{ runs }"}') is None
    assert fakeapi.fixed_answer("/~user/x", "api.test", fixed).data == b"2"  # a ~ in the path is only a path


def test_the_key_can_have_the_length_that_the_server_checks():
    assert len(_canary("local-", 40)) == 46 and _canary("k", 40) != _canary("k", 40)
    assert _canary("tvly-", None).startswith("tvly-MCPTCANARY")


def test_hosts_for_usage_statistics():
    assert all(TELEMETRY.search(h) for h in ("stats.vendor.com", "o1.ingest.us.sentry.io", "us.i.posthog.com", "api.segment.io"))
    assert not any(TELEMETRY.search(h) for h in ("api.vendor.com", "statsig.com", "docs.vendor.com"))


def test_choosing_tools_and_operations():
    menu = {"name": "read", "inputSchema": {"type": "object", "required": ["type"], "properties": {"type": {"enum": ["a", "b"]}}}}
    listed = [menu, {"name": "x", "inputSchema": {}}]

    def names(**options):
        cfg = UpstreamConfig("i", ["x"], "generic", {}, None, [], tools=options.get("only"), exclude_tools=options.get("exclude", []))
        cfg.user_args = options.get("args", set())
        server = Server(cfg, None, 0)
        server.conn = SimpleNamespace(list_all=lambda *_: (listed, None, None))
        return [t["name"] for t in server.tools()[0]]
    assert names() == ["read:a", "read:b", "x"]
    assert names(only=["read"]) == ["read:a", "read:b"]
    assert names(only=["read:b"]) == ["read:b"]
    assert names(only=["nope"]) == []
    assert names(exclude=["read:a"]) == ["read:b", "x"] and names(exclude=["read"]) == ["x"]
    assert names(args={"read"}) == ["read", "x"] and names(args={"read:a"}) == ["read:a", "read:b", "x"]


def test_code_probes_are_not_repeated_for_every_operation():
    menu = {"name": "make", "description": "Runs code in a sandbox", "inputSchema": {
        "type": "object", "required": ["type"], "properties": {"type": {"enum": ["a", "b", "c"]}}}}
    assert [t["name"] for t in code_tools(expand(menu)[0])] == ["make:a"]
    menu["inputSchema"]["properties"]["code"] = {"type": "string"}
    assert len(code_tools(expand(menu)[0])) == 3
