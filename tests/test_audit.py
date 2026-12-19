"""Audit pass: per-request checks against the OpenAPI document and the tool's promises."""

from __future__ import annotations

from mcp_tester.upstream.audit import (INJECT, AuditCall, check_call, injected, injected_args, match, offline_tools,
                                       operations, safety_problems, spec_problems)

SPEC = {
    "openapi": "3.0.3",
    "paths": {
        "/v1/projects/{ref}": {
            "parameters": [{"name": "ref", "in": "path", "required": True, "schema": {"type": "string"}}],
            "get": {"operationId": "getProject"},
            "delete": {"operationId": "deleteProject"},
        },
        "/v1/projects/{ref}/database/query": {
            "post": {"operationId": "runQuery", "requestBody": {"content": {"application/json": {
                "schema": {"$ref": "#/components/schemas/Query"}}}}},
        },
        "/v1/emails": {
            "get": {"operationId": "listEmails",
                    "parameters": [{"name": "limit", "in": "query", "required": True, "schema": {"type": "integer"}}]},
            "post": {"operationId": "sendEmail", "requestBody": {"content": {"application/json": {"schema": {
                "type": "object", "required": ["to", "id"],
                "properties": {"to": {"type": "string"}, "id": {"type": "string", "readOnly": True},
                               "reply_to": {"type": "string", "nullable": True}}}}}}},
        },
        "/v3/{domain}/messages": {
            "post": {"operationId": "sendMessage", "requestBody": {"content": {"application/x-www-form-urlencoded": {
                "schema": {"type": "object", "required": ["from", "to"]}}}}},
        },
    },
    "components": {"schemas": {"Query": {"type": "object", "required": ["query"],
                                         "properties": {"query": {"type": "string"},
                                                        "read_only": {"type": "boolean"}}}}},
}
OPS = operations(SPEC)
JSON = {"Content-Type": "application/json"}


def _req(method, path, body="", headers=None):
    return {"method": method, "path": path, "body": body, "headers": headers or {}, "host": "api.example.com"}


def test_match_prefers_literal_and_reports_method():
    op, same = match(OPS, "POST", "/v1/projects/abc/database/query")
    assert op.operation_id == "runQuery" and same
    op, same = match(OPS, "PATCH", "/v1/projects/abc")
    assert op.template == "/v1/projects/{ref}" and not same
    assert match(OPS, "GET", "/nothing") == (None, False)
    op, _ = match(OPS, "GET", "/base/v1/projects/abc/")  # vendor base path and trailing slash
    assert op.operation_id == "getProject"
    root = operations({"paths": {"/": {"get": {}}}})
    assert match(root, "POST", "/api/0/x/approve/") == (None, False)
    assert match(root, "GET", "/")[1]


def test_spec_problems():
    kinds = lambda r: [k for k, _ in spec_problems(r, OPS)]  # noqa: E731
    assert kinds(_req("GET", "/v1/emails?limit=5")) == []
    assert kinds(_req("GET", "/v1/emails")) == ["spec-mismatch"]  # required query missing
    assert kinds(_req("GET", "/v1/emails?limit=undefined")) == ["spec-mismatch"]
    assert kinds(_req("GET", "/v1/projects/undefined")) == ["spec-mismatch"]
    assert kinds(_req("PUT", "/v1/projects/x")) == ["spec-mismatch"]
    assert kinds(_req("GET", "/v2/other")) == ["unknown-endpoint"]
    # JSON body: $ref into components, readOnly not required, nullable accepted
    assert kinds(_req("POST", "/v1/projects/a/database/query", '{"query": "select 1"}', JSON)) == []
    assert kinds(_req("POST", "/v1/projects/a/database/query", '{"sql": "select 1"}', JSON)) == ["spec-mismatch"]
    assert kinds(_req("POST", "/v1/emails", '{"to": "a@b.c", "reply_to": null}', JSON)) == []
    assert kinds(_req("POST", "/v1/emails", '{"to": 5}', JSON)) == ["spec-mismatch"]
    form = {"Content-Type": "application/x-www-form-urlencoded"}
    assert kinds(_req("POST", "/v3/d.com/messages", "from=a&to=b", form)) == []
    detail = spec_problems(_req("POST", "/v3/d.com/messages", "from=a", form), OPS)
    assert detail and "to" in detail[0][1]


def test_injection_detection():
    assert injected("/v1/projects/mcptinj%2F..%2F..%2Fmcptesc%3Fmcptq%3D1%23f") is None
    assert injected("/v1/mcptesc?mcptq=1") is not None  # normalized traversal
    assert injected("/v1/projects/mcptinj/../../mcptesc") is not None  # raw traversal
    assert injected("/v1/search?q=mcptinj/../../mcptesc&mcptq=1") is not None  # query split
    assert injected("/v1/search?q=mcptinj%2F..%2F..%2Fmcptesc%3Fmcptq%3D1") is None


def test_injected_args_targets_free_text_and_id_like():
    schema = {"type": "object", "required": ["query", "kind"],
              "properties": {"query": {"type": "string"}, "kind": {"type": "string", "enum": ["a"]},
                             "project_id": {"type": "string"}, "url": {"type": "string", "format": "uri"},
                             "count": {"type": "integer"}}}
    out = injected_args(schema, {"query": "test query", "kind": "a"})
    assert out == {"query": INJECT, "kind": "a", "project_id": INJECT}
    assert injected_args({"properties": {"n": {"type": "integer"}}}, {"n": 1}) is None


def test_safety_problems():
    ro = {"name": "t", "annotations": {"readOnlyHint": True, "destructiveHint": False}}
    plain = {"name": "t"}
    kinds = lambda r, tool, read_only=False: [k for k, _ in safety_problems(r, tool, read_only, OPS, "sk_CANARY")]  # noqa: E731
    assert kinds(_req("GET", "/v1/projects/a"), ro) == []
    assert kinds(_req("DELETE", "/v1/projects/a"), ro) == ["annotation-mismatch", "readonly-write"]
    assert kinds(_req("DELETE", "/v1/projects/a"), plain) == []
    assert kinds(_req("POST", "/v1/emails"), plain, read_only=True) == ["readonly-write"]
    assert kinds(_req("POST", "/v1/projects/a/database/query"), ro) == []  # an operation that reads
    assert kinds(_req("POST", "/v2/search"), ro) == []  # undocumented, but named as a read
    assert kinds(_req("GET", "/v1/emails?key=sk_CANARY"), plain) == ["key-in-url"]


def test_check_call_rounds_and_offline_tools():
    tool = {"name": "get", "annotations": {"readOnlyHint": True}}
    c = AuditCall("get", "inject", {"id": INJECT}, "result", [_req("GET", "/v1/mcptesc?mcptq=1")])
    check_call(c, tool, False, OPS, None)
    assert [k for k, _ in c.problems] == ["path-injection"]
    c2 = AuditCall("get", "plain", {}, "result", [_req("GET", "/v1/projects/undefined")] * 2)
    check_call(c2, tool, False, OPS, None)
    assert [k for k, _ in c2.problems] == ["spec-mismatch"]  # deduplicated
    calls = [c2, AuditCall("info", "plain", {}, "result", []), AuditCall("boom", "plain", {}, "hang", [])]
    assert offline_tools(calls) == {"info"}
