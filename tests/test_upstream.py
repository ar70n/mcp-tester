"""Fake upstream API (run locally, no Docker) and the property evaluation."""

from __future__ import annotations

import json
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from mcp_tester.upstream import fakeapi
from mcp_tester.upstream.runner import CallResult, evaluate, minimal_args, runaway_pagination

SCRIPT = Path(fakeapi.__file__)


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture(scope="module")
def api():
    data, ctl = _free_port(), _free_port()
    p = subprocess.Popen([sys.executable, str(SCRIPT), "--bind", "127.0.0.1", "--http-port", str(data),
                          "--control-port", str(ctl)], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    for _ in range(50):
        try:
            urllib.request.urlopen(f"http://127.0.0.1:{ctl}/", timeout=1).read()
            break
        except OSError:
            time.sleep(0.1)
    yield data, ctl
    p.kill()
    p.wait()


def _configure(ctl: int, scenario: str, profile: str = "tavily") -> None:
    req = urllib.request.Request(f"http://127.0.0.1:{ctl}/config", method="POST",
                                 data=json.dumps({"scenario": scenario, "profile": profile}).encode())
    urllib.request.urlopen(req, timeout=5).read()


def _post(data: int, path: str, body: dict, timeout: float = 5) -> tuple[int, bytes, dict]:
    req = urllib.request.Request(f"http://127.0.0.1:{data}{path}", method="POST", data=json.dumps(body).encode(),
                                 headers={"Content-Type": "application/json", "Authorization": "Bearer k-123"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read(), dict(r.headers)
    except urllib.error.HTTPError as e:
        return e.code, e.read(), dict(e.headers)


def test_ok_profile_and_request_log(api):
    data, ctl = api
    _configure(ctl, "ok")
    st, body, _ = _post(data, "/search", {"query": "q", "api_key": "k-123"})
    assert st == 200 and json.loads(body)["results"][0]["url"].startswith("https://")
    log = json.loads(urllib.request.urlopen(f"http://127.0.0.1:{ctl}/requests").read())
    assert len(log) == 1 and log[0]["path"] == "/search" and "k-123" in log[0]["body"]


def _get(data: int, path: str) -> tuple[int, bytes]:
    req = urllib.request.Request(f"http://127.0.0.1:{data}{path}", headers={"Authorization": "Bearer k-123"})
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


@pytest.mark.parametrize("scenario, check", [
    ("ok", lambda v: isinstance(v, list) and v[0]["ref"] == fakeapi.SB_REF),
    ("many-results", lambda v: isinstance(v, list) and len(v) == 20000),
    ("results-wrong-type", lambda v: v == "not-a-list"),
    ("results-bad-items", lambda v: v == [None, 42, "string-item", [], {"unexpected": True}]),
])
def test_list_scenarios_handle_a_bare_array_at_the_root(api, scenario, check):
    # Supabase's Management API answers its list endpoints with a bare array.
    data, ctl = api
    _configure(ctl, scenario, profile="supabase")
    st, body = _get(data, "/v1/projects")
    assert st == 200 and check(json.loads(body))
    _configure(ctl, "ok", profile="supabase")
    st, body = _get(data, f"/v1/projects/{fakeapi.SB_REF}")
    assert st == 200 and json.loads(body)["status"] == "ACTIVE_HEALTHY"


def test_stable_requests_escape_the_scenario(api):
    # supabase: the docs schema that tools/list needs stays OK; other docs queries
    # and the Management API get the fault.
    from urllib.parse import quote
    data, ctl = api
    _configure(ctl, "500-html", profile="supabase")
    st, body = _get(data, "/docs/api/graphql?query=" + quote("{ schema }"))
    assert st == 200 and json.loads(body)["data"]["schema"] == fakeapi.SB_DOCS_SCHEMA
    st, _ = _get(data, "/docs/api/graphql?query=" + quote("{ searchDocs(query: \"x\") { nodes { title } } }"))
    assert st == 500
    st, _ = _get(data, "/v1/projects")
    assert st == 500


def test_supabase_database_query_rows_follow_the_sql(api):
    data, ctl = api
    _configure(ctl, "ok", profile="supabase")
    path = f"/v1/projects/{fakeapi.SB_REF}/database/query"
    assert json.loads(_post(data, path, {"query": "select c.relrowsecurity as rls_enabled ..."})[1]) \
        == [fakeapi.SB_TABLE_ROW]
    assert json.loads(_post(data, path, {"query": "select e.default_version ..."})[1]) == [fakeapi.SB_EXTENSION_ROW]
    assert json.loads(_post(data, path, {"query": "select 1"})[1]) == [{"?column?": 1}]


def test_trickle_never_completes_even_a_tiny_body(api):
    # `{}` is 2 bytes: sent in ~4 s, it used to complete well within the hang
    # timeout and the tool's success was then judged a silent failure.
    data, ctl = api
    _configure(ctl, "trickle", profile="supabase")
    t0 = time.monotonic()
    with pytest.raises(OSError):  # socket timeout / incomplete read, never a full body
        _post(data, f"/v1/projects/{fakeapi.SB_REF}/pause", {}, timeout=8)
    assert time.monotonic() - t0 >= 7
    _configure(ctl, "ok", profile="supabase")  # releases the stalled handler


def test_raw_profile_bodies_keep_their_content_type(api):
    # Supabase serves an edge function's files as multipart/form-data.
    data, ctl = api
    path = f"/v1/projects/{fakeapi.SB_REF}/functions/hello/body"
    for scenario in ("ok", "broken-json"):
        _configure(ctl, scenario, profile="supabase")
        req = urllib.request.Request(f"http://127.0.0.1:{data}{path}")
        with urllib.request.urlopen(req, timeout=5) as r:
            body, ctype = r.read(), r.headers["Content-Type"]
        assert ctype.startswith("multipart/form-data; boundary=")
        full = b'filename="index.ts"' in body and body.endswith(b"--\r\n")
        assert full if scenario == "ok" else not full


def test_echo_scenario_repeats_the_request_body(api):
    data, ctl = api
    _configure(ctl, "422-echo-input")
    st, body, _ = _post(data, "/search", {"query": "q", "api_key": "k-123"})
    assert st == 422 and json.loads(body)["detail"][0]["input"]["api_key"] == "k-123"


def test_malformed_and_redirect_scenarios(api):
    data, ctl = api
    _configure(ctl, "broken-json")
    st, body, _ = _post(data, "/search", {"query": "q"})
    assert st == 200
    with pytest.raises(ValueError):
        json.loads(body)
    _configure(ctl, "redirect-cross-host-307")
    req = urllib.request.Request(f"http://127.0.0.1:{data}/search", method="POST", data=b"{}")
    opener = urllib.request.build_opener(type("NoRedirect", (urllib.request.HTTPRedirectHandler,),
                                              {"redirect_request": lambda *a, **k: None}))
    with pytest.raises(urllib.error.HTTPError) as e:
        opener.open(req, timeout=5)
    assert e.value.code == 307 and e.value.headers["Location"] == "http://redirect-target.test/search"


def test_stall_is_released_on_reconfigure(api):
    data, ctl = api
    _configure(ctl, "stall")
    with pytest.raises((TimeoutError, socket.timeout, urllib.error.URLError)):
        _post(data, "/search", {}, timeout=1)
    _configure(ctl, "ok")  # releases the stalled handler
    st, _, _ = _post(data, "/search", {"query": "q"})
    assert st == 200


def test_pagination_loop_points_every_list_page_at_itself(api):
    # Supabase's v2 notebooks list (JSON:API): links.next names the same cursor on
    # every page, including the pages fetched with that cursor; other endpoints
    # are left alone.
    from urllib.parse import parse_qs, urlsplit
    data, ctl = api
    _configure(ctl, "pagination-loop", profile="supabase")
    base = f"/v2/projects/{fakeapi.SB_REF}/notebooks"
    cursors = []
    path = base
    for _ in range(3):
        st, body = _get(data, path)
        page = json.loads(body)
        assert st == 200 and page["data"][0]["id"] == "n1"
        nxt = page["links"]["next"]
        assert urlsplit(nxt).path == base
        cursors.append(parse_qs(urlsplit(nxt).query)["page[after]"][0])
        path = nxt
    assert cursors == [fakeapi.PAGE_CURSOR] * 3
    st, body = _get(data, f"/v1/projects/{fakeapi.SB_REF}")
    assert st == 200 and json.loads(body)["status"] == "ACTIVE_HEALTHY"
    _configure(ctl, "ok", profile="supabase")
    assert json.loads(_get(data, base)[1])["links"]["next"] is None


def test_pagination_loop_cursor_fields_and_has_more():
    ok = {"data": [{"id": "cus_1"}], "has_more": False, "next_cursor": None, "nextPageToken": "t2"}
    r = fakeapi.SCENARIOS["pagination-loop"][2](ok, {"path": "/v1/customers"})
    assert r.status == 200 and r.body["has_more"] is True
    assert r.body["next_cursor"] == r.body["nextPageToken"] == fakeapi.PAGE_CURSOR
    assert ok["has_more"] is False  # the profile's body is not modified in place
    assert fakeapi.SCENARIOS["pagination-loop"][2]([1, 2], {"path": "/x"}).body == [1, 2]


def test_pagination_loop_neon_cursor_returns_the_first_page_again(api):
    # Neon pages with ?cursor= until an empty page (the ok profile's last page);
    # under pagination-loop the API ignores the cursor: page one again, same cursor.
    data, ctl = api
    _configure(ctl, "ok", profile="neon")
    assert json.loads(_get(data, "/api/v2/projects?org_id=org-1&cursor=proj-1")[1])["projects"] == []
    _configure(ctl, "pagination-loop", profile="neon")
    for path in ("/api/v2/projects?org_id=org-1", "/api/v2/projects?org_id=org-1&cursor=x"):
        page = json.loads(_get(data, path)[1])
        assert page["projects"][0]["id"] == "proj-1" and page["pagination"]["cursor"] == fakeapi.PAGE_CURSOR
    # the authentication requests stay out of the scenario
    _configure(ctl, "500-html", profile="neon")
    assert json.loads(_get(data, "/api/v2/auth")[1])["auth_method"] == "api_key_org"
    assert _get(data, "/api/v2/projects?org_id=org-1")[0] == 500


def test_wrong_types_always_changes_the_body():
    # A list under a vendor-specific key, and an answer with no list at all: the
    # fault must still be a fault (it was the unchanged OK body for both).
    wrong = fakeapi.SCENARIOS["results-wrong-type"][2]
    assert wrong({"projects": [{"id": "p"}], "pagination": {}}, {}).body["projects"] == "not-a-list"
    assert wrong({"project": {"id": "p"}}, {}).body == {"project": "not-a-list"}
    assert wrong({"count": 1}, {}).body == {"count": "not-a-list"}
    bad = fakeapi.SCENARIOS["results-bad-items"][2]
    assert bad({"branches": [{"id": "b"}]}, {}).body["branches"][0] is None


def test_runaway_pagination_counts_requests_per_path():
    def reqs(n, path):
        return [{"t": float(i), "method": "GET", "path": f"{path}?page[after]=c", "host": "h", "headers": {},
                 "body": ""} for i in range(n)]
    assert runaway_pagination(reqs(50, "/v2/p/notebooks")) is None
    msg = runaway_pagination(reqs(51, "/v2/p/notebooks") + reqs(3, "/v1/p"))
    assert msg and msg.startswith("51 requests to GET /v2/p/notebooks in 50.0s")
    assert runaway_pagination([]) is None


def test_runaway_client_requests_are_logged_without_bulk():
    # A client that follows the loop thousands of times: every request is still
    # counted, but past --max-full-requests without headers and body.
    data, ctl = _free_port(), _free_port()
    p = subprocess.Popen([sys.executable, str(SCRIPT), "--bind", "127.0.0.1", "--http-port", str(data),
                          "--control-port", str(ctl), "--max-full-requests", "5"],
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    try:
        for _ in range(50):
            try:
                urllib.request.urlopen(f"http://127.0.0.1:{ctl}/", timeout=1).read()
                break
            except OSError:
                time.sleep(0.1)
        _configure(ctl, "pagination-loop", profile="supabase")
        for _ in range(8):
            assert _get(data, f"/v2/projects/{fakeapi.SB_REF}/notebooks")[0] == 200
        log = json.loads(urllib.request.urlopen(f"http://127.0.0.1:{ctl}/requests").read())
    finally:
        p.kill()
        p.wait()
    assert len(log) == 8
    assert all(r["headers"]["Authorization"] == "Bearer k-123" for r in log[:5])
    assert all(r["headers"] == {} and r["body"] == "" and r["path"].endswith("/notebooks") for r in log[5:])
    assert runaway_pagination(log, limit=7).startswith("8 requests to GET /v2/projects/")


def test_every_scenario_has_a_known_expectation():
    for name, (category, expect, _) in fakeapi.SCENARIOS.items():
        assert expect in ("success", "tool-error", "either"), name
        assert category


def test_minimal_args():
    schema = {"type": "object", "required": ["url", "n", "kind", "tags"],
              "properties": {"url": {"type": "string"}, "n": {"type": "integer", "minimum": 3},
                             "kind": {"enum": ["a", "b"]}, "tags": {"type": "array", "items": {"type": "string"}}}}
    assert minimal_args(schema, {"n": 7}) == {"url": "https://example.com/a", "n": 7, "kind": "a",
                                              "tags": ["https://example.com/a"]}


def test_minimal_args_identifiers_have_no_spaces():
    schema = {"required": ["owner", "repo", "query"], "properties": {
        "owner": {"type": "string"}, "repo": {"type": "string"}, "query": {"type": "string"}}}
    assert minimal_args(schema) == {"owner": "mcpt-test", "repo": "mcpt-test", "query": "test query"}


def test_evaluate_properties():
    c = CallResult("t", {}, "result", 0.1, "No results found")
    evaluate(c, '{"result":{}}', "tool-error", "malformed", "SECRET-1")
    assert [k for k, _ in c.problems] == ["silent-failure"]
    c = CallResult("t", {}, "rpc-error", 0.1, "TypeError\n    at f (/app/build/index.js:1:2)")
    evaluate(c, '{"error":{}}', "tool-error", "malformed", "SECRET-1")
    assert {k for k, _ in c.problems} == {"internals", "protocol-error"}
    c = CallResult("t", {}, "tool-error", 0.1, "API error: SECRET-1")
    evaluate(c, '{"result":{"content":[{"text":"API error: SECRET-1"}]}}', "tool-error", "echo", "SECRET-1")
    assert [k for k, _ in c.problems] == ["secret-leak"]
    c = CallResult("t", {}, "tool-error", 0.1, "API error (503)")
    evaluate(c, "{}", "tool-error", "status", "SECRET-1")
    assert c.problems == []


def test_firecrawl_profile_and_crawl_status_next_loop(api):
    # Firecrawl crawl status pages with an absolute ``next`` URL (null on the last
    # page); under pagination-loop it points at the same page forever.
    data, ctl = api
    _configure(ctl, "ok", profile="firecrawl")
    st, body, _ = _post(data, "/v2/scrape", {"url": "https://example.com/a"})
    assert st == 200 and json.loads(body)["data"]["markdown"]
    st, body, _ = _post(data, "/v2/crawl", {"url": "https://example.com/a"})
    assert json.loads(body)["id"] == "job-1"
    page = json.loads(_get(data, "/v2/crawl/job-1")[1])
    assert page["status"] == "completed" and page["next"] is None
    _configure(ctl, "pagination-loop", profile="firecrawl")
    first = json.loads(_get(data, "/v2/crawl/job-1")[1])["next"]
    path = first.split(f":{data}", 1)[1]
    assert json.loads(_get(data, path)[1])["next"] == first
    _configure(ctl, "ok", profile="tavily")


def test_perplexity_profile(api):
    # Search and Context answer JSON; the Agent API answers an SSE stream that
    # ends with ``response.completed``.
    data, ctl = api
    _configure(ctl, "ok", profile="perplexity")
    st, body, _ = _post(data, "/search", {"query": "q"})
    assert st == 200 and json.loads(body)["results"][0]["url"]
    st, body, _ = _post(data, "/v1/context", {"urls": ["https://example.com/x"]})
    res = json.loads(body)["results"][0]
    assert res["url"] == "https://example.com/x" and res["status"]["type"] == "success"
    st, body, headers = _post(data, "/v1/agent", {"input": [], "stream": True})
    assert st == 200 and "text/event-stream" in headers.get("Content-Type", "")
    events = [json.loads(line[5:]) for line in body.decode().splitlines() if line.startswith("data:")]
    assert events[-1]["type"] == "response.completed"
    _configure(ctl, "ok", profile="tavily")


SMALL_SPEC = {
    "openapi": "3.0.3",
    "paths": {
        "/organizations/{org}/issues/": {
            "get": {"responses": {"200": {"content": {"application/json": {
                "schema": {"type": "array", "items": {"$ref": "#/components/schemas/Issue"}}}}}}},
        },
        "/organizations/{org}/issues/{id}/": {
            "get": {"responses": {"200": {"content": {"application/json": {
                "example": {"id": "42", "title": "documented"}}}}}},
            "delete": {"responses": {"204": {"description": "gone"}}},
        },
        "/organizations/{org}/issues/stats/": {
            "get": {"responses": {"200": {"content": {"application/json": {
                "schema": {"type": "object", "properties": {"count": {"type": "integer", "minimum": 5}}}}}}}},
        },
    },
    "components": {"schemas": {
        "Issue": {"type": "object", "required": ["id"], "properties": {
            "id": {"type": "string"},
            "lastSeen": {"type": "string", "format": "date-time"},
            "level": {"type": "string", "enum": ["error", "warning"]},
            "count": {"type": ["integer", "null"]},
            "assignee": {"nullable": True, "oneOf": [{"$ref": "#/components/schemas/User"}]},
            "parent": {"$ref": "#/components/schemas/Issue"},
        }},
        "User": {"allOf": [{"type": "object", "properties": {"name": {"type": "string"}}},
                           {"type": "object", "properties": {"email": {"type": "string", "format": "email"}}}]},
    }},
}


def test_openapi_routes_examples_and_schemas():
    from mcp_tester.upstream.openapi import routes
    by = {(r["method"], r["template"]): r["body"] for r in routes(SMALL_SPEC)}
    issue = by[("GET", "/organizations/{org}/issues/")][0]
    assert issue["id"] == "example" and issue["lastSeen"] == "2026-01-01T00:00:00Z" and issue["level"] == "error"
    assert issue["count"] == 1 and issue["assignee"] == {"name": "example", "email": "user@example.com"}
    assert issue["parent"] is None  # recursive schema: cut at the cycle, not infinite
    assert by[("GET", "/organizations/{org}/issues/{id}/")] == {"id": "42", "title": "documented"}
    assert by[("DELETE", "/organizations/{org}/issues/{id}/")] == {}
    assert by[("GET", "/organizations/{org}/issues/stats/")] == {"count": 5}


def test_openapi_template_matching():
    rx = fakeapi.template_regex("/organizations/{org}/issues/")
    assert rx.match("/api/0/organizations/acme/issues/") and rx.match("/organizations/acme/issues")
    assert not rx.match("/organizations/acme/issues/7/") and not rx.match("/organizations/a/b/issues/")


def test_openapi_profile_serves_best_route(api):
    from mcp_tester.upstream.openapi import routes
    data, ctl = api
    req = urllib.request.Request(f"http://127.0.0.1:{ctl}/openapi", method="POST",
                                 data=json.dumps({"routes": routes(SMALL_SPEC)}).encode())
    assert json.loads(urllib.request.urlopen(req, timeout=5).read())["routes"] == 4
    _configure(ctl, "ok", profile="openapi")
    assert json.loads(_get(data, "/api/0/organizations/acme/issues/42/")[1])["title"] == "documented"
    # a literal segment beats a path parameter
    assert json.loads(_get(data, "/api/0/organizations/acme/issues/stats/")[1]) == {"count": 5}
    assert json.loads(_get(data, "/api/0/organizations/acme/issues/?cursor=x")[1])[0]["id"] == "example"
    # unknown path: the generic answer
    assert "results" in json.loads(_get(data, "/somewhere/else")[1])
    _configure(ctl, "results-wrong-type", profile="openapi")
    assert json.loads(_get(data, "/api/0/organizations/acme/issues/")[1]) == "not-a-list"
    _configure(ctl, "ok", profile="tavily")


def test_deep_nesting_replaces_the_main_field(api):
    data, ctl = api
    _configure(ctl, "deep-nesting", "tavily")
    status, body, _ = _post(data, "/search", {"query": "x"})
    assert status == 200
    text = body.decode()
    assert text.count("[") >= fakeapi.DEEP_LEVELS and '"results": [[[' in text
    assert "__mcpt_deep__" not in text


def test_many_results_caps_the_body_size_for_large_items():
    # An item generated from a large schema must not make a multi-GB body.
    small = fakeapi._many_results([{"id": 1}]).body
    assert len(small) == fakeapi.MANY_RESULTS
    big_item = {"id": "x", "blob": "y" * 200_000}
    big = fakeapi._many_results({"results": [big_item]}).body["results"]
    assert 10 <= len(big) <= fakeapi.MANY_RESULTS_BYTES // 200_000
