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
from mcp_tester.upstream.runner import CallResult, evaluate, minimal_args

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
