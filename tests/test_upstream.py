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
