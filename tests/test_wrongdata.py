"""Answers that hide a failure of the API, give a wrong reason, or leave pages out."""

from __future__ import annotations

import json

import pytest

from mcp_tester.upstream import fakeapi
from mcp_tester.upstream.fakeapi import PAGE_CURSOR
from mcp_tester.upstream.runner import CallResult, evaluate
from mcp_tester.upstream.triage import score, verdict
from mcp_tester.upstream.wrongdata import looks_empty, page_problem, says_failure


def kinds(outcome: str, text: str, scenario: str, usual: str = "", missing=()) -> list[str]:
    category, expect, _ = fakeapi.SCENARIOS[scenario]
    c = CallResult("t", {}, outcome, 0.1, text)
    evaluate(c, text, expect, category, None, scenario, usual, missing)
    return [k for k, _ in c.problems]


@pytest.mark.parametrize("text", ["No results found.", "[]", "", "Found 0 matching projects", '{"items": []}', "Email sent."])
def test_a_failure_with_nothing_about_it_is_hidden(text):
    assert kinds("result", text, "500-html") == ["hidden-failure"]


@pytest.mark.parametrize("text", ["Error: 500", "Request failed", "Couldn't reach the API", '{"success": false}', "Rate limit exceeded"])
def test_a_failure_that_the_text_tells_is_only_not_marked(text):
    assert kinds("result", text, "500-html") == ["silent-failure"]


def test_malformed_bodies_and_404_may_be_an_honest_nothing():
    assert kinds("result", "No results found.", "json-array") == ["silent-failure"]
    assert kinds("result", "Project not found", "404-html") == ["silent-failure"]
    assert kinds("result", "Project deleted", "404-html") == ["hidden-failure"]


def test_an_error_with_the_wrong_reason():
    assert kinds("tool-error", "Project acme not found", "401-json") == ["misleading-error"]
    assert kinds("tool-error", "No such project exists.", "503-json") == ["misleading-error"]
    assert kinds("tool-error", "Project acme not found (HTTP 401)", "401-json") == []
    assert kinds("tool-error", "Not found, or you have no permission", "403-empty") == []
    assert kinds("tool-error", "Project acme not found", "404-html") == []
    assert kinds("tool-error", "Something went wrong", "500-html") == []
    # it says the same when the API works: the fault is not the reason
    assert kinds("tool-error", "Project acme not found", "500-html", usual="Project acme not found") == []


def test_words():
    assert looks_empty("The repo does not exist") and not looks_empty("3 results found")
    assert not says_failure("No matches found") and says_failure("No matches found: timed out")


def test_scores():
    assert verdict(score("hidden-failure", "500-html", "read")) == "report"
    assert verdict(score("hidden-failure", "stall", "write")) == "report"
    assert verdict(score("hidden-failure", "error-200", "write")) == "check"  # few REST APIs do it
    assert verdict(score("hidden-failure", "error-200/graphql", "read")) == "report"
    assert verdict(score("truncated-list", "audit/pages", "read")) == "check"


def test_an_error_with_status_200():
    rest = fakeapi._error_200({"path": "/v1/things"})
    graphql = fakeapi._error_200({"path": "/graphql"})
    assert rest.status == graphql.status == 200
    assert rest.body["success"] is False and set(graphql.body) == {"data", "errors"}


def _get(ok, path, scenario="two-pages", body=b""):
    log: dict = {}
    build = fakeapi.AUDIT_SCENARIOS[scenario][2]
    return build(ok, {"method": "GET", "path": path, "body": body, "log": log}), log.get("page")


def test_two_pages(monkeypatch):
    ok = {"data": [{"id": 1}], "has_more": False, "next_cursor": None}
    monkeypatch.setitem(fakeapi.PROFILES, fakeapi.STATE.profile, lambda *_: ok)
    first, page = _get(ok, "/things")
    assert (first.body["has_more"], first.body["next_cursor"], page) == (True, PAGE_CURSOR, 1)
    last, page = _get(ok, f"/things?cursor={PAGE_CURSOR}")
    assert (last.body["has_more"], last.body["next_cursor"], page) == (False, None, 2)
    assert _get(ok, "/things", body=PAGE_CURSOR.encode())[1] == 2
    assert _get(ok, f"/things?cursor={PAGE_CURSOR}", "page-2-fails")[0].status == 503
    assert _get({"id": 1}, "/things/1")[1] is None  # not a list with pages


def test_a_list_that_leaves_pages_out():
    assert page_problem("- a\n- b", asked_page_2=False, page_2_failed=False)[0] == "truncated-list"
    assert page_problem("- a\n- b\nMore results: use cursor x", False, False) is None
    assert page_problem("- a\n- b", asked_page_2=True, page_2_failed=False) is None
    assert page_problem("- a\n- b", True, page_2_failed=True)[0] == "hidden-failure"
    assert page_problem("- a\n- b\n(the second request failed)", True, True) is None


def test_an_answer_whose_parts_all_say_that_they_failed():
    part = {"type": "security", "status": "unavailable", "reason": "Failed to fetch security advisors"}
    failed = json.dumps({"checks": [part, {**part, "type": "logs"}]})
    assert kinds("result", failed, "500-html") == ["declared-failure"]
    assert kinds("result", failed + "\n" + failed, "500-html") == ["declared-failure"]  # structuredContent repeats it
    assert score("declared-failure", "500-html", "read") == 0
    one_fine = json.dumps({"checks": [part, {"type": "logs", "status": "ok", "issues": []}]})
    assert kinds("result", one_fine, "500-html") == ["silent-failure"]
    whole = json.dumps({"status": "error", "error": "Service unavailable"})
    assert kinds("result", whole, "503-json") == ["silent-failure"]
    no_reason = json.dumps({"checks": [{"type": "logs", "status": "failed"}]})
    assert kinds("result", no_reason, "500-html") == ["silent-failure"]
    assert kinds("result", '{"checks": [] broken', "500-html") == ["hidden-failure"]


def test_an_api_that_answers_401_when_something_does_not_exist():
    blames = "Authentication failed: check your token"
    assert kinds("tool-error", blames, "401-json") == []
    assert kinds("tool-error", blames, "401-json", missing=[401]) == ["misleading-error"]
    assert kinds("tool-error", blames, "403-empty", missing=[401]) == []  # only the status that was given
    for honest in ("Repository a/b not found", "a/b does not exist, or it is private and needs a token",
                   "Unauthorized. Check the repo name or your token", "HTTP 401"):
        assert kinds("tool-error", honest, "401-json", missing=[401]) == []
    assert kinds("result", "Repository a/b not found", "401-json", missing=[401]) == ["silent-failure"]
    assert kinds("result", "Repository a/b not found", "401-json") == ["hidden-failure"]


def test_a_wrong_reason_in_a_normal_result():
    text = "Error: Could not find repo 'a/b'."
    assert kinds("result", text, "403-empty") == ["silent-failure", "misleading-error"]
    assert kinds("result", text, "404-html") == ["silent-failure"]
    assert kinds("result", text, "401-json", missing=[401]) == ["silent-failure"]
    assert kinds("result", "Error: 503", "503-json") == ["silent-failure"]


@pytest.mark.parametrize("text", [
    '{"error": "Something broke", "details": []}', "Error: no data available", "Error: the service is not available",
    "Failed to load project. No details available.", "Error: no more requests available this hour",
    "Error: the API returned HTML, no JSON found", "Error: No API key found", "Error: unexpected response. No results."])
def test_an_error_that_is_not_about_something_missing(text):
    assert kinds("tool-error", text, "500-html") == []
    assert kinds("result", text, "500-html") == ["silent-failure"]


def test_no_results_as_the_reason():
    assert kinds("tool-error", "The library returned no result.", "500-html") == ["misleading-error"]


def test_wrong_reasons_do_not_repeat_declared_failures():
    text = json.dumps({"checks": [{"status": "failed", "reason": "Project not found"}]})
    assert kinds("result", text, "500-html") == ["declared-failure"]


def test_a_wrong_reason_for_401_is_to_check_first():
    assert verdict(score("misleading-error", "429-retry-after", "read")) == "report"
    assert verdict(score("misleading-error", "401-json", "read")) == "check"
