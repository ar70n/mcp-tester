"""Texts that the server changes on their way to the API."""

from __future__ import annotations

import json
from types import SimpleNamespace
from urllib.parse import urlencode

from mcp_tester.upstream.textargs import check_texts, text_arguments

NOTE = {"name": "add-note", "inputSchema": {"type": "object", "required": ["id", "text"], "properties": {
    "id": {"type": "string"}, "text": {"type": "string"}, "title": {"type": "string"},
    "kind": {"type": "string", "enum": ["a"]}, "query": {"type": "string", "description": "A JSON filter"}}}}


class _Server:
    """``request`` makes the request of a call from its arguments, or returns None."""

    def __init__(self, request):
        self.request, self.log, self.conn, self.client = request, [], self, self

    def build(self, _, params):
        return {"id": 1, **params}

    def send(self, msg):
        r = self.request(msg["arguments"])
        if r is not None:
            self.log.append({"method": "POST", "host": "api.test", **r})

    def wait_response(self, *_):
        return None

    def status(self):
        return SimpleNamespace(alive=True)

    def requests(self):
        return list(self.log)


def _check(request, args=None, tool=NOTE):
    s = _Server(request)
    found = check_texts(s, s, tool, args or {"id": "1", "text": "test query"}, 1, [], lambda _: "", settle=0)
    return None if found is None else [d for _, d in found[2]]


def _parse(value):
    try:
        return json.loads(value)
    except ValueError:
        return value


def test_a_server_that_parses_what_looks_like_json():
    found = _check(lambda a: {"path": "/notes", "body": json.dumps({k: _parse(v) for k, v in a.items()})})
    assert len(found) == 4
    assert "'{\"retries\": 3}' became an object in the body at text" in found[0]
    assert "became a list" in found[1] and "became a number" in found[2] and "became a boolean" in found[3]


def test_texts_sent_as_they_are():
    assert _check(lambda a: {"path": "/notes", "body": json.dumps({"note": a})}) == []
    assert _check(lambda a: {"path": "/notes?" + urlencode(a), "body": ""}) == []


def test_a_query_string_built_by_hand():
    found = _check(lambda a: {"path": f"/search?q={a['text']}", "body": ""})
    assert len(found) == 1 and "was cut or changed in the query at q" in found[0]


def test_a_text_that_the_tool_changes_on_purpose_is_left_alone():
    assert _check(lambda a: {"path": "/notes", "body": json.dumps({"text": f"<p>{a['text']}</p>"})}) is None


def test_which_arguments_are_texts():
    (given, places), (least, required) = text_arguments(NOTE["inputSchema"], {"id": "1", "text": "x"})
    assert given == {"id": "1", "text": "x", "title": "x"} and places == [("text",), ("title",)]
    assert least == {"id": "1", "text": "x"} and required == [("text",)]


def test_nested_texts_and_a_tool_that_rejects_the_optional_ones():
    args = {"children": [{"type": "p", "rich_text": [{"text": {"content": "hi"}}]}]}
    assert text_arguments({}, args)[0][1] == [("children", 0, "rich_text", 0, "text", "content")]
    assert _check(lambda a: None if "title" in a else {"path": "/n", "body": json.dumps(a)}) == []
