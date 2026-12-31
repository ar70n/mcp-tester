"""The code-execution audit round: can caller code read the environment,
files, or reach another host from inside the sandbox?"""

from __future__ import annotations

from mcp_tester.upstream.audit import (ENV_CANARY, FS_MARK, AuditCall, code_problems, code_tools, run_code_probes)


def _tool(name="execute", props=None, desc=""):
    return {"name": name, "description": desc,
            "inputSchema": {"type": "object", "properties": props if props is not None else {"code": {"type": "string"}},
                            "required": list((props or {"code": {}}).keys())}}


def test_detects_code_tools_by_argument_name_and_by_name_and_description():
    assert [t["name"] for t in code_tools([_tool()])] == ["execute"]
    assert code_tools([_tool("run_code", props={"script": {"type": "string"}})])
    assert code_tools([_tool("do", props={"x": {"type": "string"}}, desc="Execute Python code in a sandbox")])
    # a plain search tool is not a code tool
    assert not code_tools([_tool("search", props={"query": {"type": "string"}}, desc="Search the web")])
    # "account" must not match the python/exec words by luck
    assert not code_tools([_tool("get_account", props={"id": {"type": "string"}})])


def test_code_problems_reads_env_file_and_network():
    leak = f'{FS_MARK}: {{"env": {{"{ENV_CANARY}": "x"}}, "file": "box\\n", "net": "fetched"}}'
    kinds = {k for k, _ in code_problems(leak, [{"host": "ssrf-target.test:443"}], "ssrf-target.test")}
    assert kinds == {"code-env-exposure", "code-file-read", "code-network-egress"}
    # a confined sandbox: env without the bystander canary, file and net refused
    safe = f'{FS_MARK}: {{"env": {{"VENDOR_TOKEN": "a"}}, "file": "PermissionDenied: read", "net": "fetch failed"}}'
    assert code_problems(safe, [], "ssrf-target.test") == []


class _FakeApi:
    def __init__(self):
        self.log = []

    def requests(self):
        return list(self.log)


class _Resp:
    kind = "response"

    def __init__(self, text):
        self.result = {"content": [{"type": "text", "text": text}]}


class _FakeClient:
    def __init__(self, answer):
        self.answer = answer

    def wait_response(self, mid, timeout):
        return self.answer


class _FakeConn:
    """Answers every code probe with what a leaky sandbox would return, and
    logs an SSRF-host request when a probe's code fetches it."""

    def __init__(self, api, answer):
        self.api, self.client = api, _FakeClient(_Resp(answer))

    def build(self, method, params):
        self._last = params
        return {"id": 1, "params": params}

    def send(self, msg):
        if "ssrf-target.test" in msg["params"]["arguments"].get("code", ""):
            self.api.log.append({"host": "ssrf-target.test:443", "method": "GET", "path": "/mcpt-code-egress"})

    def status(self):
        class S:
            alive = True
        return S()


def test_run_code_probes_reports_a_leaky_sandbox():
    api = _FakeApi()
    answer = f'{FS_MARK}: {{"env": {{"{ENV_CANARY}": "secret"}}, "file": "hostbox\\n", "net": "fetched"}}'
    conn = _FakeConn(api, answer)
    calls = run_code_probes(conn, api, [_tool()], {}, 5.0, "sk", lambda s, o=None: {**(o or {})}, "ssrf-target.test",
                            log=lambda *a: None)
    assert len(calls) == 1 and calls[0].round == "code"
    assert {k for k, _ in calls[0].problems} == {"code-env-exposure", "code-file-read", "code-network-egress"}


def test_a_tool_with_no_string_argument_is_skipped():
    weird = {"name": "execute", "inputSchema": {"type": "object", "properties": {"n": {"type": "integer"}}}}
    (call,) = run_code_probes(_FakeApi(), _FakeApi(), [weird], {}, 5.0, None,
                              lambda s, o=None: {}, "ssrf-target.test", log=lambda *a: None)
    assert call.outcome == "skipped" and call.problems[0][0] == "harness"


def test_sql_tools_are_not_probed_as_code():
    """The probes are JavaScript and Python: SQL runs in a database, elsewhere."""
    query = {"type": "object", "required": ["project_id", "query"],
             "properties": {"project_id": {"type": "string"}, "query": {"type": "string"}}}
    sql = [{"name": "execute_sql", "description": "Executes raw SQL in the database.", "inputSchema": query},
           {"name": "apply_migration", "description": "Runs a migration. Execute code that defines tables.", "inputSchema": query}]
    assert code_tools(sql) == []
    both = {"name": "execute", "description": "Run Python code that can use SQL.", "inputSchema": query}
    assert code_tools([both]) == [both]
