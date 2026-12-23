"""Unit tests for the pieces that do not need a server."""
import subprocess

from mcp_tester.client.jsonrpc import classify, encode, id_key
from mcp_tester.fuzz.values import invalid_variants, minimal_instance
from mcp_tester.report.model import Reproducer, SentMessage
from mcp_tester.report.writers import redact
from mcp_tester.validation import json_schema_problems, schema_errors


def test_id_key_respects_json_types():
    assert id_key(1) == id_key(1.0)
    assert id_key(1) != id_key("1")
    assert id_key(True) != id_key(1)


def test_encode_handles_lone_surrogates():
    data = encode({"s": "\ud800"})
    assert b"\\ud800" in data


def test_classify():
    assert classify('{"jsonrpc":"2.0","id":1,"result":{}}')[1] == "response"
    assert classify('{"jsonrpc":"2.0","method":"x"}')[1] == "notification"
    assert classify('{"jsonrpc":"2.0","id":1,"method":"x"}')[1] == "request"
    assert classify("not json")[1] == "invalid"
    _, kind, problem = classify('{"jsonrpc":"2.0","id":1,"error":{"code":"x","message":1}}')
    assert kind == "error" and "integer" in problem and "string" in problem


def test_minimal_instance_and_invalid_variants():
    schema = {"type": "object", "properties": {"a": {"type": "integer", "minimum": 5}, "u": {"type": "string",
              "format": "uri"}, "e": {"enum": ["x", "y"]}}, "required": ["a", "u", "e"], "additionalProperties": False}
    ok, inst = minimal_instance(schema)
    assert ok and inst["a"] == 5 and inst["e"] == "x" and not inst["u"].startswith("http")
    variants = invalid_variants(schema, inst, limit=10)
    assert variants
    descriptions = " ".join(d for d, _ in variants)
    assert "missing required" in descriptions and "wrong type" in descriptions


def test_schema_validation_helpers():
    assert json_schema_problems({"type": "objekt"})
    assert not json_schema_problems({"type": "object"})
    assert schema_errors("modern", "DiscoverResult", {"supportedVersions": [], "capabilities": {}})


def test_shell_reproducer_quotes_and_framing():
    r = Reproducer(command="srv", cwd=None, env={}, sent=[SentMessage(0, "it's"), SentMessage(0.5, "ab", framed=False)],
                   received=[], stderr_tail=[], process_status="running")
    sh = r.shell()
    assert "printf '%s\\n' 'it'\"'\"'s'" in sh and "sleep 0.5" in sh and "printf '%s' ab" in sh


def test_redaction(monkeypatch):
    monkeypatch.setenv("MY_API_KEY", "supersecretvalue123")
    assert "supersecret" not in redact('{"env": "supersecretvalue123"}')


class _NullTransport:
    def send_raw(self, data, framed=True):
        self.last = data


def test_deeply_nested_raw_request_is_still_correlated():
    """Regression: our own json.loads hits RecursionError on 100k levels, so
    the id must be read from the message prefix (else the server's correct
    answer is reported as a response to an unknown id)."""
    from mcp_tester.client.jsonrpc import JsonRpcClient, id_key

    c = JsonRpcClient(_NullTransport())
    depth = 100_000
    c.send_raw('{"jsonrpc":"2.0","id":3,"method":"ping","params":{"x":' + "[" * depth + "]" * depth + "}}")
    assert id_key(3) in c.requests
    c._ingest('{"jsonrpc":"2.0","id":3,"result":{}}')
    assert not c.anomalies


def test_version_matches_pyproject():
    # The release workflow tags from pyproject; --version reads __version__.
    import tomllib
    from pathlib import Path

    from mcp_tester import __version__
    pyproject = tomllib.loads((Path(__file__).parent.parent / "pyproject.toml").read_text())
    assert pyproject["project"]["version"] == __version__


def test_each_tester_process_gets_its_own_internal_network(monkeypatch):
    # The fake API answers for the vendor host names as network aliases: two
    # runs sharing one network would each resolve the other's fake API.
    from mcp_tester.transport import docker as d

    assert d.INTERNAL_NETWORK == f"mcpt-internal-{d.RUN_ID}"
    calls = []

    def fake_docker(args, timeout=60.0):
        calls.append(args)
        return subprocess.CompletedProcess(args, 0, "abc123\n" if args[0] == "ps" else "", "")

    monkeypatch.setattr(d, "docker", fake_docker)
    d.cleanup_run()
    assert calls[-2][:2] == ["rm", "-f"]
    assert calls[-1] == ["network", "rm", d.INTERNAL_NETWORK]
