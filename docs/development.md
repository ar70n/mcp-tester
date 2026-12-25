[← README](../README.md)

# Development

```
src/mcp_tester/
  upstream/      fake vendor API (fakeapi.py, stdlib only) and the fault-injection runner
  intermediary/  spy server (spy_server.py, stdlib only) put behind proxies under test
  transport/     raw message transport: stdio, Streamable HTTP, Docker isolation, Workers
  client/        raw JSON-RPC client with passive anomaly detection; era-aware MCP session
  checks/        registry of checks with spec metadata (id, section, level, severity)
  fuzz/          Hypothesis strategies, properties and the fuzz driver
  report/        findings model, reproducers, JSON/Markdown writers
  schemas/       official MCP JSON Schemas (2026-07-28, 2025-11-25) for shape validation
  cli.py
tests/
  mock_server/buggy_server.py   MCP server with ~30 switchable, deliberate bugs
  mock_server/fake_proxy.py     MCP proxy with switchable cancellation bugs
```

The test suite runs the tester against the mock server:

- **no false positives:** without bugs it must report nothing, in the modern,
  legacy and dual eras;
- **no false negatives:** with each bug enabled, the check designed for it
  must fail, and the fuzzer must find and shrink the bugs only random inputs
  reveal.

```sh
uv run pytest
```

## Known bugs in real servers

The mock server cannot show that a change broke the tests of real servers.
`tests/regression` pins released servers that have known bugs and runs them in
both modes, with every fault scenario. It needs Docker, npm and uv.

```sh
# fails if a known bug is no longer found (runs on every pull request)
uv run python tests/regression/run.py check

# also runs an older tester, and lists every finding that was lost or added
uv run python tests/regression/run.py compare --base origin/main
```

Name targets to run only those (`check notion mapbox`). To add one, pin its
version in `tests/regression/targets.toml` and list the bugs it must show;
only bugs that are already public belong there.
