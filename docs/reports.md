[← README](../README.md)

# Reading the report

> The version on GitHub is ahead of PyPI: `--sdk` is not in the PyPI release yet. To use it, run
> `uvx --from git+https://github.com/ar70n/mcp-tester mcp-tester ...`

The output directory contains:

- `report.md`: for humans
- `report.json`: for machines
- `repro/*.json`: one reproducer per finding

## Severities

| Severity | Meaning |
|---|---|
| `crash` | The server died or stopped answering (hang). |
| `must` | Breaks a MUST / MUST NOT of the MCP spec or JSON-RPC 2.0 (including silently dropping a request with a valid id). |
| `should` | Breaks a SHOULD / SHOULD NOT (e.g. a different error code than the one the spec recommends). |
| `suspicious` | Not forbidden, but likely a bug (e.g. accepting arguments that violate the tool's own schema). |

## Global invariants

Checked passively on every message the server sends, during every check:

- stdout only carries valid MCP messages;
- no server-to-client requests on modern stdio;
- every response matches a request id;
- one response per request;
- JSON-RPC and error objects are well formed.

## Fuzzing properties

For every generated case:

1. **P1** the server neither dies nor hangs;
2. **P2** every request with a valid id gets exactly one response with that id;
3. **P3** everything the server writes is well-formed JSON-RPC;
4. **P4** afterwards, a liveness probe (`server/discover`, or `ping` in the
   legacy era) still gets a *result*.

## Telling the SDK's bugs from the server's

Most conformance findings on a server come from its MCP SDK, not its own code:
every server built on the same SDK shows the same twenty, and the server's
authors cannot fix them. `run` sets those apart. `examples/sdk-baselines` holds
a minimal server for each SDK (TypeScript v1 `@modelcontextprotocol/sdk`,
TypeScript v2 `@modelcontextprotocol/server`, Python `mcp`); what the tester
finds on it is that SDK's baseline, recorded under `src/mcp_tester/baselines`.

`--sdk auto` (the default) recognises the SDK from the findings themselves — a
black-box tester cannot read the server's dependencies — and the report then
splits "the server's own" from "from its SDK", so a maintainer sees only what
is theirs to fix. `--sdk none` turns this off; `--sdk typescript-v2` (or a
`report.json` of any reference server) names the baseline explicitly. Record a
fresh baseline, after an SDK or a check changes, with
`examples/sdk-baselines/record.sh` and `mcp-tester baseline`.

Origin validation (DNS-rebinding protection) is never attributed to the SDK:
the SDKs ship the guard, and turning it on is the server's job.
