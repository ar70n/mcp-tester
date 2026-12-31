# mcp-tester

[![CI](https://github.com/ar70n/mcp-tester/actions/workflows/ci.yml/badge.svg)](https://github.com/ar70n/mcp-tester/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/mcp-torture)](https://pypi.org/project/mcp-torture/)

**Finds bugs in [MCP](https://modelcontextprotocol.io) servers.** You give it
the command that starts your server. It connects as a client, sends it valid,
broken and random messages, and tells you what crashed, hung or broke the spec,
with the exact messages to reproduce it.

It has already found bugs in [widely used servers and SDKs](#real-world-findings).

## Quick start

You need [uv](https://docs.astral.sh/uv/). There is nothing to install:

```sh
uvx mcp-torture run --stdio "uvx mcp-server-time"
```

Replace `uvx mcp-server-time` with the command that starts your server. A full
run takes a few minutes and ends like this:

```text
findings: crash=0 must=2 should=26 suspicious=0
report: mcp-tester-report/report.md
```

Open `report.md` to see each problem and how to reproduce it.

> [!WARNING]
> It calls **every tool** of the server with made-up arguments. Use test data,
> never production. Skip dangerous tools with `--exclude-tool 'delete_*'`.

The package is called `mcp-torture` because `mcp-tester` was taken on PyPI.

## Simple examples

**A quick check, without random inputs:**

```sh
uvx mcp-torture run --stdio "node dist/index.js" --no-fuzz
```

**Only the checks about tools:**

```sh
uvx mcp-torture run --stdio "node dist/index.js" --checks 'tools.*' --no-fuzz
```

**A server that is already running over HTTP:**

```sh
uvx mcp-torture run --http http://127.0.0.1:3000/mcp
```

**A server that needs an API key** (it sees no other variable of yours):

```sh
uvx mcp-torture run --stdio "node dist/index.js" --env API_KEY=test-key
```

**Repeat one bug, to see if your fix works:**

```sh
uvx mcp-torture replay mcp-tester-report/repro/001-*.json
```

**In CI, fail only if the server crashes or hangs:**

```sh
uvx mcp-torture run --stdio "node dist/index.js" --fail-on crash
```

## Advanced examples

### What if the API behind my server fails?

Many servers wrap an API such as `api.example.com`. This puts a fake one in its
place that returns errors, broken JSON or nothing at all, and checks that your
tools cope. The real API is never called. Needs Docker, and an image with your
server in it:

```sh
docker build -t my-server .

uvx mcp-torture upstream --image my-server --cmd "node dist/index.js" \
  --host api.example.com --secret-env API_KEY
```

- `--host`: the API to replace.
- `--secret-env`: the variable with the API key. It gets a fake key, and you are
  told if that key ever leaks.

[More about API faults](https://github.com/ar70n/mcp-tester/blob/main/docs/api-faults.md)

### Does my proxy really cancel requests?

When a client cancels a call, a proxy must tell the server behind it. From
outside you cannot see whether it did, so the tester puts its own server behind
the proxy and watches. Write `{spy}` where your server's command would go:

```sh
uvx mcp-torture run \
  --http-cmd "npx -y supergateway --stdio '{spy}' --outputTransport streamableHttp --stateful --port {port}" \
  --checks 'cancel.through-intermediary*' --no-fuzz
```

[More about proxies](https://github.com/ar70n/mcp-tester/blob/main/docs/proxies.md)

### My server is a Cloudflare Worker

Point `--worker` at the folder with its `wrangler.jsonc`. It runs on your
machine, with no Cloudflare account. Needs Docker on Linux, and the version on
GitHub, because it is not on PyPI yet:

```sh
uvx --from git+https://github.com/ar70n/mcp-tester mcp-torture run --worker path/to/worker
```

[More about Workers](https://github.com/ar70n/mcp-tester/blob/main/docs/workers.md)

## Understanding the results

| Level | Meaning |
|---|---|
| `crash` | The server died or stopped answering. Fix it first. |
| `must` | It breaks a mandatory rule of the MCP or JSON-RPC spec. |
| `should` | It breaks a recommendation of the spec. |
| `suspicious` | Allowed, but probably a bug. |

The command exits with status 1 if there is anything at `must` or above; change
it with `--fail-on`. [More about the report](https://github.com/ar70n/mcp-tester/blob/main/docs/reports.md)

## Real-world findings

Each one was reported with a way to reproduce it.

### Fixed

| Project | Bug | Links |
|---|---|---|
| [mcp-remote](https://github.com/punkpeye/mcp-remote) | Cancelled requests kept running on the server. | [#408](https://github.com/punkpeye/mcp-remote/issues/408) · [#409](https://github.com/punkpeye/mcp-remote/pull/409) · [#414](https://github.com/punkpeye/mcp-remote/issues/414) · [#415](https://github.com/punkpeye/mcp-remote/pull/415) |
| [MCP Rust SDK (rmcp)](https://github.com/modelcontextprotocol/rust-sdk) | A notification at the wrong moment shut the server down. | [#1505](https://github.com/modelcontextprotocol/rust-sdk/issues/1505) · [#1506](https://github.com/modelcontextprotocol/rust-sdk/pull/1506) |
| [Supabase MCP](https://github.com/supabase/mcp) | The tool list failed or hung when the docs API was down. | [#671](https://github.com/supabase/mcp/issues/671) · [#721](https://github.com/supabase/mcp/pull/721) |
| [Arcade MCP](https://github.com/ArcadeAI/arcade-mcp) | Any request opened a new session, so the session limit did nothing. Fixed by the maintainers after the report. | [#1060](https://github.com/ArcadeAI/arcade-mcp/pull/1060) · [#1064](https://github.com/ArcadeAI/arcade-mcp/pull/1064) |
| [FastMCP](https://github.com/PrefectHQ/fastmcp) | A proxy rejected `ping` from clients on the older protocol. | [#7082](https://github.com/PrefectHQ/fastmcp/issues/7082) · [#7454](https://github.com/PrefectHQ/fastmcp/pull/7454) |
| [ToolHive](https://github.com/stacklok/toolhive) | Integers above 2^53 were rounded. | [#7519](https://github.com/stacklok/toolhive/issues/7519) · [#7629](https://github.com/stacklok/toolhive/pull/7629) |
| [ToolHive](https://github.com/stacklok/toolhive) | Cancellations never reached the server behind the proxy. | [#7480](https://github.com/stacklok/toolhive/issues/7480) · [#7481](https://github.com/stacklok/toolhive/pull/7481) |
| [Hugging Face MCP](https://github.com/huggingface/hf-mcp-server) | Repository details never returned when the Hub did not finish its answer. | [#325](https://github.com/huggingface/hf-mcp-server/issues/325) · [#326](https://github.com/huggingface/hf-mcp-server/pull/326) |

### Reported

| Project | Bug | Links |
|---|---|---|
| [MCP TypeScript SDK](https://github.com/modelcontextprotocol/typescript-sdk) | A notification during startup switched the server to the older protocol. | [#3236](https://github.com/modelcontextprotocol/typescript-sdk/issues/3236) · [#3237](https://github.com/modelcontextprotocol/typescript-sdk/pull/3237) |
| [Exa MCP](https://github.com/exa-labs/exa-mcp-server) | Some tools never returned when the API stopped responding. | [#483](https://github.com/exa-labs/exa-mcp-server/issues/483) · [#484](https://github.com/exa-labs/exa-mcp-server/pull/484) |
| [Exa MCP](https://github.com/exa-labs/exa-mcp-server) | An unexpected API answer read as "no results" instead of an error. | [#503](https://github.com/exa-labs/exa-mcp-server/pull/503) |
| [Firecrawl MCP](https://github.com/firecrawl/firecrawl-mcp-server) | Crawl tools could page forever. | [#871](https://github.com/firecrawl/firecrawl-mcp-server/pull/871) |
| [Notion MCP](https://github.com/makenotion/notion-mcp-server) | Tool calls hung forever when the API never finished its response. | [#400](https://github.com/makenotion/notion-mcp-server/pull/400) |
| [Tavily MCP](https://github.com/tavily-ai/tavily-mcp) | Broken API answers showed up as internal errors or false successes. | [#248](https://github.com/tavily-ai/tavily-mcp/issues/248) |

## Learn more

- `uvx mcp-torture run --help`: every option
- `uvx mcp-torture list-checks`: every check, with the part of the spec it comes from
- [Reconnection checks](https://github.com/ar70n/mcp-tester/blob/main/docs/reconnection.md)
- [Development](https://github.com/ar70n/mcp-tester/blob/main/docs/development.md): how the code is organised and how to run the tests

It covers MCP 2026-07-28 and 2025-11-25, over stdio and Streamable HTTP. The
project is young, so options may still change.

## License

MIT. The bundled MCP JSON Schemas belong to the MCP project (see
`src/mcp_tester/schemas/NOTICE.md`).
