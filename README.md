# mcp-tester

[![CI](https://github.com/ar70n/mcp-tester/actions/workflows/ci.yml/badge.svg)](https://github.com/ar70n/mcp-tester/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/mcp-torture)](https://pypi.org/project/mcp-torture/)

**Black-box conformance and fuzz testing for
[Model Context Protocol](https://modelcontextprotocol.io) (MCP) servers.**

`mcp-tester` starts an MCP server, talks to it as a client over the wire and
reports every way it breaks the spec or misbehaves: protocol violations,
crashes, hangs, dropped requests. Every finding comes with a **minimal
reproducer**: the exact messages that trigger it, a shell one-liner and a
`mcp-tester replay` command.

```sh
uvx mcp-torture run --stdio "npx -y @modelcontextprotocol/server-everything stdio" --out report/
```

> **Status:** early. Supports the stdio and Streamable HTTP transports.

## Contents

- [Features](#features)
- [Real-world findings](#real-world-findings)
- [Install](#install)
- [Usage](#usage)
- [Cloudflare Workers](#cloudflare-workers)
- [Reading the report](#reading-the-report)
- [Fault injection at the API boundary](#fault-injection-at-the-api-boundary)
- [Testing intermediaries (proxies, bridges, gateways)](#testing-intermediaries-proxies-bridges-gateways)
- [Reconnection and resumability](#reconnection-and-resumability)
- [Development](#development)

## Features

| | |
|---|---|
| **Spec-driven** | Every check cites the spec section and level (MUST / SHOULD) it verifies. Covers the current revision **2026-07-28** (stateless: per-request `_meta`, `server/discover`, `resultType`, caching hints) and the previous **2025-11-25** (`initialize` handshake). Servers that speak both are tested in both. |
| **Own JSON-RPC client** | No MCP SDK, on purpose: the tester must send what no SDK would build (broken JSON, invalid UTF-8, wrong id types, split writes) and must not inherit the bugs of the SDKs it tests. |
| **Property-based fuzzing** | [Hypothesis](https://hypothesis.works) + [hypothesis-jsonschema](https://github.com/python-jsonschema/hypothesis-jsonschema) generate tool arguments from each `inputSchema` (valid and invalid), plus envelopes, notifications, raw lines, `_meta` and cursors. Failures are shrunk and re-run on a fresh process to confirm them. |
| **Concurrency and cancellation** | Interleaved and concurrent requests; slow calls cancelled the way each transport and era defines; over HTTP, one client's cancellation must not cancel another client's request. |
| **API fault injection** | A fake, adversarial version of the vendor's API (malformed bodies, stalls, redirects, endless pagination...) for servers that wrap a SaaS API. [More](#fault-injection-at-the-api-boundary) |
| **Intermediaries** | Proxies, bridges and gateways are tested with a spy server behind them, to check that cancellations really reach the backend. [More](#testing-intermediaries-proxies-bridges-gateways) |
| **Cloudflare Workers** | Servers that only exist as a Worker are run locally with their own `wrangler dev`, isolated from the Internet. [More](#cloudflare-workers) |
| **Reconnection** | 2025-11-25 SSE streams are cut on purpose and resumed with `Last-Event-ID`. [More](#reconnection-and-resumability) |

## Real-world findings

Bugs found in widely used MCP servers, SDKs and proxies, each reported
upstream with a minimal reproducer.

### Fixed upstream

| Project | Bug | Links |
|---|---|---|
| [mcp-remote](https://github.com/punkpeye/mcp-remote) | A request cancelled by a 2026-07-28 client kept running: the bridge posted `notifications/cancelled` instead of closing the response stream (under `--protocol auto` and from a native 2026 client). Shipped in v0.17.5. | [#408](https://github.com/punkpeye/mcp-remote/issues/408) · [#409](https://github.com/punkpeye/mcp-remote/pull/409) · [#414](https://github.com/punkpeye/mcp-remote/issues/414) · [#415](https://github.com/punkpeye/mcp-remote/pull/415) |
| [MCP Rust SDK (rmcp)](https://github.com/modelcontextprotocol/rust-sdk) | A stdio server exited when a notification arrived right after `server/discover`. | [#1505](https://github.com/modelcontextprotocol/rust-sdk/issues/1505) · [#1506](https://github.com/modelcontextprotocol/rust-sdk/pull/1506) |
| [Supabase MCP](https://github.com/supabase/mcp) | `tools/list` failed or hung when the docs Content API was down. | [#671](https://github.com/supabase/mcp/issues/671) · [#721](https://github.com/supabase/mcp/pull/721) |
| [Arcade MCP](https://github.com/ArcadeAI/arcade-mcp) | Any request, not only `initialize`, opened a new HTTP session, so `max_sessions` was never enforced. Reported with a fix; the maintainers shipped their own. | [#1060](https://github.com/ArcadeAI/arcade-mcp/pull/1060) · [#1064](https://github.com/ArcadeAI/arcade-mcp/pull/1064) |
| [FastMCP](https://github.com/PrefectHQ/fastmcp) | A proxy answered a 2025-11-25 client's `ping` with `-32601` when its backend spoke 2026-07-28 (which removed `ping`). | [#7082](https://github.com/PrefectHQ/fastmcp/issues/7082) · [#7454](https://github.com/PrefectHQ/fastmcp/pull/7454) |

### Reported

| Project | Bug | Links |
|---|---|---|
| [ToolHive](https://github.com/stacklok/toolhive) | The proxy forwarded `notifications/cancelled` with the *client's* request id, so cancellations never reached the server behind it. | [#7480](https://github.com/stacklok/toolhive/issues/7480) · [#7481](https://github.com/stacklok/toolhive/pull/7481) |
| [ToolHive](https://github.com/stacklok/toolhive) | Integers above 2^53 were rounded in every forwarded message. | [#7519](https://github.com/stacklok/toolhive/issues/7519) · [#7629](https://github.com/stacklok/toolhive/pull/7629) |
| [MCP TypeScript SDK](https://github.com/modelcontextprotocol/typescript-sdk) | `serveStdio` fell back to the legacy era when a claim-less notification arrived during the era probe. | [#3236](https://github.com/modelcontextprotocol/typescript-sdk/issues/3236) · [#3237](https://github.com/modelcontextprotocol/typescript-sdk/pull/3237) |
| [Exa MCP](https://github.com/exa-labs/exa-mcp-server) | Some tools never returned when the Exa API stopped responding (no per-request timeout). | [#483](https://github.com/exa-labs/exa-mcp-server/issues/483) · [#484](https://github.com/exa-labs/exa-mcp-server/pull/484) |
| [Exa MCP](https://github.com/exa-labs/exa-mcp-server) | A `200` response without a `results` array read as "no results" instead of an error. | [#503](https://github.com/exa-labs/exa-mcp-server/pull/503) |
| [Firecrawl MCP](https://github.com/firecrawl/firecrawl-mcp-server) | Crawl tools paged forever when a page's `next` pointed back at itself. | [#871](https://github.com/firecrawl/firecrawl-mcp-server/pull/871) |
| [Notion MCP](https://github.com/makenotion/notion-mcp-server) | Every tool call hung forever when the API accepted a request and never finished the response. | [#400](https://github.com/makenotion/notion-mcp-server/pull/400) |
| [Tavily MCP](https://github.com/tavily-ai/tavily-mcp) | Malformed `200` responses surfaced as JSON-RPC internal errors, or as false successes. | [#248](https://github.com/tavily-ai/tavily-mcp/issues/248) |

## Install

Requires Python 3.13+. Published on PyPI as
[`mcp-torture`](https://pypi.org/project/mcp-torture/) (`mcp-tester` was
taken); it installs both an `mcp-torture` and an `mcp-tester` command.

```sh
uvx mcp-torture --help      # run without installing (uv)
pipx install mcp-torture    # or install it
```

From a clone, with [uv](https://docs.astral.sh/uv/):

```sh
uv sync
uv run mcp-tester --help
```

## Usage

```sh
# All checks and fuzzing against a stdio server
mcp-tester run --stdio "npx -y @modelcontextprotocol/server-everything stdio" --out report/

# Only some checks, no fuzzing
mcp-tester run --stdio "uvx mcp-server-time" --checks 'jsonrpc.*' 'tools.*' --no-fuzz

# Replay a reproducer against a fresh server
mcp-tester replay report/repro/003-modern-jsonrpc.single-response.json

# List every check with its spec reference
mcp-tester list-checks --markdown
```

> [!WARNING]
> The tester calls every tool (except excluded ones) with valid and invalid
> arguments. Run servers only on data you can lose and never point it at
> production services. `examples/reference-servers.sh` shows how to run the
> official reference servers in a sandbox.

### Main options of `run`

| Option | Meaning |
|---|---|
| `--era auto\|modern\|legacy` | Protocol era(s) to test (default: every era the server supports). |
| `--exclude-tool GLOB` | Never call matching tools (side effects, network access...). |
| `--slow-tool NAME:JSON` | A tool call that takes a few seconds, for cancellation checks (auto-detected when possible). |
| `--timeout S` | Per-request timeout (default 10 s; fuzzing uses min(timeout, 5 s)). |
| `--fuzz-examples N`, `--seed N` | Fuzzing budget per target (default 60) and seed (default 0, `-1` = random). |
| `--memory-max 1G`, `--nice 10` | Resource limits for the server process (via `systemd-run --user --scope`, when available). |
| `--env K=V`, `--inherit-env` | The server gets a minimal environment by default, so it never sees your secrets. |
| `--fail-on must` | Exit with status 1 if there are findings at least this severe. |

## Cloudflare Workers

A server written as a Worker has no command to start. Point `--worker` at the
directory of its `wrangler.jsonc` (dependencies installed) instead of
`--stdio` or `--image`:

```sh
mcp-tester run --worker path/to/worker --out report/

mcp-tester upstream --worker path/to/worker --openapi spec.json \
  --host api.vendor.com --header 'Authorization: Bearer {secret}'
```

The tester runs the project's own `wrangler dev` in a container:

- **Nothing leaves the machine.** Bindings (KV, R2, Durable Objects, service
  bindings...) are simulated locally and the container has no route to the
  Internet. No Cloudflare account is needed. Bindings that only exist remotely
  (Workers AI, Vectorize...) fail when a tool uses them.
- **The project is not modified.** The container writes to an overlay that is
  thrown away.
- **Your secrets are not used.** `.dev.vars` and `.env` are ignored; the Worker
  only gets the variables passed with `--env` (and `--secret-env`).
- **A crash of the runtime counts as a crash**, although wrangler restarts it.

| Option | Use |
|---|---|
| `--worker-config FILE` | A configuration other than `wrangler.jsonc`/`.json`/`.toml`. Repeat it to run several Workers joined by service bindings; the first is the one under test. |
| `--worker-env NAME` | Environment of the configuration (`wrangler --env`). |
| `--worker-arg ARG` | Extra argument for `wrangler dev`, such as another entry point. |
| `--worker-with CMD` | Starts `CMD` first in the same container, for a Worker that forwards `/mcp` to a backend. Use `--docker IMAGE` (`run`) or `--image IMAGE` (`upstream`) if it needs more than Node. |
| `--healthy-path GLOB` | (`upstream`) An API path that keeps answering normally in every scenario. For servers that check the caller's key on each request: without it, the fault stops at that check and never reaches the tools. |

Many Workers check the caller's key with the vendor's API before they answer
anything, `initialize` included. For `run` on those, `--fake-api HOST` puts a
fake API there that always answers normally (`--fake-api-openapi SPEC` or
`--fake-api-profile NAME` choose its answers):

```sh
mcp-tester run --worker path/to/worker --fake-api api.vendor.com \
  --fake-api-openapi spec.json --header 'Authorization: Bearer any-test-key'
```

Requests carry `Host: localhost:PORT`, with the port of the configuration
(`dev.port`), since Workers often allow only their own hosts and localhost;
override it with `--header 'Host: ...'`.

`examples/sdk-baselines/typescript-v2-worker` is the TypeScript v2 baseline
server as a Worker. It gives the same findings as in Node, so `wrangler dev`
adds none of its own. Needs Docker on Linux.

## Reading the report

The output directory contains:

- `report.md`: for humans
- `report.json`: for machines
- `repro/*.json`: one reproducer per finding

### Severities

| Severity | Meaning |
|---|---|
| `crash` | The server died or stopped answering (hang). |
| `must` | Breaks a MUST / MUST NOT of the MCP spec or JSON-RPC 2.0 (including silently dropping a request with a valid id). |
| `should` | Breaks a SHOULD / SHOULD NOT (e.g. a different error code than the one the spec recommends). |
| `suspicious` | Not forbidden, but likely a bug (e.g. accepting arguments that violate the tool's own schema). |

### Global invariants

Checked passively on every message the server sends, during every check:

- stdout only carries valid MCP messages;
- no server-to-client requests on modern stdio;
- every response matches a request id;
- one response per request;
- JSON-RPC and error objects are well formed.

### Fuzzing properties

For every generated case:

1. **P1** the server neither dies nor hangs;
2. **P2** every request with a valid id gets exactly one response with that id;
3. **P3** everything the server writes is well-formed JSON-RPC;
4. **P4** afterwards, a liveness probe (`server/discover`, or `ping` in the
   legacy era) still gets a *result*.

### Telling the SDK's bugs from the server's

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

## Fault injection at the API boundary

Many MCP servers are thin wrappers around a SaaS API, and most of their code
only runs when that API answers. `mcp-tester upstream` puts a fake,
adversarial version of the API in front of the server, without touching the
real one:

```sh
mcp-tester upstream --image my-server:latest --cmd "node build/index.js" \
  --host api.vendor.com --secret-env VENDOR_API_KEY --profile generic
```

### How it works

- The server runs in a container on an `--internal` Docker network, with no
  route to the Internet.
- `api.vendor.com` is a network alias of a second container running
  `upstream/fakeapi.py`.
- The server trusts a throwaway CA (`NODE_EXTRA_CA_CERTS` / `SSL_CERT_FILE`),
  so its hard-coded HTTPS URL works unchanged. If the server has a base-URL
  setting, `--base-url-env VAR=URL` is enough.

### What it checks

For each of 34 scenarios (malformed, huge or deeply nested bodies, odd status
codes, echoed requests, redirects, stalls, a next-page pointer that never
advances...) every tool is called once and checked for:

- a crash or a hang;
- a JSON-RPC error where the spec expects a tool error (`isError: true`);
- stack traces in the output;
- the API key (a random canary) coming back;
- failures reported as success;
- unbounded output;
- the key sent to another host after a redirect;
- `unbounded-pagination`: in the `pagination-loop` scenario, the API keeps
  pointing at the same page and the server makes more than 50 requests to one
  path.

### Profiles and arguments

| Option | Use |
|---|---|
| `--profile tavily\|exa\|supabase\|neon\|firecrawl\|perplexity\|posthog\|generic` | Plausible answers per endpoint, so the control scenario (`ok`) exercises the happy path. |
| `--openapi SPEC` | No hand-written profile needed: builds the answers from the vendor's OpenAPI 3.x document (file or URL). |
| `--tool-args FILE` | Real arguments for tools that need them (`{"tool": {"arg": value}}`). |
| `--http-port PORT`, `--header 'Authorization: Bearer {secret}'` | For Streamable HTTP servers that take the key per request. `PORT` is exported to the server and `{secret}` becomes the canary. Each scenario gets a fresh container. |

With `--openapi`, every operation's control answer is its documented example,
or else a plain instance of its success response schema (`$ref`s,
`allOf`/`oneOf`, formats and enums followed; recursive schemas cut at the
cycle). Requests are matched to the best-fitting path template, whatever base
path comes before it.

```sh
mcp-tester upstream --image my-sentry-mcp --cmd "sentry-mcp mcp" \
  --openapi https://raw.githubusercontent.com/getsentry/sentry-api-schema/main/openapi-derefed.json \
  --host sentry.io --host us.sentry.io --secret-env SENTRY_AUTH_TOKEN
```

### Audit: what the server sends

Before the scenarios, an audit pass calls the tools one at a time against the
control answers (so each request belongs to one tool) and checks what the
server *sends*, rather than how it copes. `--no-audit` skips it.

| Property | Reported when |
|---|---|
| `readonly-write` | A tool annotated `readOnlyHint: true` (every tool, with `--read-only`) sends PUT, PATCH, DELETE, or a POST to a documented operation that does not read (`--openapi`). |
| `annotation-mismatch` | A tool annotated `destructiveHint: false` sends DELETE. |
| `path-injection` | String arguments set to `mcptinj/../../mcptesc?mcptq=1#f` changed the request path or added a query parameter (the value went into the URL unencoded). |
| `key-in-url` | The API key travels in the URL. |
| `spec-mismatch` | With `--openapi`: a method the path does not have, a missing required query parameter or form field, a JSON body that fails the operation's schema, or a path/query value `undefined`, `null`, `NaN` or `[object Object]`. |
| `unknown-endpoint` | *(informational)* No operation of the document matches. |
| `direct-fetch` | *(informational)* URL arguments set to `https://ssrf-target.test/...` were fetched by the server itself. Fine for a fetch tool; an SSRF surface when the server is hosted. |
| `key-to-arbitrary-host` | ...and the API key or an `Authorization`/`Cookie` header was sent along. |
| `cross-session-credential` | HTTP mode with a per-request key: two clients with different keys call the tools at once, and one client's arguments reached the API with the other's key. |

Tools that answered without calling the API are listed in the report and are
not judged by the fault scenarios.

### Code-execution tools (the "Code Mode" sandbox)

Some servers expose a tool that runs caller-supplied code against the vendor
SDK in a sandbox — an `execute` tool, a Python/JS interpreter, a shell. The audit recognises them (by a `code`/`script`/`source` argument, by a
name like `execute`/`run_code`, or by a description that says it runs code) and
sends probe code in a few dialects (an async `run(client)`, top-level JS/TS,
Python) that tries to step outside the sandbox:

| Property | Reported when the caller's code can... |
|---|---|
| `code-env-exposure` | read the server process environment, revealed by a bystander secret (`MCPT_ENV_CANARY`) the vendor SDK never uses: a shared HTTP deployment hands the operator's other credentials to any caller. |
| `code-file-read` | read a file (`/etc/hostname`) the sandbox should not expose. |
| `code-network-egress` | reach a host that is not the vendor API (a request lands on the fake API from a URL the probe chose). |

These are the server's own secrets reaching any client, so they are security
findings: report them privately, and to the SDK that generated the server.
`--no-audit` skips this round with the rest of the audit.

### Triage: what is worth a maintainer's time

A fault scenario proves a server *can* misbehave, not that it ever will:
"hangs when the API sends one byte every two seconds" and "reports success
when the API answers 500" are both violations, but only the second happens
every week. The report opens with a triage table that scores each violation
`likelihood of the trigger (1–3) × impact (1–3)`, and says whether the tool
**reads or writes** (inferred from the requests it actually sent):

- **6–9 `report`** — happens with an ordinary API and matters;
- **3–4 `check`** — reproduce it against realistic conditions, or find out how
  the vendor's API really behaves, first;
- **1–2 `theoretical`** — robustness against answers a real API does not give.

Reads and writes are kept apart because the fix differs: a read that hangs can
be timed out and retried; a write that is cut off has an unknown outcome, so a
plain timeout invites a retry that repeats it (two emails, two charges). Every
violation stays in the report — the score is a reading order, not a verdict.

## Testing intermediaries (proxies, bridges, gateways)

Through a proxy, a client only sees the proxy. When it cancels a call it stops
getting messages either way, so the classic proxy bug (the client thinks it
cancelled, the server keeps working) is invisible from the client side.

To see the other side, the tester puts its own **spy server** behind the
intermediary. Use these placeholders in the command that starts the
intermediary:

| Placeholder | Becomes |
|---|---|
| `{spy}` | A shell command that starts the spy over stdio (quote it if the intermediary takes the command as one argument). |
| `{spy_url}` | The Streamable HTTP endpoint of a spy the tester starts. |
| `{spy_log}` | The spy's event log (one JSON line per event). |
| `{spy_image}` | A Docker image that runs the spy over stdio and logs to `/mcpt-spy/spy.jsonl` (built on first use from `python:3.13-slim`). |

```sh
# stdio -> Streamable HTTP gateway, spy as its stdio child
mcp-tester run --http-cmd "npx -y supergateway --stdio '{spy}' --outputTransport streamableHttp --stateful --port {port}" \
  --checks 'cancel.through-intermediary*' --no-fuzz

# stdio bridge to a remote Streamable HTTP server
mcp-tester run --stdio "npx -y mcp-remote {spy_url} --allow-http --transport http-only --protocol auto" \
  --checks 'cancel.through-intermediary*' --no-fuzz

# gateway that runs its backend as a container: spy as an image, its log mounted
mcp-tester run --http-cmd "thv run --foreground --transport stdio --proxy-port {port} --name spy --network none \
  --isolate-network=false --permission-profile none --image-verification disabled \
  --volume {spy_log}:/mcpt-spy/spy.jsonl {spy_image}" --checks 'cancel.through-intermediary*' --no-fuzz
```

### The spy

`intermediary/spy_server.py` (standard library only) speaks stdio and
Streamable HTTP, in 2025-11-25 and 2026-07-28 (`--spy-era dual|modern|legacy`,
default both). Its `slow` tool stops only when cancelled the way the spec
defines for the transport and era of the call:

- stdio and 2025-11-25 HTTP: `notifications/cancelled` naming the id *the spy*
  received;
- 2026-07-28 HTTP: the call's response stream is closed.

It logs every request, every cancellation (and why it ignored the ones that
don't count there) and how each call ended.

### The checks

`cancel.through-intermediary` calls `slow` through the intermediary, cancels
it, and reads the spy's log. The backend must get a cancellation for the id
*it* knows (proxies rewrite ids) and stop. A failure says what reached the
backend:

- the client's id forwarded untranslated (MUST: it names a request the backend
  never got);
- a notification POSTed to a 2026-07-28 backend instead of closing the stream;
- a 2025-11-25 stream closed without a notification;
- nothing at all.

When the backend kept working, the same call is made directly to the spy as a
control, so a finding always points at the intermediary. The client id is
offset far above the small counters proxies use for their own ids, so an
untranslated id cannot pass by coincidence.

`cancel.through-intermediary.close-then-cancel` (2025-11-25 HTTP front) does
the same for clients that close the stream before cancelling (the Go SDK
does), which proxies that forget a call when its stream closes get wrong.

Notes:

- With a spy behind the target, `run` runs only these checks unless
  `--checks` says otherwise. The spy is strict about cancellation but lenient
  about everything else, so conformance checks would judge the spy, not the
  intermediary.
- Era bridges use a single-era spy, e.g. `--spy-era modern` behind a proxy
  that turns 2025-11-25 clients into 2026-07-28 requests, plus checks for what
  the bridge must answer in the client's era
  (`--checks 'cancel.through-intermediary*' legacy.ping`).

## Reconnection and resumability

Under 2025-11-25 an SSE stream may break at any time, and a server *may* make
it resumable: each SSE event gets an `id`, and a client that lost the
connection sends a GET with `Last-Event-ID` to get the rest of that stream.
The `resume.*` checks cut a stream on purpose (closing the TCP connection of a
slow tool call right after an event with an id) and resume it.

| Check | A server that resumes must... |
|---|---|
| `resume.replay-after-last-event-id` | deliver the rest of the stream exactly once: nothing from before the cut, no gap compared with an uninterrupted control call, and a response that does not turn into an error (a disconnection is not a cancellation). |
| `resume.no-cross-stream-replay` | never replay messages of another stream of the session (MUST NOT). |
| `resume.no-reroute-while-broken` | keep what a call sends while its stream is broken for that stream, instead of sending it on another live stream (SHOULD). |
| `resume.no-cross-session-replay` | never replay messages of another session, even for a request with the same id (MUST NOT; a data leak between clients). |
| `resume.event-id-unique` | give every event of the session its own id (MUST). |
| `resume.session-terminated-404` | answer 404 to a resumption on a session ended with DELETE (MUST). |

Good to know:

- Resumption is optional. A server without event ids, one that answers the
  GET with 405, or one that opens a new stream and replays nothing is
  **skipped with a note, never failed**. Only a server that resumes, and does
  it wrong, gets a finding.
- Servers that close the connection after an event and expect the client to
  reconnect (the 2025-11-25 "polling" pattern, with a `retry` delay) are
  followed the same way.
- These checks run in the legacy era only: 2026-07-28 dropped the mechanism
  (no GET, no sessions, no `Last-Event-ID`; a closed stream is a
  cancellation). What a modern-only server must answer to GET and DELETE is
  checked by `http.old-traffic`.
- They need a slow tool that keeps a stream open for a few seconds
  (auto-detected, or `--slow-tool`).

## Development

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

## License

MIT. The bundled MCP JSON Schemas belong to the MCP project (see
`src/mcp_tester/schemas/NOTICE.md`).
