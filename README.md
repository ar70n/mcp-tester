# mcp-tester

[![CI](https://github.com/ar70n/mcp-tester/actions/workflows/ci.yml/badge.svg)](https://github.com/ar70n/mcp-tester/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/mcp-torture)](https://pypi.org/project/mcp-torture/)

Black-box conformance and property-based fuzz testing for
[Model Context Protocol](https://modelcontextprotocol.io) (MCP) servers.

`mcp-tester` starts an MCP server, talks to it as a client over the wire and
reports every way in which the server deviates from the specification or
misbehaves: protocol violations, crashes, hangs, dropped requests. Each finding
comes with a **minimal reproducer**: the exact sequence of messages that
triggers it, a plain-shell one-liner and a `mcp-tester replay` command.

- **Spec-driven.** Every check cites the section and the requirement level
  (MUST / SHOULD) it verifies. Targets the current revision, **2026-07-28**
  (stateless: per-request `_meta`, `server/discover`, `resultType`, caching
  hints), and the previous **2025-11-25** (`initialize` handshake), which many
  servers still speak. Dual-era servers are tested in both eras.
- **Black box, own JSON-RPC client.** No MCP SDK is used: the tester must be
  able to send what no SDK would let it build (broken JSON, invalid UTF-8,
  wrong id types, split writes...) and must not inherit the bugs of the SDKs it
  tests.
- **Property-based fuzzing** with [Hypothesis](https://hypothesis.works) and
  [hypothesis-jsonschema](https://github.com/python-jsonschema/hypothesis-jsonschema):
  tool arguments are generated from each tool's `inputSchema` (valid and
  invalid), plus arbitrary envelopes, notifications, raw lines, `_meta` values
  and cursors. Hypothesis shrinks every failure to a minimal case, which is then
  re-run on a fresh server process to confirm it.
- **Concurrency and cancellation.** Interleaved and concurrent requests, slow
  calls cancelled the way each transport and era defines it, and, over HTTP,
  two independent clients: one client's `notifications/cancelled` must not
  cancel the other's request (`cancel.cross-client`).
- **Intermediaries.** Proxies, bridges and gateways are tested with the
  tester's own spy server behind them, to check that a cancellation really
  reaches the server behind, with the id that server knows
  (`cancel.through-intermediary`).
- **Reconnection.** 2025-11-25 SSE streams are broken on purpose and resumed
  with `Last-Event-ID`: the rest must arrive exactly once, from the right
  stream, and never once the session is over (`resume.*`).

Status: early. stdio and Streamable HTTP transports.

## Real-world findings

Bugs `mcp-tester` found in widely used MCP servers, SDKs, proxies and
API-wrapping servers — each reported upstream with a minimal reproducer.

**Fixed upstream**

- **[mcp-remote](https://github.com/punkpeye/mcp-remote)** — a request cancelled
  by a 2026-07-28 client kept running on the server: the bridge posted
  `notifications/cancelled` instead of closing the request's response stream,
  both under `--protocol auto`
  ([#408](https://github.com/punkpeye/mcp-remote/issues/408) ·
  [#409](https://github.com/punkpeye/mcp-remote/pull/409)) and from a native
  2026 client
  ([#414](https://github.com/punkpeye/mcp-remote/issues/414) ·
  [#415](https://github.com/punkpeye/mcp-remote/pull/415), shipped in v0.17.5).
- **[MCP Rust SDK (rmcp)](https://github.com/modelcontextprotocol/rust-sdk)** — a
  stdio server exited when a notification arrived during the bootstrap window,
  right after `server/discover`
  ([#1505](https://github.com/modelcontextprotocol/rust-sdk/issues/1505) ·
  [#1506](https://github.com/modelcontextprotocol/rust-sdk/pull/1506)).
- **[Supabase MCP](https://github.com/supabase/mcp)** — `tools/list` failed, or
  hung, when the docs Content API was unavailable
  ([#671](https://github.com/supabase/mcp/issues/671) ·
  [#721](https://github.com/supabase/mcp/pull/721)).
- **[Arcade MCP](https://github.com/ArcadeAI/arcade-mcp)** — any request, not
  only `initialize`, opened a new HTTP session, so `max_sessions` was never
  enforced. Reported with a fix
  ([#1060](https://github.com/ArcadeAI/arcade-mcp/pull/1060)); the maintainers
  shipped their own in
  [#1064](https://github.com/ArcadeAI/arcade-mcp/pull/1064).

**Reported**

- **[FastMCP](https://github.com/PrefectHQ/fastmcp)** — a proxy answered a
  2025-11-25 client's `ping` with `-32601 Method not found` whenever its
  backend had negotiated 2026-07-28, which removed `ping`
  ([#7082](https://github.com/PrefectHQ/fastmcp/issues/7082) ·
  [#7454](https://github.com/PrefectHQ/fastmcp/pull/7454)).
- **[ToolHive](https://github.com/stacklok/toolhive)** — the streamable proxy
  forwarded `notifications/cancelled` with the *client's* request id, so
  cancellations never reached the stdio server behind it
  ([#7480](https://github.com/stacklok/toolhive/issues/7480) ·
  [#7481](https://github.com/stacklok/toolhive/pull/7481)); and it rounded
  integers above 2^53 in every forwarded request and response
  ([#7519](https://github.com/stacklok/toolhive/issues/7519) ·
  [#7629](https://github.com/stacklok/toolhive/pull/7629)).
- **[MCP TypeScript SDK](https://github.com/modelcontextprotocol/typescript-sdk)**
  — `serveStdio` dropped to the legacy era when a claim-less notification
  arrived during the era probe
  ([#3236](https://github.com/modelcontextprotocol/typescript-sdk/issues/3236) ·
  [#3237](https://github.com/modelcontextprotocol/typescript-sdk/pull/3237)).
- **[Exa MCP](https://github.com/exa-labs/exa-mcp-server)** — some tools never
  returned when the Exa API stopped responding, for lack of a per-request
  timeout
  ([#483](https://github.com/exa-labs/exa-mcp-server/issues/483) ·
  [#484](https://github.com/exa-labs/exa-mcp-server/pull/484)); and a `200`
  response without a `results` array read as "no results" instead of an error
  ([#503](https://github.com/exa-labs/exa-mcp-server/pull/503)).
- **[Firecrawl MCP](https://github.com/firecrawl/firecrawl-mcp-server)** —
  `firecrawl_crawl` and `firecrawl_check_crawl_status` paged crawl results
  forever when a page's `next` pointed back at itself
  ([#871](https://github.com/firecrawl/firecrawl-mcp-server/pull/871)).
- **[Notion MCP](https://github.com/makenotion/notion-mcp-server)** — every tool
  call hung forever when the Notion API accepted a request and never finished
  the response ([#400](https://github.com/makenotion/notion-mcp-server/pull/400)).
- **[Tavily MCP](https://github.com/tavily-ai/tavily-mcp)** — malformed upstream
  `200` responses surfaced as JSON-RPC internal errors, or as false successes
  ([#248](https://github.com/tavily-ai/tavily-mcp/issues/248)).

## Install

Requires Python 3.13+. Published on PyPI as
[`mcp-torture`](https://pypi.org/project/mcp-torture/) (`mcp-tester` was
taken); it installs both an `mcp-torture` and an `mcp-tester` command.

```sh
uvx mcp-torture --help                 # run without installing, with uv
pipx install mcp-torture               # or install it: mcp-tester / mcp-torture
```

From a clone of this repository, with [uv](https://docs.astral.sh/uv/):

```sh
uv sync
uv run mcp-tester --help
```

## Usage

```sh
# Run all checks and fuzzing against a server started over stdio
mcp-tester run --stdio "npx -y @modelcontextprotocol/server-everything stdio" --out report/

# Only some checks, no fuzzing
mcp-tester run --stdio "uvx mcp-server-time" --checks 'jsonrpc.*' 'tools.*' --no-fuzz

# Replay a reproducer from a report against a fresh server
mcp-tester replay report/repro/003-modern-jsonrpc.single-response.json

# List the checks with their spec references
mcp-tester list-checks --markdown
```

Useful options of `run`:

| Option | Meaning |
|---|---|
| `--era auto\|modern\|legacy` | Protocol era(s) to test (default: every era the server supports). |
| `--exclude-tool GLOB` | Never call matching tools (tools with side effects outside a sandbox, network access...). |
| `--slow-tool NAME:JSON` | A tool call taking a few seconds, for the cancellation checks (auto-detected when possible). |
| `--timeout S` | Per-request timeout (default 10 s; fuzzing uses min(timeout, 5 s)). |
| `--fuzz-examples N`, `--seed N` | Fuzzing budget per target (default 60) and seed (default 0, `-1` = random). |
| `--memory-max 1G`, `--nice 10` | Resource limits for the server process (`systemd-run --user --scope`, when available). |
| `--env K=V`, `--inherit-env` | The server gets a minimal environment by default, so it never sees your secrets. |
| `--fail-on must` | Exit status 1 if there are findings at least this severe (`crash` > `must` > `should` > `suspicious`). |

The output directory contains `report.md` (human), `report.json` (machine)
and `repro/*.json` (one reproducer per finding).

> **Safety.** Run servers only on data you can lose: the tester calls every
> tool (except excluded ones) with valid and invalid arguments. Never point it
> at production services. `examples/reference-servers.sh` shows how the
> official reference servers are run in a sandbox.

## How findings are graded

| Severity | Meaning |
|---|---|
| `crash` | The server process died or stopped answering (hang). |
| `must` | Violation of a MUST / MUST NOT of the MCP spec or JSON-RPC 2.0 (including silently dropping a request that has a valid id). |
| `should` | Violation of a SHOULD / SHOULD NOT (e.g. wrong error code where the spec recommends one). |
| `suspicious` | Not forbidden, but likely a bug (e.g. accepting arguments that violate the tool's own schema). |

Besides the checks themselves, five **global invariants** are verified
passively on every message the server sends during every check: stdout only
carries valid MCP messages, no server-to-client requests on modern stdio, every
response matches a request id, one response per request, well-formed
JSON-RPC/error objects.

## Fuzzing properties

For every generated case:

1. **P1** the server neither dies nor hangs;
2. **P2** every request with a valid id gets exactly one response with that id;
3. **P3** everything the server writes is well-formed JSON-RPC;
4. **P4** afterwards, a well-formed liveness probe (`server/discover`, or
   `ping` in the legacy era) still gets a *result*.

## Fault injection at the API boundary

Many MCP servers are thin wrappers around a SaaS API, and their own code only
runs when that API answers. `mcp-tester upstream` puts a fake, adversarial
version of the API in front of the server, without touching the real one:

```sh
mcp-tester upstream --image my-server:latest --cmd "node build/index.js" \
  --host api.vendor.com --secret-env VENDOR_API_KEY --profile generic
```

The server runs in a container on an `--internal` Docker network (no route to
the Internet). `api.vendor.com` is a network alias of a second container
running `upstream/fakeapi.py`, and the server trusts a throwaway CA through
`NODE_EXTRA_CA_CERTS` / `SSL_CERT_FILE`, so the hard-coded HTTPS URL works
unchanged (`--base-url-env VAR=URL` is enough when the server has a base-URL
setting). For each of 34 scenarios (malformed, huge or deeply nested bodies, odd status
codes, echoed requests, redirects, stalls, a next-page pointer that never
advances...) every tool is called once and checked for: crash, hang, a
JSON-RPC error where the spec expects a tool error (`isError: true`), stack
traces, the API key (a random canary) coming back, failures reported as
success, unbounded output, the key being sent to another host after a
redirect, and (scenario `pagination-loop`, where the API ignores the page
cursor and keeps pointing at the same page) a server that keeps following the
pointer: more than 50 requests to one path is reported as
`unbounded-pagination`.

Profiles (`--profile tavily|exa|supabase|neon|firecrawl|perplexity|generic`, or `openapi` with `--openapi`) give plausible answers per
endpoint so that the control scenario (`ok`) exercises the happy path; tools
that need real arguments get them from `--tool-args FILE`
(`{"tool": {"arg": value}}`). Servers that speak Streamable HTTP and take the
key per request run with `--http-port PORT` (exported to the server as `PORT`)
and `--header 'Authorization: Bearer {secret}'`, where `{secret}` becomes the
canary; each scenario gets a fresh container.

Without a hand-written profile, `--openapi SPEC` (a file or URL of the
vendor's OpenAPI 3.x document) builds the control answer of every operation
from the vendor's own description: the documented example when there is one,
otherwise a plain instance of the success response's schema (`$ref`s,
`allOf`/`oneOf`, formats and enums followed; recursive schemas cut at the
cycle). Requests are matched to the operation whose path template fits best,
whatever base path comes before it, and every scenario then works from that
answer:

```sh
mcp-tester upstream --image my-sentry-mcp --cmd "sentry-mcp mcp" \
  --openapi https://raw.githubusercontent.com/getsentry/sentry-api-schema/main/openapi-derefed.json \
  --host sentry.io --host us.sentry.io --secret-env SENTRY_AUTH_TOKEN
```

### Audit: what the server sends

Before the scenarios, an audit pass calls the tools one at a time against the
control answers, so that each request the fake API sees belongs to one tool,
and checks what the server sends rather than how it copes:

| Property | Violated when |
|---|---|
| `readonly-write` | a tool annotated `readOnlyHint: true` (every tool, with `--read-only`) sends PUT, PATCH, DELETE or a POST to a documented operation that does not read (`--openapi`) |
| `annotation-mismatch` | a tool annotated `destructiveHint: false` sends DELETE |
| `path-injection` | a second round sets the tools' string arguments to `mcptinj/../../mcptesc?mcptq=1#f`; the value changed the request path or added a query parameter (it went into the URL unencoded) |
| `key-in-url` | the API key travels in the URL |
| `spec-mismatch` | with `--openapi`: a method the path does not have, a missing required query parameter or form field, a JSON body that does not validate against the operation's schema, or a path or query value `undefined`, `null`, `NaN` or `[object Object]` |
| `unknown-endpoint` | (informational) no operation of the document matches |
| `direct-fetch` | (informational) a third round sets URL arguments to `https://ssrf-target.test/...`; the server fetched it itself (fine for a fetch tool; a server-side request forgery surface when the server is hosted) |
| `key-to-arbitrary-host` | ... and sent the API key or an `Authorization`/`Cookie` header along |
| `cross-session-credential` | HTTP mode with a per-request key (`--header 'Authorization: Bearer {secret}'`): two clients with different keys call the tools at the same time, and a request carrying one client's arguments reached the API with the other's key |

Tools that answered without calling the API are listed in the report and are
not judged by the fault scenarios. `--no-audit` skips the pass.

## Testing intermediaries (proxies, bridges, gateways)

Pointed at a proxy, a client only sees the proxy. When the client cancels a
call, it stops getting messages for it whether or not the proxy told the
server behind it, so the classic proxy bug (the client thinks it cancelled,
the server keeps working) is invisible from the client side. To see the other
side, the tester puts its own **spy server** behind the intermediary: name it
in the command that starts the intermediary and the tester fills it in.

| Placeholder | Becomes |
|---|---|
| `{spy}` | a shell command that starts the spy over stdio (quote it where the intermediary takes the command as one argument) |
| `{spy_url}` | the Streamable HTTP endpoint of a spy the tester starts |
| `{spy_log}` | the spy's event log (one JSON line per event) |
| `{spy_image}` | a Docker image that runs the spy over stdio and logs to `/mcpt-spy/spy.jsonl` (built on first use from `python:3.13-slim`) |

```sh
# stdio -> Streamable HTTP gateway, spy as its stdio child
mcp-tester run --http-cmd "npx -y supergateway --stdio '{spy}' --outputTransport streamableHttp --stateful --port {port}" \
  --checks 'cancel.through-intermediary*' --no-fuzz
# stdio bridge to a remote Streamable HTTP server
mcp-tester run --stdio "npx -y mcp-remote {spy_url} --allow-http --transport http-only --protocol auto" \
  --checks 'cancel.through-intermediary*' --no-fuzz
# a gateway that runs its backend as a container: the spy as an image, its log mounted
mcp-tester run --http-cmd "thv run --foreground --transport stdio --proxy-port {port} --name spy --network none \
  --isolate-network=false --permission-profile none --image-verification disabled \
  --volume {spy_log}:/mcpt-spy/spy.jsonl {spy_image}" --checks 'cancel.through-intermediary*' --no-fuzz
```

The spy (`intermediary/spy_server.py`, standard library only) speaks stdio and
Streamable HTTP, 2025-11-25 and 2026-07-28 (`--spy-era dual|modern|legacy`,
default both), and has a `slow` tool that stops only when it is cancelled the
way the spec defines for the transport and era the call arrived on:
`notifications/cancelled` naming the id *the spy* received (stdio, 2025-11-25
HTTP), or the call's response stream being closed (2026-07-28 HTTP). It logs
every request, every cancellation it gets (and why it ignored the ones that
are not cancellations there: an unknown id, a closed stream in a 2025-11-25
session, a POSTed notification under 2026-07-28 HTTP) and how each call ended.

`cancel.through-intermediary` calls `slow` through the intermediary, cancels
it the way the client's transport and era define, and reads the spy's log:
the backend must get a cancellation for the id *it* knows (proxies rewrite
ids) and stop. A failure says what reached the backend, if anything: the
client's id forwarded untranslated (MUST: it names a request never issued to
the backend), a notification POSTed to a 2026-07-28 backend instead of closing
the stream, a 2025-11-25 stream closed without a notification, or nothing at
all. When the backend kept working, the same call is made directly to the spy
as a control, so a finding always points at the intermediary. The cancelled
call's client id is offset far above the small counters proxies number their
own backend requests with, so an untranslated id cannot pass by coincidence.
`cancel.through-intermediary.close-then-cancel` (2025-11-25 HTTP front) does
the same for clients that close the call's stream before cancelling it (the
Go SDK does), which proxies that forget a call when its stream closes get
wrong. With a spy behind the target, `run` runs these checks unless `--checks`
says otherwise: the spy is strict about cancellation but deliberately lenient
about everything else (it has to take whatever the intermediary forwards), so
the conformance checks would judge the spy rather than the intermediary.
Era bridges are exercised with a single-era spy: `--spy-era modern` behind a
proxy that turns 2025-11-25 clients into 2026-07-28 requests, adding the
checks for what the bridge itself must answer in the client's era (e.g.
`--checks 'cancel.through-intermediary*' legacy.ping`).

## Reconnection and resumability

Under 2025-11-25 an SSE stream may break at any time, and a server *may* make
it resumable: it gives each SSE event an `id`, and a client that lost the
connection sends a GET with `Last-Event-ID` to get what the stream would have
carried after that event, on that stream only. The `resume.*` checks break a
stream on purpose (the tester closes the TCP connection of a slow tool call
right after an event with an id) and resume it:

| Check | What a server that resumes must do |
|---|---|
| `resume.replay-after-last-event-id` | deliver the rest of the stream exactly once: nothing that came before the cut, no gap compared with a control call that was never disconnected, and the response, which must not turn into an error because the connection dropped (a disconnection is not a cancellation) |
| `resume.no-cross-stream-replay` | never replay messages of another stream of the session (MUST NOT) |
| `resume.no-reroute-while-broken` | keep what a call sends while its stream is broken for that stream's resumption, instead of sending it on another live stream of the session (SHOULD) |
| `resume.no-cross-session-replay` | never replay messages of another session, even when its request had the same id (MUST NOT; a data leak between clients) |
| `resume.event-id-unique` | give every event of the session its own id (MUST) |
| `resume.session-terminated-404` | answer 404 to a resumption on a session ended with DELETE (MUST) |

All of this is optional for the server. A server without event ids, one that
answers the GET with 405, or one that opens a new stream and replays nothing
is skipped with a note, never failed: only a server that does resume, and does
it wrong, gets a finding. Servers that close the connection after an event with
an id and expect the client to reconnect (the 2025-11-25 "polling" pattern,
with a `retry` delay) are followed the same way by every check. 2026-07-28
dropped the mechanism (no GET, no sessions, no `Last-Event-ID`, and a closed
response stream is a cancellation), so these checks run in the legacy era
only; what a modern-only server must answer to GET and DELETE is checked by
`http.old-traffic`. They need a slow tool that keeps a stream open for a few
seconds (auto-detected, or `--slow-tool`).

## Architecture

```
src/mcp_tester/
  upstream/    fake vendor API (fakeapi.py, stdlib only) and the fault-injection runner
  intermediary/ spy server (spy_server.py, stdlib only) put behind proxies under test
  transport/   raw message transport: stdio, Streamable HTTP, Docker isolation
  client/      raw JSON-RPC client with passive anomaly detection; MCP session (era-aware)
  checks/      registry of checks with spec metadata (id, section, level, severity)
  fuzz/        Hypothesis strategies, properties and the fuzz driver
  report/      findings model, reproducers, JSON/Markdown writers
  schemas/     official MCP JSON Schemas (2026-07-28, 2025-11-25) used for shape validation
  cli.py
tests/
  mock_server/buggy_server.py   MCP server with ~30 switchable, deliberate bugs
  mock_server/fake_proxy.py     MCP proxy with switchable cancellation bugs (intermediary checks)
```

The test-suite runs the tester against the mock server: without bugs it must
report nothing (no false positives, in the modern, legacy and dual eras); with
each bug enabled, the check designed for it must fail (no false negatives), and
the fuzzer must find and shrink the bugs that only random inputs reveal.

```sh
uv run pytest
```

## License

MIT. The bundled MCP JSON Schemas belong to the MCP project (see
`src/mcp_tester/schemas/NOTICE.md`).
