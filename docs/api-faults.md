[← README](../README.md)

# Fault injection at the API boundary

> The version on GitHub is ahead of PyPI: `--openapi`, the audit and the triage are not in the PyPI release yet. To use it, run
> `uvx --from git+https://github.com/ar70n/mcp-tester mcp-tester ...`

Many MCP servers are thin wrappers around a SaaS API, and most of their code
only runs when that API answers. `mcp-tester upstream` puts a fake,
adversarial version of the API in front of the server, without touching the
real one:

```sh
mcp-tester upstream --image my-server:latest --cmd "node build/index.js" \
  --host api.vendor.com --secret-env VENDOR_API_KEY --profile generic
```

## How it works

- The server runs in a container on an `--internal` Docker network, with no
  route to the Internet.
- `api.vendor.com` is a network alias of a second container running
  `upstream/fakeapi.py`.
- The server trusts a throwaway CA (`NODE_EXTRA_CA_CERTS` / `SSL_CERT_FILE`),
  so its hard-coded HTTPS URL works unchanged. If the server has a base-URL
  setting, `--base-url-env VAR=URL` is enough.

## Tools that never reach the API

A tool that rejects its arguments never calls the API, so nothing is tested.
Before the scenarios, each tool is called alone. If its required arguments are
not enough, the tester also fills in the optional ones, with the examples in
their descriptions (`gh/org/project`, a URL, a UUID...), and keeps the first set
that reaches the API.

The tools that still do not are listed at the top of the report, under **Not
tested**, with what they answered. Give those real arguments with `--tool-args`,
or the missing API host with `--host`. The ones under **Half tested** do call it,
but fail even with its normal answer: they need a more realistic one.

### One tool with many operations

Some tools are a menu: an `operation` argument, or an `anyOf` with one schema per
operation. Each operation is tested as if it were a tool, and the report calls it
`tool:operation` (`projects:get-project`). Those names also work in `--tool`,
`--exclude-tool` and `--tool-args`.

### Servers that check the key first

Some servers check a login or a licence before every call, often on another
host. The fault must not stop there, and the check may expect a given answer:

```sh
mcp-tester upstream ... --host api.vendor.com --host auth.vendor.com \
  --healthy-path 'auth.vendor.com/*' \
  --fixed-response 'auth.vendor.com/check={"allowed": true}'
```

`--healthy-path` keeps the normal answer of the profile in every scenario, and
`--fixed-response` gives the body you write. Both take a path (`/me`) or a host
and a path, with `*` as a wildcard. The audit leaves these requests out.

In a GraphQL API every request has the same path. `PATH~TEXT` is only for the
requests with that text in their body:

```sh
mcp-tester upstream ... --secret-prefix local- --secret-length 40 \
  --fixed-response 'api.vendor.com/graphql~viewer={"data": {"viewer": {"id": "1"}}}'
```

`--secret-prefix` and `--secret-length` give the canary key the format that the
server expects. If the server does not start with the normal answers, the report
says **Nothing was tested** and why, and the command exits with status 2.

## What it checks

For each of 35 scenarios (malformed, huge or deeply nested bodies, odd status
codes, errors with status 200, echoed requests, redirects, stalls, a next-page pointer that never
advances...) every tool is called once, all at the same time (10 at a time when
the answers are huge), and checked for:

- a crash or a hang. If the server dies, the calls are repeated one at a time to
  find the tool that kills it. A tool that already does with ordinary arguments
  is reported once and left out, so the others can be tested;
- `blocked-server`: many calls hang, but few of their requests reached the API,
  so one stuck call keeps the others waiting;
- a JSON-RPC error where the spec expects a tool error (`isError: true`);
- stack traces in the output;
- the API key (a random canary) coming back;
- wrong data (see below) and failures reported as success;
- unbounded output;
- an answer shortly after `--hang-timeout` (`slow-answer`): the tool has a limit
  of its own, so it is informational, not a hang;
- a tool whose description announces a longer wait than `--hang-timeout` ("polls
  for up to 5 minutes") and does not answer is `declared-wait`, also
  informational. Run it alone with a longer `--hang-timeout` to see whether it
  ends;
- the key sent to another host after a redirect (for a Worker, with the setting
  that stops it when an old `compatibility_date` is the cause);
- `unbounded-pagination`: in the `pagination-loop` scenario, the API keeps
  pointing at the same page and the server makes more than 50 requests to one
  path.

A server with more than a hundred tools can take half an hour. The scenarios
where the API stops answering run first, each scenario prints an estimate of the
time left, and the report is written as it goes, so a run that is stopped still
leaves one.

### Wrong data

An error is a nuisance, but a wrong answer is believed. These are the violations
to look at first:

| Violation | What the model is told |
|---|---|
| `hidden-failure` | The API failed, and the answer is "no results" or "done", with nothing about the failure. |
| `misleading-error` | "Project not found", when the API said that the key is wrong, or that it is out of service. |
| `truncated-list` | The first page of a list as if it was all: the tool does not ask for the next one, and its answer does not tell that there is more. |
| `altered-text` | The user's text was sent, but the API got something else: `{"retries": 3}` as an object, `123` as a number, or a query cut at `&`. |
| `silent-failure` | The text does tell the failure, but without `isError: true`. |
| `declared-failure` | Informational: a structured answer where every part has a status of `unavailable` or `failed`, and the reason. |

Some APIs answer 401 or 403, not 404, when something does not exist, to not
reveal what is private. Say so with `--missing-status 401`: an error that only
blames the key is then a `misleading-error`, because a mistyped id is the usual
cause, and "not found" is not.

The pages are tested in the audit, one tool at a time, and also with a second
page that fails. It needs an API whose answers have a pointer to the next page:
use `--openapi` or a `--profile`, because the `generic` one has none.

## Profiles and arguments

| Option | Use |
|---|---|
| `--profile tavily\|exa\|supabase\|neon\|firecrawl\|perplexity\|posthog\|generic` | Plausible answers per endpoint, so the control scenario (`ok`) exercises the happy path. |
| `--openapi SPEC` | No hand-written profile needed: builds the answers from the vendor's OpenAPI 3.x document (file or URL). |
| `--tool-args FILE` | Real arguments for tools that need them (`{"tool": {"arg": value}}`). |
| `--http-port PORT`, `--header 'Authorization: Bearer {secret}'` | For Streamable HTTP servers that take the key per request. `PORT` is exported to the server and `{secret}` becomes the canary. Each scenario gets a fresh container. The requests carry `Host: localhost:PORT`, as from a local client, because many servers reject other hosts; change it with `--header 'Host: ...'`. |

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

## Audit: what the server sends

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

## Code-execution tools (the "Code Mode" sandbox)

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

## Triage: what is worth a maintainer's time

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
