[← README](../README.md)

# Testing proxies, bridges and gateways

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

## The spy

`intermediary/spy_server.py` (standard library only) speaks stdio and
Streamable HTTP, in 2025-11-25 and 2026-07-28 (`--spy-era dual|modern|legacy`,
default both). Its `slow` tool stops only when cancelled the way the spec
defines for the transport and era of the call:

- stdio and 2025-11-25 HTTP: `notifications/cancelled` naming the id *the spy*
  received;
- 2026-07-28 HTTP: the call's response stream is closed.

It logs every request, every cancellation (and why it ignored the ones that
don't count there) and how each call ended.

## The checks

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
