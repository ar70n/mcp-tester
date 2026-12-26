[← README](../README.md)

# Cloudflare Workers

> The version on GitHub is ahead of PyPI: `--worker` is not in the PyPI release yet. To use it, run
> `uvx --from git+https://github.com/ar70n/mcp-tester mcp-tester ...`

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
- **A crash of the runtime is noticed**, although wrangler restarts it. In
  `upstream`, if `workerd` itself died, it is reported once as `runtime-crash`
  and not as a crash of your server: production does not run the version your
  project pins. The report names that version and the compatibility date.

| Option | Use |
|---|---|
| `--worker-config FILE` | A configuration other than `wrangler.jsonc`/`.json`/`.toml`. Repeat it to run several Workers joined by service bindings; the first is the one under test. |
| `--worker-env NAME` | Environment of the configuration (`wrangler --env`). |
| `--worker-arg ARG` | Extra argument for `wrangler dev`, such as another entry point. |
| `--worker-with CMD` | Starts `CMD` first in the same container, for a Worker that forwards `/mcp` to a backend. Use `--docker IMAGE` (`run`) or `--image IMAGE` (`upstream`) if it needs more than Node. |
| `--healthy-path GLOB` | (`upstream`) An API path that keeps answering normally in every scenario. For servers that check the caller's key on each request: without it, the fault stops at that check and never reaches the tools. If the check expects a given answer, use [`--fixed-response`](api-faults.md#tools-that-never-reach-the-api). |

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
