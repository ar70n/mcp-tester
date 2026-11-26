# Differential reference servers

The same minimal MCP server implemented with each official SDK, for
differential testing: two tools (`echo`, `add`), one prompt (`greet`, one
required argument `name`), one resource (`mem://doc/1`). Transport: stdio.
Run the identical `mcp-tester` battery against each and compare.

The point is not to test these servers but the **SDKs** underneath them: any
discrepancy on identical input is an SDK behaviour difference, triaged
against the spec.

## Go — `modelcontextprotocol/go-sdk`
```sh
cd go
# go.mod has: replace github.com/modelcontextprotocol/go-sdk => <local clone>
GOTOOLCHAIN=auto go build -o /tmp/diff-go-server .
mcp-tester run --stdio /tmp/diff-go-server --out out-go/
```

## Rust — `modelcontextprotocol/rust-sdk` (crate `rmcp`)
```sh
cd rust    # Cargo.toml points rmcp at a local checkout of rust-sdk
cargo build --release
mcp-tester run --stdio target/release/diff-ref-rust --out out-rust/
```

## TypeScript (`@modelcontextprotocol/server` v2) and Python (`mcp`)
Already characterised in phase 1 through the official reference servers
(`server-everything` = TS v2, `mcp-server-time` = Python); the robustness
behaviour these checks exercise is SDK-level, not server-specific.

## Headline result (phase 2)
On malformed or structurally-invalid input (truncated JSON, a bare number,
a boolean id, a batch, deep nesting), the **Go SDK terminates the whole
stdio server** (already reported upstream: go-sdk #1209 and #1391), whereas
the TypeScript, Python and Rust SDKs keep the server alive (they drop the
message or answer with an error). See `informes/`.
