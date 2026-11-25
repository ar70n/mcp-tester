#!/usr/bin/env bash
# Run mcp-tester against the official reference servers of
# github.com/modelcontextprotocol/servers (no API keys needed).
#
#   examples/reference-servers.sh [OUT_DIR] [server ...]
#
# By default servers are started with npx / uvx. To use pinned local installs
# instead, set NODE_BIN (a node_modules/.bin directory) and/or PY_BIN (a venv
# bin directory). Extra mcp-tester options can be passed in MCP_TESTER_OPTS.
#
# Safety:
#  * `fetch` is deliberately not included: it makes real HTTP requests.
#  * everything's gzip-file-as-resource tool downloads URLs: it is excluded
#    and GZIP_ALLOWED_DOMAINS points to a non-existent domain.
#  * filesystem and git only ever see a fresh sandbox directory/repository
#    created under OUT_DIR/_sandbox.
set -euo pipefail

OUT="${1:-reference-reports}"
shift || true
SERVERS=("${@:-everything memory sequentialthinking time filesystem git}")
read -r -a SERVERS <<< "${SERVERS[*]}"
OPTS=(${MCP_TESTER_OPTS:-})

node_cmd() {  # package, bin
  if [[ -n "${NODE_BIN:-}" ]]; then echo "$NODE_BIN/$2"; else echo "npx -y $1"; fi
}
py_cmd() {  # package
  if [[ -n "${PY_BIN:-}" ]]; then echo "$PY_BIN/$1"; else echo "uvx $1"; fi
}

# Sandboxes live inside the output directory so that reproducers (which
# record the exact command line) can still be replayed afterwards.
mkdir -p "$OUT"
WORK="$(realpath "$OUT")/_sandbox"
rm -rf -- "$WORK"
mkdir -p "$WORK"

for s in "${SERVERS[@]}"; do
  echo "=== $s"
  case "$s" in
    everything)
      mcp-tester run --stdio "$(node_cmd @modelcontextprotocol/server-everything mcp-server-everything) stdio" \
        --env GZIP_ALLOWED_DOMAINS=example.invalid --exclude-tool gzip-file-as-resource \
        --out "$OUT/$s" --fail-on never "${OPTS[@]}" ;;
    memory)
      mcp-tester run --stdio "$(node_cmd @modelcontextprotocol/server-memory mcp-server-memory)" \
        --env MEMORY_FILE_PATH="$WORK/memory.jsonl" --out "$OUT/$s" --fail-on never "${OPTS[@]}" ;;
    sequentialthinking)
      mcp-tester run --stdio "$(node_cmd @modelcontextprotocol/server-sequential-thinking mcp-server-sequential-thinking)" \
        --env DISABLE_THOUGHT_LOGGING=true --out "$OUT/$s" --fail-on never "${OPTS[@]}" ;;
    time)
      mcp-tester run --stdio "$(py_cmd mcp-server-time) --local-timezone UTC" \
        --out "$OUT/$s" --fail-on never "${OPTS[@]}" ;;
    filesystem)
      mkdir -p "$WORK/fs/sub" && echo "hello" > "$WORK/fs/hello.txt"
      mcp-tester run --stdio "$(node_cmd @modelcontextprotocol/server-filesystem mcp-server-filesystem) $WORK/fs" \
        --cwd "$WORK" --out "$OUT/$s" --fail-on never "${OPTS[@]}" ;;
    git)
      mkdir -p "$WORK/repo" && git -C "$WORK/repo" init -q -b main \
        && echo "x" > "$WORK/repo/a.txt" && git -C "$WORK/repo" add a.txt \
        && git -C "$WORK/repo" -c user.name=t -c user.email=t@example.invalid commit -q -m init
      mcp-tester run --stdio "$(py_cmd mcp-server-git) --repository $WORK/repo" \
        --cwd "$WORK/repo" --out "$OUT/$s" --fail-on never "${OPTS[@]}" ;;
    *) echo "unknown server $s" >&2 ;;
  esac
done
