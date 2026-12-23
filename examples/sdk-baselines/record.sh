#!/usr/bin/env bash
# Records the SDK baselines shipped in src/mcp_tester/baselines: installs each
# minimal server, runs mcp-tester on it over stdio and HTTP, and keeps what it
# finds. Run it again when an SDK or a check changes, from anywhere:
#
#   examples/sdk-baselines/record.sh [typescript-v1 typescript-v2 python]
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
work=${WORK:-$(mktemp -d)}
out=$repo/src/mcp_tester/baselines
examples=${FUZZ_EXAMPLES:-60}
tester() { uv run -q --project "$repo" mcp-tester "$@"; }

record() { # name package version server-command
  tester run --stdio "$4" --sdk none --fail-on never -q --fuzz-examples "$examples" --out "$work/$1-stdio"
  tester run --http-cmd "$4 http {port}" --sdk none --fail-on never -q --fuzz-examples "$examples" --out "$work/$1-http"
  for t in stdio http; do
    tester baseline "$work/$1-$t/report.json" --name "$1" --sdk "$2" --sdk-version "$3" --out "$out/$1-$t.json"
  done
}

[ $# -gt 0 ] || set -- typescript-v1 typescript-v2 python
for n in "$@"; do
  case $n in
    typescript-*)
      mkdir -p "$work/$n" && cp "$here/$n"/* "$work/$n/"
      (cd "$work/$n" && npm install --silent --no-audit --no-fund)
      pkg=@modelcontextprotocol/$([ "$n" = typescript-v1 ] && echo sdk || echo server)
      version=$(node -p "JSON.parse(fs.readFileSync('$work/$n/node_modules/$pkg/package.json')).version")
      record "$n" "$pkg" "$version" "node $work/$n/server.mjs" ;;
    python)  # FastMCP 4 gives exactly the same findings
      uv venv -q --allow-existing --python 3.13 "$work/venv"
      uv pip install -q --python "$work/venv" mcp==2.4.1
      version=$("$work/venv/bin/python" -c "import importlib.metadata as m; print(m.version('mcp'))")
      record python mcp "$version" "$work/venv/bin/python $here/python/server.py" ;;
    *) echo "unknown SDK: $n" >&2; exit 2 ;;
  esac
done
