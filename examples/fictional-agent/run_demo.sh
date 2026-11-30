#!/bin/sh
# End-to-end Phase 2 demo: one fictional agent, one hash chain, one verdict.
#
#   ./examples/fictional-agent/run_demo.sh ./agentweir
#
# It runs a pretend agent under `agentweir run` (network through the proxy, files
# through --watch), has the agent call MCP tools through `agentweir mcp-proxy`,
# and lets it emit its own events through the Python SDK. All of it lands in one
# log, written by three different processes, and is verified at the end.
#
# This script prints what happened. It does not claim the run was safe: read the
# log it leaves behind, and read docs/capture.md for what each record can and
# cannot prove.
set -eu

BIN=${1:-./agentweir}
case "$BIN" in
  /*) ;;
  *) BIN=$(CDPATH= cd -- "$(dirname -- "$BIN")" && pwd)/$(basename -- "$BIN") ;;
esac
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)

WORK=$(mktemp -d)
mkdir -p "$WORK/workspace"
printf 'Launch checklist: freeze, snapshot, verify.\n' > "$WORK/workspace/notes.md"

export DEMO_WORK="$WORK" DEMO_BIN="$BIN" DEMO_PORT="${DEMO_PORT:-18080}"
python3 "$HERE/http_echo.py" & SERVER=$!
trap 'kill "$SERVER" 2>/dev/null || true' EXIT INT TERM

n=0
while [ ! -s "$WORK/port" ]; do
  n=$((n + 1))
  if [ "$n" -gt 200 ]; then
    echo "demo server did not start (port $DEMO_PORT busy?)" >&2
    exit 1
  fi
  sleep 0.05
done

"$BIN" run --policy "$HERE/policy.conf" --log "$WORK/audit.jsonl" \
  --watch "$WORK/workspace" --agent fictional-agent -- \
  python3 "$HERE/fictional_agent.py"

echo
"$BIN" verify "$WORK/audit.jsonl"
echo
echo "Event types recorded:"
python3 - "$WORK/audit.jsonl" <<'PY'
import collections, json, sys
counts = collections.Counter(json.loads(line)["type"] for line in open(sys.argv[1]))
for kind in sorted(counts):
    print("  %3d  %s" % (counts[kind], kind))
PY
echo
echo "Log: $WORK/audit.jsonl"
