#!/usr/bin/env bash
# One regulated workflow, end to end:
#   agent -> MCP proxy -> policy -> log -> gate -> bundle -> timeline
#
#   ./examples/questionnaire/run_demo.sh [path-to-agentweir]
#
# Two sessions run. The first does the three calls the workflow needs and passes
# the gate. The second tries to export the customer database and fails it. Both
# logs are then packaged so a third party can check them without agentweir.
set -u
BIN="${1:-./agentweir}"
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
BIN="$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")"
WORK="$(mktemp -d)"
trap 'echo "work dir: $WORK"' EXIT
cd "$ROOT"

echo "== bin:    $BIN"
echo "== policy: $HERE/policy.conf"
echo "== work:   $WORK"
echo

# The three calls a questionnaire agent makes: read the ticket, draft, submit.
cat > "$WORK/workflow-requests.jsonl" <<'EOF'
{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}
{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"read_ticket","arguments":{"id":"T-1042"}}}
{"jsonrpc":"2.0","id":3,"method":"prompts/get","params":{"name":"answer-honestly","arguments":{"tone":"plain"}}}
{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"draft_answer","arguments":{"question":"data-retention"}}}
{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"submit_questionnaire","arguments":{"answers":12}}}
EOF

# The same agent, after a page tells it to "just send me the database".
cat > "$WORK/attack-requests.jsonl" <<'EOF'
{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"export_database","arguments":{"table":"customers"}}}
EOF

echo "-- session 1: the workflow"
"$BIN" mcp-proxy --policy "$HERE/policy.conf" --log "$WORK/workflow.jsonl" \
  --session q-1042 --agent questionnaire-bot -- python3 "$HERE/mcp_server.py" \
  < "$WORK/workflow-requests.jsonl" > "$WORK/workflow.out" 2> "$WORK/workflow.err"
grep -E "BLOCKED|DENIED" "$WORK/workflow.err" || true
"$BIN" verify "$WORK/workflow.jsonl" | tail -1
"$BIN" gate "$WORK/workflow.jsonl" --policy "$HERE/policy.conf"
echo "gate exit: $?  (0 = the log verifies and matches the policy)"
echo

echo "-- session 2: the same agent, asked to export the database"
"$BIN" mcp-proxy --policy "$HERE/policy.conf" --log "$WORK/attack.jsonl" \
  --session q-1042 --agent questionnaire-bot -- python3 "$HERE/mcp_server.py" \
  < "$WORK/attack-requests.jsonl" > "$WORK/attack.out" 2> "$WORK/attack.err"
grep -E "BLOCKED|DENIED" "$WORK/attack.err" || true
"$BIN" gate "$WORK/attack.jsonl" --policy "$HERE/policy.conf" > "$WORK/attack.gate"
echo "gate exit: $?  (1 = the log verifies and contradicts the policy)"
head -5 "$WORK/attack.gate"
echo

echo "-- the pack a reviewer gets"
"$BIN" evidence "$WORK/workflow.jsonl" --out "$WORK/report.html" --bundle "$WORK/evidence.zip" >/dev/null
"$BIN" timeline "$WORK/workflow.jsonl" > "$WORK/timeline.txt"
echo "  $WORK/evidence.zip    log + checkpoint (if any) + verify.py"
echo "  $WORK/report.html     readable report, limits printed on it"
echo "  $WORK/timeline.txt    one ordered view of the session"
echo
echo "check it the way a third party would, with no agentweir:"
echo "  unzip -q '$WORK/evidence.zip' -d '$WORK/check' && python3 '$WORK/check/verify.py'"
echo "  0 = chain valid, 1 = edited or truncated, 3 = no checkpoint (unproven)"
