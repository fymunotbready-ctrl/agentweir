#!/usr/bin/env bash
# Turn one verified log into the pack you send to a buyer or an auditor.
#
#   ./examples/delivery/deliver.sh LOG OUTDIR
#
# It refuses a log that does not verify: a pack built on a broken chain is worse
# than no pack. Everything it writes is either produced by agentweir or a text
# file you can read before you send it.
set -eu
BIN="${AGENTWEIR_BIN:-./agentweir}"
LOG="${1:-}"
OUT="${2:-}"
if [ -z "$LOG" ] || [ -z "$OUT" ]; then
  echo "usage: $0 LOG OUTDIR" >&2
  echo "  AGENTWEIR_BIN=./agentweir  (default)" >&2
  exit 2
fi
if [ ! -f "$LOG" ]; then
  echo "error: no such log: $LOG" >&2
  exit 2
fi
mkdir -p "$OUT"

echo "verifying $LOG"
"$BIN" verify "$LOG" > "$OUT/verify.txt" 2>&1 || {
  echo "error: the log failed verification; nothing was written to $OUT" >&2
  cat "$OUT/verify.txt" >&2
  rm -f "$OUT/verify.txt"
  exit 1
}

BASE="$(basename "$LOG")"
"$BIN" report "$LOG" > "$OUT/hosts.txt"
"$BIN" timeline "$LOG" > "$OUT/timeline.txt"
"$BIN" evidence "$LOG" --out "$OUT/report.html" --bundle "$OUT/evidence.zip" > "$OUT/evidence.txt"
"$BIN" hall "$LOG" > "$OUT/supervisor.txt" 2>&1 || true

cat > "$OUT/README.txt" <<EOF
AgentWeir evidence pack
=======================
Log:     $BASE
Built:   $(date -u +%Y-%m-%dT%H:%M:%SZ) on $(uname -s) $(uname -m)

What is in this pack
  report.html      readable report; the limits of the log are printed on it
  evidence.zip     the log, its rotated files, any checkpoint, and verify.py
  hosts.txt        hosts contacted, allowed / blocked / would-block
  timeline.txt     one ordered view per session
  supervisor.txt   blocked connections, denied tools, deletions, best_effort
  verify.txt       the result of 'agentweir verify' on this machine
  invoice.md       blank invoice template (fill it in and send it separately)

Check it without agentweir
  unzip -q evidence.zip -d check
  cd check && python3 verify.py
  exit 0 = chain valid and the checkpoint matches
  exit 1 = the log or the checkpoint does not verify (the message names the record)
  exit 3 = the chain is self-consistent but there is no checkpoint, so records
           cut off the end would not be detected. 3 is unproven, not a pass.

What this pack does not show
  HTTPS content is not inspected (host and port only).
  A program that ignores proxy settings can reach the network unless --confine
  was used on Linux.
  deny_tool matches tool names; the same capability under another name is not
  covered.
  Records the agent reported itself are labelled best_effort: they are claims.
  The log is one machine. It does not show what ran on machines it did not cover.
EOF

cp "$(dirname "$0")/invoice-template.md" "$OUT/invoice.md"

echo
echo "pack written to $OUT:"
ls -1 "$OUT" | sed 's/^/  /'
echo
echo "send: report.html, evidence.zip, README.txt, invoice.md"
echo "keep: hosts.txt, timeline.txt, supervisor.txt, verify.txt (do not edit them)"
