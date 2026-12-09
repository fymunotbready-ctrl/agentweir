#!/usr/bin/env bash
# Retention on a timer: keep a window, prove the kept chain still verifies.
#
#   AGENTWEIR_LOG=/var/log/agentweir/audit.jsonl ./retain.sh
#
# Environment:
#   AGENTWEIR_BIN   binary path (default /usr/local/bin/agentweir)
#   AGENTWEIR_LOG   log to trim (required)
#   AGENTWEIR_RETAIN_DAYS   how many days to keep (default 400)
#   AGENTWEIR_RETAIN_DIR    where trimmed logs go (default: next to the log)
#
# It always dry-runs first. If the dry-run fails, nothing is written. The source
# log is never modified; the trimmed copy is a new file, and it is checked with
# 'verify' before the script reports success.
set -eu
BIN="${AGENTWEIR_BIN:-/usr/local/bin/agentweir}"
LOG="${AGENTWEIR_LOG:?set AGENTWEIR_LOG to the log you keep}"
DAYS="${AGENTWEIR_RETAIN_DAYS:-400}"
OUTDIR="${AGENTWEIR_RETAIN_DIR:-$(dirname "$LOG")/retained}"

if [ ! -f "$LOG" ]; then
  echo "error: no such log: $LOG" >&2
  exit 2
fi

# GNU date, then the BSD/macOS form.
if date -u -d "1 day ago" +%Y-%m-%d >/dev/null 2>&1; then
  CUTOFF="$(date -u -d "$DAYS days ago" +%Y-%m-%d)"
else
  CUTOFF="$(date -u -v-"$DAYS"d +%Y-%m-%d)"
fi

mkdir -p "$OUTDIR"
STAMP="$(date -u +%Y%m%d)"
OUT="$OUTDIR/retained-$STAMP.jsonl"

echo "log:    $LOG"
echo "keep:   records from $CUTOFF onwards"
echo "out:    $OUT"

if ! "$BIN" retain "$LOG" --before "$CUTOFF" --dry-run; then
  echo "error: the dry-run failed; nothing was written" >&2
  exit 1
fi

if [ -e "$OUT" ]; then
  echo "error: $OUT already exists; refusing to overwrite a retained log" >&2
  exit 1
fi

"$BIN" retain "$LOG" --before "$CUTOFF" --out "$OUT"
"$BIN" verify "$OUT"

echo
echo "kept a copy of the window at $OUT"
echo "the source log is unchanged. Archive or delete it on your own schedule,"
echo "after a copy is stored somewhere the machine's users cannot write."
