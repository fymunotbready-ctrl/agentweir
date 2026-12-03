#!/bin/sh
# 15-second terminal recording script for AgentWeir.
# Run this in a clean terminal while recording (asciinema/terminalizer).
# Intended duration: ~15 seconds.

set -e
cd /tmp/scratchpad 2>/dev/null || { mkdir -p /tmp/scratchpad; cd /tmp/scratchpad; }

# 0-2s: one-sentence intro is in README; here we show the tool.
sleep 1
agentweir selftest

# 2-6s: init + demo
agentweir init
agentweir demo

# 6-10s: run user's own command (example)
agentweir run --policy policy.conf --log audit.jsonl -- sh -c 'echo hi; curl -sS -o /dev/null -m 2 http://example.com || true'

# 10-15s: audit + verify
agentweir audit audit.jsonl
agentweir verify audit.jsonl
