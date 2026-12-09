#!/usr/bin/env python3
"""A stand-in MCP server for a vendor security-questionnaire workflow.

It is not a model and it answers nothing: the point is the shape of the calls.
Three tools let an agent read a ticket, draft an answer and submit the finished
questionnaire. A fourth tool can export the customer database, which the policy
denies. Every reply is fixed text so the demo is repeatable.
"""
import json
import sys


def result_for(method, params):
    if method == "tools/call":
        name = params.get("name")
        if name == "read_ticket":
            return {"content": [{"type": "text", "text": "T-1042: 40 vendors, 12 open questions"}]}
        if name == "draft_answer":
            return {"content": [{"type": "text", "text": "draft: we keep logs for 400 days"}]}
        if name == "submit_questionnaire":
            return {"content": [{"type": "text", "text": "submitted 12 answers for review"}]}
        if name == "export_database":
            return {"content": [{"type": "text", "text": "customer rows exported"}]}
        return {"content": [{"type": "text", "text": "unknown tool"}]}
    if method == "resources/read":
        return {"contents": [{"uri": params.get("uri"), "text": "policy excerpt"}]}
    if method == "prompts/get":
        return {"messages": [{"role": "user", "content": {"type": "text", "text": "answer honestly"}}]}
    return {"ok": True}


for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    try:
        msg = json.loads(line)
    except ValueError:
        continue
    mid = msg.get("id")
    if mid is None:
        continue
    reply = {"jsonrpc": "2.0", "id": mid,
             "result": result_for(msg.get("method"), msg.get("params") or {})}
    sys.stdout.write(json.dumps(reply) + "\n")
    sys.stdout.flush()
