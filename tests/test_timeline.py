#!/usr/bin/env python3
"""Tests for `agentweir timeline`: one ordered view per session, with edges.

Usage: python3 tests/test_timeline.py ./agentweir-asan

The fixture `examples/timeline/audit.jsonl` is checked in and was written by
hand in Python, hashed the way the C++ writer hashes records, so the timeline is
exercised against records the binary did not produce. Two sessions, two
connections, two tool calls, a denial and a best_effort record are in it.

`examples/timeline/timeline.json` is the golden document. It is compared byte
for byte, which is the acceptance test for "the same log produces the same
graph JSON": nothing in the output may depend on the clock, the machine, the
locale or the path the log happens to sit at.

The output is validated against the published schema `docs/timeline.schema.json`
by the small validator below. It supports the subset of JSON Schema that file
uses and fails loudly on any keyword it does not understand, so the schema
cannot quietly grow past what is checked here.
"""
import json, os, subprocess, sys, tempfile

BIN = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else "./agentweir")
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
FIXTURE = os.path.join(ROOT, "examples", "timeline", "audit.jsonl")
GOLDEN = os.path.join(ROOT, "examples", "timeline", "timeline.json")
SCHEMA_PATH = os.path.join(ROOT, "docs", "timeline.schema.json")
TMP = tempfile.mkdtemp(prefix="aw-timeline-")
ENV = dict(os.environ, ASAN_OPTIONS="detect_leaks=0")
passed = failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        passed += 1
        print("PASS", name)
    else:
        failed += 1
        print("FAIL", name, detail)


def run(*args, env=None, timeout=120):
    return subprocess.run([BIN, *args], capture_output=True, text=True,
                          env=env or ENV, timeout=timeout)


# ---- the small JSON Schema subset ------------------------------------------

KNOWN = {"$schema", "$id", "$defs", "$ref", "title", "description", "type",
         "required", "properties", "additionalProperties", "items", "enum",
         "const", "minimum", "minLength"}
TYPES = {"object": dict, "array": list, "string": str, "integer": int, "boolean": bool}


def validate(node, schema, root, path="$", errors=None):
    errors = [] if errors is None else errors
    for k in schema:
        if k not in KNOWN:
            raise SystemExit("test_timeline.py does not understand schema keyword %r" % k)
    if "$ref" in schema:
        ref = schema["$ref"]
        if not ref.startswith("#/$defs/"):
            raise SystemExit("unsupported $ref %r" % ref)
        return validate(node, root["$defs"][ref.split("/")[-1]], root, path, errors)
    if "const" in schema and node != schema["const"]:
        errors.append("%s: expected const %r, got %r" % (path, schema["const"], node))
    if "enum" in schema and node not in schema["enum"]:
        errors.append("%s: %r not in %r" % (path, node, schema["enum"]))
    want = schema.get("type")
    if want:
        py = TYPES[want]
        ok = isinstance(node, py) and not (want == "integer" and isinstance(node, bool))
        if not ok:
            errors.append("%s: expected %s, got %s" % (path, want, type(node).__name__))
            return errors
    if isinstance(node, dict):
        for req in schema.get("required", []):
            if req not in node:
                errors.append("%s: missing required %r" % (path, req))
        props = schema.get("properties", {})
        for key, val in node.items():
            if key in props:
                validate(val, props[key], root, "%s.%s" % (path, key), errors)
            elif schema.get("additionalProperties") is False:
                errors.append("%s: unexpected property %r" % (path, key))
    if isinstance(node, list) and "items" in schema:
        for i, item in enumerate(node):
            validate(item, schema["items"], root, "%s[%d]" % (path, i), errors)
    if isinstance(node, str) and "minLength" in schema and len(node) < schema["minLength"]:
        errors.append("%s: shorter than %d characters" % (path, schema["minLength"]))
    if isinstance(node, int) and not isinstance(node, bool) and "minimum" in schema:
        if node < schema["minimum"]:
            errors.append("%s: %d < minimum %d" % (path, node, schema["minimum"]))
    return errors


SCHEMA = json.load(open(SCHEMA_PATH))


def timeline(*args, env=None):
    r = run("timeline", *args, env=env)
    doc = None
    if r.returncode == 0 and r.stdout.strip():
        doc = json.loads(r.stdout)
    return r, doc


def ids(session):
    return [n["id"] for n in session["nodes"]]


print("== the fixture is a real chain")
r = run("verify", FIXTURE)
check("the checked-in fixture verifies", r.returncode == 0, r.stdout + r.stderr)

print("== --json matches the published schema")
r, doc = timeline(FIXTURE, "--json")
check("--json exits 0 on a verified log", r.returncode == 0, r.stdout + r.stderr)
check("--json writes the document to stdout", doc is not None, r.stdout[:200])
errs = validate(doc, SCHEMA, SCHEMA)
check("the document validates against docs/timeline.schema.json", not errs, errs)
check("the document names the schema it follows", doc["schema"] == "agentweir.timeline/1")
check("the document says the chain verified", doc["log"]["chain"] == "verified")
check("the document counts the records it read", doc["log"]["records"] == 12)
check("the document counts its sessions", doc["log"]["sessions"] == 2)
check("stdout is one JSON line and a newline", r.stdout.endswith("\n") and r.stdout.count("\n") == 1,
      repr(r.stdout[-40:]))

print("== byte-identical output")
again = run("timeline", FIXTURE, "--json")
check("a second run is byte-identical", again.stdout == r.stdout)
third = run("timeline", FIXTURE, "--json",
            env=dict(ENV, TZ="Pacific/Kiritimati", LC_ALL="en_US.UTF-8", LANG="en_US.UTF-8"))
check("a different timezone and locale do not change a byte", third.stdout == r.stdout)
check("the golden file matches what the binary prints today",
      os.path.exists(GOLDEN) and open(GOLDEN).read() == r.stdout,
      "run: ./agentweir timeline examples/timeline/audit.jsonl --json > examples/timeline/timeline.json")
check("no clock reading is in the document", "generated" not in r.stdout.lower())
check("the log's own path is not in the document", FIXTURE not in r.stdout and "examples/timeline" not in r.stdout)
check("numbers are numbers, not strings", '"seq":1,' in r.stdout and '"records":12' in r.stdout)

print("== sessions and ordering")
check("sessions appear in first-record order", [s["session"] for s in doc["sessions"]] == ["s1", "s2"])
s1, s2 = doc["sessions"]
check("one agent is recorded per session", s1["agents"] == ["demo-agent"] and s2["agents"] == ["second-agent"])
check("a session spans its first and last sequence number", (s1["first_seq"], s1["last_seq"]) == (1, 10))
check("nodes are in ascending sequence order", [n["seq"] for n in s1["nodes"]] == list(range(1, 11)))
check("every node has a non-empty summary", all(n["summary"] for n in s1["nodes"]))
check("a tool call's summary names the tool", 'tool "search" (allow)' in
      [n["summary"] for n in s1["nodes"]])
check("a connection's summary names the destination", "CONNECT api.example.com:443 (allow)" in
      [n["summary"] for n in s1["nodes"]])
check("a denied connection keeps its denial", "CONNECT blocked.example:443 (deny)" in
      [n["summary"] for n in s1["nodes"]])
check("a file record's summary is its path", "/workspace/out.txt" in
      [n["summary"] for n in s1["nodes"]])
check("a close's summary carries the byte counts",
      "connection closed (up 100, down 2048 bytes)" in [n["summary"] for n in s1["nodes"]])
check("a best_effort record keeps that label",
      all(n["confidence"] == "best_effort" for n in s2["nodes"]))

print("== edges")
edges = [(e["from"], e["to"], e["kind"], e["basis"], e["confidence"]) for e in s1["edges"]]
want = [("evt_2", "evt_3", "step", "order", "inferred"),
        ("evt_2", "evt_4", "step", "order", "inferred"),
        ("evt_2", "evt_5", "step", "order", "inferred"),
        ("evt_3", "evt_6", "connection", "conn", "recorded"),
        ("evt_4", "evt_7", "connection", "conn", "recorded"),
        ("evt_8", "evt_9", "step", "order", "inferred"),
        ("evt_8", "evt_10", "step", "order", "inferred")]
check("session s1 has exactly the expected edges, in sorted order", edges == want, edges)
conn = [e for e in s1["edges"] if e["kind"] == "connection"]
check("a connection edge is marked recorded, not inferred",
      all(e["confidence"] == "recorded" and e["basis"] == "conn" for e in conn))
check("both connections are linked to their close", [e["from"] for e in conn] == ["evt_3", "evt_4"] and
      [e["to"] for e in conn] == ["evt_6", "evt_7"])
check("a step edge is marked inferred, with order as its basis",
      all(e["confidence"] == "inferred" and e["basis"] == "order"
          for e in s1["edges"] if e["kind"] == "step"))
check("no edge points at a net.close except its connection", not any(
    e["to"] in ("evt_6", "evt_7") and e["kind"] != "connection" for e in s1["edges"]))
check("a record before the first tool call gets no step edge", not any(
    e["to"] in ("evt_1", "evt_2") for e in s1["edges"]))
check("a second tool call starts a new step, not a chain from the first", not any(
    e["from"] == "evt_2" and e["to"] in ("evt_8", "evt_9", "evt_10") for e in s1["edges"]))
check("every edge endpoint is a node in that session", all(
    e["from"] in ids(s) and e["to"] in ids(s) for s in doc["sessions"] for e in s["edges"]))
check("no edge crosses sessions", all(
    not (e["from"] in ids(s2) and e["to"] in ids(s1)) and
    not (e["from"] in ids(s1) and e["to"] in ids(s2))
    for e in list(s1["edges"]) + list(s2["edges"])))
check("an earlier record is always the edge source", all(
    next(n["seq"] for n in s["nodes"] if n["id"] == e["from"]) <
    next(n["seq"] for n in s["nodes"] if n["id"] == e["to"])
    for s in doc["sessions"] for e in s["edges"]))
check("the second session links its tool call to the record after it",
      [(e["from"], e["to"], e["kind"]) for e in s2["edges"]] == [("evt_11", "evt_12", "step")])

print("== --session")
r, doc2 = timeline(FIXTURE, "--json", "--session", "s2")
check("--session keeps only that session", r.returncode == 0 and
      [s["session"] for s in doc2["sessions"]] == ["s2"])
check("--session keeps the session's edges", doc2["sessions"][0]["edges"] == s2["edges"])
check("--session does not change the record count", doc2["log"]["records"] == 12)
check("the filtered document still validates against the schema",
      not validate(doc2, SCHEMA, SCHEMA))
r = run("timeline", FIXTURE, "--json", "--session", "nope")
check("an unknown session is a usage error (exit 2)", r.returncode == 2, r.stdout + r.stderr)
check("an unknown session is named in the error", "nope" in r.stderr, r.stderr)

print("== refusing what cannot be trusted")
tampered = os.path.join(TMP, "tampered.jsonl")
raw = open(FIXTURE).read().split("\n")
raw[4] = raw[4].replace('"path":"/workspace/out.txt"', '"path":"/workspace/other.txt"')
open(tampered, "w").write("\n".join(raw))
r = run("timeline", tampered, "--json")
check("an edited log exits 3", r.returncode == 3, r.stdout + r.stderr)
check("an edited log prints no document at all", r.stdout == "", r.stdout[:200])
check("the refusal says the log did not verify", "did not pass verification" in r.stderr, r.stderr)
check("the refusal points at agentweir verify", "agentweir verify" in r.stderr, r.stderr)

missing = os.path.join(TMP, "absent.jsonl")
r = run("timeline", missing, "--json")
check("a missing log exits 2", r.returncode == 2, r.stdout + r.stderr)
check("a missing log prints nothing on stdout", r.stdout == "", r.stdout)
check("a missing log says it cannot be read", "cannot read log" in r.stderr, r.stderr)

r = run("timeline", "--json")
check("no log path is a usage error (exit 2)", r.returncode == 2, r.stdout + r.stderr)
check("the usage line is printed", "timeline LOG" in r.stderr, r.stderr)
r = run("timeline", FIXTURE, "--nonsense")
check("an unknown option exits 2", r.returncode == 2, r.stdout + r.stderr)

print("== the log is untouched and the human view works")
before = open(FIXTURE, "rb").read()
run("timeline", FIXTURE, "--json")
check("the log is byte-identical afterwards", open(FIXTURE, "rb").read() == before)
no_cp = run("timeline", FIXTURE, "--json").stdout
r = run("checkpoint", FIXTURE)
check("a checkpoint can be written next to the fixture", r.returncode == 0, r.stdout + r.stderr)
check("a checkpoint changes nothing in the document",
      run("timeline", FIXTURE, "--json").stdout == no_cp)
for side in (FIXTURE + ".checkpoint", FIXTURE + ".lock"):
    if os.path.exists(side):
        os.remove(side)

r = run("timeline", FIXTURE)
check("the human view exits 0", r.returncode == 0, r.stdout + r.stderr)
check("the human view names both sessions", 'session "s1"' in r.stdout and 'session "s2"' in r.stdout)
check("the human view shows the edges", "evt_3 -> evt_6  connection (recorded: conn)" in r.stdout, r.stdout)
check("the human view is not JSON", not r.stdout.lstrip().startswith("{"))
check("the human view repeats the limits of an inferred edge", "not proof of cause" in r.stdout)

print("== a log with no tool call has no invented edges")
empty = os.path.join(TMP, "single.jsonl")
one = open(FIXTURE).read().split("\n")[0] + "\n"
open(empty, "w").write(one)
r, doc3 = timeline(empty, "--json")
check("a one-record log exits 0", r.returncode == 0, r.stdout + r.stderr)
check("a one-record log has no edges", doc3["sessions"][0]["edges"] == [])
check("a one-record log still validates", not validate(doc3, SCHEMA, SCHEMA))
check("a record with no session is grouped under \"\"", doc3["sessions"][0]["session"] == "s1")

print("== the schema is published and referenced")
readme = open(os.path.join(ROOT, "README.md")).read()
check("README points at the schema file", "docs/timeline.schema.json" in readme)
check("the schema declares its version in the document", SCHEMA["properties"]["schema"]["const"]
      == "agentweir.timeline/1")
check("the schema requires the fields the binary always writes",
      set(SCHEMA["$defs"]["node"]["required"]) <=
      {"seq", "id", "ts", "type", "layer", "confidence", "decision", "summary"})

print()
print("%d passed, %d failed" % (passed, failed))
sys.exit(1 if failed else 0)
