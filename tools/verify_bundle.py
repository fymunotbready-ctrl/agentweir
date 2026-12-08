#!/usr/bin/env python3
"""Standalone verifier for an agentweir evidence bundle.

This file is copied into every `agentweir evidence --bundle` archive so that
somebody who does not have agentweir, the source tree, or a network connection
can check the log themselves. It uses only the Python standard library.

Usage:
    python3 verify.py                      # checks ./audit.jsonl
    python3 verify.py audit.jsonl          # explicit path
    python3 verify.py audit.jsonl --key key.txt   # signed checkpoint

Exit codes:
    0  chain valid and the checkpoint (if present) matches
    1  the log or the checkpoint does not verify
    2  usage error (missing file, unreadable checkpoint)
    3  chain is self-consistent but there is no checkpoint, so truncation of
       the newest records cannot be ruled out

What it checks: every record's own SHA-256, the `prev` link to the record
before it, and that `seq` increases by one with no gap, across the active log
and any rotated files (`audit.jsonl.N`). With a checkpoint it additionally
checks that the record the checkpoint names still exists with the same hash,
so records cut off the end are detected. With `--key` it also recomputes the
checkpoint's HMAC, so an edited checkpoint is detected.

What it cannot check: whether the log is complete in the first place. Whoever
holds write access to the directory can build a whole new chain. That is why
the checkpoint must be kept somewhere they cannot write.
"""
import argparse
import hashlib
import hmac
import json
import os
import sys

GENESIS = "0" * 64
HASH_TAG = b',"hash":"'
CHECKPOINT_VERSION = "agentweir-checkpoint-v1"


def segments(log):
    """The log's files in chain order: oldest rotated segment first."""
    directory = os.path.dirname(os.path.abspath(log)) or "."
    name = os.path.basename(log)
    rotated = []
    try:
        entries = os.listdir(directory)
    except OSError:
        return []
    for entry in entries:
        if not entry.startswith(name + "."):
            continue
        suffix = entry[len(name) + 1:]
        if suffix.isdigit() and int(suffix) > 0:
            rotated.append((int(suffix), os.path.join(directory, entry)))
    # The highest rotation number is the oldest file.
    rotated.sort(key=lambda item: item[0], reverse=True)
    paths = [path for _, path in rotated]
    active = os.path.join(directory, name)
    if os.path.isfile(active):
        paths.append(active)
    return paths


def verify_chain(paths):
    """Returns (count, head_hash, last_seq, first_seq, hashes, error)."""
    count = 0
    prev = GENESIS
    seq = 0
    first_seq = None
    head = GENESIS
    hashes = {}
    first = True
    for path in paths:
        try:
            handle = open(path, "rb")
        except OSError as exc:
            return count, head, seq, first_seq, hashes, "cannot open %s: %s" % (path, exc)
        with handle:
            for line_no, raw in enumerate(handle, 1):
                line = raw[:-1] if raw.endswith(b"\n") else raw
                count += 1
                where = "%s line %d (record %d)" % (os.path.basename(path), line_no, count)
                if not line.endswith(b'"}'):
                    return count, head, seq, first_seq, hashes, where + ": malformed record"
                pos = line.rfind(HASH_TAG)
                if pos < 0 or len(line) != pos + len(HASH_TAG) + 64 + 2:
                    return count, head, seq, first_seq, hashes, where + ": malformed record"
                digest = line[pos + len(HASH_TAG):pos + len(HASH_TAG) + 64].decode("ascii", "replace")
                body = line[:pos] + b"}"
                if hashlib.sha256(body).hexdigest() != digest:
                    return count, head, seq, first_seq, hashes, where + ": hash mismatch (the record was modified)"
                try:
                    record = json.loads(body.decode("utf-8"))
                except Exception:
                    return count, head, seq, first_seq, hashes, where + ": record is not valid JSON"
                if not isinstance(record, dict):
                    return count, head, seq, first_seq, hashes, where + ": record is not a JSON object"
                link = record.get("prev")
                number = record.get("seq")
                if not isinstance(link, str) or len(link) != 64:
                    return count, head, seq, first_seq, hashes, where + ": missing prev hash"
                if not isinstance(number, int):
                    return count, head, seq, first_seq, hashes, where + ": missing sequence number"
                if first:
                    # Rotation can drop the oldest file, so the first record we
                    # can see anchors the chain: its own hash is checked above,
                    # but its prev points at a record that is gone.
                    prev = link
                    seq = number - 1
                    first_seq = number
                    first = False
                if link != prev:
                    return count, head, seq, first_seq, hashes, where + ": chain broken (a record was removed, inserted or reordered)"
                if number != seq + 1:
                    return count, head, seq, first_seq, hashes, where + ": sequence gap"
                seq = number
                prev = digest
                head = digest
                hashes[number] = digest
    return count, head, seq, first_seq, hashes, None


def check_checkpoint(log, last_seq, hashes, key):
    """Returns (description, error). A missing checkpoint is not an error here."""
    path = log + ".checkpoint"
    if not os.path.isfile(path):
        return None, None
    try:
        with open(path, "rb") as handle:
            raw = handle.read().decode("utf-8").strip()
        checkpoint = json.loads(raw)
    except Exception:
        return None, "checkpoint file is malformed: " + path
    if not isinstance(checkpoint, dict):
        return None, "checkpoint file is malformed: " + path
    number = checkpoint.get("seq")
    last = checkpoint.get("last")
    stamp = checkpoint.get("ts")
    mac = checkpoint.get("hmac")
    if not isinstance(number, int) or not isinstance(last, str) or len(last) != 64 or not stamp:
        return None, "checkpoint file is malformed: " + path

    if mac:
        if not key:
            return None, ("the checkpoint is signed; pass --key FILE to verify it"
                          " (the key is not part of the bundle)")
        message = ("%s\n%d\n%s\n%s" % (CHECKPOINT_VERSION, number, last, stamp)).encode("utf-8")
        if hmac.new(key, message, hashlib.sha256).hexdigest() != mac:
            return None, "checkpoint signature does not match (the checkpoint was edited, or the key is wrong)"
    elif key:
        return None, "the checkpoint is not signed but a key was given"

    if last_seq < number:
        return None, ("the log ends at record %d but the checkpoint is at %d"
                      " (records were truncated)" % (last_seq, number))
    if hashes.get(number) != last:
        return None, ("record %d does not match the checkpoint"
                      " (the log was rewritten or records were removed)" % number)
    return ("checkpoint at record %d verified (%s)" % (number, "signed" if mac else "unsigned, truncation only"),
            None)


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Verify an agentweir audit log without agentweir installed.")
    parser.add_argument("log", nargs="?", default="audit.jsonl",
                        help="log file (default: audit.jsonl)")
    parser.add_argument("--key", help="key file for a signed checkpoint")
    args = parser.parse_args(argv)

    if not os.path.isfile(args.log):
        sys.stderr.write("error: no such log: %s\n" % args.log)
        names = sorted(n for n in os.listdir(".") if n.endswith(".jsonl"))
        if names and args.log == "audit.jsonl":
            sys.stderr.write("this bundle holds %s; name one: python3 verify.py %s\n"
                             % (", ".join(names), names[0]))
        return 2
    paths = segments(args.log)
    if not paths:
        sys.stderr.write("error: no log segments found for %s\n" % args.log)
        return 2

    key = None
    if args.key:
        try:
            with open(args.key, "rb") as handle:
                key = handle.read().strip(b"\r\n")
        except OSError as exc:
            sys.stderr.write("error: cannot read key: %s\n" % exc)
            return 2
        if len(key) < 16:
            sys.stderr.write("error: key file is too short (need at least 16 bytes)\n")
            return 2

    count, head, last_seq, first_seq, hashes, error = verify_chain(paths)
    if error:
        sys.stderr.write("FAILED: %s\n" % error)
        sys.stderr.write("%d record(s) read before the failure\n" % count)
        return 1

    description, cp_error = check_checkpoint(args.log, last_seq, hashes, key)
    if cp_error:
        sys.stderr.write("FAILED: %s\n" % cp_error)
        sys.stderr.write("%d records, chain head %s\n" % (count, head))
        return 1

    span = "%d..%d" % (first_seq, last_seq) if first_seq is not None else "empty"
    if description:
        print("OK: %d records (sequence %s) across %d file(s), chain valid" % (count, span, len(paths)))
        print("    chain head (sha256 of the last record): %s" % head)
        print("    %s" % description)
        return 0

    print("UNVERIFIABLE: %d records (sequence %s) across %d file(s), chain is self-consistent"
          % (count, span, len(paths)))
    print("    chain head (sha256 of the last record): %s" % head)
    print("    there is no checkpoint next to this log, so cutting off the newest records")
    print("    would not be detected. Ask the sender for the checkpoint, or for a bundle")
    print("    produced with `agentweir checkpoint`.")
    return 3


if __name__ == "__main__":
    sys.exit(main())
