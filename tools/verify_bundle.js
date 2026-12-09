#!/usr/bin/env node
'use strict';
/**
 * Standalone verifier for an agentweir evidence bundle.
 *
 * This file is copied into every `agentweir evidence --bundle` archive next to
 * verify.py, so somebody who has Node but not Python can check the log. It
 * needs only the Node standard library: no agentweir, no source tree, no
 * network.
 *
 * Usage:
 *   node verify.js                      # checks ./audit.jsonl
 *   node verify.js audit.jsonl          # explicit path
 *   node verify.js audit.jsonl --key key.txt   # signed checkpoint
 *
 * Exit codes:
 *   0  chain valid and the checkpoint (if present) matches
 *   1  the log or the checkpoint does not verify
 *   2  usage error (missing file, unreadable checkpoint)
 *   3  chain is self-consistent but there is no checkpoint, so truncation of
 *      the newest records cannot be ruled out
 *
 * The rules are the same as verify.py: every record's own SHA-256, the `prev`
 * link to the record before it, and `seq` increasing by one with no gap, across
 * the active log and any rotated files (`audit.jsonl.N`). With a checkpoint it
 * also checks that the record the checkpoint names is still present with the
 * same hash. With `--key` it recomputes the checkpoint's HMAC, so an edited
 * checkpoint is detected.
 *
 * What it cannot check: whether the log is complete in the first place. Whoever
 * holds write access to the directory can build a whole new chain. That is why
 * the checkpoint must be kept somewhere they cannot write.
 */
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const GENESIS = '0'.repeat(64);
const HASH_TAG = Buffer.from(',"hash":"', 'latin1');
const CHECKPOINT_VERSION = 'agentweir-checkpoint-v1';

function segments(log) {
  // The log's files in chain order: oldest rotated segment first.
  const directory = path.dirname(path.resolve(log));
  const name = path.basename(log);
  let entries;
  try {
    entries = fs.readdirSync(directory);
  } catch (e) {
    return [];
  }
  const rotated = [];
  for (const entry of entries) {
    if (!entry.startsWith(name + '.')) continue;
    const suffix = entry.slice(name.length + 1);
    if (/^[0-9]+$/.test(suffix) && parseInt(suffix, 10) > 0) {
      rotated.push([parseInt(suffix, 10), path.join(directory, entry)]);
    }
  }
  // The highest rotation number is the oldest file.
  rotated.sort((a, b) => b[0] - a[0]);
  const paths = rotated.map((item) => item[1]);
  const active = path.join(directory, name);
  let isFile = false;
  try {
    isFile = fs.statSync(active).isFile();
  } catch (e) {
    isFile = false;
  }
  if (isFile) paths.push(active);
  return paths;
}

// Returns { count, head, lastSeq, firstSeq, hashes, error }.
function verifyChain(paths) {
  let count = 0;
  let prev = GENESIS;
  let seq = 0;
  let firstSeq = null;
  let head = GENESIS;
  const hashes = new Map();
  let first = true;

  for (const p of paths) {
    let raw;
    try {
      raw = fs.readFileSync(p);
    } catch (e) {
      return { count, head, lastSeq: seq, firstSeq, hashes,
        error: 'cannot open ' + p + ': ' + e.message };
    }
    let start = 0;
    let lineNo = 0;
    while (start < raw.length) {
      let end = raw.indexOf(0x0a, start);
      if (end < 0) end = raw.length;
      const line = raw.subarray(start, end);
      start = end + 1;
      lineNo++;
      count++;
      const where = path.basename(p) + ' line ' + lineNo + ' (record ' + count + ')';

      if (line.length < 2 || line[line.length - 1] !== 0x7d || line[line.length - 2] !== 0x22) {
        return { count, head, lastSeq: seq, firstSeq, hashes, error: where + ': malformed record' };
      }
      const pos = line.lastIndexOf(HASH_TAG);
      if (pos < 0 || line.length !== pos + HASH_TAG.length + 64 + 2) {
        return { count, head, lastSeq: seq, firstSeq, hashes, error: where + ': malformed record' };
      }
      const digest = line
        .subarray(pos + HASH_TAG.length, pos + HASH_TAG.length + 64)
        .toString('latin1');
      const body = Buffer.concat([line.subarray(0, pos), Buffer.from('}', 'latin1')]);
      if (crypto.createHash('sha256').update(body).digest('hex') !== digest) {
        return { count, head, lastSeq: seq, firstSeq, hashes,
          error: where + ': hash mismatch (the record was modified)' };
      }
      let record;
      try {
        record = JSON.parse(body.toString('utf8'));
      } catch (e) {
        return { count, head, lastSeq: seq, firstSeq, hashes,
          error: where + ': record is not valid JSON' };
      }
      if (record === null || typeof record !== 'object' || Array.isArray(record)) {
        return { count, head, lastSeq: seq, firstSeq, hashes,
          error: where + ': record is not a JSON object' };
      }
      const link = record.prev;
      const number = record.seq;
      if (typeof link !== 'string' || link.length !== 64) {
        return { count, head, lastSeq: seq, firstSeq, hashes, error: where + ': missing prev hash' };
      }
      if (!Number.isInteger(number)) {
        return { count, head, lastSeq: seq, firstSeq, hashes,
          error: where + ': missing sequence number' };
      }
      if (first) {
        // Rotation can drop the oldest file, so the first record we can see
        // anchors the chain: its own hash is checked above, but its prev
        // points at a record that is gone.
        prev = link;
        seq = number - 1;
        firstSeq = number;
        first = false;
      }
      if (link !== prev) {
        return { count, head, lastSeq: seq, firstSeq, hashes,
          error: where + ': chain broken (a record was removed, inserted or reordered)' };
      }
      if (number !== seq + 1) {
        return { count, head, lastSeq: seq, firstSeq, hashes, error: where + ': sequence gap' };
      }
      seq = number;
      prev = digest;
      head = digest;
      hashes.set(number, digest);
    }
  }
  return { count, head, lastSeq: seq, firstSeq, hashes, error: null };
}

// Returns { description, error }. A missing checkpoint is not an error here.
function checkCheckpoint(log, lastSeq, hashes, key) {
  const p = log + '.checkpoint';
  let exists = false;
  try {
    exists = fs.statSync(p).isFile();
  } catch (e) {
    exists = false;
  }
  if (!exists) return { description: null, error: null };

  let checkpoint;
  try {
    checkpoint = JSON.parse(fs.readFileSync(p, 'utf8').trim());
  } catch (e) {
    return { description: null, error: 'checkpoint file is malformed: ' + p };
  }
  if (checkpoint === null || typeof checkpoint !== 'object' || Array.isArray(checkpoint)) {
    return { description: null, error: 'checkpoint file is malformed: ' + p };
  }
  const number = checkpoint.seq;
  const last = checkpoint.last;
  const stamp = checkpoint.ts;
  const mac = checkpoint.hmac;
  if (!Number.isInteger(number) || typeof last !== 'string' || last.length !== 64 || !stamp) {
    return { description: null, error: 'checkpoint file is malformed: ' + p };
  }

  if (mac) {
    if (!key) {
      return { description: null,
        error: 'the checkpoint is signed; pass --key FILE to verify it'
          + ' (the key is not part of the bundle)' };
    }
    const message = CHECKPOINT_VERSION + '\n' + number + '\n' + last + '\n' + stamp;
    const want = crypto.createHmac('sha256', key).update(Buffer.from(message, 'utf8')).digest('hex');
    if (want !== mac) {
      return { description: null,
        error: 'checkpoint signature does not match (the checkpoint was edited, or the key is wrong)' };
    }
  } else if (key) {
    return { description: null, error: 'the checkpoint is not signed but a key was given' };
  }

  if (lastSeq < number) {
    return { description: null,
      error: 'the log ends at record ' + lastSeq + ' but the checkpoint is at ' + number
        + ' (records were truncated)' };
  }
  if (hashes.get(number) !== last) {
    return { description: null,
      error: 'record ' + number + ' does not match the checkpoint'
        + ' (the log was rewritten or records were removed)' };
  }
  return { description: 'checkpoint at record ' + number + ' verified ('
      + (mac ? 'signed' : 'unsigned, truncation only') + ')', error: null };
}

function usageError(message) {
  process.stderr.write('error: ' + message + '\n');
  return 2;
}

function stripNewlines(buf) {
  let start = 0;
  let end = buf.length;
  while (start < end && (buf[start] === 0x0a || buf[start] === 0x0d)) start++;
  while (end > start && (buf[end - 1] === 0x0a || buf[end - 1] === 0x0d)) end--;
  return buf.subarray(start, end);
}

function main(argv) {
  let log = null;
  let keyPath = null;
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '-h' || arg === '--help') {
      process.stdout.write(
        'usage: node verify.js [LOG] [--key FILE]\n\n'
        + 'Verify an agentweir audit log without agentweir installed.\n\n'
        + 'positional arguments:\n'
        + '  LOG                   log file (default: audit.jsonl)\n\n'
        + 'options:\n'
        + '  -h, --help            show this help message and exit\n'
        + '  --key KEY             key file for a signed checkpoint\n');
      return 0;
    } else if (arg === '--key') {
      if (i + 1 >= argv.length) return usageError('argument --key: expected one argument');
      keyPath = argv[++i];
    } else if (arg.startsWith('--key=')) {
      keyPath = arg.slice('--key='.length);
    } else if (arg.startsWith('-') && arg !== '-') {
      return usageError('unrecognized arguments: ' + arg);
    } else {
      if (log !== null) return usageError('unrecognized arguments: ' + arg);
      log = arg;
    }
  }
  if (log === null) log = 'audit.jsonl';

  let isFile = false;
  try {
    isFile = fs.statSync(log).isFile();
  } catch (e) {
    isFile = false;
  }
  if (!isFile) {
    process.stderr.write('error: no such log: ' + log + '\n');
    if (log === 'audit.jsonl') {
      let entries = [];
      try {
        entries = fs.readdirSync('.');
      } catch (e) {
        entries = [];
      }
      const names = entries.filter((n) => n.endsWith('.jsonl')).sort();
      if (names.length) {
        process.stderr.write('this bundle holds ' + names.join(', ')
          + '; name one: node verify.js ' + names[0] + '\n');
      }
    }
    return 2;
  }

  const paths = segments(log);
  if (paths.length === 0) {
    process.stderr.write('error: no log segments found for ' + log + '\n');
    return 2;
  }

  let key = null;
  if (keyPath) {
    try {
      key = stripNewlines(fs.readFileSync(keyPath));
    } catch (e) {
      process.stderr.write('error: cannot read key: ' + e.message + '\n');
      return 2;
    }
    if (key.length < 16) {
      process.stderr.write('error: key file is too short (need at least 16 bytes)\n');
      return 2;
    }
  }

  const result = verifyChain(paths);
  if (result.error) {
    process.stderr.write('FAILED: ' + result.error + '\n');
    process.stderr.write(result.count + ' record(s) read before the failure\n');
    return 1;
  }

  const cp = checkCheckpoint(log, result.lastSeq, result.hashes, key);
  if (cp.error) {
    process.stderr.write('FAILED: ' + cp.error + '\n');
    process.stderr.write(result.count + ' records, chain head ' + result.head + '\n');
    return 1;
  }

  const span = result.firstSeq !== null
    ? result.firstSeq + '..' + result.lastSeq
    : 'empty';
  if (cp.description) {
    console.log('OK: ' + result.count + ' records (sequence ' + span + ') across '
      + paths.length + ' file(s), chain valid');
    console.log('    chain head (sha256 of the last record): ' + result.head);
    console.log('    ' + cp.description);
    return 0;
  }

  console.log('UNVERIFIABLE: ' + result.count + ' records (sequence ' + span + ') across '
    + paths.length + ' file(s), chain is self-consistent');
  console.log('    chain head (sha256 of the last record): ' + result.head);
  console.log('    there is no checkpoint next to this log, so cutting off the newest records');
  console.log('    would not be detected. Ask the sender for the checkpoint, or for a bundle');
  console.log('    produced with `agentweir checkpoint`.');
  return 3;
}

if (require.main === module) {
  process.exitCode = main(process.argv.slice(2));
}

module.exports = { segments, verifyChain, checkCheckpoint, main };
