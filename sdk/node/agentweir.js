'use strict';
// Node client for agentweir's emit API.
//
//   const { Audit } = require('./agentweir');
//   const audit = new Audit();          // reads AGENTWEIR_LOG / _SESSION / _AGENT
//   audit.emit('tool.call', { decision: 'allow', data: { tool: 'search' } });
//
// It shells out to the agentweir binary, so the event lands in the same hash
// chain as everything else. Emitted records carry confidence "best_effort":
// they are the program's claim, not something agentweir observed.

const { spawnSync } = require('child_process');

const EVENT_TYPES = new Set([
  'tool.call', 'tool.result', 'file.read', 'file.write', 'file.delete',
  'proc.exec', 'proc.exit', 'resource.read', 'note', 'human.review',
]);

class EmitError extends Error {
  constructor(message) {
    super(message);
    this.name = 'EmitError';
  }
}

function binary(explicit) {
  return explicit || process.env.AGENTWEIR_BIN || 'agentweir';
}

class Audit {
  constructor({ log, session, agent, binary: bin, rotateBytes, keep, timeout } = {}) {
    this.log = log || process.env.AGENTWEIR_LOG || 'agentweir-audit.jsonl';
    this.session = session === undefined ? process.env.AGENTWEIR_SESSION : session;
    this.agent = agent || process.env.AGENTWEIR_AGENT || 'unknown';
    this.binary = binary(bin);
    this.rotateBytes = rotateBytes;
    this.keep = keep;
    this.timeout = timeout || 30000;
  }

  // Appends one event; returns { seq, hash }. Throws EmitError on any refusal.
  emit(type, { decision = 'observed', reason = '', data, rule } = {}) {
    if (!EVENT_TYPES.has(type)) {
      throw new EmitError(
        `${JSON.stringify(type)} is not an emittable event type; allowed: ${[...EVENT_TYPES].sort().join(', ')}`);
    }
    const payload = { type, decision };
    if (reason) payload.reason = reason;
    if (rule) payload.rule = rule;
    if (data !== undefined) payload.data = data;

    const argv = [this.binary, 'emit', '--log', this.log, '--agent', this.agent];
    if (this.session) argv.push('--session', this.session);
    if (this.rotateBytes !== undefined) argv.push('--rotate-bytes', String(this.rotateBytes));
    if (this.keep !== undefined) argv.push('--keep', String(this.keep));

    const res = spawnSync(argv[0], argv.slice(1), {
      input: JSON.stringify(payload), encoding: 'utf8', timeout: this.timeout,
    });
    if (res.error) throw new EmitError(res.error.message);
    if (res.status !== 0) {
      const detail = (res.stderr || '').trim() || (res.stdout || '').trim() || `exit ${res.status}`;
      throw new EmitError(detail);
    }
    try {
      return JSON.parse(res.stdout);
    } catch (e) {
      throw new EmitError(`agentweir emit printed something that is not JSON: ${res.stdout}`);
    }
  }
}

module.exports = { Audit, EmitError, EVENT_TYPES };
