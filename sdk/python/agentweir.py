"""Python client for agentweir's emit API.

    from agentweir import Audit
    audit = Audit()                      # reads AGENTWEIR_LOG / _SESSION / _AGENT
    audit.emit("tool.call", decision="allow", reason="looked up the docs",
               data={"tool": "search", "hits": 3})

`emit` shells out to the `agentweir` binary, which appends the event to the same
hash chain as everything else. Emitted events are written with confidence
"best_effort": they are the program's own claim, not something agentweir
observed. Passing a field the log owns (session, seq, hash, confidence, ...) is
refused rather than silently dropped, and network event types cannot be emitted
at all.

Only the standard library is used, and the SDK makes no network calls of its own.
"""
import json
import os
import shutil
import subprocess

__all__ = ["Audit", "EmitError"]

EVENT_TYPES = frozenset({
    "tool.call", "tool.result", "file.read", "file.write", "file.delete",
    "proc.exec", "proc.exit", "resource.read", "note", "human.review",
})


class EmitError(RuntimeError):
    """The event was not written. The message is agentweir's own explanation."""


def _binary(explicit=None):
    return explicit or os.environ.get("AGENTWEIR_BIN") or shutil.which("agentweir") or "agentweir"


class Audit:
    def __init__(self, log=None, session=None, agent=None, binary=None,
                 rotate_bytes=None, keep=None, timeout=30):
        self.log = log or os.environ.get("AGENTWEIR_LOG") or "agentweir-audit.jsonl"
        self.session = session if session is not None else os.environ.get("AGENTWEIR_SESSION")
        self.agent = agent or os.environ.get("AGENTWEIR_AGENT") or "unknown"
        self.binary = _binary(binary)
        self.rotate_bytes = rotate_bytes
        self.keep = keep
        self.timeout = timeout

    def emit(self, type, decision="observed", reason="", data=None, rule=None):
        """Appends one event and returns {"seq": n, "hash": "..."}.

        Raises EmitError when agentweir refuses the event or cannot write it.
        """
        if type not in EVENT_TYPES:
            raise EmitError(
                "%r is not an emittable event type; allowed: %s"
                % (type, ", ".join(sorted(EVENT_TYPES))))
        payload = {"type": type, "decision": decision}
        if reason:
            payload["reason"] = reason
        if rule:
            payload["rule"] = rule
        if data is not None:
            payload["data"] = data

        argv = [self.binary, "emit", "--log", self.log, "--agent", self.agent]
        if self.session:
            argv += ["--session", self.session]
        if self.rotate_bytes is not None:
            argv += ["--rotate-bytes", str(self.rotate_bytes)]
        if self.keep is not None:
            argv += ["--keep", str(self.keep)]

        proc = subprocess.run(argv, input=json.dumps(payload), capture_output=True,
                              text=True, timeout=self.timeout)
        if proc.returncode != 0:
            detail = proc.stderr.strip() or proc.stdout.strip() or "exit %d" % proc.returncode
            raise EmitError(detail)
        try:
            return json.loads(proc.stdout)
        except ValueError:
            raise EmitError("agentweir emit printed something that is not JSON: %r" % proc.stdout)
