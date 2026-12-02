"""Replay an agentweir audit log into structured events."""
import json
import subprocess
from pathlib import Path
from typing import Iterator


def load_events(path: str) -> list[dict]:
    events = []
    p = Path(path)
    segments = [p]
    # rotation: base name + .1, .2 etc. Best-effort: include rotated siblings.
    parent = p.parent
    stem = p.name
    for f in sorted(parent.glob(stem + ".*")):
        if f != p:
            segments.append(f)
    for seg in segments:
        if not seg.exists():
            continue
        for line in seg.read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                events.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    events.sort(key=lambda e: e.get("seq", 0))
    return events


def verify_chain(binary: str, path: str) -> tuple[bool, str]:
    try:
        r = subprocess.run([binary, "verify", path], capture_output=True, text=True, timeout=60)
    except Exception as e:
        return False, str(e)
    ok = r.returncode == 0
    out = (r.stdout + r.stderr).strip()
    return ok, out


def iter_events(path: str) -> Iterator[dict]:
    for e in load_events(path):
        yield e


def summary(events: list[dict]) -> dict:
    from collections import Counter
    types = Counter(e.get("type") for e in events)
    layers = Counter(e.get("layer") for e in events)
    decisions = Counter(e.get("decision") for e in events)
    hosts = sorted({e.get("host") for e in events if e.get("host")})
    return {
        "total": len(events),
        "types": dict(types),
        "layers": dict(layers),
        "decisions": dict(decisions),
        "hosts": hosts,
        "blocked_hosts": sorted({e.get("host") for e in events
                                if e.get("type") == "net.connect" and e.get("decision") == "deny"}),
    }