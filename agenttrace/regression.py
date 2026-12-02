"""Regression detection: diff two agentweir audit logs."""
from .replay import summary


def diff(baseline_events, current_events):
    b = summary(baseline_events)
    c = summary(current_events)
    changes = []
    # hosts added/removed
    added = sorted(set(c["hosts"]) - set(b["hosts"]))
    removed = sorted(set(b["hosts"]) - set(c["hosts"]))
    if added:
        changes.append({"kind": "hosts_added", "items": added})
    if removed:
        changes.append({"kind": "hosts_removed", "items": removed})
    # blocked hosts
    bblk = set(b["blocked_hosts"])
    cblk = set(c["blocked_hosts"])
    if cblk - bblk:
        changes.append({"kind": "new_blocked_hosts", "items": sorted(cblk - bblk)})
    if bblk - cblk:
        changes.append({"kind": "resolved_blocked_hosts", "items": sorted(bblk - cblk)})
    # counts
    if b["total"] != c["total"]:
        changes.append({"kind": "event_count_changed", "from": b["total"], "to": c["total"]})
    for t in sorted(set(b["types"]) | set(c["types"])):
        if b["types"].get(t, 0) != c["types"].get(t, 0):
            changes.append({"kind": "type_count_changed", "type": t,
                            "from": b["types"].get(t, 0), "to": c["types"].get(t, 0)})
    return changes