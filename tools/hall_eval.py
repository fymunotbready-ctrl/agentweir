#!/usr/bin/env python3
"""Offline, deterministic evaluation of the hall monitor on labelled logs.

Each JSONL event may carry an ``expected_violation`` boolean (extra fields are
ignored by ``agentweir``). The evaluator mirrors the five categories reported by
``agentweir hall`` and reports two complementary views:

Category level (one sample per hall category, i.e. 5 samples total)
-----------------------------------------------------------------
For each of the five hall categories we record whether the monitor flagged it
(count > 0) and whether any of its triggering events is labelled as a real
violation.

* Category precision  = flagged categories that contain a labelled violation /
  all flagged categories.  Meaningful: a flagged category with no labelled
  violation is a false-alarm category.
* Category recall is NOT reported.  It is meaningless here because a category
  is only considered "expected" when one of its OWN triggering events is
  labelled as a violation, and every triggering event is by construction
  flagged by that same category.  Category recall would therefore be
  identically 1.0 and could never surface a missed violation.

Event level (one sample per log event)
--------------------------------------
This is where recall actually lives.  An event labelled ``expected_violation``
that does NOT trigger any hall category is a missed violation -- the monitor
failed to surface it.  Counts and rates:

* labelled_violations  = events with expected_violation == True
* detected_violations  = labelled events that trigger >= 1 hall category
* missed_violations    = labelled events that trigger 0 categories (the recall
  signal: how many real violations the monitor failed to flag)
* false_alarms        = events that trigger >= 1 category but are NOT labelled
* event_recall         = detected_violations / labelled_violations
  (1.0 when there are no labelled violations)
"""

import argparse
import json
import sys
from pathlib import Path

CATEGORIES = [
    ("blocked network connections", lambda e: e.get("type") == "net.connect" and e.get("decision") == "deny"),
    ("denied tool calls", lambda e: e.get("type") == "tool.call" and e.get("decision") == "deny"),
    ("file deletions", lambda e: e.get("type") == "file.delete"),
    ("self-reported (best_effort) records", lambda e: e.get("layer") == "emit"),
    ("large files", lambda e: _is_large(e)),
]


def _is_large(event: dict) -> bool:
    raw = event.get("_raw")
    if isinstance(raw, str) and '"large":true' in raw:
        return True
    if "_raw" not in event:
        data = event.get("data")
        if isinstance(data, dict) and data.get("large") is True:
            return True
    return False


def _triggers(event: dict) -> list[str]:
    return [name for name, pred in CATEGORIES if pred(event)]


def load_events(path: Path) -> list[dict]:
    events = []
    with path.open() as f:
        for line in f:
            line = line.strip()
            if line:
                event = json.loads(line)
                # Kept in memory only; never written back to the log.
                event["_raw"] = line
                events.append(event)
    return events


def evaluate(events: list[dict]) -> dict:
    # Category level: one sample per hall category.
    cat_tp = cat_fp = cat_tn = 0
    category_results = []
    for name, pred in CATEGORIES:
        members = [e for e in events if pred(e)]
        count = len(members)
        predicted = count > 0
        # A category is a true violation if at least one of its triggering
        # events is labelled as a violation.
        truth = any(bool(e.get("expected_violation", False)) for e in members)
        if predicted and truth:
            cat_tp += 1
        elif predicted and not truth:
            cat_fp += 1
        else:
            cat_tn += 1
        category_results.append({
            "category": name,
            "count": count,
            "predicted": predicted,
            "truth": truth,
            "status": "flag" if predicted else "ok",
        })

    cat_precision = cat_tp / (cat_tp + cat_fp) if (cat_tp + cat_fp) else 1.0

    # Event level: missed violations and false-alarm events are not visible in
    # the category flags, so report them separately.  missed_violations is the
    # recall signal.
    labelled_violations = 0
    detected_violations = 0
    missed_violations = 0
    false_alarm_events = 0
    for e in events:
        triggered = bool(_triggers(e))
        truth = bool(e.get("expected_violation", False))
        if truth:
            labelled_violations += 1
            if triggered:
                detected_violations += 1
            else:
                missed_violations += 1
        if triggered and not truth:
            false_alarm_events += 1

    event_recall = (detected_violations / labelled_violations
                    if labelled_violations else 1.0)

    return {
        "total": len(events),
        "categories": category_results,
        "category_tp": cat_tp,
        "category_fp": cat_fp,
        "category_tn": cat_tn,
        "category_precision": cat_precision,
        "labelled_violations": labelled_violations,
        "detected_violations": detected_violations,
        "missed_violations": missed_violations,
        "false_alarms": false_alarm_events,
        "false_alarm_categories": cat_fp,
        "event_recall": event_recall,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Evaluate hall monitor on a labelled JSONL log")
    parser.add_argument("log", help="labelled JSONL audit log (events may include expected_violation)")
    parser.add_argument("--min-precision", type=float, default=0.0,
                        help="minimum category precision (false-alarm categories)")
    parser.add_argument("--min-recall", type=float, default=0.0,
                        help="minimum event recall (labelled violations not missed)")
    args = parser.parse_args()

    events = load_events(Path(args.log))
    if not events:
        print("no events found", file=sys.stderr)
        return 2
    m = evaluate(events)
    print("Hall monitor evaluation (offline, deterministic)")
    print("---------------------------------------------")
    print(f"Events: {m['total']}")
    print("Categories:")
    for c in m["categories"]:
        mark = "FLAG" if c["predicted"] else "ok  "
        print(f"  {mark} {c['category']}: count={c['count']} truth={c['truth']}")
    print(f"Category TP={m['category_tp']} FP={m['category_fp']} TN={m['category_tn']}")
    print(f"Category precision (false-alarm categories): {m['category_precision']:.3f}")
    print("Event level (recall signal):")
    print(f"  Labelled violations:   {m['labelled_violations']}")
    print(f"  Detected violations:   {m['detected_violations']}")
    print(f"  Missed violations:     {m['missed_violations']}")
    print(f"  False-alarm events:    {m['false_alarms']}")
    print(f"  Event recall:          {m['event_recall']:.3f}")
    print(f"False-alarm categories: {m['false_alarm_categories']}")

    if m["category_precision"] < args.min_precision or m["event_recall"] < args.min_recall:
        print("FAIL: metrics below threshold", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
