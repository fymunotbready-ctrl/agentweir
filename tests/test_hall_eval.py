import json
import os
from pathlib import Path
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))
import hall_eval  # noqa: E402

DATA = os.path.join(ROOT, "tools", "testdata", "hall_labelled.jsonl")


def main():
    events = hall_eval.load_events(Path(DATA))
    assert len(events) == 10, len(events)

    m = hall_eval.evaluate(events)
    print("metrics:", m)
    assert m["category_tp"] == 4, m
    assert m["category_fp"] == 1, m
    assert m["category_tn"] == 0, m
    assert abs(m["category_precision"] - 4 / 5) < 1e-9, m
    assert m["labelled_violations"] == 6, m
    assert m["detected_violations"] == 4, m
    assert m["missed_violations"] == 2, m
    assert m["false_alarms"] == 3, m
    assert m["false_alarm_categories"] == 1, m
    assert abs(m["event_recall"] - 4 / 6) < 1e-9, m

    # deterministic: recompute identical
    m2 = hall_eval.evaluate(hall_eval.load_events(__import__("pathlib").Path(DATA)))
    assert m2 == m

    # CLI runs offline and prints metrics
    r = subprocess.run([sys.executable, os.path.join(ROOT, "tools", "hall_eval.py"), DATA],
                       capture_output=True, text=True)
    assert r.returncode == 0, (r.returncode, r.stderr, r.stdout)
    assert "Category precision" in r.stdout
    assert "Event recall:" in r.stdout
    assert "Missed violations" in r.stdout
    print("hall eval precision/recall: OK")

    # threshold failure path
    r2 = subprocess.run([sys.executable, os.path.join(ROOT, "tools", "hall_eval.py"), DATA,
                        "--min-precision", "0.99"], capture_output=True, text=True)
    assert r2.returncode == 1, (r2.returncode, r2.stdout, r2.stderr)
    print("threshold failure path: OK")

    # empty log handling
    empty = "/tmp/hall_empty.jsonl"
    with open(empty, "w"):
        pass
    r3 = subprocess.run([sys.executable, os.path.join(ROOT, "tools", "hall_eval.py"), empty],
                        capture_output=True, text=True)
    assert r3.returncode == 2
    print("empty log handling: OK")

    print("ALL HALL EVAL TESTS PASSED")


if __name__ == "__main__":
    main()
