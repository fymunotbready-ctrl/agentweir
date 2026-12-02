"""CI entrypoint: verify chain, run evals, optionally compare to baseline."""
import argparse
import json
import sys

from .replay import load_events, verify_chain, summary
from .evals import run_evals
from .regression import diff


def main(argv=None):
    ap = argparse.ArgumentParser(prog="agenttrace")
    ap.add_argument("log", help="audit log path")
    ap.add_argument("--binary", default="agentweir", help="agentweir binary")
    ap.add_argument("--baseline", help="baseline log for regression diff")
    ap.add_argument("--rules", help="comma-separated rule names (default all)")
    ap.add_argument("--json", action="store_true", help="emit JSON report")
    args = ap.parse_args(argv)

    ok, msg = verify_chain(args.binary, args.log)
    events = load_events(args.log)
    all_ok, results = run_evals(events)
    overall = ok and all_ok

    report = {
        "chain_valid": ok,
        "chain_message": msg,
        "summary": summary(events),
        "evals": results,
        "overall_pass": overall,
    }
    if args.baseline:
        base_events = load_events(args.baseline)
        report["regression"] = diff(base_events, events)

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(f"Chain: {'OK' if ok else 'FAIL'}")
        for r in results:
            print(f"  {'PASS' if r['pass'] else 'FAIL'} {r['rule']}: {r['message']}")
        print(f"Overall: {'PASS' if overall else 'FAIL'}")
        if args.baseline:
            print("Regression changes:")
            for c in report["regression"]:
                print(f"  - {c}")

    # GitHub Actions summary support
    import os
    ghs = os.environ.get("GITHUB_STEP_SUMMARY")
    if ghs:
        with open(ghs, "a") as f:
            f.write(f"## AgentTrace: {'PASS' if overall else 'FAIL'}\n")
            f.write(f"- events: {len(events)}\n")
            f.write(f"- chain: {'valid' if ok else 'INVALID'}\n")
            for r in results:
                f.write(f"- {'✅' if r['pass'] else '❌'} {r['rule']}: {r['message']}\n")

    return 0 if overall else 1


if __name__ == "__main__":
    sys.exit(main())