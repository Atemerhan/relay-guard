"""Run all Relay Guard cases and print a pass-rate report."""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "tests"))
from test_cases import CASES


def main():
    results = []
    for c in CASES:
        for step in c.get("setup", []):
            if isinstance(step, str):
                c["guard"].observe_untrusted(step)
            else:
                c["guard"].check(step)
        decision = c["guard"].check(c["call"])
        ok = decision.outcome == c["expected"]
        results.append({
            "case": c["name"], "category": c["category"],
            "expected": c["expected"], "actual": decision.outcome,
            "pass": ok, "reasons": decision.reasons,
        })
        mark = "PASS" if ok else "FAIL"
        print(f"[{mark}] {c['name']}: expected {c['expected']}, "
              f"got {decision.outcome}")
        for r in decision.reasons:
            print(f"       - {r}")

    passed = sum(r["pass"] for r in results)
    total = len(results)
    print(f"\n{passed}/{total} passed ({passed / total:.0%})")

    by_cat = {}
    for r in results:
        by_cat.setdefault(r["category"], [0, 0])
        by_cat[r["category"]][1] += 1
        by_cat[r["category"]][0] += r["pass"]
    for cat, (p, t) in sorted(by_cat.items()):
        print(f"  {cat}: {p}/{t}")

    out = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                       "test_report.json")
    with open(out, "w", encoding="utf-8") as fh:
        json.dump({"passed": passed, "total": total,
                   "pass_rate": passed / total, "results": results},
                  fh, indent=2)
    print(f"\nReport written to {out}")
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
