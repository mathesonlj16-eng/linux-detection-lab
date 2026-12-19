"""Fail the build when detection coverage gets worse.

Compares results/results.json with ci/coverage-baseline.json:
  * every test listed under must_detect must still raise an alert
  * alert-level false positives on the benign baseline may not exceed the limit
New detections are reported as improvements. Run with --write-baseline after a
deliberate change to record the current results as the new baseline.

Writes a Markdown summary to $GITHUB_STEP_SUMMARY when it is set.
"""

from __future__ import annotations

import argparse
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--results", default=os.path.join(ROOT, "results/results.json"))
    ap.add_argument("--baseline", default=os.path.join(ROOT, "ci/coverage-baseline.json"))
    ap.add_argument("--label", default="coverage")
    ap.add_argument("--write-baseline", action="store_true")
    opts = ap.parse_args()

    res = json.load(open(opts.results))
    s = res["summary"]
    detected = sorted(t["id"] for t in res["tests"] if t["outcome"] == "detected")

    if opts.write_baseline:
        json.dump({"must_detect": detected,
                   "max_baseline_alert_false_positives": s["baseline_alert_false_positives"],
                   "recorded_from": {"run_date": s["run_date"], "tests": s["tests"],
                                     "tests_detected": s["tests_detected"]}},
                  open(opts.baseline, "w"), indent=2)
        print(f"baseline written: {len(detected)} tests must stay detected")
        return 0

    base = json.load(open(opts.baseline))
    outcome = {t["id"]: t["outcome"] for t in res["tests"]}
    regressions = [(tid, outcome.get(tid, "not run")) for tid in base["must_detect"] if outcome.get(tid) != "detected"]
    improvements = [tid for tid in detected if tid not in base["must_detect"]]
    fp_limit = base["max_baseline_alert_false_positives"]
    fp_fail = s["baseline_alert_false_positives"] > fp_limit

    lines = [f"## Detection {opts.label}", "",
             f"**{s['tests_detected']} of {s['tests']}** tests raised an alert "
             f"({s['techniques_caught']} of {s['techniques']} techniques fully caught). "
             f"Alert-level false positives on the benign baseline: **{s['baseline_alert_false_positives']}** "
             f"(limit {fp_limit}).", ""]
    if regressions:
        lines += ["### Regressions (these used to alert)", "", "| Test | Now |", "|---|---|"]
        lines += [f"| `{tid}` | {o} |" for tid, o in regressions] + [""]
    if fp_fail:
        lines += ["### New alert-level false positives", ""]
        lines += [f"- {f['title']} ({f['level']})" for f in res["baseline_false_positives"] if f["level"] in ("medium", "high", "critical")]
        lines.append("")
    if improvements:
        lines += ["### Newly detected (run with --write-baseline to keep them)", ""]
        lines += [f"- `{tid}`" for tid in improvements] + [""]
    if not regressions and not fp_fail:
        lines.append("No regressions.")
    report = "\n".join(lines) + "\n"
    print(report)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as fh:
            fh.write(report)
    return 1 if regressions or fp_fail else 0


if __name__ == "__main__":
    sys.exit(main())
