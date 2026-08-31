"""Score the agent against the null-planner arm (R11b) on the timing channel.

The null-planner has a long, API-dispersed gap series, so, unlike the metronomic
script, its timing features are computable and it enters the comparison without
the length selection R11a exposed. The question this answers: does the timing
channel still separate the agent from a non-LLM process that shares the agent's
serving path? Collapse to chance means the timing channel reads the serving path,
which is provenance; survival means a residual signal the serving match does not
explain.

    PYTHONPATH=. python scripts/pbq1_null_planner_report.py
"""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from analyzer.pbq1_agency_classifier import STRUCTURAL, TIMING_VARIANCE, evaluate  # noqa: E402
from analyzer.timing_missingness import arm_completeness  # noqa: E402
from project_paths import DATA_DIR  # noqa: E402

H2 = DATA_DIR / "pbq1_h2_inputs.json"
NULL = DATA_DIR / "pbq1_null_planner_inputs.json"
OUT = DATA_DIR / "pbq1_null_planner_report.json"


def _row(result: dict) -> dict:
    return {
        "auc": result.get("auc"),
        "auc_ci": result.get("auc_ci"),
        "permutation_p": result.get("permutation_p"),
        "n_ai": result.get("n_ai"),
        "n_null": result.get("n_scripted"),
        "available": result.get("available"),
        "reason": result.get("reason"),
    }


def _verdict(timing: dict) -> dict:
    if not timing.get("available"):
        return {"state": "unavailable", "serving_path_explains_timing": None,
                "reading": f"Timing set unavailable ({timing.get('reason')})."}
    ci = timing.get("auc_ci") or {}
    lo, hi, auc = ci.get("lo"), ci.get("hi"), timing.get("auc")
    if lo is not None and lo <= 0.5:
        state, provenance = "collapses", True
        reading = (
            f"The timing separation COLLAPSES against a serving-matched non-LLM arm: "
            f"AI vs null-planner AUC {auc}, 95% CI [{lo}, {hi}], no longer excludes "
            f"chance. Given a non-agent the agent's own serving path (real API inference "
            f"latency, a long gap series with a computable Hurst), the timing channel "
            f"cannot tell it from the agent. The channel reads the serving path, which "
            f"is provenance, not agency.")
    elif lo is not None and lo > 0.6:
        state, provenance = "survives", False
        reading = (
            f"The timing separation SURVIVES a serving-matched non-LLM arm: AI vs "
            f"null-planner AUC {auc}, 95% CI [{lo}, {hi}], stays above chance. A non-agent "
            f"that shares the agent's serving path is still told apart on timing, so the "
            f"signal is not only the serving path; part of it is something the fixed "
            f"script does not reproduce. Honest caveat: the null-planner's API model is "
            f"not the corpus's exact per-session model mix, so a residual could still be "
            f"a model-latency difference rather than agency.")
    else:
        state, provenance = "ambiguous", None
        reading = (
            f"The timing separation is AMBIGUOUS: AI vs null-planner AUC {auc}, 95% CI "
            f"[{lo}, {hi}] brackets chance without a clear side. Underpowered at this n; "
            f"neither a clean collapse nor a clean survival.")
    return {"state": state, "serving_path_explains_timing": provenance,
            "ai_vs_null_timing_auc": auc, "reading": reading}


def build_report(ai: dict, null_arm: dict, **kw) -> dict:
    timing = evaluate(ai, null_arm, TIMING_VARIANCE, **kw)
    struct = evaluate(ai, null_arm, STRUCTURAL, **kw)
    # Length-matched: restrict the agent to the null-planner's own step range so
    # the timing comparison cannot separate on session length, the confound R11a
    # exposed in the published arm. This is the stricter, headline figure, and
    # the verdict reads off it.
    iters = [int(v) for v in (null_arm.get("iterations") or []) if v is not None]
    lm_band = (min(iters), max(iters)) if iters else None
    timing_lm = evaluate(ai, null_arm, TIMING_VARIANCE, band=lm_band) if lm_band else {}
    lm_row = _row(timing_lm)
    lm_row["band"] = list(lm_band) if lm_band else None
    return {
        "_about": "R11b converse control: agent vs a non-LLM null-planner that pays "
                  "real API inference latency, so its timing is Hurst-computable and it "
                  "enters the comparison without the length selection R11a exposed. The "
                  "length-matched row restricts the agent to the null-planner's step "
                  "range, so neither length nor serving path explains a surviving gap.",
        "null_planner_completeness": arm_completeness(null_arm),
        "timing_ai_vs_null": _row(timing),
        "timing_ai_vs_null_length_matched": lm_row,
        "structural_ai_vs_null": _row(struct),
        "verdict": _verdict(timing_lm or timing),
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out", type=Path, default=OUT)
    args = ap.parse_args(argv if argv is not None else sys.argv[1:])

    if not H2.exists() or not NULL.exists():
        print(f"need both {H2.name} and {NULL.name}; run run_null_planner.py first",
              file=sys.stderr)
        return 1

    ai = json.loads(H2.read_text(encoding="utf-8"))["ai"]
    null_arm = json.loads(NULL.read_text(encoding="utf-8"))["null_planner"]
    report = build_report(ai, null_arm)
    report["_provenance"] = {
        "ai": "data/pbq1_h2_inputs.json (frozen agent arm)",
        "null_planner": "data/pbq1_null_planner_inputs.json",
        "generated": datetime.now(timezone.utc).date().isoformat(),
    }
    args.out.write_text(json.dumps(report, indent=1) + "\n", encoding="utf-8")
    print("wrote", args.out)
    comp = report["null_planner_completeness"]
    print(f"  null-planner timing-complete: {comp['complete']}/{comp['n']} "
          f"({100 * (comp['complete_rate'] or 0):.1f}%)")
    t = report["timing_ai_vs_null"]
    ci = t.get("auc_ci") or {}
    print(f"  timing AI-vs-null AUC {t['auc']} CI [{ci.get('lo')}, {ci.get('hi')}] "
          f"(n {t['n_ai']}/{t['n_null']})")
    print()
    print(report["verdict"]["reading"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
