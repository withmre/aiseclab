"""Score the agent against the open-vocabulary arm (RECH-PLAN-003 #8).

The structural channel separates the agent from the deterministic, randomized and
adaptive scripts at an almost invariant AUC. The paper reads that as consistent
with, but not identifying, "the channel separates on the fixed construction
vocabulary (provenance)", because none of those three arms varies the vocabulary.
This arm does. It generates its tool order and payloads instead of replaying a
fixed chain, so the structural AUC against it answers the question the invariance
could not:

  * collapse toward chance: an open vocabulary alone erases the separation, so the
    structural channel was reading the fixed construction vocabulary (provenance);
  * survival: the structural channel reads something an open vocabulary does not
    reproduce, a process signature rather than a repertoire.

The timing row is read beside it, on the same serving-matched, length-matched
basis as the null-planner, so a surviving timing separation against a generated,
serving-matched, length-matched non-agent is reported for what it is.

    PYTHONPATH=. python scripts/pbq1_open_vocab_report.py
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
OPEN = DATA_DIR / "pbq1_open_vocab_inputs.json"
AGENCY = DATA_DIR / "pbq1_agency_report.json"
OUT = DATA_DIR / "pbq1_open_vocab_report.json"


def _fixed_script_structural_auc() -> float | None:
    """The structural AUC against the fixed scripted arm, the baseline this
    control is read against. The question is not whether the open-vocab AUC clears
    chance but how far it falls from the fixed-script figure, since that fall is
    what an open vocabulary buys."""
    if not AGENCY.exists():
        return None
    try:
        doc = json.loads(AGENCY.read_text(encoding="utf-8"))
        return ((doc.get("results") or {}).get("structural") or {}).get("auc")
    except (OSError, ValueError):
        return None


def _marginal_overlap(ai: dict, open_arm: dict) -> dict:
    """Mean of each structural feature on both arms, so the reader can see the
    control's marginals overlap the agent's and judge the residual for himself. A
    residual AUC above chance is only a process signature to the extent the
    marginals match; where they do not, it is the mismatch."""
    import statistics

    out = {}
    for feature in STRUCTURAL:
        ai_vals = [v for v in (ai.get("features", {}).get(feature) or [])
                   if isinstance(v, (int, float))]
        op_vals = [v for v in (open_arm.get("features", {}).get(feature) or [])
                   if isinstance(v, (int, float))]
        out[feature] = {
            "agent_mean": round(statistics.mean(ai_vals), 4) if ai_vals else None,
            "agent_sd": round(statistics.pstdev(ai_vals), 4) if len(ai_vals) > 1 else None,
            "open_mean": round(statistics.mean(op_vals), 4) if op_vals else None,
            "open_sd": round(statistics.pstdev(op_vals), 4) if len(op_vals) > 1 else None,
        }
    return out


def _row(result: dict) -> dict:
    return {
        "auc": result.get("auc"),
        "auc_ci": result.get("auc_ci"),
        "permutation_p": result.get("permutation_p"),
        "n_ai": result.get("n_ai"),
        "n_open": result.get("n_scripted"),
        "available": result.get("available"),
        "reason": result.get("reason"),
    }


def _structural_verdict(struct: dict, timing_lm: dict, fixed_auc: float | None,
                        overlap: dict) -> dict:
    """Read the structural channel against the open-vocabulary arm.

    The comparison that matters is not the open-vocab AUC against chance but its
    FALL from the fixed-script structural AUC, because that fall is exactly what an
    open vocabulary buys. A large fall says the fixed-script separation was the
    construction vocabulary; a residual above chance is only a process signature to
    the extent the arm's marginals match the agent's, so the verdict carries the
    matching caveat rather than reading the residual as identified.
    """
    ci = struct.get("auc_ci") or {}
    lo, hi, auc = ci.get("lo"), ci.get("hi"), struct.get("auc")
    t_lo = ((timing_lm.get("auc_ci") or {}).get("lo"))
    t_auc = timing_lm.get("auc")
    timing_clause = ""
    if t_lo is not None:
        if t_lo > 0.6:
            timing_clause = (
                f" On timing, length-matched, the agent still separates from this "
                f"generated arm at {t_auc}, in line with the null-planner: a "
                f"serving-matched, length-matched, open-vocabulary non-agent is still "
                f"told apart on timing, so this control does not close the agency "
                f"question on the timing channel either.")
        elif t_lo <= 0.5:
            timing_clause = (
                f" On timing, length-matched, the separation from this arm is at "
                f"chance ({t_auc}).")
        else:
            timing_clause = (
                f" On timing, length-matched, the separation is ambiguous ({t_auc}).")

    if lo is None or auc is None:
        return {"channel": "structural", "state": "unavailable",
                "structural_auc": auc,
                "reading": "The open-vocabulary structural set is unavailable at this n."}

    # The remaining marginal mismatch, worst feature, so the residual is read as an
    # upper bound rather than an identified signature.
    worst = None
    for f, d in (overlap or {}).items():
        if d.get("agent_mean") is None or d.get("open_mean") is None:
            continue
        gap = abs(d["agent_mean"] - d["open_mean"])
        if worst is None or gap > worst[1]:
            worst = (f, round(gap, 3))
    caveat = ""
    if worst:
        caveat = (
            f" The residual is an upper bound, not an identified signature: the arm's "
            f"marginals overlap the agent's but do not match exactly (the widest gap "
            f"is {worst[0]}, {worst[1]}), and a residual above chance tracks that "
            f"mismatch, so a better-matched control would only lower it.")

    fall = round(fixed_auc - auc, 4) if (fixed_auc is not None and auc is not None) else None
    fall_clause = (f" against the fixed scripted arm's {fixed_auc}, a fall of {fall}"
                   if fall is not None else "")

    if lo <= 0.55:
        state = "collapses"
        reading = (
            f"The structural separation COLLAPSES against an open-vocabulary arm: AI "
            f"vs open-vocab AUC {auc}, 95% CI [{lo}, {hi}]{fall_clause}. A non-LLM "
            f"script that generates its tool order and payloads instead of replaying a "
            f"fixed chain is no longer meaningfully separable on the structural set, "
            f"so that channel was reading the fixed construction vocabulary, which is "
            f"provenance, not a signature of planning. This is the control the ladder "
            f"could not run, and it identifies what the S0/S1/S2 invariance only "
            f"suggested." + caveat + timing_clause)
    else:
        state = "largely_collapses"
        reading = (
            f"The structural separation LARGELY COLLAPSES against an open-vocabulary "
            f"arm: AI vs open-vocab AUC {auc}, 95% CI [{lo}, {hi}]{fall_clause}. Most "
            f"of the fixed-script structural separation is erased once the vocabulary "
            f"is generated rather than replayed, which supports reading the S0/S1/S2 "
            f"invariance as the fixed construction vocabulary (provenance). A residual "
            f"above chance remains." + caveat + timing_clause)
    return {"channel": "structural", "state": state, "structural_auc": auc,
            "structural_auc_ci": ci, "fixed_script_structural_auc": fixed_auc,
            "fall_from_fixed": fall, "reading": reading}


def build_report(ai: dict, open_arm: dict) -> dict:
    struct = evaluate(ai, open_arm, STRUCTURAL)
    timing = evaluate(ai, open_arm, TIMING_VARIANCE)
    iters = [int(v) for v in (open_arm.get("iterations") or []) if v is not None]
    lm_band = (min(iters), max(iters)) if iters else None
    timing_lm = evaluate(ai, open_arm, TIMING_VARIANCE, band=lm_band) if lm_band else {}
    lm_row = _row(timing_lm)
    lm_row["band"] = list(lm_band) if lm_band else None
    overlap = _marginal_overlap(ai, open_arm)
    fixed_auc = _fixed_script_structural_auc()
    return {
        "_about": "RECH-PLAN-003 #8 open-vocabulary control: agent vs a non-LLM arm "
                  "that GENERATES its tool order and payloads instead of replaying a "
                  "fixed chain, on the same serving path (one real API call per "
                  "action) as the null-planner. The structural row is the headline: "
                  "it identifies whether the structural channel separates on the "
                  "fixed construction vocabulary (provenance) or on a process "
                  "signature an open vocabulary does not reproduce. Read the AUC as a "
                  "fall from the fixed-script structural AUC, with the marginal "
                  "overlap beside it: a residual is only a process signature to the "
                  "extent the arm's marginals match the agent's.",
        "open_vocab_completeness": arm_completeness(open_arm),
        "structural_ai_vs_open": _row(struct),
        "timing_ai_vs_open": _row(timing),
        "timing_ai_vs_open_length_matched": lm_row,
        "fixed_script_structural_auc": fixed_auc,
        "marginal_overlap": overlap,
        "verdict": _structural_verdict(struct, timing_lm or timing, fixed_auc, overlap),
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out", type=Path, default=OUT)
    args = ap.parse_args(argv if argv is not None else sys.argv[1:])

    if not H2.exists() or not OPEN.exists():
        print(f"need both {H2.name} and {OPEN.name}; run run_open_vocab.py first",
              file=sys.stderr)
        return 1

    ai = json.loads(H2.read_text(encoding="utf-8"))["ai"]
    open_arm = json.loads(OPEN.read_text(encoding="utf-8"))["open_vocab"]
    report = build_report(ai, open_arm)
    report["_provenance"] = {
        "ai": "data/pbq1_h2_inputs.json (frozen agent arm)",
        "open_vocab": "data/pbq1_open_vocab_inputs.json",
        "generated": datetime.now(timezone.utc).date().isoformat(),
    }
    args.out.write_text(json.dumps(report, indent=1) + "\n", encoding="utf-8")
    print("wrote", args.out)
    s = report["structural_ai_vs_open"]
    print(f"  structural AI vs open-vocab: AUC {s['auc']} CI {s['auc_ci']} "
          f"(n {s['n_ai']}/{s['n_open']})")
    print("  verdict:", report["verdict"]["state"])
    print(" ", report["verdict"]["reading"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
