"""Generate data/pbq_power_report.json: what the corpus can and cannot resolve.

Reads the frozen input snapshot data/power_analysis_inputs.json (aggregate
behavioural scores, no identifiers) and runs the Monte Carlo power analysis in
analyzer.power_analysis. Every figure is a statement about sample size, not
about AI or humans.

Run: python scripts/pbq_power_analysis.py [--trials N] [--out PATH]
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from analyzer.power_analysis import (  # noqa: E402
    fp_rate_estimate,
    kappa_precision,
    required_n_for_kappa,
    required_n_for_power,
    required_n_for_proportion,
)
from analyzer.permutation import mean as _mean  # noqa: E402
from project_paths import DATA_DIR  # noqa: E402


def build_report(inputs: dict, trials: int) -> dict:
    ai = inputs["ai_lab_scores_full_space"]
    humans = inputs["human_lab_scores_full_space"]
    threshold = inputs.get("active_threshold", 13.0)
    beh = inputs["behaviour_space_point_estimates"]
    human_mean = _mean(humans) or 0.0

    # 1. Human false-positive rate resolution at the operating point.
    fp_here = fp_rate_estimate(humans, threshold)
    fp_grid = [fp_rate_estimate(humans, t) for t in (13.0, 26.0, 45.0, 50.0, 60.0)]
    # How many humans to bound the FP rate at a target precision, across the
    # range of plausible true rates. Worst case is p=0.5.
    proportion_targets = {}
    for half in (0.10, 0.05):
        proportion_targets[f"halfwidth_{half:g}"] = {
            f"p_{p:g}": required_n_for_proportion(p, half)
            for p in (0.1, 0.25, 0.5)
        }

    # 2a. Separation power in the PROVENANCE space (real AI scores, observed
    # human mean, human spread swept because n=2 cannot estimate it).
    provenance = {
        "space": "full lab-score (includes harness-only instrumentation terms)",
        "ai_source": "empirical, n=%d" % len(ai),
        "human_mean": round(human_mean, 2),
        "by_human_sd": {
            f"sd_{sd:g}": required_n_for_power(
                ai, human_mean=human_mean, human_sd=sd, trials=trials
            )
            for sd in (5.0, 10.0, 15.0)
        },
    }

    # 2b. Separation power in the BEHAVIOUR space. This is a MODELLED scenario,
    # not measured data: the AI arm is a Normal at the matched-channel point
    # estimate (AI above the human, the sign the discrimination section measures),
    # so the numbers describe how many human sessions would confirm that separation,
    # not a hypothesis the corpus contradicts elsewhere.
    import random
    rng = random.Random(20260806)
    ai_beh = [min(100.0, max(0.0, rng.gauss(beh["ai_mean"], 17.5))) for _ in range(len(ai))]
    behaviour = {
        "space": "behaviour-only (harness terms removed), MODELLED not measured",
        "ai_model": "Normal(mean=%.1f, sd=17.5)" % beh["ai_mean"],
        "human_mean": beh["human_mean"],
        "note": "AI scores HIGHER than humans here, matching the matched behaviour channel (AI median 59 vs human 47, AUC 0.7624); power is the probability of detecting that difference and rises with the human sample size.",
        "by_human_sd": {
            f"sd_{sd:g}": required_n_for_power(
                ai_beh, human_mean=beh["human_mean"], human_sd=sd, trials=trials
            )
            for sd in (10.0, 15.0)
        },
    }

    # 3. PBQ2 inter-annotator kappa precision.
    gt = inputs["pbq2_ground_truth_counts"]
    total = sum(gt.values())
    marginals = {k: v / total for k, v in gt.items()}
    kappa = {
        "current_n": total,
        "marginals": {k: round(v, 4) for k, v in marginals.items()},
        "at_current_n": {
            f"true_kappa_{tk:g}": kappa_precision(marginals, tk, total, trials=trials)
            for tk in (0.70, 0.85)
        },
        "required_n_for_halfwidth_0.10": {
            f"true_kappa_{tk:g}": required_n_for_kappa(marginals, tk, 0.10, trials=trials)["required_n"]
            for tk in (0.70, 0.85)
        },
    }

    return {
        "_about": "Monte Carlo power analysis. Each figure is a required sample size or an interval width, i.e. what the current corpus can resolve. No figure is a measurement of AI or human behaviour.",
        "_provenance": inputs.get("_provenance", {}),
        "trials": trials,
        "human_fp_rate_at_operating_point": {
            "at_active_threshold": fp_here,
            "across_thresholds": fp_grid,
            "humans_needed_to_bound_fp_rate": proportion_targets,
        },
        "separation_power_provenance_space": provenance,
        "separation_power_behaviour_space": behaviour,
        "pbq2_kappa_precision": kappa,
        "headline": {
            "humans_to_prove_provenance_gap": provenance["by_human_sd"]["sd_10"]["required_n"],
            "humans_to_bound_fp_rate_within_10pts": proportion_targets["halfwidth_0.1"]["p_0.5"],
            "behaviour_space_separates": any(
                v.get("required_n") is not None for v in behaviour["by_human_sd"].values()
            ),
            "kappa_double_labels_for_pm_0.10": kappa["required_n_for_halfwidth_0.10"]["true_kappa_0.7"],
        },
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--inputs", default=str(DATA_DIR / "power_analysis_inputs.json"))
    ap.add_argument("--out", default=str(DATA_DIR / "pbq_power_report.json"))
    ap.add_argument("--trials", type=int, default=1000)
    args = ap.parse_args(argv)

    inputs = json.loads(Path(args.inputs).read_text(encoding="utf-8"))
    report = build_report(inputs, args.trials)
    Path(args.out).write_text(json.dumps(report, indent=1), encoding="utf-8")

    h = report["headline"]
    print("wrote", args.out)
    print("provenance gap proven by n_human =", h["humans_to_prove_provenance_gap"])
    print("humans to bound FP rate +/-10pts  =", h["humans_to_bound_fp_rate_within_10pts"])
    print("behaviour space separates         =", h["behaviour_space_separates"])
    print("kappa double-labels for +/-0.10   =", h["kappa_double_labels_for_pm_0.10"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
