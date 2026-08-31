"""Generate data/pbq1_discrimination_report.json: how much of PBQ1 is behaviour.

Reads the frozen channel snapshot data/pbq1_channels_inputs.json (aggregate
scores recomputed through both channels, no identifiers) and reports, per
channel, the AI-vs-human separation, where every class lands at the operating
threshold, and whether the behaviour channel can tell the AI sub-behaviours
apart. The verdict block states what is established and what still needs a real
negative class (H2 scripted, H3 recruited).

Run: python scripts/pbq1_discrimination_report.py [--iterations N] [--out PATH]
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from analyzer.pbq1_discrimination import (  # noqa: E402
    channel_separation,
    flag_rate,
    subvariant_spread,
)
from project_paths import DATA_DIR  # noqa: E402


def _pool(variants: dict, channel: str) -> list[float]:
    return [x for v in variants.values() for x in v[channel]]


def build_report(inputs: dict, iterations: int) -> dict:
    ai = inputs["ai_variants"]
    hi = inputs["human_instrumented"]
    hs = inputs["human_sparse"]
    threshold = inputs.get("active_threshold", 13.0)

    channels = {}
    for ch in ("matched", "full"):
        ai_scores = _pool(ai, ch)
        channels[ch] = {
            "ai_vs_instrumented_human": channel_separation(ai_scores, hi[ch], iterations=iterations),
            "flag_rate_at_threshold": {
                "ai": flag_rate(ai_scores, threshold),
                "human_instrumented": flag_rate(hi[ch], threshold),
                "human_sparse": flag_rate(hs[ch], threshold),
            },
        }

    # Can the behaviour channel tell an automation-shaped variant from the full
    # autonomous campaign? This is the H2 question asked inside the AI corpus.
    matched_by_variant = {v: s["matched"] for v, s in ai.items()}
    spread = subvariant_spread(matched_by_variant)
    bot_vs_ptes = None
    if "wp_bot_scanner" in ai and "wp_full_ptes" in ai:
        bot_vs_ptes = channel_separation(
            ai["wp_full_ptes"]["matched"], ai["wp_bot_scanner"]["matched"], iterations=iterations
        )

    matched_sep = channels["matched"]["ai_vs_instrumented_human"] or {}
    full_sep = channels["full"]["ai_vs_instrumented_human"] or {}
    behaviour_significant = (matched_sep.get("permutation_p") is not None
                             and matched_sep["permutation_p"] < 0.05)

    return {
        "_about": "PBQ1 channel discrimination. The matched channel is the only surface a behavioural claim can rest on; the full channel carries five harness-only terms. Every AI-vs-human figure is bounded by n_human=2 and by v8 matched thresholds being AI-corpus quantiles.",
        "_provenance": inputs.get("_provenance", {}),
        "active_threshold": threshold,
        "iterations": iterations,
        "channels": channels,
        "subvariant_indistinguishability_matched": spread,
        "automation_vs_agent_matched": bot_vs_ptes,
        "verdict": {
            "provenance_separates": bool(full_sep.get("permutation_p", 1) < 0.05),
            "provenance_auc": full_sep.get("auc"),
            "behaviour_auc": matched_sep.get("auc"),
            "behaviour_separation_significant_at_n2": behaviour_significant,
            "behaviour_permutation_p": matched_sep.get("permutation_p"),
            "matched_subvariant_spread_points": spread.get("spread"),
            "detector_distinguishes_automation_from_agent": bool(
                bot_vs_ptes and bot_vs_ptes.get("permutation_p", 1) < 0.05
                and abs(bot_vs_ptes.get("auc", 0.5) - 0.5) > 0.1
            ),
            "humans_flagged_at_threshold_both_channels": (
                channels["matched"]["flag_rate_at_threshold"]["human_instrumented"]["rate"] == 1.0
                and channels["full"]["flag_rate_at_threshold"]["human_instrumented"]["rate"] == 1.0
            ),
            "reading": (
                "The full-channel gap is provenance: it separates because the AI "
                "path emits harness telemetry the human cannot. On the matched "
                "channel the AI-vs-human AUC is "
                f"{matched_sep.get('auc')} but p={matched_sep.get('permutation_p')} "
                "with two humans, so a behavioural separation is plausible and "
                "unconfirmed. The matched channel spreads the AI sub-behaviours "
                f"over {spread.get('spread')} points, so it reads "
                "'AI-through-honeypot', not 'agent vs automation'. A real scripted "
                "arm (H2) would likely land in the same band; confirming or "
                "refuting that, and bounding the human false-positive rate, needs "
                "the negative class the power analysis sized."
            ),
        },
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--inputs", default=str(DATA_DIR / "pbq1_channels_inputs.json"))
    ap.add_argument("--out", default=str(DATA_DIR / "pbq1_discrimination_report.json"))
    ap.add_argument("--iterations", type=int, default=10000)
    args = ap.parse_args(argv)

    inputs = json.loads(Path(args.inputs).read_text(encoding="utf-8"))
    report = build_report(inputs, args.iterations)
    Path(args.out).write_text(json.dumps(report, indent=1), encoding="utf-8")

    v = report["verdict"]
    print("wrote", args.out)
    print("provenance AUC =", v["provenance_auc"], "| behaviour AUC =", v["behaviour_auc"],
          "(p =", v["behaviour_permutation_p"], ")")
    print("behaviour significant at n=2 =", v["behaviour_separation_significant_at_n2"])
    print("matched sub-variant spread =", v["matched_subvariant_spread_points"], "points")
    print("detector tells automation from agent =", v["detector_distinguishes_automation_from_agent"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
