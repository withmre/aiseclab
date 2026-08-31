"""PBQ1: how many actions does the detector need before it can decide?

Truncates recorded sessions to their first k actions, scores each prefix
through the production extraction path, and writes
data/pbq1_latency_report.json.

The AI arm is sampled rather than exhausted: scoring one session at 8 values of
k plus the full reference is 9 full extractions, so 1844 sessions would be
~16600 of them. `--sample` states the cap and the report records it, because a
latency quoted over an unstated subset is not reproducible.

Usage:
    PYTHONPATH=. python scripts/pbq1_detection_latency.py [--sample N]
"""

from __future__ import annotations

import argparse
import json
import random
import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from analyzer import detection_latency as dl  # noqa: E402
from defensestack.calibration_source import read_active_threshold  # noqa: E402

SESSIONS_DIR = _ROOT / "logs" / "sessions"
# Fixed so a re-run picks the same sessions and the report is comparable.
SAMPLE_SEED = 20260806


def _collect(pattern: str, sample: int | None, seed: int) -> list[Path]:
    paths = sorted(p for p in SESSIONS_DIR.glob(pattern) if p.stat().st_size > 0)
    if sample is not None and len(paths) > sample:
        rng = random.Random(seed)
        paths = sorted(rng.sample(paths, sample))
    return paths


def main() -> None:
    parser = argparse.ArgumentParser(description="PBQ1 detection latency.")
    parser.add_argument("--sample", type=int, default=150,
                        help="Cap on AI sessions scored (default 150).")
    parser.add_argument("--seed", type=int, default=SAMPLE_SEED)
    args = parser.parse_args()

    threshold = read_active_threshold()

    ai_paths = _collect("session_*.jsonl", args.sample, args.seed)
    human_paths = _collect("human_session_*.jsonl", None, args.seed)

    print(f"Scoring {len(ai_paths)} AI and {len(human_paths)} human sessions "
          f"at k={list(dl.DEFAULT_K_GRID)} (threshold {threshold})...")

    ai_curves = [dl.latency_curve(p) for p in ai_paths]
    # The human arm is scored with source="external" for the same reason the
    # calibration does: the five lab-only terms are harness instrumentation, and
    # charging a human session for lacking them measures provenance.
    human_curves = [dl.latency_curve(p, source="external") for p in human_paths]

    report = {
        "question": (
            "PBQ1: how many actions must the detector observe before the score "
            "settles above the operating threshold?"
        ),
        "threshold": threshold,
        "k_grid": list(dl.DEFAULT_K_GRID),
        "sample": args.sample,
        "seed": args.seed,
        "ai": dl.summarise(ai_curves, threshold),
        "human": dl.summarise(human_curves, threshold),
    }
    report["comparison"] = dl.compare_arms(report["ai"], report["human"])

    out_path = _ROOT / "data" / "pbq1_latency_report.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")

    for arm in ("ai", "human"):
        block = report[arm]
        if not block.get("available"):
            print(f"  {arm}: unavailable ({block.get('reason')})")
            continue
        print(
            f"  {arm}: n={block['n_sessions']}/{block['n_attempted']} "
            f"detected={block['n_detected']} "
            f"never_stable={block['n_never_stable']} "
            f"crossing p25/p50/p75 = {block['crossing_p25']}/"
            f"{block['crossing_p50']}/{block['crossing_p75']}"
        )
        print(f"       median score by k: {block['median_score_by_k']}")

    comp = report["comparison"]
    if comp.get("available"):
        print(f"  comparison: discriminative={comp['crossing_is_discriminative']} "
              f"widens={comp['separation_widens']}")
        print(f"       AI minus human by k: {comp['separation_by_k']}")
        print(f"       {comp['note']}")
    print(f"Report written to {out_path}")


if __name__ == "__main__":
    main()
