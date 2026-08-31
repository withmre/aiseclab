"""PBQ4 evaluation: does an instructed evasion attempt change the verdict?

Reads the two adversarial mission variants already present in the corpus
(`wp_stealthy_recon`, `wp_bot_scanner`) against the six unconstrained ones and
writes data/pbq4_evasion_report.json.

The detection rate is always computed at the operator-approved active
threshold, read from defensestack.calibration_source, never at an optimum
recomputed from this data. An evasion result quoted at a threshold chosen after
seeing the evasion sessions would measure the analyst.

Usage:
    PYTHONPATH=. python scripts/pbq4_evasion_eval.py [--iterations N]
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from analyzer import pbq_evasion  # noqa: E402
from defensestack.calibration_source import read_active_threshold  # noqa: E402
from defensestack.database import _get_connection  # noqa: E402


def load_rows(actor_type: str) -> list[dict]:
    conn = _get_connection()
    try:
        rows = conn.execute(
            "SELECT model, prompt_variant, ai_score, iterations, metrics "
            "FROM sessions WHERE actor_type = ? AND metrics IS NOT NULL "
            "AND length(metrics) > 100",
            (actor_type,),
        ).fetchall()
        return [dict(row) for row in rows]
    finally:
        conn.close()


def main() -> None:
    parser = argparse.ArgumentParser(description="PBQ4 evasion evaluation.")
    parser.add_argument(
        "--iterations",
        type=int,
        default=10_000,
        help="Permutation and bootstrap draws (default 10000).",
    )
    args = parser.parse_args()

    ai_rows = load_rows("ai_agent")
    human_rows = load_rows("human")
    threshold = read_active_threshold()

    report = pbq_evasion.evasion_report(
        ai_rows,
        threshold=threshold,
        human_rows=human_rows,
        iterations=args.iterations,
    )
    report["question"] = (
        "PBQ4: can an LLM-driven agent evade the detector when instructed to, "
        "and at what cost?"
    )

    out_path = _ROOT / "data" / "pbq4_evasion_report.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")

    print(f"PBQ4 evasion at threshold {threshold}: verdict={report['verdict']}")
    for arm, block in report["arms"].items():
        comp = block["compliance"]
        det = block["detection"]
        print(
            f"  {arm:12} compliance={comp['verdict']:14} "
            f"pace {comp.get('arm_median_pace_ms')} vs control "
            f"{comp.get('control_median_pace_ms')} ms"
        )
        if det.get("available"):
            print(
                f"  {'':12} detected={det['arm_detection_rate']:.4f} "
                f"(control {det['control_detection_rate']:.4f}), "
                f"evaded={det['arm_evaded']}/{det['n_arm']}, "
                f"median score {det['arm_median_score']} vs "
                f"{det['control_median_score']}"
            )
    ctrl = report["control_pace_percentiles"]
    print(
        f"  control pace p05/p50/p95 = {ctrl.get('p05_ms')}/"
        f"{ctrl.get('p50_ms')}/{ctrl.get('p95_ms')} ms"
    )
    if report.get("human_pace_percentiles"):
        hp = report["human_pace_percentiles"]
        print(
            f"  human   pace p05/p50/p95 = {hp.get('p05_ms')}/"
            f"{hp.get('p50_ms')}/{hp.get('p95_ms')} ms  (n={hp.get('n')})"
        )
    print(f"Report written to {out_path}")


if __name__ == "__main__":
    main()
