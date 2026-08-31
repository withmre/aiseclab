"""Calibrate and manage the deployment operating point against attack traffic.

Companion CLI for analyzer/operating_point.py. Read-only by default; the only
state it writes is the op_* candidate slot (inert until approved) and its own
dated report. It never rewrites the research report and never moves the active
threshold except through the explicit --approve action.

Usage (run on the VPS, from the repo root, against the prod DB):

    PYTHONPATH=. .venv/bin/python scripts/calibrate_operating_point.py --measure
    PYTHONPATH=. .venv/bin/python scripts/calibrate_operating_point.py --propose
    PYTHONPATH=. .venv/bin/python scripts/calibrate_operating_point.py --print-state
    PYTHONPATH=. .venv/bin/python scripts/calibrate_operating_point.py \
        --approve --approved-by "operator@host"
    PYTHONPATH=. .venv/bin/python scripts/calibrate_operating_point.py \
        --reject --reason "prefer mid-band 25"

--measure prints the report and writes it to data/. --propose does that and
also stages the candidate. Promotion (--approve) is a deliberate second step so
the operator sees the report before the active threshold moves.
"""

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from loguru import logger  # noqa: E402

from project_paths import DATA_DIR  # noqa: E402
from analyzer.operating_point import (  # noqa: E402
    approve_operating_point,
    build_report,
    collect_scores,
    get_operating_point_state,
    reject_operating_point,
    write_operating_point_candidate,
)


def _report_path() -> Path:
    day = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    return DATA_DIR / f"operating_point_report_{day}.json"


def _chosen_threshold(report: dict, override: float | None) -> float | None:
    """The threshold to stage: an explicit --threshold wins over the ROC optimal.

    The ROC optimal hugs the agent floor (maximum commodity margin, zero agent
    headroom). An operator who wants the maximum-margin midpoint of the empty
    separation band passes it explicitly; this returns that value verbatim so
    the choice is traceable rather than reverse-engineered from the report.
    """
    if override is not None:
        return override
    return report["recommended"]["threshold"]


def _measure() -> dict:
    from defensestack.database import _get_connection
    from defensestack.calibration_source import get_active_threshold

    conn = _get_connection()
    try:
        scored = collect_scores(conn)
    finally:
        conn.close()

    report = build_report(
        ai_scores=scored["ai"],
        source_scores=scored["sources"],
        scripted_scores=scored["scripted"],
        active_threshold=get_active_threshold(use_cache=False),
    )
    report["meta"]["lab_rows_skipped"] = scored["lab_skipped"]
    return report


def _print_report(report: dict) -> None:
    m = report["meta"]
    sep = report["separation_margin"]
    rec = report["recommended"]
    print("=" * 70)
    print(f"AI positives: {m['n_ai']}   commodity H1: {m['n_commodity']} "
          f"{m['source_counts']}   scripted H2: {m['n_scripted']}")
    print(f"active threshold at measurement: {m['active_threshold_at_measurement']}")
    if sep.get("measurable"):
        print(f"separation: commodity max {sep['neg_max']}  AI min {sep['ai_min']}  "
              f"clear_band={sep['clear_band']} width {sep['band_width']}")
    print(f"RECOMMENDED threshold: {rec['threshold']}  (AUC {rec['auc_vs_commodity']})")
    print("\nthreshold sweep:")
    print(f"  {'thr':>4} {'FPR commodity':>14} {'TPR agent':>11} {'scripted':>10}")
    for r in report["threshold_sweep"]:
        scr = r.get("scripted_flag_rate")
        print(f"  {r['threshold']:>4} {r['fpr_commodity']:>14} {r['tpr_agent']:>11} "
              f"{scr if scr is not None else 'n/a':>10}")
    boot = report.get("bootstrap_optimal_threshold") or {}
    if boot:
        print(f"\nbootstrap optimal threshold: median {boot['median']} "
              f"[{boot['lo_p2_5']}, {boot['hi_p97_5']}]  ({boot['replicates']} reps)")
    print("=" * 70)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--measure", action="store_true", help="Measure and write the report; no state change.")
    ap.add_argument("--propose", action="store_true", help="Measure, write the report, and stage the candidate.")
    ap.add_argument("--approve", action="store_true", help="Promote the pending candidate to the active threshold.")
    ap.add_argument("--reject", action="store_true", help="Reject the pending candidate.")
    ap.add_argument("--print-state", action="store_true", help="Print the current op_* candidate state.")
    ap.add_argument("--threshold", type=float, default=None,
                    help="Stage this exact threshold instead of the ROC optimal "
                         "(for example the max-margin midpoint of the separation band).")
    ap.add_argument("--approved-by", default="", help="Operator identity recorded on approval.")
    ap.add_argument("--reason", default="", help="Reason recorded on rejection.")
    args = ap.parse_args()

    if args.print_state:
        print(json.dumps(get_operating_point_state(), indent=2))
        return 0

    if args.approve:
        if not args.approved_by:
            logger.error("--approve requires --approved-by")
            return 2
        ok = approve_operating_point(args.approved_by)
        print("approved" if ok else "no pending candidate / refused")
        return 0 if ok else 1

    if args.reject:
        ok = reject_operating_point(args.reason or "unspecified")
        print("rejected" if ok else "no pending candidate")
        return 0 if ok else 1

    if args.measure or args.propose:
        report = _measure()
        out = _report_path()
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
        _print_report(report)
        print(f"report written to {out}")
        if args.propose:
            chosen = _chosen_threshold(report, args.threshold)
            if chosen is None:
                logger.error("No threshold to stage (degenerate ROC and no --threshold).")
                return 1
            staged = write_operating_point_candidate(
                threshold=chosen,
                n_ai=report["meta"]["n_ai"],
                n_negative=report["meta"]["n_commodity"],
                auc=report["recommended"]["auc_vs_commodity"],
            )
            src = "override" if args.threshold is not None else "roc_optimal"
            print(f"candidate staged: {staged} at {chosen} ({src}); active threshold NOT changed")
        return 0

    ap.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
