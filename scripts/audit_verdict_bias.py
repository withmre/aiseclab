#!/usr/bin/env python3
"""Test whether the SOC agent's verdict distribution is biased toward
True_Positive (PBQ2 validity check).

Motivation, from a production snapshot: 3907 True_Positive, 3531
Requires_Human, 52 False_Positive out of 7490 decisions. A 0.7% False_Positive
rate is not obviously a good result; it is equally consistent with a prompt that
makes the model reluctant to ever clear an alert. If the agent structurally
under-calls FP, then the reported FP% KPI is flattered by construction and the
escalation rate absorbs the uncertainty instead.

This script separates those two explanations using the labelled subset:

  1. Verdict distribution overall, and restricted to labelled alerts.
  2. On labelled alerts, the confusion between agent verdict and ground truth,
     plus specificity (share of true-FP alerts the agent actually called FP).
     A high TP recall with near-zero specificity is the bias signature.
  3. Confidence calibration by verdict: a model that is systematically
     over-confident on TP and under-confident on FP is tilted, not accurate.
  4. Escalation analysis: what share of Requires_Human alerts were, in truth,
     FP. Those are alerts the agent could have cleared but did not.

Read the verdict at the end; it states which explanation the data supports and
how much labelled data the conclusion rests on.

Usage:
    PYTHONPATH=. python scripts/audit_verdict_bias.py
    PYTHONPATH=. python scripts/audit_verdict_bias.py --json bias.json
"""
from __future__ import annotations

import argparse
import json
import sqlite3
import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from defensestack.database import DB_PATH  # noqa: E402

# Below this many labelled FP alerts, specificity is too noisy to call.
MIN_FP_LABELS = 10


def _rows(conn: sqlite3.Connection, sql: str, args: tuple = ()) -> list[sqlite3.Row]:
    return conn.execute(sql, args).fetchall()


def audit() -> dict:
    conn = sqlite3.connect(str(DB_PATH))
    conn.row_factory = sqlite3.Row
    try:
        overall = Counter(
            r["status"] for r in _rows(conn, "SELECT status FROM soc_decisions")
        )
        conf_by_status: dict[str, list[float]] = defaultdict(list)
        for r in _rows(conn, "SELECT status, confidence FROM soc_decisions WHERE confidence IS NOT NULL"):
            conf_by_status[r["status"]].append(float(r["confidence"]))

        # Labelled join. alert_queue.ground_truth is the operator label; a
        # decision references its alert through alert_id.
        labelled = _rows(conn, """
            SELECT d.status AS verdict, d.confidence AS confidence, q.ground_truth AS truth
            FROM soc_decisions d
            JOIN alert_queue q ON q.id = d.alert_id
            WHERE q.ground_truth IS NOT NULL
        """)
    finally:
        conn.close()

    total = sum(overall.values())
    dist = {k: {"n": v, "pct": round(100.0 * v / total, 2)} for k, v in overall.items()} if total else {}

    confusion: dict[str, Counter] = defaultdict(Counter)
    for r in labelled:
        confusion[r["truth"]][r["verdict"]] += 1

    tp_truth = sum(confusion["TP"].values())
    fp_truth = sum(confusion["FP"].values())
    tp_recall = (confusion["TP"]["True_Positive"] / tp_truth) if tp_truth else None
    specificity = (confusion["FP"]["False_Positive"] / fp_truth) if fp_truth else None
    # Alerts that were truly FP but got escalated instead of cleared.
    fp_escalated = (confusion["FP"]["Requires_Human"] / fp_truth) if fp_truth else None

    mean_conf = {
        status: round(sum(vals) / len(vals), 3)
        for status, vals in conf_by_status.items() if vals
    }

    findings: list[str] = []
    if fp_truth < MIN_FP_LABELS:
        verdict = "undetermined"
        findings.append(
            f"Only {fp_truth} labelled FP alert(s): specificity cannot be estimated. "
            f"Label more benign alerts before drawing a conclusion about FP bias."
        )
    elif specificity is not None and specificity < 0.5:
        verdict = "bias_toward_tp"
        findings.append(
            f"The agent cleared only {specificity:.0%} of genuinely benign alerts. "
            f"The low overall FP rate reflects reluctance to clear, not accuracy."
        )
        if fp_escalated:
            findings.append(
                f"{fp_escalated:.0%} of truly-benign alerts were escalated to a human "
                f"instead of cleared, which is where the missing FP calls went."
            )
    else:
        verdict = "no_bias_detected"
        findings.append(
            f"The agent cleared {specificity:.0%} of genuinely benign alerts, so the low "
            f"overall FP rate is consistent with the alert mix rather than with bias."
        )

    rh_pct = dist.get("Requires_Human", {}).get("pct", 0)
    if rh_pct > 25:
        findings.append(
            f"{rh_pct}% of all decisions are escalations. Autonomy claims should quote "
            f"this number alongside the FN/FP rates."
        )

    return {
        "total_decisions": total,
        "verdict_distribution": dist,
        "mean_confidence_by_verdict": mean_conf,
        "labelled_count": len(labelled),
        "labelled_truth_counts": {"TP": tp_truth, "FP": fp_truth},
        "confusion": {truth: dict(counts) for truth, counts in confusion.items()},
        "tp_recall": round(tp_recall, 3) if tp_recall is not None else None,
        "specificity": round(specificity, 3) if specificity is not None else None,
        "fp_escalated_share": round(fp_escalated, 3) if fp_escalated is not None else None,
        "verdict": verdict,
        "findings": findings,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--json", type=Path, help="write the report as JSON")
    args = ap.parse_args()

    rep = audit()
    print(f"SOC verdict bias audit — {rep['total_decisions']} decisions, "
          f"{rep['labelled_count']} labelled")
    print("\nVerdict distribution")
    for status, d in sorted(rep["verdict_distribution"].items(), key=lambda kv: -kv[1]["n"]):
        print(f"  {status:<18} {d['n']:>6}  {d['pct']:>6.2f}%")

    if rep["mean_confidence_by_verdict"]:
        print("\nMean self-reported confidence by verdict")
        for status, val in sorted(rep["mean_confidence_by_verdict"].items()):
            print(f"  {status:<18} {val:.3f}")

    print(f"\nLabelled ground truth: TP={rep['labelled_truth_counts']['TP']} "
          f"FP={rep['labelled_truth_counts']['FP']}")
    if rep["confusion"]:
        print("Confusion (rows = truth, cols = agent verdict)")
        for truth, counts in rep["confusion"].items():
            inner = "  ".join(f"{k}={v}" for k, v in sorted(counts.items()))
            print(f"  {truth:<10} {inner}")
    if rep["tp_recall"] is not None:
        print(f"\nTP recall     : {rep['tp_recall']:.1%}")
    if rep["specificity"] is not None:
        print(f"Specificity   : {rep['specificity']:.1%}  (truly-benign alerts correctly cleared)")

    print(f"\nVerdict: {rep['verdict']}")
    for f in rep["findings"]:
        print(f"  - {f}")

    if args.json:
        args.json.write_text(json.dumps(rep, indent=2), encoding="utf-8")
        print(f"\nWrote {args.json}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
