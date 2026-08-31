#!/usr/bin/env python3
"""Explain the SOC agent's escalation rate and estimate how much of it is safely
automatable (PBQ2 autonomy honesty).

A production snapshot escalated 3531 of 7490 decisions to a human (47%). An
"autonomous" SOC that defers nearly half its alerts needs either a policy change
or a plainly stated autonomy figure. This script gives the evidence for that
decision without changing behaviour:

  1. The true autonomy rate = 1 - Requires_Human / total, stated plainly.
  2. Escalations broken down by severity, behavioural-score band and the agent's
     own confidence, so the shape of what is being deferred is visible.
  3. A conservative estimate of escalations a simple policy could resolve without
     a human: very high behavioural score AND high agent confidence (would-be
     auto-block), or very low score AND high confidence (would-be auto-clear).
     This is an upper bound on easy wins, not a recommendation to enable it.

Read-only. Never writes.

Usage:
    PYTHONPATH=. python scripts/analyze_escalation.py
    PYTHONPATH=. python scripts/analyze_escalation.py --json escalation.json
"""
from __future__ import annotations

import argparse
import json
import sqlite3
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from defensestack.database import DB_PATH  # noqa: E402

# Thresholds for the "safely automatable" estimate. Deliberately strict so the
# number is a floor of easy wins, not an aggressive automation proposal.
_AUTO_BLOCK_SCORE = 85
_AUTO_CLEAR_SCORE = 20
_HIGH_CONF = 0.85


def _band(score) -> str:
    if score is None:
        return "unknown"
    s = float(score)
    if s >= 85:
        return "85-100"
    if s >= 70:
        return "70-84"
    if s >= 40:
        return "40-69"
    return "0-39"


def analyse() -> dict:
    conn = sqlite3.connect(str(DB_PATH))
    conn.row_factory = sqlite3.Row
    try:
        total = conn.execute("SELECT COUNT(*) FROM soc_decisions").fetchone()[0]
        rh = conn.execute(
            """
            SELECT severity, confidence, behavioral_score
            FROM soc_decisions WHERE status = 'Requires_Human'
            """
        ).fetchall()
    finally:
        conn.close()

    n_rh = len(rh)
    by_severity: Counter = Counter()
    by_band: Counter = Counter()
    by_conf: Counter = Counter()
    auto_block = auto_clear = 0
    for r in rh:
        by_severity[(r["severity"] or "unknown")] += 1
        by_band[_band(r["behavioral_score"])] += 1
        conf = r["confidence"]
        by_conf["high" if (conf or 0) >= _HIGH_CONF else "low/med"] += 1
        score = r["behavioral_score"]
        if score is not None and (conf or 0) >= _HIGH_CONF:
            if float(score) >= _AUTO_BLOCK_SCORE:
                auto_block += 1
            elif float(score) <= _AUTO_CLEAR_SCORE:
                auto_clear += 1

    automatable = auto_block + auto_clear
    autonomy_rate = round(100.0 * (total - n_rh) / total, 1) if total else 0.0
    potential = round(100.0 * (total - n_rh + automatable) / total, 1) if total else 0.0
    return {
        "total_decisions": total,
        "escalations": n_rh,
        "escalation_rate_pct": round(100.0 * n_rh / total, 1) if total else 0.0,
        "autonomy_rate_pct": autonomy_rate,
        "by_severity": dict(by_severity),
        "by_behavioral_band": dict(by_band),
        "by_confidence": dict(by_conf),
        "automatable_estimate": {
            "auto_block_candidates": auto_block,
            "auto_clear_candidates": auto_clear,
            "total": automatable,
            "share_of_escalations_pct": round(100.0 * automatable / n_rh, 1) if n_rh else 0.0,
            "autonomy_rate_if_applied_pct": potential,
        },
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--json", type=Path, help="write the report as JSON")
    args = ap.parse_args()

    r = analyse()
    print(f"Decisions: {r['total_decisions']}  |  escalations: {r['escalations']} "
          f"({r['escalation_rate_pct']}%)")
    print(f"Autonomy rate (auto-resolved): {r['autonomy_rate_pct']}%")
    print("\nEscalations by severity:")
    for k, v in sorted(r["by_severity"].items(), key=lambda kv: -kv[1]):
        print(f"  {k:<12} {v}")
    print("Escalations by behavioural-score band:")
    for k in ("85-100", "70-84", "40-69", "0-39", "unknown"):
        if k in r["by_behavioral_band"]:
            print(f"  {k:<12} {r['by_behavioral_band'][k]}")
    print("Escalations by agent confidence:")
    for k, v in r["by_confidence"].items():
        print(f"  {k:<12} {v}")

    a = r["automatable_estimate"]
    print(f"\nConservatively automatable escalations: {a['total']} "
          f"({a['share_of_escalations_pct']}% of escalations)")
    print(f"  would-be auto-block (score>={_AUTO_BLOCK_SCORE}, conf>={_HIGH_CONF}): {a['auto_block_candidates']}")
    print(f"  would-be auto-clear (score<={_AUTO_CLEAR_SCORE}, conf>={_HIGH_CONF}): {a['auto_clear_candidates']}")
    print(f"  autonomy rate if applied: {a['autonomy_rate_if_applied_pct']}%")
    print("\nThis is an upper bound on easy wins, not a recommendation to enable "
          "auto-resolution. Publish the autonomy rate alongside FN/FP either way.")

    if args.json:
        args.json.write_text(json.dumps(r, indent=2), encoding="utf-8")
        print(f"\nWrote {args.json}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
