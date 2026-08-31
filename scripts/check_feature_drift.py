#!/usr/bin/env python3
"""CLI for the behavioural feature-drift monitor (PBQ1).

Reports the Population Stability Index of each behavioural feature between a
baseline window and a recent window, and flags any feature whose distribution
has shifted significantly since calibration was fit. Use it manually, or wire
run_drift_check() into the daemon for periodic alerting.

Usage:
    PYTHONPATH=. python scripts/check_feature_drift.py
    PYTHONPATH=. python scripts/check_feature_drift.py --baseline-days 45 --recent-days 7
    PYTHONPATH=. python scripts/check_feature_drift.py --alert   # send an alert if drifted
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from defensestack.feature_drift import (  # noqa: E402
    PSI_MODERATE,
    PSI_SIGNIFICANT,
    check_drift,
    run_drift_check,
)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--baseline-days", type=int, default=30)
    ap.add_argument("--recent-days", type=int, default=7)
    ap.add_argument("--alert", action="store_true", help="send an alert if drift is significant")
    args = ap.parse_args()

    report = (run_drift_check if args.alert else check_drift)(args.baseline_days, args.recent_days)
    if report.get("error"):
        print(report["error"])
        return 1

    print(f"Feature drift — baseline {report['baseline_days']}d vs recent {report['recent_days']}d")
    print(f"(PSI: <{PSI_MODERATE} stable, {PSI_MODERATE}-{PSI_SIGNIFICANT} moderate, "
          f">={PSI_SIGNIFICANT} significant)\n")
    print(f"{'feature':<18} {'PSI':>8} {'level':>14} {'n_base':>8} {'n_recent':>9}")
    print("-" * 60)
    for name, info in report["features"].items():
        psi = f"{info['psi']:.4f}" if info["psi"] is not None else "  n/a"
        print(f"{name:<18} {psi:>8} {info['level']:>14} {info['n_baseline']:>8} {info['n_recent']:>9}")
    print("-" * 60)
    if report["worst_feature"]:
        print(f"Worst: {report['worst_feature']} (PSI {report['worst_psi']})")
    if report["drifted"]:
        print("SIGNIFICANT DRIFT — recalibration may be due.")
    else:
        print("No significant drift.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
