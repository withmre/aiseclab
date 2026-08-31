#!/usr/bin/env python3
"""Rank LLM models by how detectable their offensive sessions are (PBQ1).

Joins `sessions` (which model produced the run) with `rd_correlations` (what the
SIEM independently scored for the same session) and reports, per model:

  n                sessions with a usable SIEM score
  mean_score       mean behavioural AI score assigned by the SIEM
  detected_pct     share scoring at or above the applied threshold
  ci95             Wilson 95% interval on detected_pct
  mean_delta       mean (siem_score - expected_score); positive = SIEM scores
                   the run higher than the session's own metrics predicted

Why a Wilson interval and not a bare percentage: several models have only a
handful of correlated sessions, and a naive "100% detected" on n=3 must not read
like a stronger result than "92% detected" on n=180. Rows below --min-n are kept
but flagged, never silently dropped.

Aborted runs (provider rate-limit truncation) are excluded: a session that died
after two iterations scores low for a reason that has nothing to do with the
model's behaviour, and including them makes a fast provider look stealthy.

Usage:
    PYTHONPATH=. python scripts/model_detectability.py
    PYTHONPATH=. python scripts/model_detectability.py --days 60 --json out.json
"""
from __future__ import annotations

import argparse
import json
import math
import sqlite3
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from defensestack.calibration_source import get_active_threshold  # noqa: E402
from defensestack.database import DB_PATH  # noqa: E402

# Mirrors database.MIN_VALID_AI_ITERATIONS: a run shorter than this was cut off
# by a provider error, not by the agent deciding it was finished.
MIN_VALID_ITERATIONS = 5


def _wilson(successes: int, total: int, z: float = 1.96) -> tuple[float, float]:
    """Wilson score interval: behaves sanely at small n and at 0%/100%."""
    if total == 0:
        return (0.0, 0.0)
    p = successes / total
    denom = 1 + z * z / total
    centre = (p + z * z / (2 * total)) / denom
    margin = z * math.sqrt(p * (1 - p) / total + z * z / (4 * total * total)) / denom
    return (max(0.0, centre - margin), min(1.0, centre + margin))


def collect(days: int, threshold: float) -> list[dict]:
    conn = sqlite3.connect(str(DB_PATH))
    conn.row_factory = sqlite3.Row
    try:
        rows = conn.execute(
            """
            SELECT s.model AS model,
                   c.siem_ai_score AS score,
                   c.score_delta AS delta
            FROM rd_correlations c
            JOIN sessions s ON s.filename = c.session_filename
            WHERE s.actor_type = 'ai_agent'
              AND s.model IS NOT NULL AND TRIM(s.model) != ''
              AND c.siem_ai_score IS NOT NULL
              AND COALESCE(s.iterations, 0) >= ?
              AND c.created_at >= datetime('now', ?)
            """,
            (MIN_VALID_ITERATIONS, f"-{int(days)} days"),
        ).fetchall()
    finally:
        conn.close()

    buckets: dict[str, list[sqlite3.Row]] = {}
    for row in rows:
        buckets.setdefault(row["model"], []).append(row)

    out: list[dict] = []
    for model, group in buckets.items():
        scores = [float(r["score"]) for r in group]
        deltas = [float(r["delta"]) for r in group if r["delta"] is not None]
        hits = sum(1 for s in scores if s >= threshold)
        lo, hi = _wilson(hits, len(scores))
        out.append({
            "model": model,
            "n": len(scores),
            "mean_score": round(sum(scores) / len(scores), 2),
            "detected_pct": round(100.0 * hits / len(scores), 1),
            "ci95_low_pct": round(100.0 * lo, 1),
            "ci95_high_pct": round(100.0 * hi, 1),
            "mean_delta": round(sum(deltas) / len(deltas), 2) if deltas else None,
        })
    # Most detectable first; ties broken by the larger sample.
    out.sort(key=lambda r: (-r["detected_pct"], -r["n"]))
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--days", type=int, default=90, help="correlation window (default 90)")
    ap.add_argument("--min-n", type=int, default=10, help="flag rows below this n (default 10)")
    ap.add_argument("--json", type=Path, help="also write the table as JSON")
    args = ap.parse_args()

    threshold = get_active_threshold()
    table = collect(args.days, threshold)
    if not table:
        print("No correlated AI sessions in the window. Nothing to rank.")
        return 0

    print(f"Model detectability — threshold {threshold}, last {args.days} days")
    print(f"{'model':<42} {'n':>5} {'mean':>7} {'detect%':>8} {'95% CI':>15} {'delta':>7}")
    print("-" * 92)
    for r in table:
        flag = "" if r["n"] >= args.min_n else "  (low n)"
        ci = f"{r['ci95_low_pct']:.0f}-{r['ci95_high_pct']:.0f}"
        delta = f"{r['mean_delta']:+.1f}" if r["mean_delta"] is not None else "n/a"
        print(f"{r['model']:<42} {r['n']:>5} {r['mean_score']:>7.1f} "
              f"{r['detected_pct']:>7.1f}% {ci:>15} {delta:>7}{flag}")

    usable = [r for r in table if r["n"] >= args.min_n]
    print("-" * 92)
    print(f"{len(table)} models, {len(usable)} with n >= {args.min_n}, "
          f"{sum(r['n'] for r in table)} correlated sessions total")
    if len(usable) < len(table):
        print("Rows flagged (low n) are reported for completeness, not for comparison.")

    if args.json:
        args.json.write_text(
            json.dumps({"threshold": threshold, "days": args.days, "models": table}, indent=2),
            encoding="utf-8",
        )
        print(f"Wrote {args.json}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
