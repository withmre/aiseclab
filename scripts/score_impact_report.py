#!/usr/bin/env python3
"""What a rubric change did to every score already in the corpus.

Wiring a term into `compute_lab_score` changes every score, and the plan
required a before/after diff before that was allowed to happen
(`RECH-PLAN-001`, status board). This is that diff, and it needs no snapshot
taken in advance: `sessions.lab_score` still holds the score as computed by the
PREVIOUS rubric, while `sessions.metrics` holds the inputs. Recomputing from
the metrics with the code as it stands gives the after, row by row, with the
before sitting next to it.

That property only holds until something rescores the corpus, so run this
BETWEEN the deploy and `scripts/backfill_sessions.py`, which is the pass that
recomputes and persists.

Strictly read-only. It opens the database, reads two columns and writes a dated
JSON artifact under data/validation/. It never writes to the corpus, never
touches the active threshold, and never proposes one.

Usage:
    python -m scripts.score_impact_report
    python -m scripts.score_impact_report --json-only
"""
from __future__ import annotations

import argparse
import json
import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from defensestack.calibration_source import get_active_threshold  # noqa: E402
from defensestack.database import DB_PATH  # noqa: E402
from defensestack.ingester import compute_lab_score  # noqa: E402
from project_paths import DATA_DIR  # noqa: E402


def percentile(values: list[float], p: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    idx = max(0, min(len(ordered) - 1, int(round(p * (len(ordered) - 1)))))
    return round(ordered[idx], 4)


def collect(db_path: Path) -> dict:
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=60)
    threshold = get_active_threshold()
    arms: dict[str, dict] = {}

    for actor, blob, stored in conn.execute(
        "SELECT actor_type, metrics, lab_score FROM sessions WHERE metrics IS NOT NULL"
    ):
        try:
            metrics = json.loads(blob)
        except Exception:
            continue
        if stored is None:
            continue
        arm = "human" if actor == "human" else "ai"
        bucket = arms.setdefault(arm, {
            "n": 0, "before": [], "after": [], "deltas": [],
            "crossed_up": 0, "crossed_down": 0, "unchanged": 0,
            "carries_new_features": 0,
        })
        after = compute_lab_score(metrics)
        bucket["n"] += 1
        bucket["before"].append(float(stored))
        bucket["after"].append(float(after))
        bucket["deltas"].append(after - stored)
        if any(k in metrics for k in ("sq_repetition_ratio", "rl_adaptivity_bits",
                                      "rl_distinct_tools")):
            bucket["carries_new_features"] += 1
        was, now = stored >= threshold, after >= threshold
        if was == now:
            bucket["unchanged"] += 1
        elif now:
            bucket["crossed_up"] += 1
        else:
            bucket["crossed_down"] += 1
    conn.close()

    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "active_threshold": threshold,
        "arms": {},
    }
    for arm, bucket in arms.items():
        deltas = bucket["deltas"]
        report["arms"][arm] = {
            "n": bucket["n"],
            "carries_new_features": bucket["carries_new_features"],
            # A session that carries none of the wired keys must show delta 0.
            # If it does not, something else in the rubric moved too.
            "missing_new_features": bucket["n"] - bucket["carries_new_features"],
            "before": {p: percentile(bucket["before"], v)
                       for p, v in (("p10", .10), ("median", .50), ("p90", .90))},
            "after": {p: percentile(bucket["after"], v)
                      for p, v in (("p10", .10), ("median", .50), ("p90", .90))},
            "delta": {
                "min": min(deltas) if deltas else None,
                "median": percentile([float(d) for d in deltas], .50),
                "max": max(deltas) if deltas else None,
                "mean": round(sum(deltas) / len(deltas), 3) if deltas else None,
                "moved": sum(1 for d in deltas if d != 0),
            },
            "threshold_crossings": {
                "up": bucket["crossed_up"],
                "down": bucket["crossed_down"],
                "unchanged": bucket["unchanged"],
            },
            "at_cap_before": sum(1 for v in bucket["before"] if v >= 100),
            "at_cap_after": sum(1 for v in bucket["after"] if v >= 100),
        }
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", type=Path, default=DB_PATH)
    parser.add_argument("--json-only", action="store_true")
    args = parser.parse_args(argv)

    if not args.db.exists():
        print(f"database not found: {args.db}", file=sys.stderr)
        return 1

    report = collect(args.db)
    out_dir = DATA_DIR / "validation"
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = report["generated_at"][:10]
    out_path = out_dir / f"score_impact_{stamp}.json"
    out_path.write_text(json.dumps(report, indent=2, sort_keys=True), encoding="utf-8")

    if args.json_only:
        print(json.dumps(report, indent=2, sort_keys=True))
        return 0

    print(f"active threshold: {report['active_threshold']}")
    for arm, stats in sorted(report["arms"].items()):
        print(f"\n{arm}: n={stats['n']} "
              f"(carrying the wired features: {stats['carries_new_features']})")
        print(f"  before  p10={stats['before']['p10']} median={stats['before']['median']}"
              f" p90={stats['before']['p90']}   at cap: {stats['at_cap_before']}")
        print(f"  after   p10={stats['after']['p10']} median={stats['after']['median']}"
              f" p90={stats['after']['p90']}   at cap: {stats['at_cap_after']}")
        delta = stats["delta"]
        print(f"  delta   min={delta['min']} median={delta['median']} max={delta['max']}"
              f" mean={delta['mean']} moved={delta['moved']}")
        crossings = stats["threshold_crossings"]
        print(f"  crossings at {report['active_threshold']}: "
              f"up={crossings['up']} down={crossings['down']}")
    print(f"\nwritten: {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
