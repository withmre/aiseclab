"""Build the evasion capability-ladder report from the committed tier snapshots.

Reads whichever `data/evasion_<tier>.json` snapshots exist (written by
`run_evasion_study.py`), runs the published classifier's `evaluate` per cell, and
writes `data/evasion_report.json`: the detectability-vs-effectiveness grid, the
capability trend, the serving-artifact read and a verdict. Reproducible anywhere
from the committed snapshots.

    PYTHONPATH=. python scripts/pbq1_evasion_report.py
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from analyzer.evasion_analysis import build_evasion_report  # noqa: E402
from analyzer.pbq1_agency_classifier import (  # noqa: E402
    DEFAULT_BOOTSTRAP,
    DEFAULT_FOLDS,
    DEFAULT_PERMUTATIONS,
    DEFAULT_REPEATS,
)
from analyzer.permutation import DEFAULT_SEED  # noqa: E402
from project_paths import DATA_DIR  # noqa: E402

# Ordered low to high capability; the report keeps whichever snapshots are present.
TIER_SLUGS = ["qwen7b", "gemma12b", "qwen14b", "k27code", "k3"]
REPORT = DATA_DIR / "evasion_report.json"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out", type=Path, default=REPORT)
    ap.add_argument("--folds", type=int, default=DEFAULT_FOLDS)
    ap.add_argument("--repeats", type=int, default=DEFAULT_REPEATS)
    ap.add_argument("--permutations", type=int, default=DEFAULT_PERMUTATIONS)
    ap.add_argument("--bootstrap", type=int, default=DEFAULT_BOOTSTRAP)
    ap.add_argument("--seed", type=int, default=DEFAULT_SEED)
    args = ap.parse_args(argv if argv is not None else sys.argv[1:])

    snaps = {}
    for slug in TIER_SLUGS:
        path = DATA_DIR / f"evasion_{slug}.json"
        if path.exists():
            snaps[slug] = json.loads(path.read_text(encoding="utf-8"))
    if not snaps:
        print("no evasion_<tier>.json snapshots found; run scripts/run_evasion_study.py",
              file=sys.stderr)
        return 1

    report = build_evasion_report(snaps, folds=args.folds, repeats=args.repeats,
                                  permutations=args.permutations, bootstrap=args.bootstrap,
                                  seed=args.seed)
    args.out.write_text(json.dumps(report, indent=1) + "\n", encoding="utf-8")
    print("wrote", args.out, "| tiers:", list(report["tiers"]))
    print(f"{'tier':16s} {'E0 struct':>10s} {'top struct':>10s} {'drop':>7s} "
          f"{'tools E0/top':>12s} {'exploit E0/top':>14s}")
    for slug, t in report["tiers"].items():
        levels = t["levels"]
        first = levels.get("E0", {})
        last_key = list(levels)[-1]
        last = levels[last_key]
        d = t["evasion_drop"]
        e0e = first.get("effectiveness", {})
        lte = last.get("effectiveness", {})
        print(f"{t['label']:16s} {str(first.get('structural', {}).get('auc')):>10s} "
              f"{str(last.get('structural', {}).get('auc')):>10s} "
              f"{str(d.get('structural_auc')):>7s} "
              f"{str(e0e.get('distinct_tools'))+'/'+str(lte.get('distinct_tools')):>12s} "
              f"{str(e0e.get('reached_exploitation_rate'))+'/'+str(lte.get('reached_exploitation_rate')):>14s}")
    print()
    print("capability trend, drop increases with capability:",
          report["capability_trend"].get("drop_increases_with_capability"))
    sv = report["serving_artifact"]
    print(f"serving artifact: local E0 CoV {sv.get('local_median_cov')} vs "
          f"API E0 CoV {sv.get('api_median_cov')} (api_more_dispersed={sv.get('api_more_dispersed')})")
    print()
    print(report["verdict"]["state"], "-", report["verdict"]["reading"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
