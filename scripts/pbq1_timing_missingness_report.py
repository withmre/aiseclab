"""Write the timing-channel completeness report from the committed snapshots.

The report measures the length selection behind the timing arm's 12/72 negative
class (see analyzer/timing_missingness.py). It reads only committed snapshots, so
it reproduces anywhere without the database and changes no published number.

    PYTHONPATH=. python scripts/pbq1_timing_missingness_report.py
"""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from analyzer.timing_missingness import build_report, selection_reading  # noqa: E402
from project_paths import DATA_DIR  # noqa: E402

H2 = DATA_DIR / "pbq1_h2_inputs.json"
LADDER = DATA_DIR / "pbq1_h2_ladder_inputs.json"
OUT = DATA_DIR / "pbq1_timing_missingness_report.json"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out", type=Path, default=OUT)
    args = ap.parse_args(argv if argv is not None else sys.argv[1:])

    if not H2.exists():
        print(f"snapshot not found: {H2}", file=sys.stderr)
        return 1

    h2 = json.loads(H2.read_text(encoding="utf-8"))
    report = build_report(h2, ("ai", "scripted"))
    report["_provenance"] = {
        "source": "data/pbq1_h2_inputs.json (committed; the arms the timing "
                  "classifier consumes)",
        "generated": datetime.now(timezone.utc).date().isoformat(),
    }
    report["selection_reading"] = selection_reading(report, "ai", "scripted")

    # The ladder snapshot carries the same agent arm plus the S1 and S2 rungs, so
    # the report can show the selection is not one arm's quirk: every scripted
    # rung loses most of its sessions to the same length floor.
    if LADDER.exists():
        ladder = json.loads(LADDER.read_text(encoding="utf-8"))
        keys = [k for k in ("ai", "scripted_s0", "scripted_s1", "scripted_s2")
                if k in ladder]
        report["ladder"] = build_report(ladder, keys)

    args.out.write_text(json.dumps(report, indent=1) + "\n", encoding="utf-8")
    print("wrote", args.out)
    print(f"  step floor: {report['hurst_step_floor']}")
    for key, arm in report["arms"].items():
        print(f"  {key:12s} complete {arm['complete']:5d}/{arm['n']:<5d} "
              f"({100 * (arm['complete_rate'] or 0):.1f}%)")
    print()
    print(report["selection_reading"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
