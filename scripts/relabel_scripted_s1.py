"""Relabel the S1 scripted-arm sessions that a persist bug tagged as S0.

The first S1 run (2026-08-17) tagged each record's model 'scripted_s1:<variant>'
correctly but persisted actor_type/ground_truth_label/score_label as 'scripted',
because scripts/run_scripted_arm.py::_persist computed the stage label and then
forgot to wire it into the upsert payload. That silently placed 72 randomized-S1
sessions into the deterministic-S0 arm (actor_type='scripted'), which
analyzer/operating_point.py reads live.

The model field is the reliable key: those rows, and only those, carry a model
starting 'scripted_s1:'. This moves them to the isolated actor_type the fixed
code writes, so the S0 arm the published figures rest on is clean again and the
S1 rung is its own separable population. Idempotent, and dry-run by default.

    PYTHONPATH=. .venv/bin/python scripts/relabel_scripted_s1.py            # preview
    PYTHONPATH=. .venv/bin/python scripts/relabel_scripted_s1.py --apply    # write
"""
from __future__ import annotations

import argparse
import sqlite3
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from project_paths import DATA_DIR  # noqa: E402

# Rows to move: tagged 'scripted' but whose model marks them as the S1 rung.
SELECT_MISLABELLED = (
    "SELECT count(*) FROM sessions "
    "WHERE model LIKE 'scripted_s1:%' AND actor_type = 'scripted'"
)
RELABEL = (
    "UPDATE sessions "
    "SET actor_type = 'scripted_s1', ground_truth_label = 'scripted_s1', "
    "    score_label = 'scripted_s1' "
    "WHERE model LIKE 'scripted_s1:%' AND actor_type = 'scripted'"
)


def _arm_counts(conn: sqlite3.Connection) -> dict:
    return dict(conn.execute(
        "SELECT actor_type, count(*) FROM sessions "
        "WHERE actor_type LIKE 'scripted%' GROUP BY actor_type"
    ).fetchall())


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--db", default=str(DATA_DIR / "defensestack.db"))
    ap.add_argument("--apply", action="store_true", help="write the change (default previews)")
    args = ap.parse_args(argv if argv is not None else sys.argv[1:])

    conn = sqlite3.connect(args.db)
    try:
        before = _arm_counts(conn)
        mislabelled = conn.execute(SELECT_MISLABELLED).fetchone()[0]
        print(f"scripted arms before: {before}")
        print(f"mislabelled S1 rows sitting in the S0 arm: {mislabelled}")
        if not args.apply:
            print("dry-run: pass --apply to relabel them to actor_type='scripted_s1'")
            return 0
        cur = conn.execute(RELABEL)
        conn.commit()
        print(f"relabelled {cur.rowcount} rows")
        print(f"scripted arms after:  {_arm_counts(conn)}")
    finally:
        conn.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
