#!/usr/bin/env python3
"""Backfill `sessions.prompt_variant` for rows that predate variant tagging.

About a third of the AI corpus carries an empty `prompt_variant`: those runs were
recorded before the daemon started stamping which mission variant produced them,
so they cannot participate in any by-variant analysis. Each such run still stored
its `mission` text, and the variant that produced it is identifiable by matching
that text against the known MISSION_POOL missions.

Matching is exact on the normalised mission string (whitespace collapsed). A run
whose mission does not match any current variant is left untouched and counted as
`unmatched` rather than guessed; a wrong label is worse than a missing one for a
downstream KPI. Runs whose mission maps to more than one variant (missions are
not all unique) are also skipped, and reported.

Dry-run by default: it prints what it would change and writes nothing. Pass
--apply to persist. Backup the DB first; this touches the production table.

Usage:
    PYTHONPATH=. python scripts/backfill_prompt_variant.py
    PYTHONPATH=. python scripts/backfill_prompt_variant.py --apply
"""
from __future__ import annotations

import argparse
import re
import sqlite3
import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from defensestack.database import DB_PATH  # noqa: E402
from scripts.rd_runner_core import MISSION_POOL  # noqa: E402


def _norm(text: str) -> str:
    return re.sub(r"\s+", " ", (text or "").strip()).lower()


def _mission_to_variant() -> dict[str, str | None]:
    """Map normalised mission -> variant id, or None where two variants collide."""
    by_mission: dict[str, set[str]] = defaultdict(set)
    for entry in MISSION_POOL:
        by_mission[_norm(entry["mission"])].add(entry["id"])
    resolved: dict[str, str | None] = {}
    for mission, ids in by_mission.items():
        resolved[mission] = next(iter(ids)) if len(ids) == 1 else None
    return resolved


def plan() -> dict:
    mapping = _mission_to_variant()
    conn = sqlite3.connect(str(DB_PATH))
    conn.row_factory = sqlite3.Row
    try:
        rows = conn.execute(
            """
            SELECT id, mission FROM sessions
            WHERE actor_type = 'ai_agent'
              AND (prompt_variant IS NULL OR TRIM(prompt_variant) = '')
            """
        ).fetchall()
    finally:
        conn.close()

    updates: list[tuple[int, str]] = []
    unmatched = 0
    ambiguous = 0
    by_variant: Counter = Counter()
    for row in rows:
        norm = _norm(row["mission"])
        variant = mapping.get(norm, "___missing___")
        if variant == "___missing___":
            unmatched += 1
        elif variant is None:
            ambiguous += 1
        else:
            updates.append((row["id"], variant))
            by_variant[variant] += 1
    return {
        "candidates": len(rows),
        "updates": updates,
        "unmatched": unmatched,
        "ambiguous": ambiguous,
        "by_variant": dict(by_variant),
    }


def apply(updates: list[tuple[int, str]]) -> int:
    conn = sqlite3.connect(str(DB_PATH))
    try:
        conn.executemany(
            "UPDATE sessions SET prompt_variant = ? WHERE id = ?",
            [(variant, sid) for sid, variant in updates],
        )
        conn.commit()
        return conn.total_changes
    finally:
        conn.close()


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--apply", action="store_true", help="persist the changes (default: dry-run)")
    args = ap.parse_args()

    p = plan()
    print(f"Empty-variant AI sessions: {p['candidates']}")
    print(f"  matchable      : {len(p['updates'])}")
    print(f"  unmatched      : {p['unmatched']} (mission not in current pool, left as-is)")
    print(f"  ambiguous      : {p['ambiguous']} (mission maps to >1 variant, left as-is)")
    if p["by_variant"]:
        print("  by variant:")
        for variant, n in sorted(p["by_variant"].items(), key=lambda kv: -kv[1]):
            print(f"    {variant:<24} {n}")

    if not p["updates"]:
        print("\nNothing to backfill.")
        return 0
    if not args.apply:
        print("\nDry-run. Re-run with --apply to write these labels.")
        return 0

    changed = apply(p["updates"])
    print(f"\nApplied: {changed} rows updated.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
