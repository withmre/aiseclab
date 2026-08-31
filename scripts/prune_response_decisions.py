#!/usr/bin/env python3
"""Retention for response_decisions, which is 62% of the database and grows forever.

3.7 million rows, one per scored request, including OBSERVE. Nothing in the repo
deletes from this table: no purge, no retention, no rotation. Both live
consumers look back six hours.

But OBSERVE is 97.4% of traffic, and that ratio is itself a paper number. So the
rows are not simply dropped: every OBSERVE day that leaves is folded into a
daily aggregate first, and the aggregate is what the paper cites afterwards.
TAG, TARPIT and BLOCK are kept in full and forever, because they are the
graduated-response audit trail and there are only about 96k of them.

This is a maintenance script. It is never imported and never runs on a request
thread. It refuses to run without --apply, and it aggregates before it deletes,
in that order, so an interruption costs a rerun rather than the ratio.

Usage:
    python -m scripts.prune_response_decisions               # report only
    python -m scripts.prune_response_decisions --apply
    python -m scripts.prune_response_decisions --apply --keep-days 30
"""
from __future__ import annotations

import argparse
import sqlite3
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from defensestack.database import DB_PATH  # noqa: E402

KEEP_LEVELS = ("TAG", "TARPIT", "BLOCK")
DEFAULT_KEEP_DAYS = 14

# Rows per committed delete. Sized so a batch is a short write lock rather than
# a long one; the exact value matters far less than the fact that there is one.
DEFAULT_BATCH_SIZE = 50_000

AGGREGATE_DDL = """
CREATE TABLE IF NOT EXISTS response_decisions_daily (
    day TEXT NOT NULL,
    level TEXT NOT NULL,
    decisions INTEGER NOT NULL,
    distinct_ips INTEGER NOT NULL,
    score_min INTEGER,
    score_max INTEGER,
    score_avg REAL,
    PRIMARY KEY (day, level)
)
"""


def _connect(db_path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(str(db_path), timeout=60)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout=30000")
    return conn


def resolve_cutoff(conn: sqlite3.Connection, keep_days: int) -> str:
    """The retention boundary, floored to midnight and resolved exactly once.

    Two defects live in the obvious version. `datetime('now', '-N days')` lands
    mid-day, so the boundary day is aggregated as a partial slice, and the next
    run re-aggregates the same day, now fully past the cutoff, and replaces the
    bucket with only the surviving rows: the earlier count is gone from both the
    raw table and the aggregate. And re-evaluating `now` between the aggregate
    and the delete lets rows cross the boundary in between, so they are deleted
    without ever being counted.

    Flooring to a date makes a day either wholly retained or wholly folded, so a
    bucket is written once and never revisited. `created_at` is
    'YYYY-MM-DD HH:MM:SS', which orders lexicographically against 'YYYY-MM-DD'.
    """
    return conn.execute(
        "SELECT date('now', ?)", (f"-{int(keep_days)} days",)
    ).fetchone()[0]


def summarize(conn: sqlite3.Connection, cutoff: str) -> dict[str, int]:
    total = conn.execute("SELECT COUNT(*) FROM response_decisions").fetchone()[0]
    prunable = conn.execute(
        "SELECT COUNT(*) FROM response_decisions"
        " WHERE level NOT IN (?, ?, ?) AND created_at < ?",
        (*KEEP_LEVELS, cutoff),
    ).fetchone()[0]
    kept_levels = conn.execute(
        "SELECT COUNT(*) FROM response_decisions WHERE level IN (?, ?, ?)", KEEP_LEVELS
    ).fetchone()[0]
    return {"total": total, "prunable": prunable, "kept_by_level": kept_levels,
            "kept_by_recency": total - prunable - kept_levels}


def aggregate(conn: sqlite3.Connection, cutoff: str) -> int:
    """Fold the rows about to be deleted into a daily summary.

    Runs before the delete. Every day it touches is entirely older than the
    cutoff, so its bucket is complete on first write; DO NOTHING then makes a
    rerun after an interrupted prune a no-op rather than a silent deflation.
    """
    conn.execute(AGGREGATE_DDL)
    rows = conn.execute(
        "SELECT date(created_at) AS day, level, COUNT(*) AS decisions,"
        " COUNT(DISTINCT ip) AS distinct_ips, MIN(score) AS score_min,"
        " MAX(score) AS score_max, AVG(score) AS score_avg"
        " FROM response_decisions"
        " WHERE level NOT IN (?, ?, ?) AND created_at < ?"
        " GROUP BY day, level",
        (*KEEP_LEVELS, cutoff),
    ).fetchall()
    written = 0
    for row in rows:
        cursor = conn.execute(
            "INSERT INTO response_decisions_daily"
            " (day, level, decisions, distinct_ips, score_min, score_max, score_avg)"
            " VALUES (?,?,?,?,?,?,?)"
            " ON CONFLICT(day, level) DO NOTHING",
            (row["day"], row["level"], row["decisions"], row["distinct_ips"],
             row["score_min"], row["score_max"], row["score_avg"]),
        )
        written += cursor.rowcount or 0
    conn.commit()
    return written


def prune(
    conn: sqlite3.Connection,
    cutoff: str,
    batch_size: int = DEFAULT_BATCH_SIZE,
    on_progress=None,
) -> int:
    """Delete the folded rows, in committed batches.

    A single DELETE of three million rows in WAL mode keeps every deleted page
    in the write-ahead log until a checkpoint completes, and a checkpoint cannot
    truncate the log while a reader is open. Against a live service that means
    the WAL grows for the whole operation and one write lock is held throughout.
    Batching bounds both: each commit releases the lock, and the passive
    checkpoint after it lets the log be reclaimed.

    Correctness is unchanged. `aggregate` has already run, and every batch
    selects from the same predicate over a midnight-aligned cutoff, so no row
    can enter the set while the loop runs and none can be deleted uncounted.
    """
    if batch_size <= 0:
        raise ValueError("batch_size must be positive")
    total = 0
    while True:
        cursor = conn.execute(
            "DELETE FROM response_decisions WHERE rowid IN ("
            " SELECT rowid FROM response_decisions"
            " WHERE level NOT IN (?, ?, ?) AND created_at < ? LIMIT ?)",
            (*KEEP_LEVELS, cutoff, batch_size),
        )
        conn.commit()
        deleted = cursor.rowcount or 0
        if deleted == 0:
            return total
        total += deleted
        # Passive: it yields to readers instead of stalling them, so a busy
        # service slows the reclaim down rather than blocking on it.
        conn.execute("PRAGMA wal_checkpoint(PASSIVE)")
        if on_progress is not None:
            on_progress(total)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", type=Path, default=DB_PATH)
    parser.add_argument("--keep-days", type=int, default=DEFAULT_KEEP_DAYS)
    parser.add_argument("--batch-size", type=int, default=DEFAULT_BATCH_SIZE,
                        help="rows per committed delete, so the WAL stays bounded")
    parser.add_argument("--apply", action="store_true",
                        help="actually delete; without it this only reports")
    args = parser.parse_args(argv)

    if not args.db.exists():
        print(f"database not found: {args.db}", file=sys.stderr)
        return 1

    conn = _connect(args.db)
    try:
        # Resolved once and threaded through every step, so the same boundary
        # governs what is counted, what is folded and what is deleted.
        cutoff = resolve_cutoff(conn, args.keep_days)
        stats = summarize(conn, cutoff)
        print(f"response_decisions: {stats['total']:,} rows")
        print(f"  cutoff: everything before {cutoff} (midnight-aligned)")
        print(f"  kept, graduated response ({'/'.join(KEEP_LEVELS)}): "
              f"{stats['kept_by_level']:,}")
        print(f"  kept, newer than {args.keep_days} days: {stats['kept_by_recency']:,}")
        print(f"  prunable: {stats['prunable']:,}")
        if not args.apply:
            print("  (report only; pass --apply to aggregate and delete)")
            return 0

        buckets = aggregate(conn, cutoff)
        print(f"  aggregated into {buckets} new (day, level) buckets")

        def report(done: int) -> None:
            print(f"    {done:,} / {stats['prunable']:,} deleted", flush=True)

        deleted = prune(conn, cutoff, batch_size=args.batch_size, on_progress=report)
        print(f"  deleted {deleted:,} rows")
        if deleted != stats["prunable"]:
            print(f"  WARNING: expected to delete {stats['prunable']:,}, deleted {deleted:,}")
        print("  run VACUUM separately to reclaim the space")
        return 0
    finally:
        conn.close()


if __name__ == "__main__":
    raise SystemExit(main())
