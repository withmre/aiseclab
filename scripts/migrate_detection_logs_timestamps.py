"""Rewrite legacy detection_logs.timestamp values into the canonical SQL form.

Rows written before defensestack.database.sql_timestamp() landed carry an
ISO-8601 "T" separator ("2026-07-31T20:22:15.467668+00:00"), while every time
window compares the column against datetime('now', ...), which SQLite renders
with a SPACE.  Those comparisons are plain string comparisons and "T" (0x54)
sorts above " " (0x20), so a legacy row always compares greater than any bound
of the same day: windows degrade to "everything since midnight UTC" and the
age purge matches nothing.  This converts the stored form in place; the value
itself is unchanged apart from the separator, so no precision is lost.

Run it MANUALLY on the target host, never from init_db() and never from
deploy.sh: production holds ~500k rows in an 861 MB database served by a single
uvicorn worker, and a full-table UPDATE inside a deploy window is how this
project lost a database once already.  Take a backup first.

Safe to interrupt (each chunk is committed on its own) and safe to re-run
(converted rows are skipped, so a second pass converts nothing).

Usage:
    PYTHONPATH=. python scripts/migrate_detection_logs_timestamps.py            # dry-run
    PYTHONPATH=. python scripts/migrate_detection_logs_timestamps.py --apply
    PYTHONPATH=. python scripts/migrate_detection_logs_timestamps.py --apply \
        --chunk-size 5000 --db /path/to/defensestack.db
"""

from __future__ import annotations

import argparse
import sqlite3
import sys
import time
from pathlib import Path
from typing import Any, Callable

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from defensestack.database import DB_PATH, sql_timestamp  # noqa: E402

# Rows per SELECT/UPDATE round-trip.  Small enough that a chunk commits in well
# under a second on the production database, so the writer lock is never held
# long enough to stall the live ingest path.
DEFAULT_CHUNK_SIZE = 5000


def _needs_migration(raw: str) -> bool:
    """True only for the legacy "T"-separated form.

    A row already stored with the space separator is left byte-for-byte alone:
    re-emitting 500k comparable rows would churn the WAL (and the backup delta)
    for a value that is not changing.
    """
    return len(raw) > 10 and raw[10] == "T"


def _connect(db_path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(str(db_path), timeout=30)
    # Wait rather than fail if the SIEM is writing a detection batch.
    conn.execute("PRAGMA busy_timeout = 30000")
    return conn


def migrate(
    db_path: Path | str | None = None,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    apply: bool = False,
    log: Callable[[str], None] = print,
) -> dict[str, Any]:
    """Normalise detection_logs.timestamp in bounded chunks.

    Walks the table by primary key so each chunk is an index range scan and the
    pass is resumable: progress is expressed as the id cursor, not as an offset
    into a shifting result set.  Returns counters for the caller/tests.
    """
    path = Path(db_path) if db_path else DB_PATH
    chunk_size = max(1, int(chunk_size))
    started = time.monotonic()
    scanned = 0
    converted = 0
    chunks = 0
    last_id = 0

    conn = _connect(path)
    try:
        total = conn.execute("SELECT count(*) FROM detection_logs").fetchone()[0]
        log(
            f"detection_logs: {total} rows, chunk={chunk_size}, "
            f"mode={'APPLY' if apply else 'dry-run'}, db={path}"
        )
        while True:
            rows = conn.execute(
                "SELECT id, timestamp FROM detection_logs "
                "WHERE id > ? ORDER BY id LIMIT ?",
                (last_id, chunk_size),
            ).fetchall()
            if not rows:
                break
            chunks += 1
            scanned += len(rows)
            last_id = rows[-1][0]

            updates: list[tuple[str, int]] = []
            for row_id, raw in rows:
                if raw is None or not _needs_migration(str(raw)):
                    continue
                canonical = sql_timestamp(raw)
                if canonical != raw:
                    updates.append((canonical, row_id))

            if updates and apply:
                conn.executemany(
                    "UPDATE detection_logs SET timestamp = ? WHERE id = ?",
                    updates,
                )
                conn.commit()
            converted += len(updates)

            elapsed = max(time.monotonic() - started, 1e-6)
            log(
                f"  chunk {chunks}: scanned={scanned}/{total} "
                f"converted={converted} id<={last_id} "
                f"({scanned / elapsed:.0f} rows/s)"
            )
    except KeyboardInterrupt:
        log(
            f"interrupted at id {last_id}: scanned={scanned} converted={converted} "
            f"(committed chunks are durable — re-run to resume)"
        )
    finally:
        conn.close()

    log(
        f"done: scanned={scanned} converted={converted} chunks={chunks} "
        f"in {time.monotonic() - started:.1f}s"
        + ("" if apply else " (dry-run: nothing written)")
    )
    return {
        "scanned": scanned,
        "converted": converted,
        "chunks": chunks,
        "applied": apply,
        "last_id": last_id,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--apply",
        action="store_true",
        help="Write the converted timestamps. Without it the script only reports.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Explicit no-op: reporting without writing is already the default.",
    )
    parser.add_argument(
        "--chunk-size",
        type=int,
        default=DEFAULT_CHUNK_SIZE,
        help=f"Rows per chunk (default {DEFAULT_CHUNK_SIZE}).",
    )
    parser.add_argument(
        "--db",
        default=None,
        help="Database path (defaults to the SIEM's configured database).",
    )
    args = parser.parse_args(argv)

    apply = args.apply and not args.dry_run
    if args.apply and args.dry_run:
        print("--dry-run given with --apply: nothing will be written.")

    result = migrate(db_path=args.db, chunk_size=args.chunk_size, apply=apply)
    if result["converted"] and not apply:
        print(f"Re-run with --apply to convert {result['converted']} rows.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
