#!/usr/bin/env python3
"""Compact and checkpoint the production SQLite database."""
from __future__ import annotations

import argparse
import json
import sqlite3
import sys
from pathlib import Path


def vacuum_sqlite(db_path: Path, *, timeout: int = 300, analyze: bool = True) -> dict[str, object]:
    if not db_path.exists():
        raise FileNotFoundError(f"SQLite database not found: {db_path}")

    before = db_path.stat().st_size
    conn = sqlite3.connect(str(db_path), timeout=timeout, check_same_thread=False)
    try:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        conn.commit()
        conn.execute("VACUUM")
        if analyze:
            conn.execute("ANALYZE")
        conn.commit()
    finally:
        conn.close()

    after = db_path.stat().st_size
    return {
        "db": str(db_path),
        "bytes_before": before,
        "bytes_after": after,
        "bytes_reclaimed": max(0, before - after),
    }


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="VACUUM and checkpoint the AISecLab SQLite DB.")
    parser.add_argument("--db", type=Path, default=Path("data/defensestack.db"))
    parser.add_argument("--timeout", type=int, default=300)
    parser.add_argument("--no-analyze", action="store_true")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv or sys.argv[1:])
    try:
        result = vacuum_sqlite(args.db, timeout=args.timeout, analyze=not args.no_analyze)
        print(json.dumps(result, sort_keys=True))
        return 0
    except (OSError, sqlite3.Error, ValueError) as exc:
        print(json.dumps({"error": str(exc)}, sort_keys=True), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
