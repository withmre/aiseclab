#!/usr/bin/env python3
"""Remove the lab's own containers from external_ai_profiles.

external_ai_detector.get_or_compute_ai_profile now refuses to write a profile
for a lab-internal source (is_lab_internal_source: the two aiseclab /16s plus
loopback), but rows written before that guard landed are still in the table.
Measured 2026-08-07: 172.18.0.3 is the attacker container (AI score 79),
172.18.0.2 the honeypot, 127.0.0.1 the healthcheck. Left in, they surface on
/cti, /detection and /identities as remote AI attackers and contaminate the
PBQ1 negative class.

This is a maintenance script. It is never imported, never runs on a request
thread, and refuses to delete without --apply. It matches only rows the live
guard would now reject, so it is idempotent and safe to re-run.

Usage:
    PYTHONPATH=. python scripts/purge_lab_ai_profiles.py            # report only
    PYTHONPATH=. python scripts/purge_lab_ai_profiles.py --apply
"""
from __future__ import annotations

import argparse
import sqlite3
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from defensestack.database import DB_PATH  # noqa: E402
from defensestack.external_ai_detector import is_lab_internal_source  # noqa: E402


def _connect(db_path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(str(db_path), timeout=60)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout=30000")
    return conn


def lab_ips(conn: sqlite3.Connection) -> list[str]:
    """Distinct external_ai_profiles IPs the live guard would now reject.

    Filtered in Python with the exact predicate the detector uses, so the script
    and the guard can never disagree on what counts as lab.
    """
    rows = conn.execute("SELECT DISTINCT ip FROM external_ai_profiles").fetchall()
    return [str(r["ip"]) for r in rows if is_lab_internal_source(str(r["ip"]))]


def purge(conn: sqlite3.Connection, ips: list[str]) -> int:
    if not ips:
        return 0
    placeholders = ",".join("?" for _ in ips)
    cursor = conn.execute(
        f"DELETE FROM external_ai_profiles WHERE ip IN ({placeholders})", ips
    )
    conn.commit()
    return cursor.rowcount or 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", type=Path, default=DB_PATH)
    parser.add_argument("--apply", action="store_true",
                        help="actually delete; without it this only reports")
    args = parser.parse_args(argv)

    if not args.db.exists():
        print(f"database not found: {args.db}", file=sys.stderr)
        return 1

    conn = _connect(args.db)
    try:
        exists = conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='external_ai_profiles'"
        ).fetchone()
        if not exists:
            print("external_ai_profiles: table not present; nothing to purge")
            return 0

        ips = lab_ips(conn)
        total = conn.execute("SELECT COUNT(*) FROM external_ai_profiles").fetchone()[0]
        prunable = 0
        if ips:
            placeholders = ",".join("?" for _ in ips)
            prunable = conn.execute(
                f"SELECT COUNT(*) FROM external_ai_profiles WHERE ip IN ({placeholders})",
                ips,
            ).fetchone()[0]
        print(f"external_ai_profiles: {total:,} rows")
        print(f"  lab-internal IPs: {len(ips)} ({', '.join(ips) if ips else 'none'})")
        print(f"  rows to remove: {prunable:,}")
        if not args.apply:
            print("  (report only; pass --apply to delete)")
            return 0

        deleted = purge(conn, ips)
        print(f"  deleted {deleted:,} rows")
        remaining = lab_ips(conn)
        if remaining:
            print(f"  WARNING: {len(remaining)} lab IP(s) still present: {remaining}")
        return 0
    finally:
        conn.close()


if __name__ == "__main__":
    raise SystemExit(main())
