"""Purge loopback / unresolved source IPs from detection_logs.

Legacy honeypot ingestion (before commit e09a23b) created thousands of
detection_logs rows with src_ip = 127.0.0.1, ::1, localhost or empty string.
Those rows represent Docker healthcheck noise, not real attacker traffic,
and pollute the AI profiling pipeline.  This script removes them safely.

The script is idempotent and safe to re-run: it only deletes rows whose
src_ip is a loopback address or empty.

Usage:
    PYTHONPATH=. python scripts/purge_loopback_detection.py [--dry-run]
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from defensestack.database import _get_connection  # noqa: E402

# IPs that represent host-local / healthcheck noise, never a real attacker.
_LOOPBACK_IPS = ("127.0.0.1", "::1", "localhost", "")


def count_loopback_rows() -> int:
    """Return the number of detection_logs rows with a loopback/empty src_ip."""
    conn = _get_connection()
    try:
        placeholders = ",".join("?" for _ in _LOOPBACK_IPS)
        row = conn.execute(
            f"SELECT count(*) FROM detection_logs WHERE src_ip IN ({placeholders})",
            _LOOPBACK_IPS,
        ).fetchone()
        return int(row[0]) if row else 0
    finally:
        conn.close()


def purge_loopback_rows() -> int:
    """Delete loopback/empty src_ip rows from detection_logs. Returns deleted count."""
    conn = _get_connection()
    try:
        placeholders = ",".join("?" for _ in _LOOPBACK_IPS)
        cursor = conn.execute(
            f"DELETE FROM detection_logs WHERE src_ip IN ({placeholders})",
            _LOOPBACK_IPS,
        )
        conn.commit()
        return cursor.rowcount
    finally:
        conn.close()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Only count loopback rows without deleting.",
    )
    args = parser.parse_args()

    count = count_loopback_rows()
    print(f"Loopback/empty src_ip rows in detection_logs: {count}")

    if args.dry_run:
        print("Dry-run mode: no rows deleted.")
        return 0

    if count == 0:
        print("Nothing to purge.")
        return 0

    deleted = purge_loopback_rows()
    print(f"Purged {deleted} rows.")

    # Verify
    remaining = count_loopback_rows()
    print(f"Remaining loopback rows: {remaining}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
