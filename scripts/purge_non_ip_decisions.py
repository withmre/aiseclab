#!/usr/bin/env python3
"""Remove decisions recorded against identifiers that are not IP addresses.

Every real observation carries the address the packet came from. Rows keyed on
anything else came from a harness, and on 2026-08-05 that is what happened: a
test-written honeypot log reached the CTI summary, which built an attacker
profile for `testclient` and fed it to the response pipeline. Production ended
up with 65 scored decisions, one response_history counter and 8 SOC triages for
a client that never existed.

`apply_response` now refuses non-IP identifiers, so this is a one-off cleanup of
what got through before the guard existed. It is a separate script and not an
import-time side effect on purpose: it deletes rows.

Dry run by default. Pass --apply to actually delete.

    python scripts/purge_non_ip_decisions.py
    python scripts/purge_non_ip_decisions.py --apply
"""

from __future__ import annotations

import argparse
import ipaddress
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from defensestack.database import _get_connection  # noqa: E402

# (table, column). Ordered child-first so a partial failure never leaves a SOC
# decision pointing at a response that has already gone.
TARGETS: tuple[tuple[str, str], ...] = (
    ("soc_decisions", "ip"),
    ("response_decisions", "ip"),
    ("response_history", "ip"),
    ("detection_logs", "src_ip"),
    ("alert_queue", "ip"),
)


def is_ip(value: str | None) -> bool:
    try:
        ipaddress.ip_address((value or "").strip())
    except ValueError:
        return False
    return True


def collect(conn, table: str, column: str) -> list[tuple[str, int]]:
    """Return [(identifier, row_count)] for every non-IP value in the column.

    Grouped rather than row-by-row so the report names what is being removed
    instead of printing a count the operator has to trust.
    """
    try:
        rows = conn.execute(
            f"SELECT {column} AS v, COUNT(*) AS n FROM {table} "
            f"WHERE {column} IS NOT NULL GROUP BY {column}"
        ).fetchall()
    except Exception as exc:
        print(f"  {table}: skipped ({exc})")
        return []
    return [(r["v"], r["n"]) for r in rows if not is_ip(r["v"])]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apply", action="store_true", help="perform the deletion")
    args = parser.parse_args(argv or sys.argv[1:])

    conn = _get_connection()
    total = 0
    try:
        for table, column in TARGETS:
            offenders = collect(conn, table, column)
            if not offenders:
                print(f"  {table}: clean")
                continue
            for value, count in sorted(offenders, key=lambda x: -x[1]):
                print(f"  {table}.{column} = {value!r}: {count} rows")
                total += count
            if args.apply:
                placeholders = ",".join("?" for _ in offenders)
                conn.execute(
                    f"DELETE FROM {table} WHERE {column} IN ({placeholders})",
                    [v for v, _ in offenders],
                )
        if args.apply:
            conn.commit()
            print(f"\nDeleted {total} rows.")
        else:
            print(f"\n{total} rows would be deleted. Re-run with --apply.")
    finally:
        conn.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
