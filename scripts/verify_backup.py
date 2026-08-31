#!/usr/bin/env python3
"""Prove a SQLite backup is actually restorable, not just uploaded.

Neither gzip nor a sha256 checksum can tell you the database inside is sound:
both are byte-perfect on a backup taken from a source that was already
corrupt. This is the check the project's two production SQLite corruption
incidents (2026-07-25 and 2026-08-06) never had run against a backup before
anyone trusted it. `backup_sqlite.py` calls this on every snapshot before it
ships or prunes anything; this file also runs standalone against a downloaded
Discord chunk set or any archive, for a manual restore drill.

Usage:
    python scripts/verify_backup.py backups/defensestack-20260808T012813Z.db.gz
    python scripts/verify_backup.py --json data/defensestack.db
"""
from __future__ import annotations

import argparse
import gzip
import json
import shutil
import sqlite3
import sys
import tempfile
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path


@dataclass(frozen=True)
class VerificationReport:
    ok: bool
    integrity_check: str
    quick_check: str
    foreign_key_violations: int
    table_counts: dict[str, int] = field(default_factory=dict)
    checked_at: str = ""
    error: str | None = None


def _open_readonly(db_path: Path) -> sqlite3.Connection:
    return sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=30)


def verify_sqlite_file(db_path: Path) -> VerificationReport:
    """Integrity check an already-decompressed SQLite file.

    Never raises: a corrupt or unopenable file is a report with ok=False, not
    an exception, so a caller (the nightly backup job, a human doing a drill)
    can always act on the result without a try/except of its own.

    foreign_key_violations is reported but does NOT gate `ok`; the live
    production DB carries 150 pre-existing orphaned experiment_metrics rows
    (measured 2026-08-08) that are a data-lineage question, not corruption;
    gating on it would fail every verification until that is separately
    triaged. `PRAGMA integrity_check` / `quick_check` catch page-level and
    b-tree corruption, which is what a bad backup actually looks like.
    """
    checked_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    try:
        conn = _open_readonly(db_path)
    except sqlite3.Error as exc:
        return VerificationReport(
            ok=False, integrity_check="unopenable", quick_check="unopenable",
            foreign_key_violations=-1, checked_at=checked_at, error=str(exc),
        )
    try:
        try:
            integrity_rows = conn.execute("PRAGMA integrity_check").fetchall()
            integrity = integrity_rows[0][0] if integrity_rows else "no_result"
            quick_row = conn.execute("PRAGMA quick_check").fetchone()
            quick = quick_row[0] if quick_row else "no_result"
            fk_violations = len(conn.execute("PRAGMA foreign_key_check").fetchall())
        except sqlite3.Error as exc:
            return VerificationReport(
                ok=False, integrity_check="error", quick_check="error",
                foreign_key_violations=-1, checked_at=checked_at, error=str(exc),
            )

        table_counts: dict[str, int] = {}
        tables = [
            row[0]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' "
                "AND name NOT LIKE 'sqlite_%' ORDER BY name"
            ).fetchall()
        ]
        for table in tables:
            try:
                count = conn.execute(f'SELECT COUNT(*) FROM "{table}"').fetchone()[0]
                table_counts[table] = int(count)
            except sqlite3.Error:
                # An unreadable table IS a corruption signal; record it as -1
                # rather than silently dropping it from the report.
                table_counts[table] = -1

        ok = integrity == "ok" and quick == "ok" and all(
            c >= 0 for c in table_counts.values()
        )
        return VerificationReport(
            ok=ok, integrity_check=integrity, quick_check=quick,
            foreign_key_violations=fk_violations, table_counts=table_counts,
            checked_at=checked_at,
        )
    finally:
        conn.close()


def verify_backup_archive(archive_path: Path) -> VerificationReport:
    """Verify a .db or .db.gz backup file, decompressing to a scratch temp
    file first when gzipped. The temp file is always cleaned up."""
    archive_path = Path(archive_path)
    checked_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    if not archive_path.exists():
        return VerificationReport(
            ok=False, integrity_check="missing", quick_check="missing",
            foreign_key_violations=-1, checked_at=checked_at,
            error=f"archive not found: {archive_path}",
        )
    if archive_path.suffix != ".gz":
        return verify_sqlite_file(archive_path)

    with tempfile.TemporaryDirectory(prefix="aisec-backup-verify-") as tmp_dir:
        extracted = Path(tmp_dir) / archive_path.with_suffix("").name
        try:
            with gzip.open(archive_path, "rb") as src, extracted.open("wb") as dst:
                shutil.copyfileobj(src, dst, length=1024 * 1024)
        except OSError as exc:
            return VerificationReport(
                ok=False, integrity_check="undecompressable",
                quick_check="undecompressable", foreign_key_violations=-1,
                checked_at=checked_at, error=str(exc),
            )
        return verify_sqlite_file(extracted)


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path, help="path to a .db or .db.gz backup file")
    parser.add_argument("--json", action="store_true", help="print compact JSON (default: indented)")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv if argv is not None else sys.argv[1:])
    report = verify_backup_archive(args.archive)
    print(json.dumps(asdict(report), sort_keys=True, indent=None if args.json else 2))
    return 0 if report.ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
