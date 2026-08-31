#!/usr/bin/env python3
"""Create a coherent, verified, locally retained SQLite backup.

The production database runs in WAL mode, so copying defensestack.db directly
can miss WAL pages. This script uses sqlite3.Connection.backup(), compresses the
snapshot, verifies it, and prunes local retention.

It does not send the database anywhere. An earlier version chunked the archive
to a Discord webhook; that path was removed on governance grounds, because it put
a full copy of a database of real attack traffic in a third party's hands with no
retention or erasure control. Moving a copy off the host is now the operator's
job, pulled to a trusted machine rather than pushed to a chat channel. The text
alerts below stay: they carry a sha256 and row counts, not the data itself.
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import os
import shutil
import sqlite3
import sys
import time
import uuid
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from urllib import error as urllib_error
from urllib import request as urllib_request

# Needed to import the sibling scripts/ module below regardless of how this
# file is invoked: systemd runs it as `python scripts/backup_sqlite.py`
# (sys.path[0] becomes scripts/, not the project root), while pytest imports
# it as `from scripts import backup_sqlite` (project root already on path).
# The insert is a no-op in the second case.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from scripts.verify_backup import VerificationReport, verify_sqlite_file  # noqa: E402

DEFAULT_DB_PATH = Path("data/defensestack.db")
DEFAULT_BACKUP_DIR = Path("backups")
_LOG_DISK_WARN_BYTES = int(os.getenv("AISEC_LOG_DISK_WARN_GB", "15")) * 1024 ** 3


@dataclass(frozen=True)
class BackupResult:
    db_backup: Path
    archive: Path
    sha256: str
    bytes: int
    created_at: str
    verification: VerificationReport | None = None


class BackupVerificationError(RuntimeError):
    """Raised when a freshly taken snapshot fails PRAGMA integrity_check.

    Carries the report and the path to the (uncompressed, unpruned) bad
    snapshot, which is deliberately left on disk for forensics rather than
    cleaned up: a corruption event is exactly the moment you do not want to
    delete evidence.
    """

    def __init__(self, report: VerificationReport, db_backup: Path):
        self.report = report
        self.db_backup = db_backup
        super().__init__(f"backup verification failed: integrity_check={report.integrity_check}")


def utc_stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for block in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def create_sqlite_snapshot(db_path: Path, backup_dir: Path, prefix: str = "defensestack") -> Path:
    if not db_path.exists():
        raise FileNotFoundError(f"SQLite database not found: {db_path}")
    backup_dir.mkdir(parents=True, exist_ok=True)
    backup_path = backup_dir / f"{prefix}-{utc_stamp()}.db"
    tmp_path = backup_path.with_suffix(".db.tmp")
    if tmp_path.exists():
        tmp_path.unlink()

    # Read-only, so a backup can never write to production.
    #
    # There used to be a PRAGMA wal_checkpoint(FULL) here, meant to flush the
    # WAL into the main file "so the snapshot is consistent". It did the
    # opposite. A checkpoint has to write the main database file, which a
    # mode=ro handle cannot do, so SQLite raised OperationalError("disk I/O
    # error") whenever the WAL held pending frames, and returned (0, 0, 0)
    # only when the WAL happened to be empty. Production won that race about
    # three runs in four and lost every midnight one, because logrotate's
    # postrotate starts the log centraliser on the freshly rotated NDJSON five
    # minutes before the backup timer fires.
    #
    # The checkpoint was never needed. Connection.backup() reads through the
    # WAL and produces a consistent snapshot on its own, including while
    # another connection holds a write transaction.
    src = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=30)
    try:
        dst = sqlite3.connect(str(tmp_path), timeout=30)
        try:
            src.backup(dst)
        finally:
            dst.close()
    finally:
        src.close()

    tmp_path.replace(backup_path)
    return backup_path


def gzip_file(path: Path, remove_source: bool = False) -> Path:
    archive_path = path.with_suffix(path.suffix + ".gz")
    tmp_path = archive_path.with_suffix(archive_path.suffix + ".tmp")
    if tmp_path.exists():
        tmp_path.unlink()
    with path.open("rb") as src, gzip.open(tmp_path, "wb", compresslevel=6) as dst:
        shutil.copyfileobj(src, dst, length=1024 * 1024)
    tmp_path.replace(archive_path)
    if remove_source:
        path.unlink(missing_ok=True)
    return archive_path


def create_backup(
    db_path: Path = DEFAULT_DB_PATH,
    backup_dir: Path = DEFAULT_BACKUP_DIR,
    prefix: str = "defensestack",
    remove_uncompressed: bool = True,
) -> BackupResult:
    """Take a snapshot, verify it, then compress it. In that order.

    Verification runs on the raw snapshot, before gzip and before anything
    downstream (upload, prune) ever sees it: shipping or rotating around a
    backup nobody has confirmed is restorable defeats the point of having one.
    Raises BackupVerificationError rather than returning a bad BackupResult,
    so a caller cannot accidentally treat a failed verification as success by
    forgetting to check a field.
    """
    db_backup = create_sqlite_snapshot(db_path, backup_dir, prefix=prefix)
    report = verify_sqlite_file(db_backup)
    if not report.ok:
        raise BackupVerificationError(report, db_backup)
    archive = gzip_file(db_backup, remove_source=remove_uncompressed)
    return BackupResult(
        db_backup=db_backup,
        archive=archive,
        sha256=sha256_file(archive),
        bytes=archive.stat().st_size,
        created_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
        verification=report,
    )


def _check_log_disk_usage(logs_dir: Path | None = None) -> None:
    """Post a Discord alert if the logs directory exceeds AISEC_LOG_DISK_WARN_GB."""
    webhook_url = _discord_webhook_url()
    if not webhook_url:
        return
    target = logs_dir or Path("logs")
    if not target.exists():
        return
    try:
        total = sum(
            f.stat().st_size
            for f in target.rglob("*")
            if f.is_file()
        )
    except OSError:
        return
    if total <= _LOG_DISK_WARN_BYTES:
        return
    gb = total / 1024 ** 3
    threshold_gb = _LOG_DISK_WARN_BYTES / 1024 ** 3
    msg = (
        f"⚠️ DISK_WARNING: logs/ = {gb:.1f} GB exceeds threshold {threshold_gb:.0f} GB. "
        f"Logrotate may be stuck. Check the logs/ directory immediately."
    )
    payload = json.dumps({"content": msg[:1900]}).encode("utf-8")
    req = urllib_request.Request(
        webhook_url,
        data=payload,
        headers={"Content-Type": "application/json", "User-Agent": "AISecLab-DB-Backup/1.0"},
        method="POST",
    )
    try:
        with urllib_request.urlopen(req, timeout=15):
            pass
    except Exception:
        pass


def prune_backups(backup_dir: Path, prefix: str = "defensestack", keep: int = 14) -> list[Path]:
    if keep <= 0 or not backup_dir.exists():
        return []
    candidates = [
        p
        for p in backup_dir.glob(f"{prefix}-*")
        if p.is_file() and not p.name.endswith(".tmp") and ".part" not in p.name
    ]
    candidates.sort(key=lambda p: p.stat().st_mtime, reverse=True)
    removed: list[Path] = []
    for old in candidates[keep:]:
        old.unlink(missing_ok=True)
        removed.append(old)
    return removed


def _discord_webhook_url() -> str:
    return os.getenv("DISCORD_WEBHOOK_URL", "").strip()


def _send_backup_alert(message: str, severity: str) -> None:
    """Best-effort alert on a backup problem. Never raises: a broken alert
    path must not mask the original failure or crash the backup job itself.

    Before this, a broken backup pipeline failed silently: the systemd unit
    had no OnFailure=, and a missing webhook or a chunk-count overflow just
    printed to a log nobody was tailing and exited. Tries the shared
    severity-routed alert helper first (so DISCORD_WEBHOOK_URL_CRITICAL is
    honoured when configured); falls back to a raw POST so this still works
    even if defensestack.alerting itself is unimportable.
    """
    try:
        from defensestack.alerting import send_alert
        if send_alert(message, key=f"db_backup_{severity}", severity=severity):
            return
        # send_alert returned False: no webhook, an HTTP failure, or its 1h
        # per-key cooldown. Falling through to the raw POST retries the first
        # two and can duplicate on the third. Deliberate: the backup cadence
        # is 6h so a cooldown collision is practically unreachable, and for a
        # data-loss alert a duplicate is a far better failure mode than
        # silence.
    except Exception:
        pass

    webhook_url = (
        os.getenv(f"DISCORD_WEBHOOK_URL_{severity.upper()}")
        or os.getenv("DISCORD_WEBHOOK_URL")
        or ""
    ).strip()
    if not webhook_url:
        return
    try:
        payload = json.dumps({"content": message[:1900]}).encode("utf-8")
        req = urllib_request.Request(
            webhook_url,
            data=payload,
            headers={"Content-Type": "application/json", "User-Agent": "AISecLab-DB-Backup/1.0"},
            method="POST",
        )
        with urllib_request.urlopen(req, timeout=10):
            pass
    except Exception:
        pass




def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Back up the DefenseStack SQLite DB locally, verified.")
    parser.add_argument("--db", type=Path, default=DEFAULT_DB_PATH)
    parser.add_argument("--backup-dir", type=Path, default=DEFAULT_BACKUP_DIR)
    parser.add_argument("--prefix", default="defensestack")
    parser.add_argument("--prune", type=int, default=14, help="number of archives to retain locally")
    parser.add_argument("--keep-uncompressed", action="store_true")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    # `argv or sys.argv[1:]` would silently fall through to sys.argv on an
    # explicit empty list (main([]) is a valid "no args" call, and [] is
    # falsy). Use an explicit None check instead.
    args = parse_args(argv if argv is not None else sys.argv[1:])
    stage = "snapshot"
    try:
        result = create_backup(
            db_path=args.db,
            backup_dir=args.backup_dir,
            prefix=args.prefix,
            remove_uncompressed=not args.keep_uncompressed,
        )
        stage = "post-verify"
        removed = prune_backups(args.backup_dir, prefix=args.prefix, keep=args.prune)
        print(
            json.dumps(
                {
                    "archive": str(result.archive),
                    "bytes": result.bytes,
                    "sha256": result.sha256,
                    "integrity_check": result.verification.integrity_check if result.verification else None,
                    "pruned": [str(p) for p in removed],
                },
                sort_keys=True,
            )
        )
        stage = "disk-check"
        _check_log_disk_usage()
        return 0
    except BackupVerificationError as exc:
        detail = (
            f"integrity_check={exc.report.integrity_check} "
            f"quick_check={exc.report.quick_check} "
            f"error={exc.report.error or 'n/a'}; "
            f"raw snapshot kept at {exc.db_backup} for forensics, nothing pruned or uploaded"
        )
        _send_backup_alert(f"DB_BACKUP_FAILED [verify]: {detail}", "critical")
        print(
            json.dumps(
                {"error": "backup failed verification", "report": asdict(exc.report)},
                sort_keys=True, default=str,
            ),
            file=sys.stderr,
        )
        return 1
    except (OSError, sqlite3.Error, RuntimeError, ValueError, urllib_error.URLError) as exc:
        _send_backup_alert(f"DB_BACKUP_FAILED [{stage}]: {exc}", "critical")
        print(json.dumps({"error": str(exc)}, sort_keys=True), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
