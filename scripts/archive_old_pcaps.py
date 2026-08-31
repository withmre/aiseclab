#!/usr/bin/env python3
"""
Axe 6.2: Compress and archive PCAPs older than N days.

Usage:
    python scripts/archive_old_pcaps.py             # archive PCAPs > 7 days old
    python scripts/archive_old_pcaps.py --days 3    # more aggressive
    python scripts/archive_old_pcaps.py --dry-run   # preview only

Cron (daily at 02:00). Log under the repo, which the service account owns; /var/log is
root-owned on a stock Debian and the redirect fails before Python runs:
    0 2 * * * cd /path/to/AISecLab && .venv/bin/python scripts/archive_old_pcaps.py >> /path/to/AISecLab/logs/cron.log 2>&1
"""

from __future__ import annotations

import argparse
import gzip
import shutil
import time
from datetime import datetime, timezone
from pathlib import Path

PCAP_DIR = Path("logs/pcap")
ARCHIVE_DIR = Path("data/archive/pcap")
MAX_AGE_DAYS = 7


def ts() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def compress_pcap(src: Path, dst: Path) -> int:
    """Gzip-compress src → dst. Returns compressed size in bytes."""
    dst.parent.mkdir(parents=True, exist_ok=True)
    with src.open("rb") as f_in, gzip.open(str(dst), "wb", compresslevel=6) as f_out:
        shutil.copyfileobj(f_in, f_out)
    return dst.stat().st_size


def archive_old_pcaps(pcap_dir: Path, archive_dir: Path, max_age_days: int, dry_run: bool) -> dict:
    if not pcap_dir.exists():
        print(f"[{ts()}] PCAP dir {pcap_dir} does not exist. Nothing to archive.")
        return {"archived": 0, "skipped": 0, "errors": 0, "bytes_freed": 0}

    cutoff = time.time() - max_age_days * 86400
    archived = skipped = errors = 0
    bytes_freed = 0

    for pcap_file in sorted(pcap_dir.glob("*.pcap")):
        age_days = (time.time() - pcap_file.stat().st_mtime) / 86400
        if pcap_file.stat().st_mtime >= cutoff:
            print(f"[{ts()}] SKIP  {pcap_file.name} ({age_days:.1f}d old — below threshold)")
            skipped += 1
            continue

        archive_path = archive_dir / (pcap_file.name + ".gz")
        if archive_path.exists():
            print(f"[{ts()}] SKIP  {pcap_file.name} (already archived)")
            skipped += 1
            continue

        original_size = pcap_file.stat().st_size
        if dry_run:
            print(f"[{ts()}] DRY   {pcap_file.name} ({age_days:.1f}d, {original_size // 1024}KB) → {archive_path}")
            archived += 1
            continue

        try:
            compressed_size = compress_pcap(pcap_file, archive_path)
            ratio = round(original_size / max(compressed_size, 1), 1)
            print(
                f"[{ts()}] ARCH  {pcap_file.name} "
                f"({original_size // 1024}KB → {compressed_size // 1024}KB, {ratio}x)"
            )
            pcap_file.unlink()
            bytes_freed += original_size - compressed_size
            archived += 1
        except Exception as exc:
            print(f"[{ts()}] ERROR {pcap_file.name}: {exc}")
            # Remove incomplete archive if it was created
            if archive_path.exists():
                archive_path.unlink()
            errors += 1

    print(
        f"[{ts()}] Done: {archived} archived, {skipped} skipped, {errors} errors, "
        f"{bytes_freed // (1024 * 1024)}MB freed."
    )
    return {"archived": archived, "skipped": skipped, "errors": errors, "bytes_freed": bytes_freed}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Archive old PCAP files")
    parser.add_argument("--days", type=int, default=MAX_AGE_DAYS, help="Archive PCAPs older than N days")
    parser.add_argument("--pcap-dir", default=str(PCAP_DIR), dest="pcap_dir")
    parser.add_argument("--archive-dir", default=str(ARCHIVE_DIR), dest="archive_dir")
    parser.add_argument("--dry-run", action="store_true", dest="dry_run")
    args = parser.parse_args()
    archive_old_pcaps(Path(args.pcap_dir), Path(args.archive_dir), args.days, args.dry_run)
