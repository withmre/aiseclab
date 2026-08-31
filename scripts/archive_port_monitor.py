#!/usr/bin/env python3
"""Rotate the port-monitor NDJSON log when it grows past a threshold.

The port-monitor service appends in O_APPEND mode, so truncating the file in
place is safe; subsequent writes resume at the new end-of-file (0).

Must run as root (the live log is root-owned).
"""
from __future__ import annotations

import gzip
import os
import shutil
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

LOG = Path(os.getenv("PORT_MONITOR_LOG", str(Path(__file__).resolve().parents[1] / "logs" / "port_monitor.ndjson")))
ARCHIVE_DIR = LOG.parent / "archive"
THRESHOLD_BYTES = 50 * 1024 * 1024  # rotate above 50 MB
MAX_AGE_DAYS = 7


def main() -> int:
    if not LOG.exists():
        print(f"{LOG} does not exist — nothing to do")
        return 0

    size = LOG.stat().st_size
    if size < THRESHOLD_BYTES:
        print(f"{LOG} = {size/1024/1024:.1f} MB < {THRESHOLD_BYTES/1024/1024:.0f} MB threshold")
    else:
        ARCHIVE_DIR.mkdir(parents=True, exist_ok=True)
        ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        archive_path = ARCHIVE_DIR / f"port_monitor_{ts}.ndjson.gz"

        print(f"Archiving {size/1024/1024:.1f} MB → {archive_path}")
        with LOG.open("rb") as src, gzip.open(archive_path, "wb", compresslevel=6) as dst:
            shutil.copyfileobj(src, dst, length=1024 * 1024)
        os.truncate(LOG, 0)
        print(f"Truncated {LOG} (now 0 bytes)")

    cutoff_ts = (datetime.now(timezone.utc) - timedelta(days=MAX_AGE_DAYS)).timestamp()
    if ARCHIVE_DIR.exists():
        for old in ARCHIVE_DIR.glob("port_monitor_*.ndjson.gz"):
            if old.stat().st_mtime < cutoff_ts:
                old.unlink()
                print(f"Deleted old archive {old.name}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
