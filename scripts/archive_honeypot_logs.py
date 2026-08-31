#!/usr/bin/env python3
"""Archive and rotate honeypot NDJSON logs.

Compresses rotated files (*.TS.ndjson) in /var/log/honeypot/
to data/archive/honeypot/ as gzip, then deletes them if older
than RETENTION_DAYS.

Usage (daily cron at 03:00):
    0 3 * * * <user> /path/to/AISecLab/.venv/bin/python \
        /path/to/AISecLab/scripts/archive_honeypot_logs.py
"""
import gzip
import re
import shutil
import sys
from datetime import datetime, timezone, timedelta
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[1]
# Prefer the host-side bind-mount path; fall back to in-container path
_HOST_LOG_DIR = _REPO_ROOT / "logs" / "honeypot"
HONEYPOT_LOG_DIR = _HOST_LOG_DIR if _HOST_LOG_DIR.exists() else Path("/var/log/honeypot")
ARCHIVE_DIR = _REPO_ROOT / "data" / "archive" / "honeypot"
# How long the bulky uncompressed rotations stay on disk once a verified
# archive exists.
RETENTION_DAYS = 7
# How long the compressed archive is kept. This is deliberately NOT
# RETENTION_DAYS. The two were the same number while the archiver matched
# nothing, so the delete path never fired; the moment the pattern was corrected
# it would have compressed 6.6 GB and then purged both copies, because 64 of the
# 65 rotations on production predate a 7-day cutoff. The gzipped NDJSON is the
# only durable record of what the honeypot observed, so it outlives the raw file
# by design. Env-overridable for an operator who needs the space back.
#
# One year, not ten. The default was 3650 days until 2026-08-28, chosen when the
# only question in view was disk. These records carry third-party source
# addresses, which are personal data, so their retention has to be a period
# somebody is prepared to defend rather than the longest one that fits. A year
# covers the publication and review cycle the corpus exists for.
# LEGAL_AND_DATA_GOVERNANCE.md states this number and a test compares the two,
# so changing it here without changing it there fails.
ARCHIVE_RETENTION_DAYS = int(__import__("os").environ.get("AISEC_HONEYPOT_ARCHIVE_DAYS", "365"))
ACTIVE_LOG_MAX_MB = 100
# Matches rotated files like wordpress.1746780000.ndjson.
#
# The trailing `(\.\d+)?` is not cosmetic. Two rotators act on this directory:
# _rotate_active_if_needed below renames to `<stem>.<epoch>.ndjson`, and the
# logrotate unit uses copytruncate, which leaves the DATA in
# `<stem>.<epoch>.ndjson.1` and a zero-byte husk at the name this pattern used
# to match. The result was 16 archives of 48 bytes (gzip of an empty stream)
# while 6.4 GB of real events sat unarchived.
_ROTATED_RE = re.compile(r"^(?P<stem>.+)\.(?P<ts>\d{9,10})\.ndjson(?:\.\d+)?$")
# Active log stems (files that should be proactively rotated when too large)
_ACTIVE_LOGS = ["wordpress.ndjson", "session_sequences.ndjson", "adaptive_traps.ndjson"]


def _gzip_uncompressed_size(path: Path) -> int | None:
    """Uncompressed byte count of a gzip member, from its ISIZE trailer.

    O(1) instead of a full decompress, which matters because this runs nightly
    over ~65 files of ~100 MB. ISIZE is stored modulo 2**32, so this is exact
    only below 4 GiB; the honeypot rotates at 100 MB so that bound is never
    approached. Returns None when the file is unreadable or too short to carry
    a trailer, which the caller treats as "not verified".
    """
    try:
        if path.stat().st_size < 18:  # header + trailer of an empty member
            return None
        with path.open("rb") as fh:
            fh.seek(-4, 2)
            return int.from_bytes(fh.read(4), "little")
    except OSError:
        return None


def _rotate_active_if_needed() -> int:
    """Proactively rotate active NDJSON logs that exceed ACTIVE_LOG_MAX_MB."""
    rotated = 0
    for name in _ACTIVE_LOGS:
        p = HONEYPOT_LOG_DIR / name
        if not p.exists():
            continue
        size_mb = p.stat().st_size / (1024 * 1024)
        if size_mb > ACTIVE_LOG_MAX_MB:
            stem = p.stem  # e.g. "wordpress"
            ts = int(__import__("time").time())
            dest = p.parent / f"{stem}.{ts}.ndjson"
            p.rename(dest)
            rotated += 1
            print(f"Rotated active log: {name} ({size_mb:.1f} MB) → {dest.name}")
    return rotated


def main() -> None:
    ARCHIVE_DIR.mkdir(parents=True, exist_ok=True)
    cutoff = datetime.now(timezone.utc) - timedelta(days=RETENTION_DAYS)
    archived = 0
    deleted = 0

    if not HONEYPOT_LOG_DIR.exists():
        print(f"Honeypot log dir not found: {HONEYPOT_LOG_DIR}")
        sys.exit(0)
    print(f"Honeypot log dir: {HONEYPOT_LOG_DIR}")

    _rotate_active_if_needed()

    skipped_empty = 0
    unverified = 0

    for f in sorted(HONEYPOT_LOG_DIR.iterdir()):
        match = _ROTATED_RE.match(f.name)
        if not match:
            continue  # skip active logs (wordpress.ndjson etc.)

        try:
            source_size = f.stat().st_size
        except OSError:
            continue
        if source_size == 0:
            # The copytruncate husk. Archiving it is what produced the 48-byte
            # files that made the archive look populated while holding nothing.
            skipped_empty += 1
            continue

        try:
            file_ts = datetime.fromtimestamp(int(match.group("ts")), tz=timezone.utc)
        except (ValueError, OSError):
            continue

        dest = ARCHIVE_DIR / (f.name + ".gz")
        # Re-archive when the existing copy does not account for every source
        # byte. The old `if not dest.exists()` guard made a bad archive
        # permanent: once an empty husk had been compressed under a name, the
        # real file rotating into that name was never written.
        if _gzip_uncompressed_size(dest) != source_size:
            tmp = dest.with_suffix(dest.suffix + ".part")
            with f.open("rb") as src_f, gzip.open(tmp, "wb") as gz_f:
                shutil.copyfileobj(src_f, gz_f)
            tmp.replace(dest)
            archived += 1

        verified = _gzip_uncompressed_size(dest) == source_size
        if not verified:
            unverified += 1
            print(f"WARNING: archive of {f.name} does not match source size, keeping raw file")
            continue

        # Only now is deleting the source safe.
        if file_ts < cutoff:
            f.unlink(missing_ok=True)
            deleted += 1

    # Purge archives beyond the (much longer) archive retention.
    archive_cutoff = datetime.now(timezone.utc) - timedelta(days=ARCHIVE_RETENTION_DAYS)
    purged = 0
    for gz in ARCHIVE_DIR.glob("*.gz"):
        match = _ROTATED_RE.match(gz.name[: -len(".gz")])
        if not match:
            continue
        try:
            file_ts = datetime.fromtimestamp(int(match.group("ts")), tz=timezone.utc)
        except (ValueError, OSError):
            continue
        if file_ts < archive_cutoff:
            gz.unlink(missing_ok=True)
            purged += 1

    print(
        f"Honeypot log archive: {archived} compressed, {deleted} raw files deleted, "
        f"{purged} archives purged, {skipped_empty} empty husks skipped, "
        f"{unverified} unverified"
    )


if __name__ == "__main__":
    main()
