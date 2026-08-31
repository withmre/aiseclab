"""The honeypot NDJSON is the raw record of every observation PBQ1 rests on.

Its archive was empty and looked full. Two rotators act on `logs/honeypot/`:
the script below renames to `<stem>.<epoch>.ndjson`, and the logrotate unit uses
copytruncate, which leaves the events in `<stem>.<epoch>.ndjson.1` and a
zero-byte file at the name the archiver matched. So the archiver compressed
husks: 16 files of 48 bytes, which is gzip of an empty stream, while 6.4 GB of
real events sat unarchived. `if not dest.exists()` then made it permanent,
because the name had been "archived" already.
"""
from __future__ import annotations

import gzip
import re
from datetime import datetime, timedelta, timezone

import pytest

from scripts import archive_honeypot_logs as arch

# Derived from now, never pinned. These were the literals 1785405210 and
# 1750000000 with a comment claiming the first was "inside any sane retention
# window". It was, on the day it was written. `RETENTION_DAYS` is 7, so on
# 2026-08-06 that literal turned 8 days old and the suite went red on a
# calendar boundary rather than on a change. A fixture that encodes "recent"
# has to be recomputed, not remembered.
_NOW = datetime.now(timezone.utc)
RECENT_TS = int((_NOW - timedelta(days=1)).timestamp())
OLD_TS = int((_NOW - timedelta(days=arch.RETENTION_DAYS * 5)).timestamp())


@pytest.fixture()
def dirs(tmp_path, monkeypatch):
    logs = tmp_path / "honeypot"
    archive = tmp_path / "archive"
    logs.mkdir()
    monkeypatch.setattr(arch, "HONEYPOT_LOG_DIR", logs)
    monkeypatch.setattr(arch, "ARCHIVE_DIR", archive)
    return logs, archive


def test_the_rotated_pattern_matches_the_copytruncate_suffix():
    """The whole failure in one assertion."""
    assert arch._ROTATED_RE.match("wordpress.1785405210.ndjson.1")
    assert arch._ROTATED_RE.match("wordpress.1785405210.ndjson")
    assert arch._ROTATED_RE.match("adaptive_traps.1785405210.ndjson.7")
    assert not arch._ROTATED_RE.match("wordpress.ndjson")


def test_the_epoch_is_read_from_the_right_component():
    """`Path.stem` on `x.1785405210.ndjson.1` yields the rotation index, not the
    timestamp, so retention would have parsed `1` as an epoch."""
    match = arch._ROTATED_RE.match("wordpress.1785405210.ndjson.1")
    assert match.group("ts") == "1785405210"


def test_a_rotated_file_with_data_is_archived(dirs):
    logs, archive = dirs
    payload = b'{"ip":"1.2.3.4"}\n' * 500
    (logs / f"wordpress.{RECENT_TS}.ndjson.1").write_bytes(payload)

    arch.main()

    dest = archive / f"wordpress.{RECENT_TS}.ndjson.1.gz"
    assert dest.exists()
    assert gzip.decompress(dest.read_bytes()) == payload


def test_the_zero_byte_husk_is_skipped(dirs):
    """Archiving it is what produced 16 files of 48 bytes."""
    logs, archive = dirs
    (logs / f"wordpress.{RECENT_TS}.ndjson").write_bytes(b"")

    arch.main()

    assert not list(archive.glob("*.gz"))


def test_an_empty_archive_is_replaced_rather_than_trusted(dirs):
    """`if not dest.exists()` made a bad archive permanent: the husk was
    compressed first, and the real file rotating into that name was never
    written because a file already sat at the destination."""
    logs, archive = dirs
    archive.mkdir(parents=True, exist_ok=True)
    dest = archive / f"wordpress.{RECENT_TS}.ndjson.gz"
    with gzip.open(dest, "wb") as fh:
        fh.write(b"")
    assert dest.stat().st_size < 100

    payload = b'{"ip":"5.6.7.8"}\n' * 100
    (logs / f"wordpress.{RECENT_TS}.ndjson").write_bytes(payload)
    arch.main()

    assert gzip.decompress(dest.read_bytes()) == payload


def test_the_source_is_not_deleted_until_the_archive_accounts_for_it(dirs, monkeypatch):
    """Deleting on the strength of a write that was never verified is how a
    corrupt archive becomes the only copy."""
    logs, archive = dirs
    source = logs / f"wordpress.{OLD_TS}.ndjson.1"
    source.write_bytes(b'{"a":1}\n' * 50)
    # Simulate a truncated write: the archive exists but under-reports.
    monkeypatch.setattr(arch, "_gzip_uncompressed_size", lambda _p: 1)

    arch.main()

    assert source.exists()


def test_an_expired_source_is_deleted_once_verified(dirs):
    logs, archive = dirs
    source = logs / f"wordpress.{OLD_TS}.ndjson.1"
    payload = b'{"a":1}\n' * 50
    source.write_bytes(payload)

    arch.main()

    assert not source.exists()
    dest = archive / f"wordpress.{OLD_TS}.ndjson.1.gz"
    assert gzip.decompress(dest.read_bytes()) == payload


def test_a_fresh_source_is_kept_even_after_archiving(dirs):
    logs, _archive = dirs
    source = logs / f"wordpress.{RECENT_TS}.ndjson.1"
    source.write_bytes(b'{"a":1}\n')

    arch.main()

    assert source.exists()


def test_the_archive_outlives_the_raw_file(dirs):
    """The delete path had never fired because the pattern matched nothing.
    Correcting the pattern with a shared 7-day cutoff would have compressed
    6.6 GB of production evidence and then purged both copies on the same run:
    64 of the 65 rotations on the box predate that cutoff.
    """
    assert arch.ARCHIVE_RETENTION_DAYS > arch.RETENTION_DAYS * 10

    logs, archive = dirs
    source = logs / f"wordpress.{OLD_TS}.ndjson.1"
    payload = b'{"a":1}\n' * 50
    source.write_bytes(payload)

    arch.main()

    assert not source.exists(), "the bulky raw rotation should go"
    dest = archive / f"wordpress.{OLD_TS}.ndjson.1.gz"
    assert gzip.decompress(dest.read_bytes()) == payload, "the record must stay"


def test_archives_past_the_archive_retention_are_purged(dirs, monkeypatch):
    """The old retention parse split on the wrong dot and raised, so nothing in
    the archive directory was ever removed either."""
    monkeypatch.setattr(arch, "ARCHIVE_RETENTION_DAYS", 1)
    logs, archive = dirs
    archive.mkdir(parents=True, exist_ok=True)
    stale = archive / f"wordpress.{OLD_TS}.ndjson.1.gz"
    with gzip.open(stale, "wb") as fh:
        fh.write(b"old")
    fresh_ts = int(datetime.now(timezone.utc).timestamp())
    fresh = archive / f"wordpress.{fresh_ts}.ndjson.gz"
    with gzip.open(fresh, "wb") as fh:
        fh.write(b"new")

    arch.main()

    assert not stale.exists()
    assert fresh.exists()


def test_the_uncompressed_size_helper_reads_the_gzip_trailer(tmp_path):
    path = tmp_path / "x.gz"
    payload = b"x" * 4321
    with gzip.open(path, "wb") as fh:
        fh.write(payload)

    assert arch._gzip_uncompressed_size(path) == len(payload)
    assert arch._gzip_uncompressed_size(tmp_path / "missing.gz") is None
