"""Tests: create_sqlite_snapshot against a WAL database with pending frames.

This file used to assert that the source of create_sqlite_snapshot contained
the string "wal_checkpoint", that it used FULL mode, and that it appeared
before the .backup() call. Those three assertions pinned a production defect
in place: the checkpoint ran on a mode=ro connection, which cannot write the
main database file, so SQLite raised OperationalError("disk I/O error")
whenever the WAL held pending frames. The behavioural test that sat beside
them built its fixture with a plain sqlite3.connect(), which defaults to
journal_mode=delete, so it never had a WAL and never exercised the path that
was failing four times a day in production.

The lesson is the reason these tests are now written the way they are: assert
what the snapshot does to a database shaped like the real one, never what the
function's source text looks like.
"""
from __future__ import annotations

import sqlite3

import pytest

from scripts.backup_sqlite import create_sqlite_snapshot


def _wal_source(db_path):
    """A WAL database holding uncheckpointed frames, with the writer still open.

    The connection is returned open on purpose. SQLite checkpoints on the last
    connection close, so closing the writer here would empty the WAL and hand
    the test back the very fixture that hid the bug.
    """
    conn = sqlite3.connect(str(db_path))
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("CREATE TABLE items (name TEXT)")
    conn.executemany(
        "INSERT INTO items VALUES (?)", [(f"row-{i}",) for i in range(2000)]
    )
    conn.commit()
    assert db_path.with_name(db_path.name + "-wal").stat().st_size > 0, \
        "fixture is not exercising the WAL path"
    return conn


class TestSnapshotOverWal:
    def test_snapshot_succeeds_with_pending_wal_frames(self, tmp_path):
        """The failure that broke production: a non-empty WAL must not raise.

        Before the fix this raised OperationalError("disk I/O error") on the
        checkpoint, one second in, before any data was copied.
        """
        db_path = tmp_path / "source.db"
        backup_dir = tmp_path / "backups"
        backup_dir.mkdir()
        writer = _wal_source(db_path)
        try:
            result = create_sqlite_snapshot(db_path, backup_dir)
        finally:
            writer.close()

        assert result.exists()
        snap = sqlite3.connect(str(result))
        try:
            assert snap.execute("SELECT COUNT(*) FROM items").fetchone()[0] == 2000
            assert snap.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        finally:
            snap.close()

    def test_snapshot_succeeds_under_a_concurrent_writer(self, tmp_path):
        """A write transaction open elsewhere must not fail the backup.

        Production's midnight run overlaps the log centraliser's heaviest
        ingest of the day, so this is the real shape of the contention.
        """
        db_path = tmp_path / "source.db"
        backup_dir = tmp_path / "backups"
        backup_dir.mkdir()
        writer = _wal_source(db_path)
        holder = sqlite3.connect(str(db_path), isolation_level=None)
        try:
            holder.execute("BEGIN IMMEDIATE")
            holder.execute("INSERT INTO items VALUES ('uncommitted')")
            result = create_sqlite_snapshot(db_path, backup_dir)
            holder.rollback()
        finally:
            holder.close()
            writer.close()

        snap = sqlite3.connect(str(result))
        try:
            assert snap.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
            # The snapshot is a committed view: the open transaction is absent.
            assert snap.execute(
                "SELECT COUNT(*) FROM items WHERE name = 'uncommitted'"
            ).fetchone()[0] == 0
        finally:
            snap.close()

    def test_snapshot_does_not_checkpoint_the_source(self, tmp_path):
        """The backup must leave production alone, WAL included.

        This is the regression guard. Any future attempt to checkpoint from
        the snapshot path either fails outright on the read-only handle, or,
        if someone "fixes" that by opening read-write, silently mutates the
        database a backup exists to protect. Both are caught here.
        """
        db_path = tmp_path / "source.db"
        backup_dir = tmp_path / "backups"
        backup_dir.mkdir()
        wal_path = db_path.with_name(db_path.name + "-wal")
        writer = _wal_source(db_path)
        try:
            before = wal_path.stat().st_size
            create_sqlite_snapshot(db_path, backup_dir)
            assert wal_path.stat().st_size == before, \
                "the snapshot checkpointed the production WAL"
        finally:
            writer.close()

    def test_missing_database_still_raises(self, tmp_path):
        backup_dir = tmp_path / "backups"
        backup_dir.mkdir()
        with pytest.raises(FileNotFoundError):
            create_sqlite_snapshot(tmp_path / "absent.db", backup_dir)


class TestSnapshotBasics:
    def test_backup_created_successfully(self, tmp_path):
        """Snapshot file is created and contains the source data."""
        db_path = tmp_path / "source.db"
        backup_dir = tmp_path / "backups"
        backup_dir.mkdir()

        conn = sqlite3.connect(str(db_path))
        conn.execute("CREATE TABLE items (name TEXT)")
        conn.execute("INSERT INTO items VALUES ('test_value')")
        conn.commit()
        conn.close()

        result = create_sqlite_snapshot(db_path, backup_dir)

        assert result.exists()
        assert result.suffix == ".db"

        backup_conn = sqlite3.connect(str(result))
        try:
            row = backup_conn.execute("SELECT name FROM items").fetchone()
        finally:
            backup_conn.close()
        assert row is not None
        assert row[0] == "test_value"
