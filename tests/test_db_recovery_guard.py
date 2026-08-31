"""Guards around automatic SQLite recovery.

Covers the three defects exposed by the 2026-07-25 production incident:
compressed backups were ignored, nothing bounded the restore loop, and the
test suite shared the live database.
"""
import gzip
import os
import shutil
import sqlite3
import threading

import pytest

import defensestack.database as db
from project_paths import DATA_DIR


def _drain_recovery_threads(timeout: float = 60.0) -> None:
    """Join any leaked `db-recovery` daemon thread before a test installs its
    own DB globals.

    `handle_execute_malformed` spawns a fire-and-forget recovery thread that
    reads the module-level DB_PATH / _RECOVERY_TIMESTAMPS at run time.
    test_database.py runs immediately before this file and can leak one; if it
    executes after this fixture has repointed those globals, it quarantines the
    fixture database and drives the veto, failing the test. Harmless in
    production (single process, one real DB); a test-isolation hazard here. It
    only surfaced on the VPS gate, where timing differs (root, shared DB).
    """
    deadline = db._time.monotonic() + timeout
    for thread in list(threading.enumerate()):
        if thread.name == "db-recovery" and thread.is_alive():
            thread.join(max(0.1, deadline - db._time.monotonic()))


def _make_db(path, sentinel):
    conn = sqlite3.connect(path)
    conn.execute("CREATE TABLE sentinel (value TEXT)")
    conn.execute("INSERT INTO sentinel(value) VALUES (?)", (sentinel,))
    conn.commit()
    conn.close()


def _gzip(path):
    archive = path.with_suffix(path.suffix + ".gz")
    with path.open("rb") as src, gzip.open(archive, "wb") as dst:
        shutil.copyfileobj(src, dst)
    path.unlink()
    return archive


@pytest.fixture
def recovery_env(tmp_path, monkeypatch):
    # Quiesce any leaked recovery thread, then block new spawns for the test's
    # duration, so a background restore can never read this test's monkeypatched
    # globals mid-flight. Order matters: drain BEFORE repointing the globals.
    _drain_recovery_threads()
    backup_dir = tmp_path / "backups"
    backup_dir.mkdir()
    monkeypatch.setattr(db, "DATA_DIR", tmp_path)
    monkeypatch.setattr(db, "BACKUPS_DIR", backup_dir)
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "defensestack.db")
    monkeypatch.setattr(db, "_RECOVERY_TIMESTAMPS", [])
    # Rate-limit any handle_execute_malformed a lingering thread might call, so
    # it cannot spawn a fresh db-recovery during the test.
    monkeypatch.setattr(db, "_MALFORMED_LAST_TS", db._time.monotonic())
    monkeypatch.setattr(db, "send_alert", lambda *a, **k: True)
    return tmp_path, backup_dir


class TestCompressedBackups:
    def test_gzipped_archive_is_a_recovery_candidate(self, recovery_env):
        _, backup_dir = recovery_env
        plain = backup_dir / "defensestack-2026-07-25.db"
        _make_db(plain, "from-gz")
        archive = _gzip(plain)

        assert archive in db._backup_candidates()

    def test_recovery_restores_from_a_gzipped_archive(self, recovery_env):
        tmp_path, backup_dir = recovery_env
        db.DB_PATH.write_text("not-a-sqlite-db", encoding="utf-8")
        plain = backup_dir / "defensestack-2026-07-25.db"
        _make_db(plain, "from-gz")
        _gzip(plain)

        restored = db._restore_database_from_backup()

        assert restored is not None and restored.suffix == ".gz"
        conn = sqlite3.connect(db.DB_PATH)
        try:
            assert conn.execute("SELECT value FROM sentinel").fetchone()[0] == "from-gz"
        finally:
            conn.close()

    def test_a_fresher_archive_outranks_an_older_plain_backup(self, recovery_env):
        _, backup_dir = recovery_env
        old_plain = backup_dir / "defensestack-2026-07-24.db"
        _make_db(old_plain, "stale")
        fresh = backup_dir / "defensestack-20260725T013149Z.db"
        _make_db(fresh, "fresh")
        archive = _gzip(fresh)
        os.utime(old_plain, (1_000_000, 1_000_000))
        os.utime(archive, (2_000_000, 2_000_000))

        assert db._backup_candidates()[0] == archive

    def test_a_corrupt_archive_is_skipped_without_quarantining(self, recovery_env):
        tmp_path, backup_dir = recovery_env
        db.DB_PATH.write_text("not-a-sqlite-db", encoding="utf-8")
        (backup_dir / "defensestack-2026-07-25.db.gz").write_bytes(b"not-gzip-at-all")

        assert db._restore_database_from_backup() is None
        assert not list(tmp_path.glob("defensestack.corrupt.*.db"))
        assert not list(tmp_path.glob("defensestack.restore.*.tmp"))


class TestCircuitBreaker:
    def test_recovery_stops_once_the_hourly_budget_is_spent(self, recovery_env, monkeypatch):
        tmp_path, backup_dir = recovery_env
        _make_db(backup_dir / "defensestack-2026-07-25.db", "backup")
        db.DB_PATH.write_text("not-a-sqlite-db", encoding="utf-8")
        now = db._time.monotonic()
        monkeypatch.setattr(db, "_RECOVERY_MAX_PER_WINDOW", 2)
        db._RECOVERY_TIMESTAMPS.extend([now - 10, now - 5])

        assert db._restore_database_from_backup() is None
        assert not list(tmp_path.glob("defensestack.corrupt.*.db"))

    def test_the_breaker_alerts_when_it_opens(self, recovery_env, monkeypatch):
        sent = []
        monkeypatch.setattr(db, "send_alert", lambda msg, **kw: sent.append((msg, kw)) or True)
        monkeypatch.setattr(db, "_RECOVERY_MAX_PER_WINDOW", 1)
        db._RECOVERY_TIMESTAMPS.append(db._time.monotonic())

        db._restore_database_from_backup()

        assert sent and sent[0][1]["severity"] == "critical"

    def test_restores_outside_the_window_do_not_count(self, recovery_env, monkeypatch):
        tmp_path, backup_dir = recovery_env
        _make_db(backup_dir / "defensestack-2026-07-25.db", "backup")
        db.DB_PATH.write_text("not-a-sqlite-db", encoding="utf-8")
        monkeypatch.setattr(db, "_RECOVERY_MAX_PER_WINDOW", 1)
        db._RECOVERY_TIMESTAMPS.append(
            db._time.monotonic() - db._RECOVERY_WINDOW_SECONDS - 1
        )

        assert db._restore_database_from_backup() is not None

    def test_a_healthy_database_is_not_re_quarantined(self, recovery_env, monkeypatch):
        tmp_path, backup_dir = recovery_env
        _make_db(backup_dir / "defensestack-2026-07-25.db", "backup")
        # The live file reads back fine — this is the 2026-07-25 loop, where a
        # stale connection kept raising 'malformed' on a healthy database.
        _make_db(db.DB_PATH, "live")
        db._RECOVERY_TIMESTAMPS.append(db._time.monotonic())

        assert db._restore_database_from_backup() is None
        assert not list(tmp_path.glob("defensestack.corrupt.*.db"))
        conn = sqlite3.connect(db.DB_PATH)
        try:
            assert conn.execute("SELECT value FROM sentinel").fetchone()[0] == "live"
        finally:
            conn.close()

    def test_the_first_restore_is_never_vetoed(self, recovery_env):
        tmp_path, backup_dir = recovery_env
        _make_db(backup_dir / "defensestack-2026-07-25.db", "backup")
        _make_db(db.DB_PATH, "live")

        assert db._restore_database_from_backup() is not None
        assert list(tmp_path.glob("defensestack.corrupt.*.db"))


class TestSuiteIsolation:
    def test_the_suite_never_targets_the_project_database(self):
        if os.environ.get("AISEC_ALLOW_PROD_DB") == "1":
            pytest.skip("prod database explicitly opted into")
        assert db.DB_PATH != DATA_DIR / "defensestack.db"

    def test_recovery_artifacts_land_next_to_the_active_database(self, recovery_env):
        tmp_path, backup_dir = recovery_env
        _make_db(backup_dir / "defensestack-2026-07-25.db", "backup")
        nested = tmp_path / "nested"
        nested.mkdir()
        db.DB_PATH = nested / "defensestack.db"
        db.DB_PATH.write_text("not-a-sqlite-db", encoding="utf-8")

        assert db._restore_database_from_backup() is not None
        assert list(nested.glob("defensestack.corrupt.*.db"))
        assert not list(tmp_path.glob("defensestack.corrupt.*.db"))


class TestWalSidecars:
    def test_sidecars_move_into_quarantine_instead_of_being_deleted(self, recovery_env):
        # Deleting -wal/-shm on restore dropped any transaction still living in
        # the WAL; carry them into quarantine with the file they belong to so a
        # header-intact database is never silently truncated.
        tmp_path, backup_dir = recovery_env
        db.DB_PATH.write_text("not-a-sqlite-db", encoding="utf-8")
        wal = tmp_path / "defensestack.db-wal"
        shm = tmp_path / "defensestack.db-shm"
        wal.write_bytes(b"wal-frames")
        shm.write_bytes(b"shm-index")
        _make_db(backup_dir / "defensestack-2026-07-25.db", "restored")

        assert db._restore_database_from_backup() is not None
        # The live database's sidecars no longer sit next to it (the restored
        # copy starts clean)...
        assert not wal.exists()
        assert not shm.exists()
        # ...they were preserved alongside the quarantined corrupt database.
        moved_wal = list(tmp_path.glob("defensestack.corrupt.*.db-wal"))
        assert moved_wal and moved_wal[0].read_bytes() == b"wal-frames"


class TestRestoreIsAnnounced:
    """A restore replaces production with a backup. Silence is the defect.

    Three restores ran in August 2026 (the 16th, the 19th, the 21st) and none of
    them alerted, because the module's only alert sat in the circuit-breaker
    branch. The breaker opens at three restores in an hour, so a single event
    could never reach it: the alert existed for the case that had not happened
    and not for the case that had.
    """

    def test_a_successful_restore_alerts(self, recovery_env, monkeypatch):
        _, backup_dir = recovery_env
        sent = []
        monkeypatch.setattr(
            db, "send_alert", lambda msg, **kw: sent.append((msg, kw)) or True
        )
        db.DB_PATH.write_text("not-a-sqlite-db", encoding="utf-8")
        good = backup_dir / "defensestack-2026-05-29.db"
        with sqlite3.connect(good) as conn:
            conn.execute("CREATE TABLE sentinel (value TEXT)")
            conn.commit()

        assert db._restore_database_from_backup() is not None
        assert sent, (
            "a restore that rolled production back to a backup cut sent no "
            "alert; the operator learns of it only by reading the log"
        )
        message, kwargs = sent[0]
        assert kwargs.get("severity") == "critical"
        assert good.name in message, "the alert must name the backup it restored"

    def test_the_alert_cannot_abort_the_restore(self, recovery_env, monkeypatch):
        """An exception here would fall into the candidate loop and restore twice.

        The loop's ``except Exception`` continues to the next backup, so a raise
        after the file has already been swapped in would roll the freshly
        restored database onto an older one.
        """
        _, backup_dir = recovery_env

        def _boom(*_a, **_k):
            raise RuntimeError("webhook down")

        monkeypatch.setattr(db, "send_alert", _boom)
        db.DB_PATH.write_text("not-a-sqlite-db", encoding="utf-8")
        good = backup_dir / "defensestack-2026-05-29.db"
        with sqlite3.connect(good) as conn:
            conn.execute("CREATE TABLE sentinel (value TEXT)")
            conn.commit()

        assert db._restore_database_from_backup() == good
