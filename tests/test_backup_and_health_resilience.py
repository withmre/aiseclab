"""Guards for the 2026-08-06 `disk I/O error` incident.

At 15:14:35 production began failing SQLite reads and stopped 33 seconds later:
1419 warnings across calibration, the ASN penalty, the IP whitelist, the AI
profile writer and the CTI/JA4 feature injection, plus one `GET /health` that
answered 500 with `OperationalError: disk I/O error`. The external monitor read
that 500 as an outage.

The window is bounded by one statement. `_backup_database` slept 60s after
startup and then ran `VACUUM INTO` over a 911 MB database, and the backup file
it produced is timestamped 15:15:11, three seconds after the last error. Two
design faults made that collision routine rather than rare, and both are
asserted below:

* it re-ran on every restart, so each deploy paid for a full vacuum that copied
  a database nothing had changed since the previous copy;
* 60s after a restart is the middle of the deploy storm, with the RAG rebuild
  loading a SentenceTransformer and two containers restarting.

It also unlinked the day's backup before starting, so the slowest window was
also the one with no backup on disk for that date.
"""

from __future__ import annotations

import os
import sqlite3
import time
from pathlib import Path

import pytest


class TestABackupIsNotRedoneOnEveryRestart:
    def test_a_missing_backup_is_not_current(self, tmp_path):
        from defensestack.app import _backup_is_current

        assert _backup_is_current(tmp_path / "nope.db") is False

    def test_an_empty_backup_is_not_current(self, tmp_path):
        """A zero-byte file is what an interrupted vacuum leaves behind."""
        from defensestack.app import _backup_is_current

        empty = tmp_path / "defensestack-2026-08-06.db"
        empty.write_bytes(b"")
        assert _backup_is_current(empty) is False

    def test_a_stale_backup_is_not_current(self, tmp_path):
        from defensestack.app import _BACKUP_MIN_AGE_S, _backup_is_current

        old = tmp_path / "defensestack-2026-08-05.db"
        old.write_bytes(b"x" * 100)
        stamp = time.time() - _BACKUP_MIN_AGE_S - 60
        os.utime(old, (stamp, stamp))
        assert _backup_is_current(old) is False

    def test_a_fresh_backup_is_current(self, tmp_path):
        from defensestack.app import _backup_is_current

        fresh = tmp_path / "defensestack-2026-08-06.db"
        fresh.write_bytes(b"x" * 100)
        assert _backup_is_current(fresh) is True

    def test_run_backup_opens_no_connection_when_the_day_is_covered(
        self, monkeypatch, tmp_path
    ):
        """The whole fix in one assertion: no connection, so no vacuum."""
        from datetime import datetime

        from defensestack import app as ds_app

        monkeypatch.setattr(ds_app, "_BACKUP_DIR", tmp_path)
        today = datetime.now().strftime("%Y-%m-%d")
        existing = tmp_path / f"defensestack-{today}.db"
        existing.write_bytes(b"already backed up")

        def _explode():
            raise AssertionError("VACUUM INTO ran against a current backup")

        monkeypatch.setattr(ds_app, "_get_connection", _explode)

        ds_app._run_backup()

        assert existing.read_bytes() == b"already backed up"

    def test_force_overrides_the_freshness_check(self, monkeypatch, tmp_path):
        """The operator still has a way to demand a copy on the spot."""
        from datetime import datetime

        from defensestack import app as ds_app

        monkeypatch.setattr(ds_app, "_BACKUP_DIR", tmp_path)
        today = datetime.now().strftime("%Y-%m-%d")
        (tmp_path / f"defensestack-{today}.db").write_bytes(b"stale content")

        called = []
        monkeypatch.setattr(
            ds_app, "_get_connection", lambda: called.append(1) or _FakeConn()
        )

        ds_app._run_backup(force=True)

        assert called, "force=True did not reach the vacuum"


class TestAFailedBackupDoesNotDestroyTheGoodOne:
    """It unlinked the destination first, so the window where the vacuum was
    slowest was also the window with no backup for that date."""

    def test_the_previous_backup_survives_a_failing_vacuum(
        self, monkeypatch, tmp_path
    ):
        from datetime import datetime

        from defensestack import app as ds_app

        monkeypatch.setattr(ds_app, "_BACKUP_DIR", tmp_path)
        today = datetime.now().strftime("%Y-%m-%d")
        good = tmp_path / f"defensestack-{today}.db"
        good.write_bytes(b"the only copy")

        class _Failing:
            def execute(self, sql):
                raise sqlite3.OperationalError("disk I/O error")

            def close(self):
                pass

        monkeypatch.setattr(ds_app, "_get_connection", _Failing)

        with pytest.raises(sqlite3.OperationalError):
            ds_app._run_backup(force=True)

        assert good.read_bytes() == b"the only copy"

    def test_the_scratch_file_is_not_left_behind(self, monkeypatch, tmp_path):
        from datetime import datetime

        from defensestack import app as ds_app

        monkeypatch.setattr(ds_app, "_BACKUP_DIR", tmp_path)
        today = datetime.now().strftime("%Y-%m-%d")

        class _Failing:
            def execute(self, sql):
                raise sqlite3.OperationalError("disk I/O error")

            def close(self):
                pass

        monkeypatch.setattr(ds_app, "_get_connection", _Failing)

        with pytest.raises(sqlite3.OperationalError):
            ds_app._run_backup(force=True)

        assert list(tmp_path.glob(".*.tmp.db")) == []
        assert list(tmp_path.glob(f"defensestack-{today}.db")) == []

    def test_the_scratch_name_is_invisible_to_the_pruner(self, monkeypatch, tmp_path):
        """`_prune_old_backups` and the recovery path both walk
        `defensestack-*.db`; a half-written copy must not be a candidate."""
        from defensestack import app as ds_app

        monkeypatch.setattr(ds_app, "_BACKUP_DIR", tmp_path)
        (tmp_path / ".defensestack-2026-08-06.tmp.db").write_bytes(b"half")
        for day in range(1, 9):
            (tmp_path / f"defensestack-2026-07-{day:02d}.db").write_bytes(b"ok")

        ds_app._prune_old_backups()

        assert (tmp_path / ".defensestack-2026-08-06.tmp.db").exists()
        assert len(list(tmp_path.glob("defensestack-*.db"))) == 7


class TestTheHeaviestJobDoesNotRunDuringTheDeployStorm:
    def test_the_startup_delay_clears_the_storm(self):
        """15:14:02 triggered the RAG rebuild, 15:14:18 and 15:14:32 restarted
        two containers, and the vacuum began at 15:14:35."""
        from defensestack.app import _BACKUP_STARTUP_DELAY_S

        assert _BACKUP_STARTUP_DELAY_S >= 600, (
            "the backup is scheduled back inside the deploy storm it collided "
            "with on 2026-08-06"
        )

    def test_the_loop_uses_the_configured_delay(self):
        source = (
            Path(__file__).resolve().parents[1] / "defensestack" / "app.py"
        ).read_text(encoding="utf-8")
        start = source.index("async def _backup_database")
        body = source[start:start + 600]
        assert "asyncio.sleep(_BACKUP_STARTUP_DELAY_S)" in body
        assert "asyncio.sleep(60)" not in body


class TestHealthAnswersForTheProcessNotForSqlite:
    """`/health` is the deploy gate's readiness probe and the external
    monitor's probe. A transient SQLite error is not a dead service."""

    def test_the_probe_stays_200_when_the_session_count_raises(self, monkeypatch):
        from fastapi.testclient import TestClient

        from defensestack import app as ds_app

        def _boom(*a, **k):
            raise sqlite3.OperationalError("disk I/O error")

        monkeypatch.setattr(ds_app, "get_recent_session_count", _boom)

        with TestClient(ds_app.app, base_url="https://testserver") as client:
            response = client.get("/health")

        assert response.status_code == 200
        assert response.json()["status"] == "ok"

    def test_the_no_sessions_alert_still_fires_when_the_db_answers(
        self, monkeypatch
    ):
        """Degrading must not quietly retire the check it degrades."""
        from fastapi.testclient import TestClient

        from defensestack import app as ds_app

        fired = []
        monkeypatch.setattr(ds_app, "get_recent_session_count", lambda **k: 0)
        monkeypatch.setattr(
            ds_app, "_send_alert", lambda msg, key=None, severity=None: fired.append(key)
        )

        with TestClient(ds_app.app, base_url="https://testserver") as client:
            client.get("/health")

        assert "no_sessions_7d" in fired


class _FakeConn:
    """A connection whose VACUUM INTO writes a real, valid SQLite file."""

    def execute(self, sql: str):
        target = sql.split("'")[1]
        conn = sqlite3.connect(target)
        conn.execute("CREATE TABLE t (id INTEGER PRIMARY KEY)")
        conn.commit()
        conn.close()
        return None

    def close(self):
        pass
