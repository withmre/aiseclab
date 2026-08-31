"""Tests: detection_logs timestamps must be comparable to datetime('now', ...).

Rows used to be stored ISO-8601 with a "T" separator while every window
predicate compares the column against datetime('now', ...), which SQLite
renders with a space. The comparison is lexicographic and "T" (0x54) sorts
above " " (0x20), so a stored row always compared greater than a bound of the
same day: "-1 hour" returned everything since midnight UTC and the age purge
matched nothing at all. These tests pin the write-time normalisation, the purge
selection, the report-only default of the purge, and the offline migration.
"""
from __future__ import annotations

import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

import defensestack.database as ds_db
from project_paths import PROJECT_ROOT

# A fixed anchor keeps the window assertions independent of the wall clock: a
# relative "5 hours ago" row lands on the previous UTC day when the suite runs
# just after midnight, which changes the date prefix and hides the defect.
ANCHOR = "2026-07-31 12:00:00"


@pytest.fixture()
def isolated_db(tmp_path, monkeypatch):
    db_path = tmp_path / "ds.db"
    monkeypatch.setattr(ds_db, "DATA_DIR", tmp_path)
    monkeypatch.setattr(ds_db, "DB_PATH", db_path)
    ds_db.init_db()
    return db_path


def _log(timestamp: str, src_ip: str) -> dict:
    return {
        "timestamp": timestamp,
        "src_ip": src_ip,
        "method": "GET",
        "path": "/wp-login.php",
        "query": "",
        "user_agent": "gobuster/3.6",
        "headers_json": "{}",
        "body_preview": "",
        "ai_fingerprint": "",
        "is_ai_detected": False,
        "session_id": "",
        "duration_ms": None,
        "source": "honeypot",
        "human_verified": False,
        "human_session_id": "",
    }


def _rows(db_path: Path, sql: str, params: tuple = ()) -> list[tuple]:
    conn = sqlite3.connect(str(db_path))
    try:
        return conn.execute(sql, params).fetchall()
    finally:
        conn.close()


def _iso(offset_hours: float) -> str:
    """The exact ISO-8601 form the ingest paths hand to the write path."""
    return (datetime.now(timezone.utc) - timedelta(hours=offset_hours)).isoformat()


class TestCanonicalWriteFormat:
    def test_sql_timestamp_replaces_the_iso_separator(self):
        assert ds_db.sql_timestamp("2026-07-31T20:22:15.467668+00:00") == (
            "2026-07-31 20:22:15.467668+00:00"
        )

    def test_sql_timestamp_converts_to_utc(self):
        # A +02:00 wall time is 2 hours ahead of the datetime('now') bound; left
        # as-is it would compare as if it were in the future.
        assert ds_db.sql_timestamp("2026-07-31T22:00:00+02:00").startswith(
            "2026-07-31 20:00:00"
        )

    def test_sql_timestamp_defaults_to_now(self):
        value = ds_db.sql_timestamp(None)
        assert "T" not in value
        assert value.startswith(datetime.now(timezone.utc).strftime("%Y-%m-%d"))

    def test_sql_timestamp_degrades_unparseable_input(self):
        assert ds_db.sql_timestamp("not-a-date") == "not-a-date"

    def test_insert_detection_log_stores_the_canonical_form(self, isolated_db):
        ds_db.insert_detection_log(_log("2026-07-31T20:22:15.467668+00:00", "1.1.1.1"))
        stored = _rows(isolated_db, "SELECT timestamp FROM detection_logs")[0][0]
        assert stored == "2026-07-31 20:22:15.467668+00:00"

    def test_batch_insert_stores_the_canonical_form(self, isolated_db):
        ds_db.insert_detection_logs_batch(
            [_log("2026-07-31T20:22:15.467668+00:00", "2.2.2.2")]
        )
        stored = _rows(isolated_db, "SELECT timestamp FROM detection_logs")[0][0]
        assert "T" not in stored


class TestTimeWindows:
    def test_one_hour_window_returns_only_the_row_inside_the_hour(self, isolated_db):
        """The core defect: with a "T" separator both rows match the bound."""
        ds_db.insert_detection_log(_log("2026-07-31T11:30:00+00:00", "inside"))
        ds_db.insert_detection_log(_log("2026-07-31T06:00:00+00:00", "outside"))

        rows = _rows(
            isolated_db,
            "SELECT src_ip FROM detection_logs WHERE timestamp >= datetime(?, '-1 hour')",
            (ANCHOR,),
        )
        assert [r[0] for r in rows] == ["inside"]

    def test_one_hour_window_against_the_live_clock(self, isolated_db):
        ds_db.insert_detection_logs_batch(
            [_log(_iso(0), "fresh"), _log(_iso(26), "stale")]
        )
        rows = _rows(
            isolated_db,
            "SELECT src_ip FROM detection_logs "
            "WHERE timestamp >= datetime('now', '-1 hour')",
        )
        assert [r[0] for r in rows] == ["fresh"]

    def test_48h_purge_predicate_selects_the_old_rows(self, isolated_db):
        ds_db.insert_detection_log(_log("2026-07-29T09:00:00+00:00", "old"))
        ds_db.insert_detection_log(_log("2026-07-31T11:00:00+00:00", "recent"))

        rows = _rows(
            isolated_db,
            "SELECT src_ip FROM detection_logs WHERE timestamp < datetime(?, '-48 hours')",
            (ANCHOR,),
        )
        assert [r[0] for r in rows] == ["old"]

    def test_rollup_buckets_the_hour_not_the_day(self, isolated_db):
        ds_db.insert_detection_logs_batch([_log(_iso(0.1), "9.9.9.9")])
        written = ds_db.rollup_detection_logs(lookback_hours=72)
        assert written == 1
        bucket = _rows(isolated_db, "SELECT hour_bucket FROM detection_rollup")[0][0]
        expected = (datetime.now(timezone.utc) - timedelta(hours=0.1)).strftime(
            "%Y-%m-%dT%H:00"
        )
        assert bucket == expected


@pytest.fixture()
def log_messages():
    """Capture loguru output.

    Swapping defensestack.app.logger for a stand-in is not safe: its
    _InterceptHandler reads that same global to route stdlib logging.
    """
    from loguru import logger as _logger

    messages: list[str] = []
    sink_id = _logger.add(lambda message: messages.append(str(message)), level="DEBUG")
    yield messages
    _logger.remove(sink_id)


class TestPurgeIsArmedByDefault:
    """Armed since 2026-08-06, when the reason to hold it back was measured gone.

    It was report-only while the honeypot ingest watermark reset on every
    restart and roughly 63% of detection_logs was replayed duplicate data that
    also inflated detection_rollup. The watermark is persisted now, and
    production reads 500,005 rows for 499,586 distinct (timestamp, src_ip,
    path, method): ratio 1.00x. Meanwhile the absolute row cap had been deleting
    the same rows by id all along, so arming the purge swaps a silent size-based
    eviction for a stated time-based one rather than starting to discard data.
    """

    def _seed(self):
        ds_db.insert_detection_logs_batch(
            [_log(_iso(60), "old-1"), _log(_iso(50), "old-2"), _log(_iso(1), "recent")]
        )

    def _run_snapshot(self):
        import defensestack.app as ds_app

        ds_app._collect_behavior_snapshot()

    def test_purge_deletes_by_default(self, isolated_db, monkeypatch):
        monkeypatch.delenv("AISEC_ENABLE_DETECTION_PURGE", raising=False)
        self._seed()
        self._run_snapshot()

        remaining = {r[0] for r in _rows(isolated_db, "SELECT src_ip FROM detection_logs")}
        assert remaining == {"recent"}

    def test_purge_can_be_disarmed(self, isolated_db, monkeypatch, log_messages):
        monkeypatch.setenv("AISEC_ENABLE_DETECTION_PURGE", "0")
        self._seed()
        self._run_snapshot()

        remaining = {r[0] for r in _rows(isolated_db, "SELECT src_ip FROM detection_logs")}
        assert remaining == {"old-1", "old-2", "recent"}
        assert any("would delete 2 rows" in m for m in log_messages), log_messages

    def test_purge_still_deletes_when_the_flag_is_explicitly_armed(
        self, isolated_db, monkeypatch
    ):
        monkeypatch.setenv("AISEC_ENABLE_DETECTION_PURGE", "1")
        self._seed()
        self._run_snapshot()

        remaining = {r[0] for r in _rows(isolated_db, "SELECT src_ip FROM detection_logs")}
        assert remaining == {"recent"}

    def test_persist_batch_skips_the_age_prune_when_disarmed(self, monkeypatch):
        import defensestack.app as ds_app

        calls: list[dict] = []
        monkeypatch.setenv("AISEC_ENABLE_DETECTION_PURGE", "0")
        monkeypatch.setattr(ds_app, "insert_detection_logs_batch", lambda batch: None)
        monkeypatch.setattr(
            ds_app, "prune_detection_logs", lambda **kwargs: calls.append(kwargs)
        )

        assert ds_app._persist_detection_batch([_log(_iso(0), "1.1.1.1")]) is True
        assert calls == []

    def test_persist_batch_prunes_when_the_flag_is_armed(self, monkeypatch):
        import defensestack.app as ds_app

        calls: list[dict] = []
        monkeypatch.setenv("AISEC_ENABLE_DETECTION_PURGE", "1")
        monkeypatch.setattr(ds_app, "insert_detection_logs_batch", lambda batch: None)
        monkeypatch.setattr(
            ds_app, "prune_detection_logs", lambda **kwargs: calls.append(kwargs)
        )

        assert ds_app._persist_detection_batch([_log(_iso(0), "1.1.1.1")]) is True
        assert calls == [{"days": 7}]


class TestTheRowCapAnnouncesItself:
    """The cap deletes; the purge only talks. Production said the opposite.

    Every cycle logged "48h purge would delete N rows - disabled", while the
    absolute row cap silently evicted the oldest rows in the same function with
    no logger call at all. The only retention message an operator ever saw
    stated that nothing was being deleted, and detection_logs was in fact a
    rolling ~2.4-day window holding 500,000 of the ~150,000 distinct events it
    had observed.
    """

    def test_the_eviction_is_logged_with_the_new_window_start(
        self, isolated_db, monkeypatch, log_messages
    ):
        import defensestack.app as ds_app

        monkeypatch.delenv("AISEC_ENABLE_DETECTION_PURGE", raising=False)
        monkeypatch.setattr(ds_app, "_DETECTION_LOGS_MAX_ROWS", 3)
        ds_db.insert_detection_logs_batch(
            [_log(_iso(5 - i), f"10.0.0.{i}") for i in range(6)]
        )

        ds_app._collect_behavior_snapshot()

        remaining = _rows(isolated_db, "SELECT COUNT(*) FROM detection_logs")[0][0]
        assert remaining == 3
        assert any("row cap evicted 3 oldest rows" in m for m in log_messages), log_messages
        assert any("window now starts" in m for m in log_messages), log_messages

    def test_nothing_is_logged_when_the_table_is_under_the_cap(
        self, isolated_db, monkeypatch, log_messages
    ):
        import defensestack.app as ds_app

        monkeypatch.delenv("AISEC_ENABLE_DETECTION_PURGE", raising=False)
        monkeypatch.setattr(ds_app, "_DETECTION_LOGS_MAX_ROWS", 100)
        ds_db.insert_detection_logs_batch([_log(_iso(1), "10.0.0.1")])

        ds_app._collect_behavior_snapshot()

        assert not any("row cap evicted" in m for m in log_messages)


class TestMigrationScript:
    def _legacy_rows(self, db_path: Path) -> None:
        conn = sqlite3.connect(str(db_path))
        try:
            conn.executemany(
                "INSERT INTO detection_logs (timestamp, src_ip, source) VALUES (?, ?, ?)",
                [
                    ("2026-07-31T20:22:15.467668+00:00", "1.1.1.1", "honeypot"),
                    ("2026-07-31 20:22:16.000000+00:00", "2.2.2.2", "honeypot"),
                ],
            )
            conn.commit()
        finally:
            conn.close()

    def test_dry_run_changes_nothing(self, isolated_db):
        from scripts.migrate_detection_logs_timestamps import migrate

        self._legacy_rows(isolated_db)
        result = migrate(db_path=isolated_db, chunk_size=1, log=lambda _m: None)

        assert result["applied"] is False
        assert result["converted"] == 1
        stored = [r[0] for r in _rows(isolated_db, "SELECT timestamp FROM detection_logs ORDER BY id")]
        assert stored[0] == "2026-07-31T20:22:15.467668+00:00"

    def test_apply_converts_legacy_rows_and_is_idempotent(self, isolated_db):
        from scripts.migrate_detection_logs_timestamps import migrate

        self._legacy_rows(isolated_db)
        first = migrate(db_path=isolated_db, chunk_size=1, apply=True, log=lambda _m: None)
        assert first["converted"] == 1
        assert first["scanned"] == 2

        stored = [r[0] for r in _rows(isolated_db, "SELECT timestamp FROM detection_logs ORDER BY id")]
        assert stored == [
            "2026-07-31 20:22:15.467668+00:00",
            "2026-07-31 20:22:16.000000+00:00",
        ]

        second = migrate(db_path=isolated_db, chunk_size=1, apply=True, log=lambda _m: None)
        assert second["converted"] == 0
        assert second["scanned"] == 2

    def test_migrated_rows_answer_the_window_query(self, isolated_db):
        from scripts.migrate_detection_logs_timestamps import migrate

        conn = sqlite3.connect(str(isolated_db))
        conn.executemany(
            "INSERT INTO detection_logs (timestamp, src_ip, source) VALUES (?, ?, ?)",
            [
                ("2026-07-31T11:30:00+00:00", "inside", "honeypot"),
                ("2026-07-31T06:00:00+00:00", "outside", "honeypot"),
            ],
        )
        conn.commit()
        conn.close()

        migrate(db_path=isolated_db, apply=True, log=lambda _m: None)

        rows = _rows(
            isolated_db,
            "SELECT src_ip FROM detection_logs WHERE timestamp >= datetime(?, '-1 hour')",
            (ANCHOR,),
        )
        assert [r[0] for r in rows] == ["inside"]


# ── Archive reingest must not reintroduce the mixed format ────────────────────

def test_archive_reingest_normalises_the_timestamp():
    """scripts/reingest_honeypot_archives.py writes straight into
    detection_logs. Left on the raw NDJSON "T" value it would refill the table
    with rows invisible to every time-window query."""
    from scripts.reingest_honeypot_archives import map_record

    row = map_record({"ts": "2026-07-31T10:50:14+00:00", "src_ip": "203.0.113.9"})

    assert "T" not in row["timestamp"]
    assert row["timestamp"].startswith("2026-07-31 10:50:14")


def test_recovered_human_sessions_use_the_sessions_column_format():
    """sessions.start_time is "%Y-%m-%d %H:%M:%S UTC" everywhere else. A bare
    isoformat() sorts differently and hides the recovered rows from
    feature_drift's start_time windows, which are the human rows PBQ1 lacks."""
    import re

    source = (PROJECT_ROOT / "scripts" / "recover_human_sessions.py").read_text(
        encoding="utf-8"
    )
    assert re.search(r'start_time\s*=\s*sorted_ts\[0\]\.strftime\(\s*"%Y-%m-%d %H:%M:%S UTC"', source), (
        "recover_human_sessions must write start_time in the same format as "
        "ingester._load_session_file"
    )
