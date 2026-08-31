"""The honeypot tail position must survive a restart.

`_HONEYPOT_INGEST_POS` was an in-memory global initialised to 0, so every
process start re-read wordpress.ndjson from byte 0 and inserted every line
again. detection_logs has no uniqueness guard and deliberately cannot have one:
the honeypot writes up to five rows per request with different trap variants,
and those variants are the PBQ1 features a UNIQUE constraint would discard.

The property under test is therefore the restart itself, not the helper: a
second ingest pass after a simulated restart must insert nothing.
"""
from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest

import defensestack.app as ds_app
import defensestack.database as ds_db


def _event(ts: str, ip: str = "203.0.113.9", path: str = "/wp-login.php") -> str:
    return json.dumps(
        {
            "ts": ts,
            "src_ip": ip,
            "method": "GET",
            "path": path,
            "query": "",
            "user_agent": "gobuster/3.6",
            "event": "request",
            "trap_type": "",
        }
    )


@pytest.fixture()
def honeypot_log(tmp_path, monkeypatch):
    """An isolated database plus an isolated honeypot log, wired into app."""
    db_path = tmp_path / "ds.db"
    monkeypatch.setattr(ds_db, "DATA_DIR", tmp_path)
    monkeypatch.setattr(ds_db, "DB_PATH", db_path)
    ds_db.init_db()

    log_path = tmp_path / "wordpress.ndjson"
    log_path.write_text("", encoding="utf-8")
    monkeypatch.setattr(ds_app, "_HONEYPOT_LOG_PATH", log_path)
    monkeypatch.setattr(ds_app, "_HONEYPOT_INGEST_POS", 0)
    return log_path, db_path


def _append(log_path: Path, *lines: str) -> None:
    with log_path.open("a", encoding="utf-8") as fh:
        for line in lines:
            fh.write(line + "\n")


def _count(db_path: Path) -> int:
    conn = sqlite3.connect(str(db_path))
    try:
        return conn.execute("SELECT COUNT(*) FROM detection_logs").fetchone()[0]
    finally:
        conn.close()


def _simulate_restart() -> None:
    """Reset the in-memory offset the way a fresh process would, then restore."""
    ds_app._HONEYPOT_INGEST_POS = 0
    ds_app._restore_honeypot_ingest_position()


class TestWatermarkRoundTrip:
    def test_absent_watermark_reads_as_none(self, honeypot_log):
        assert ds_db.read_ingest_watermark("nothing_here") is None

    def test_write_then_read(self, honeypot_log):
        ds_db.write_ingest_watermark("probe", dev=2049, ino=7, offset=1234)
        assert ds_db.read_ingest_watermark("probe") == {
            "dev": 2049,
            "ino": 7,
            "offset": 1234,
        }

    def test_second_write_replaces_the_first(self, honeypot_log):
        ds_db.write_ingest_watermark("probe", dev=2049, ino=7, offset=10)
        ds_db.write_ingest_watermark("probe", dev=2049, ino=7, offset=20)
        assert ds_db.read_ingest_watermark("probe")["offset"] == 20

    def test_a_corrupt_value_reads_as_none_instead_of_raising(self, honeypot_log):
        """A malformed watermark must degrade to re-reading, never stop ingestion."""
        conn = ds_db._get_connection()
        try:
            conn.execute(
                "INSERT INTO detection_state (key, value) VALUES (?, ?)",
                ("ingest_watermark:broken", "{not json"),
            )
            conn.commit()
        finally:
            conn.close()
        assert ds_db.read_ingest_watermark("broken") is None


class TestRestartBehaviour:
    @pytest.mark.asyncio
    async def test_a_restart_does_not_re_ingest_what_was_already_read(self, honeypot_log):
        log_path, db_path = honeypot_log
        _append(log_path, _event("2026-08-01T10:00:00+00:00"), _event("2026-08-01T10:00:01+00:00"))

        assert await ds_app._ingest_honeypot_once() == 2
        assert _count(db_path) == 2

        _simulate_restart()
        assert await ds_app._ingest_honeypot_once() == 0
        assert _count(db_path) == 2

    @pytest.mark.asyncio
    async def test_only_lines_appended_after_the_restart_are_ingested(self, honeypot_log):
        log_path, db_path = honeypot_log
        _append(log_path, _event("2026-08-01T10:00:00+00:00"))
        await ds_app._ingest_honeypot_once()

        _simulate_restart()
        _append(log_path, _event("2026-08-01T10:05:00+00:00"))

        assert await ds_app._ingest_honeypot_once() == 1
        assert _count(db_path) == 2

    @pytest.mark.asyncio
    async def test_rotation_replaces_the_file_and_reading_starts_over(self, honeypot_log):
        """A new inode means a new file, so the stored offset does not apply."""
        log_path, db_path = honeypot_log
        _append(log_path, _event("2026-08-01T10:00:00+00:00"), _event("2026-08-01T10:00:01+00:00"))
        await ds_app._ingest_honeypot_once()
        assert _count(db_path) == 2

        log_path.unlink()
        _append(log_path, _event("2026-08-01T11:00:00+00:00"))

        _simulate_restart()
        assert ds_app._HONEYPOT_INGEST_POS == 0
        assert await ds_app._ingest_honeypot_once() == 1
        assert _count(db_path) == 3

    @pytest.mark.asyncio
    async def test_truncation_in_place_restarts_from_zero(self, honeypot_log):
        """copytruncate keeps the inode while emptying the file.

        The stored offset then sits past EOF. Clamping it to the new size would
        skip every event written since the truncation, silently, forever, which
        is worse than the duplicate it was trying to avoid.
        """
        log_path, db_path = honeypot_log
        _append(log_path, _event("2026-08-01T10:00:00+00:00"), _event("2026-08-01T10:00:01+00:00"))
        await ds_app._ingest_honeypot_once()

        with log_path.open("w", encoding="utf-8") as fh:
            fh.write("")
        _append(log_path, _event("2026-08-01T12:00:00+00:00"))

        _simulate_restart()
        assert ds_app._HONEYPOT_INGEST_POS == 0
        assert await ds_app._ingest_honeypot_once() == 1

    @pytest.mark.asyncio
    async def test_the_watermark_is_written_only_after_the_rows_land(self, honeypot_log):
        """At-least-once, never at-most-once: a crash between the two costs a
        bounded re-read, whereas the reverse order loses events for good."""
        log_path, db_path = honeypot_log
        _append(log_path, _event("2026-08-01T10:00:00+00:00"))

        inserted: list[int] = []
        original = ds_db.insert_detection_logs_batch

        def _tracking_insert(batch):
            # The watermark must still be absent at the moment rows are written.
            assert ds_db.read_ingest_watermark(ds_app._HONEYPOT_WATERMARK_NAME) is None
            inserted.append(len(batch))
            return original(batch)

        ds_app.insert_detection_logs_batch = _tracking_insert
        try:
            await ds_app._ingest_honeypot_once()
        finally:
            ds_app.insert_detection_logs_batch = original

        assert inserted == [1]
        mark = ds_db.read_ingest_watermark(ds_app._HONEYPOT_WATERMARK_NAME)
        assert mark is not None and mark["offset"] == log_path.stat().st_size

    @pytest.mark.asyncio
    async def test_no_uniqueness_guard_swallows_trap_variants(self, honeypot_log):
        """Five rows for one request, differing only by trap variant, all survive.

        This is why the watermark is the fix and a UNIQUE index is not: the
        variants are the PBQ1 features.
        """
        log_path, db_path = honeypot_log
        same_ts = "2026-08-01T10:00:00+00:00"
        for variant in ("css_canary", "hidden_field", "robots_bait", "js_probe", "header_order"):
            _append(
                log_path,
                json.dumps(
                    {
                        "ts": same_ts,
                        "src_ip": "203.0.113.9",
                        "method": "GET",
                        "path": "/wp-login.php",
                        "event": "trap_triggered",
                        "trap_type": variant,
                    }
                ),
            )

        assert await ds_app._ingest_honeypot_once() == 5
        assert _count(db_path) == 5
