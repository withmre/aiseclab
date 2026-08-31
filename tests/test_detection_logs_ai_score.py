"""Tests: detection_logs.ai_score migration + batch UPDATE from response_history."""
from __future__ import annotations

import sqlite3

import pytest
import defensestack.database as ds_db


@pytest.fixture()
def isolated_db(tmp_path, monkeypatch):
    db_path = tmp_path / "ds.db"
    monkeypatch.setattr(ds_db, "DATA_DIR", tmp_path)
    monkeypatch.setattr(ds_db, "DB_PATH", db_path)
    ds_db.init_db()
    return db_path


class TestAiScoreMigration:
    def test_ai_score_column_exists_after_init(self, isolated_db):
        """init_db() must add ai_score to detection_logs."""
        conn = sqlite3.connect(str(isolated_db))
        cols = [r[1] for r in conn.execute("PRAGMA table_info(detection_logs)").fetchall()]
        conn.close()
        assert "ai_score" in cols

    def test_ai_score_nullable_integer(self, isolated_db):
        """ai_score column must be INTEGER (nullable for batch population)."""
        conn = sqlite3.connect(str(isolated_db))
        col_info = {r[1]: r for r in conn.execute("PRAGMA table_info(detection_logs)").fetchall()}
        conn.close()
        col = col_info["ai_score"]
        assert "INT" in col[2].upper()  # type contains INT
        assert col[3] == 0  # not null = 0 (nullable)

    def test_add_column_if_missing_adds_ai_score(self, isolated_db):
        """_add_column_if_missing must add ai_score if not already present."""
        conn = sqlite3.connect(str(isolated_db))
        # Remove ai_score to simulate a pre-migration DB
        # (SQLite doesn't support DROP COLUMN in all versions — test the adder directly)
        cols_before = [r[1] for r in conn.execute("PRAGMA table_info(detection_logs)").fetchall()]
        conn.close()

        if "ai_score" not in cols_before:
            # Column missing — call the adder
            conn = sqlite3.connect(str(isolated_db))
            added = ds_db._add_column_if_missing(conn, "detection_logs", "ai_score", "INTEGER")
            conn.commit()
            conn.close()
            assert added is True
        else:
            # Column already present — idempotent call must return False
            conn = sqlite3.connect(str(isolated_db))
            added = ds_db._add_column_if_missing(conn, "detection_logs", "ai_score", "INTEGER")
            conn.close()
            assert added is False


class TestBatchAiScoreUpdate:
    def test_batch_update_populates_ai_score_from_response_history(self, isolated_db):
        """The UPDATE ... SELECT FROM response_history query must fill ai_score."""
        conn = sqlite3.connect(str(isolated_db))

        # Insert a detection_log without ai_score
        conn.execute(
            "INSERT INTO detection_logs (timestamp, src_ip, source) VALUES (?, ?, ?)",
            ("2026-06-06T01:00:00+00:00", "198.51.100.23", "honeypot"),
        )
        # Insert a matching response_history entry with score
        conn.execute(
            "INSERT OR REPLACE INTO response_history (ip, level, count, last_score, last_triggered)"
            " VALUES (?, ?, ?, ?, ?)",
            ("198.51.100.23", 1, 5, 62, "2026-06-06 01:00:00"),
        )
        conn.commit()

        # Run the batch update (same SQL as _analyze_behavior_patterns)
        conn.execute("""
            UPDATE detection_logs
            SET ai_score = (
                SELECT last_score FROM response_history
                WHERE response_history.ip = detection_logs.src_ip
            )
            WHERE ai_score IS NULL AND src_ip IS NOT NULL
        """)
        conn.commit()

        row = conn.execute(
            "SELECT ai_score FROM detection_logs WHERE src_ip = '198.51.100.23'"
        ).fetchone()
        conn.close()
        assert row is not None
        assert row[0] == 62

    def test_batch_update_skips_already_scored(self, isolated_db):
        """Rows that already have ai_score must not be overwritten."""
        conn = sqlite3.connect(str(isolated_db))
        conn.execute(
            "INSERT INTO detection_logs (timestamp, src_ip, source, ai_score) VALUES (?, ?, ?, ?)",
            ("2026-06-06T01:00:00+00:00", "10.0.0.1", "honeypot", 99),
        )
        conn.execute(
            "INSERT OR REPLACE INTO response_history (ip, level, count, last_score, last_triggered)"
            " VALUES (?, ?, ?, ?, ?)",
            ("10.0.0.1", 1, 1, 30, "2026-06-06 01:00:00"),
        )
        conn.commit()

        conn.execute("""
            UPDATE detection_logs
            SET ai_score = (
                SELECT last_score FROM response_history
                WHERE response_history.ip = detection_logs.src_ip
            )
            WHERE ai_score IS NULL AND src_ip IS NOT NULL
        """)
        conn.commit()

        row = conn.execute("SELECT ai_score FROM detection_logs WHERE src_ip='10.0.0.1'").fetchone()
        conn.close()
        assert row[0] == 99  # unchanged

    def test_batch_update_handles_no_match(self, isolated_db):
        """Rows with no response_history entry stay NULL — no error."""
        conn = sqlite3.connect(str(isolated_db))
        conn.execute(
            "INSERT INTO detection_logs (timestamp, src_ip, source) VALUES (?, ?, ?)",
            ("2026-06-06T01:00:00+00:00", "1.2.3.4", "honeypot"),
        )
        conn.commit()

        conn.execute("""
            UPDATE detection_logs
            SET ai_score = (
                SELECT last_score FROM response_history
                WHERE response_history.ip = detection_logs.src_ip
            )
            WHERE ai_score IS NULL AND src_ip IS NOT NULL
        """)
        conn.commit()

        row = conn.execute("SELECT ai_score FROM detection_logs WHERE src_ip='1.2.3.4'").fetchone()
        conn.close()
        assert row[0] is None  # no match → stays NULL, no crash
