"""Tests: experiment watchdog handles ISO-T format started_at correctly."""
from __future__ import annotations

import sqlite3
from datetime import datetime, timedelta
from pathlib import Path
from unittest.mock import patch


from scripts.run_background_rd import _mark_stale_experiments_failed


def _make_db(tmp_path: Path) -> Path:
    db_path = tmp_path / "test.db"
    conn = sqlite3.connect(str(db_path))
    conn.execute("""
        CREATE TABLE experiments (
            experiment_id TEXT PRIMARY KEY,
            actor_type TEXT NOT NULL DEFAULT 'ai_agent',
            scenario TEXT NOT NULL DEFAULT 'test',
            ground_truth_label TEXT NOT NULL DEFAULT 'ai',
            status TEXT DEFAULT 'pending',
            started_at TIMESTAMP,
            completed_at TIMESTAMP,
            notes TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)
    conn.commit()
    conn.close()
    return db_path


class TestWatchdogISOFormat:
    def test_iso_t_format_caught_by_watchdog(self, tmp_path):
        """started_at in ISO-T format (2026-06-05T22:57:00+00:00) is caught."""
        db_path = _make_db(tmp_path)
        # Use ISO-T format with timezone — this was failing before REPLACE fix
        started = (datetime.utcnow() - timedelta(minutes=35)).strftime("%Y-%m-%dT%H:%M:%S+00:00")
        conn = sqlite3.connect(str(db_path))
        conn.execute(
            "INSERT INTO experiments (experiment_id, status, started_at) VALUES (?, ?, ?)",
            ("iso_exp_001", "running", started),
        )
        conn.commit()
        conn.close()

        fake_conn = sqlite3.connect(str(db_path))
        with patch("defensestack.database._get_connection", return_value=fake_conn):
            _mark_stale_experiments_failed(max_age_minutes=30)
        fake_conn.close()

        verify = sqlite3.connect(str(db_path))
        row = verify.execute(
            "SELECT status, notes FROM experiments WHERE experiment_id='iso_exp_001'"
        ).fetchone()
        verify.close()
        assert row[0] == "failed"
        assert "WATCHDOG_TIMEOUT" in (row[1] or "")

    def test_space_format_still_caught(self, tmp_path):
        """started_at in standard SQLite space format still works (regression guard)."""
        db_path = _make_db(tmp_path)
        started = (datetime.utcnow() - timedelta(minutes=35)).strftime("%Y-%m-%d %H:%M:%S")
        conn = sqlite3.connect(str(db_path))
        conn.execute(
            "INSERT INTO experiments (experiment_id, status, started_at) VALUES (?, ?, ?)",
            ("space_exp_001", "running", started),
        )
        conn.commit()
        conn.close()

        fake_conn = sqlite3.connect(str(db_path))
        with patch("defensestack.database._get_connection", return_value=fake_conn):
            _mark_stale_experiments_failed(max_age_minutes=30)
        fake_conn.close()

        verify = sqlite3.connect(str(db_path))
        row = verify.execute(
            "SELECT status FROM experiments WHERE experiment_id='space_exp_001'"
        ).fetchone()
        verify.close()
        assert row[0] == "failed"

    def test_recent_iso_t_not_touched(self, tmp_path):
        """Recent ISO-T experiment (10min) must NOT be marked failed."""
        db_path = _make_db(tmp_path)
        started = (datetime.utcnow() - timedelta(minutes=10)).strftime("%Y-%m-%dT%H:%M:%S+00:00")
        conn = sqlite3.connect(str(db_path))
        conn.execute(
            "INSERT INTO experiments (experiment_id, status, started_at) VALUES (?, ?, ?)",
            ("recent_exp_001", "running", started),
        )
        conn.commit()
        conn.close()

        fake_conn = sqlite3.connect(str(db_path))
        with patch("defensestack.database._get_connection", return_value=fake_conn):
            _mark_stale_experiments_failed(max_age_minutes=30)
        fake_conn.close()

        verify = sqlite3.connect(str(db_path))
        row = verify.execute(
            "SELECT status FROM experiments WHERE experiment_id='recent_exp_001'"
        ).fetchone()
        verify.close()
        assert row[0] == "running"

    def test_iso_t_with_offset_z_format(self, tmp_path):
        """ISO-T format with +HH:MM offset (e.g. +00:00) is correctly handled."""
        db_path = _make_db(tmp_path)
        # Simulate the exact format produced by Python's isoformat()
        started = (datetime.utcnow() - timedelta(hours=2)).isoformat() + "+00:00"
        conn = sqlite3.connect(str(db_path))
        conn.execute(
            "INSERT INTO experiments (experiment_id, status, started_at) VALUES (?, ?, ?)",
            ("iso_offset_exp", "running", started),
        )
        conn.commit()
        conn.close()

        fake_conn = sqlite3.connect(str(db_path))
        with patch("defensestack.database._get_connection", return_value=fake_conn):
            _mark_stale_experiments_failed(max_age_minutes=30)
        fake_conn.close()

        verify = sqlite3.connect(str(db_path))
        row = verify.execute(
            "SELECT status FROM experiments WHERE experiment_id='iso_offset_exp'"
        ).fetchone()
        verify.close()
        assert row[0] == "failed"
