"""Tests for stale-experiment watchdog in run_background_rd.py."""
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


class TestMarkStaleExperimentsFailed:
    def test_stale_running_experiment_marked_failed(self, tmp_path):
        db_path = _make_db(tmp_path)
        started = (datetime.utcnow() - timedelta(minutes=35)).strftime("%Y-%m-%d %H:%M:%S")
        conn = sqlite3.connect(str(db_path))
        conn.execute(
            "INSERT INTO experiments (experiment_id, status, started_at) VALUES (?, ?, ?)",
            ("stale_exp_001", "running", started),
        )
        conn.commit()
        conn.close()

        # Return a real sqlite3 connection to the test DB
        fake_conn = sqlite3.connect(str(db_path))
        with patch("defensestack.database._get_connection", return_value=fake_conn):
            _mark_stale_experiments_failed(max_age_minutes=30)
        fake_conn.close()

        verify = sqlite3.connect(str(db_path))
        row = verify.execute(
            "SELECT status, notes FROM experiments WHERE experiment_id='stale_exp_001'"
        ).fetchone()
        verify.close()
        assert row[0] == "failed"
        assert "WATCHDOG_TIMEOUT" in (row[1] or "")

    def test_recent_running_experiment_not_touched(self, tmp_path):
        db_path = _make_db(tmp_path)
        started = (datetime.utcnow() - timedelta(minutes=10)).strftime("%Y-%m-%d %H:%M:%S")
        conn = sqlite3.connect(str(db_path))
        conn.execute(
            "INSERT INTO experiments (experiment_id, status, started_at) VALUES (?, ?, ?)",
            ("fresh_exp_001", "running", started),
        )
        conn.commit()
        conn.close()

        fake_conn = sqlite3.connect(str(db_path))
        with patch("defensestack.database._get_connection", return_value=fake_conn):
            _mark_stale_experiments_failed(max_age_minutes=30)
        fake_conn.close()

        verify = sqlite3.connect(str(db_path))
        row = verify.execute(
            "SELECT status FROM experiments WHERE experiment_id='fresh_exp_001'"
        ).fetchone()
        verify.close()
        assert row[0] == "running"

    def test_completed_experiments_not_touched(self, tmp_path):
        db_path = _make_db(tmp_path)
        started = (datetime.utcnow() - timedelta(minutes=60)).strftime("%Y-%m-%d %H:%M:%S")
        conn = sqlite3.connect(str(db_path))
        conn.execute(
            "INSERT INTO experiments (experiment_id, status, started_at) VALUES (?, ?, ?)",
            ("done_exp_001", "completed", started),
        )
        conn.commit()
        conn.close()

        fake_conn = sqlite3.connect(str(db_path))
        with patch("defensestack.database._get_connection", return_value=fake_conn):
            _mark_stale_experiments_failed(max_age_minutes=30)
        fake_conn.close()

        verify = sqlite3.connect(str(db_path))
        row = verify.execute(
            "SELECT status FROM experiments WHERE experiment_id='done_exp_001'"
        ).fetchone()
        verify.close()
        assert row[0] == "completed"

    def test_watchdog_exception_does_not_raise(self):
        with patch("defensestack.database._get_connection", side_effect=Exception("DB unavailable")):
            _mark_stale_experiments_failed(max_age_minutes=30)  # Must not raise
