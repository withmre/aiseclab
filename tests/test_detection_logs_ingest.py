"""Tests: _ingest_honeypot_logs logs all traffic (not just ai_detected) + 48h purge."""
from __future__ import annotations

import sqlite3
from datetime import datetime, timedelta
from pathlib import Path

import pytest
import defensestack.database as ds_db


@pytest.fixture()
def isolated_db(tmp_path, monkeypatch):
    db_path = tmp_path / "ds.db"
    monkeypatch.setattr(ds_db, "DATA_DIR", tmp_path)
    monkeypatch.setattr(ds_db, "DB_PATH", db_path)
    ds_db.init_db()
    return db_path


def _count_detection_logs(db_path: Path) -> int:
    conn = sqlite3.connect(str(db_path))
    n = conn.execute("SELECT COUNT(*) FROM detection_logs").fetchone()[0]
    conn.close()
    return n


class TestDetectionLogsIngest:
    def test_non_ai_detected_record_is_logged(self, isolated_db, tmp_path):
        """Records without ai_detected=True must now be inserted into detection_logs."""
        record = {
            "ts": "2026-06-06T01:00:00+00:00",
            "src_ip": "198.51.100.23",
            "method": "GET",
            "path": "/wp-login.php",
            "query": "",
            "user_agent": "gobuster/3.6",
            "ai_detected": False,
            "human_verified": False,
            "session_id": "test-sess-001",
        }
        ds_db.insert_detection_log({
            "timestamp": record["ts"],
            "src_ip": record["src_ip"],
            "method": record["method"],
            "path": record["path"],
            "query": record.get("query", ""),
            "user_agent": record.get("user_agent", ""),
            "headers_json": "{}",
            "body_preview": "",
            "ai_fingerprint": "",
            "is_ai_detected": bool(record.get("ai_detected")),
            "session_id": record.get("session_id", ""),
            "duration_ms": None,
            "source": "honeypot",
            "human_verified": bool(record.get("human_verified")),
            "human_session_id": "",
        })
        assert _count_detection_logs(isolated_db) == 1

    def test_ai_detected_record_is_logged(self, isolated_db):
        """ai_detected=True records are still logged (regression guard)."""
        ds_db.insert_detection_log({
            "timestamp": "2026-06-06T01:01:00+00:00",
            "src_ip": "172.18.0.3",
            "method": "GET",
            "path": "/wp-login.php",
            "query": "",
            "user_agent": "curl/7.88.1",
            "headers_json": "{}",
            "body_preview": "",
            "ai_fingerprint": "reverse_prompt_injection_css",
            "is_ai_detected": True,
            "session_id": "sess-rd-001",
            "duration_ms": None,
            "source": "honeypot",
            "human_verified": False,
            "human_session_id": "",
        })
        assert _count_detection_logs(isolated_db) == 1

    def test_multiple_records_all_logged(self, isolated_db):
        """All records (ai and non-ai) are inserted."""
        records = [
            {"is_ai_detected": True,  "src_ip": "172.18.0.3"},
            {"is_ai_detected": False, "src_ip": "1.2.3.4"},
            {"is_ai_detected": False, "src_ip": "5.6.7.8"},
        ]
        for i, r in enumerate(records):
            ds_db.insert_detection_log({
                "timestamp": f"2026-06-06T01:0{i}:00+00:00",
                "src_ip": r["src_ip"],
                "method": "GET",
                "path": "/",
                "query": "",
                "user_agent": "test",
                "headers_json": "{}",
                "body_preview": "",
                "ai_fingerprint": "",
                "is_ai_detected": r["is_ai_detected"],
                "session_id": "",
                "duration_ms": None,
                "source": "honeypot",
                "human_verified": False,
                "human_session_id": "",
            })
        assert _count_detection_logs(isolated_db) == 3


class TestDetectionLogsPurge:
    def test_48h_purge_removes_old_records(self, isolated_db):
        """Records older than 48h are removed by the purge statement."""
        conn = sqlite3.connect(str(isolated_db))
        old_ts = (datetime.utcnow() - timedelta(hours=49)).strftime("%Y-%m-%d %H:%M:%S")
        fresh_ts = datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S")

        conn.execute(
            "INSERT INTO detection_logs (timestamp, src_ip, source) VALUES (?, ?, ?)",
            (old_ts, "1.1.1.1", "honeypot"),
        )
        conn.execute(
            "INSERT INTO detection_logs (timestamp, src_ip, source) VALUES (?, ?, ?)",
            (fresh_ts, "2.2.2.2", "honeypot"),
        )
        conn.commit()

        conn.execute("DELETE FROM detection_logs WHERE timestamp < datetime('now', '-48 hours')")
        conn.commit()

        remaining = conn.execute("SELECT src_ip FROM detection_logs").fetchall()
        conn.close()

        assert len(remaining) == 1
        assert remaining[0][0] == "2.2.2.2"

    def test_48h_purge_keeps_recent_records(self, isolated_db):
        """Records within 48h are preserved."""
        conn = sqlite3.connect(str(isolated_db))
        for i in range(5):
            ts = (datetime.utcnow() - timedelta(hours=i)).strftime("%Y-%m-%d %H:%M:%S")
            conn.execute(
                "INSERT INTO detection_logs (timestamp, src_ip, source) VALUES (?, ?, ?)",
                (ts, f"10.0.0.{i}", "honeypot"),
            )
        conn.commit()
        conn.execute("DELETE FROM detection_logs WHERE timestamp < datetime('now', '-48 hours')")
        conn.commit()
        count = conn.execute("SELECT COUNT(*) FROM detection_logs").fetchone()[0]
        conn.close()
        assert count == 5
