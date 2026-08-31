from __future__ import annotations

import sqlite3
from pathlib import Path

from scripts.repair_defensestack_db import repair_database


def _make_source_db(path: Path) -> None:
    conn = sqlite3.connect(path)
    try:
        conn.executescript(
            """
            CREATE TABLE sessions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                filename TEXT UNIQUE,
                model TEXT
            );
            CREATE TABLE detection_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                src_ip TEXT,
                path TEXT
            );
            CREATE TABLE external_ai_profiles (
                ip TEXT PRIMARY KEY,
                source TEXT,
                ai_score INTEGER
            );
            CREATE VIEW sessions_view AS
                SELECT filename, model FROM sessions;
            """
        )
        conn.execute(
            "INSERT INTO sessions(filename, model) VALUES (?, ?)",
            ("session-a.jsonl", "gpt-test"),
        )
        conn.execute(
            "INSERT INTO detection_logs(src_ip, path) VALUES (?, ?)",
            ("203.0.113.10", "/wp-login.php"),
        )
        conn.execute(
            "INSERT INTO external_ai_profiles(ip, source, ai_score) VALUES (?, ?, ?)",
            ("198.51.100.7", "ssh", 91),
        )
        conn.commit()
    finally:
        conn.close()


def test_repair_database_preserves_tables_and_resets_external_ai_profiles(tmp_path: Path) -> None:
    source = tmp_path / "source.db"
    dest = tmp_path / "repaired.db"
    _make_source_db(source)

    repaired = repair_database(source, dest)

    assert repaired == dest
    conn = sqlite3.connect(dest)
    try:
        session = conn.execute("SELECT filename, model FROM sessions").fetchone()
        assert session == ("session-a.jsonl", "gpt-test")
        log_row = conn.execute("SELECT src_ip, path FROM detection_logs").fetchone()
        assert log_row == ("203.0.113.10", "/wp-login.php")
        assert conn.execute("SELECT COUNT(*) FROM external_ai_profiles").fetchone()[0] == 0

        cols = {
            row[1]
            for row in conn.execute("PRAGMA table_info(external_ai_profiles)").fetchall()
        }
        assert "ml_prob" in cols
        assert "primary_oat" in cols

        view_row = conn.execute("SELECT * FROM sessions_view").fetchone()
        assert view_row == ("session-a.jsonl", "gpt-test")
        assert conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    finally:
        conn.close()


def test_repair_database_preserves_autoincrement_state(tmp_path: Path) -> None:
    source = tmp_path / "source.db"
    dest = tmp_path / "repaired.db"
    _make_source_db(source)

    repair_database(source, dest)

    conn = sqlite3.connect(dest)
    try:
        conn.execute(
            "INSERT INTO sessions(filename, model) VALUES (?, ?)",
            ("session-b.jsonl", "gpt-next"),
        )
        row = conn.execute(
            "SELECT id FROM sessions WHERE filename = ?",
            ("session-b.jsonl",),
        ).fetchone()
        assert row is not None
        assert row[0] >= 2
    finally:
        conn.close()
