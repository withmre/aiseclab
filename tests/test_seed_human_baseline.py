from __future__ import annotations

import sqlite3


def test_seed_human_baseline_uses_single_transaction_for_whitelist(monkeypatch, tmp_path):
    import scripts.seed_human_baseline as seed_mod

    db_path = tmp_path / "seed.db"

    def _connect() -> sqlite3.Connection:
        conn = sqlite3.connect(db_path)
        return conn

    def _ensure_tables() -> None:
        conn = _connect()
        try:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS external_ai_profiles (
                    ip TEXT PRIMARY KEY,
                    source TEXT,
                    ai_score INTEGER,
                    confidence REAL,
                    n_samples INTEGER,
                    ml_prob REAL,
                    features_json TEXT,
                    top_signals TEXT,
                    first_seen TEXT,
                    last_seen TEXT,
                    computed_at TEXT
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS ai_ip_whitelist (
                    ip TEXT PRIMARY KEY,
                    reason TEXT,
                    added_by TEXT,
                    added_at TEXT DEFAULT CURRENT_TIMESTAMP
                )
                """
            )
            conn.commit()
        finally:
            conn.close()

    monkeypatch.setattr(seed_mod, "_get_connection", _connect)
    monkeypatch.setattr(seed_mod, "_ensure_ai_profiles_table", _ensure_tables)

    seed_mod.seed(n=3, dry_run=False)

    conn = sqlite3.connect(db_path)
    try:
        profiles = conn.execute("SELECT COUNT(*) FROM external_ai_profiles").fetchone()[0]
        whitelisted = conn.execute("SELECT COUNT(*) FROM ai_ip_whitelist").fetchone()[0]
        added_by = {
            row[0]
            for row in conn.execute("SELECT added_by FROM ai_ip_whitelist").fetchall()
        }
    finally:
        conn.close()

    assert profiles == 3
    assert whitelisted == 3
    assert added_by == {"seed_human_baseline.py"}
