"""Repair a DefenseStack SQLite DB with a corrupted external_ai_profiles table.

The recovery strategy is intentionally conservative:
1. Copy every readable user table except external_ai_profiles into a new DB.
2. Recreate external_ai_profiles empty with the current application schema.
3. Recreate remaining indexes / triggers / views.
4. Verify integrity_check == ok on the rebuilt database.
"""

from __future__ import annotations

import argparse
import sqlite3
from pathlib import Path


EXTERNAL_AI_PROFILES_SQL = """
CREATE TABLE IF NOT EXISTS external_ai_profiles (
    ip TEXT PRIMARY KEY,
    source TEXT NOT NULL DEFAULT 'ssh',
    ai_score INTEGER,
    confidence REAL,
    n_samples INTEGER,
    ml_prob REAL,
    features_json TEXT,
    top_signals TEXT,
    first_seen TIMESTAMP,
    last_seen TIMESTAMP,
    computed_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    last_ai_model_disclosed TEXT,
    headless_signal_count INTEGER DEFAULT 0,
    reasoning_bait_count INTEGER DEFAULT 0,
    client_fp_anomalies_csv TEXT,
    primary_oat TEXT,
    oat_codes_csv TEXT
);
CREATE INDEX IF NOT EXISTS idx_eai_score ON external_ai_profiles(ai_score DESC);
CREATE INDEX IF NOT EXISTS idx_eai_ip ON external_ai_profiles(ip);
"""


def _quote_ident(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def _fetch_schema_rows(
    conn: sqlite3.Connection,
    obj_type: str,
) -> list[sqlite3.Row]:
    conn.row_factory = sqlite3.Row
    return conn.execute(
        """
        SELECT name, tbl_name, sql
        FROM src.sqlite_master
        WHERE type = ? AND sql IS NOT NULL
        ORDER BY name
        """,
        (obj_type,),
    ).fetchall()


def repair_database(source_db: str | Path, dest_db: str | Path) -> Path:
    source = Path(source_db)
    dest = Path(dest_db)
    if not source.exists():
        raise FileNotFoundError(source)
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.exists():
        dest.unlink()

    conn = sqlite3.connect(str(dest), timeout=60)
    try:
        conn.execute("PRAGMA journal_mode=DELETE")
        conn.execute("PRAGMA synchronous=FULL")
        conn.execute("ATTACH DATABASE ? AS src", (str(source),))

        for row in _fetch_schema_rows(conn, "table"):
            table_name = row["name"]
            create_sql = row["sql"]
            if table_name == "external_ai_profiles" or table_name.startswith("sqlite_"):
                continue
            conn.execute(create_sql)
            quoted = _quote_ident(table_name)
            conn.execute(f"INSERT INTO {quoted} SELECT * FROM src.{quoted}")

        # Preserve AUTOINCREMENT state where SQLite created sqlite_sequence.
        has_sequence = conn.execute(
            "SELECT 1 FROM src.sqlite_master WHERE type='table' AND name='sqlite_sequence'"
        ).fetchone()
        local_sequence = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='sqlite_sequence'"
        ).fetchone()
        if has_sequence and local_sequence:
            conn.execute("DELETE FROM sqlite_sequence")
            conn.execute("INSERT INTO sqlite_sequence SELECT * FROM src.sqlite_sequence")

        conn.executescript(EXTERNAL_AI_PROFILES_SQL)

        for row in _fetch_schema_rows(conn, "index"):
            if row["tbl_name"] == "external_ai_profiles":
                continue
            conn.execute(row["sql"])
        for row in _fetch_schema_rows(conn, "trigger"):
            conn.execute(row["sql"])
        for row in _fetch_schema_rows(conn, "view"):
            conn.execute(row["sql"])

        check = conn.execute("PRAGMA integrity_check").fetchone()
        if not check or check[0] != "ok":
            raise RuntimeError(f"integrity_check failed: {check[0] if check else 'no result'}")

        conn.commit()
        return dest
    finally:
        try:
            conn.execute("DETACH DATABASE src")
        except sqlite3.Error:
            pass
        conn.close()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True, help="Source SQLite DB to repair")
    parser.add_argument("--dest", required=True, help="Destination path for the repaired DB")
    args = parser.parse_args()
    repaired = repair_database(args.source, args.dest)
    print(f"Repaired DB written to {repaired}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
