from __future__ import annotations

import sqlite3

from scripts import vacuum_sqlite


def test_vacuum_sqlite_preserves_rows(tmp_path):
    db_path = tmp_path / "defensestack.db"
    conn = sqlite3.connect(db_path)
    conn.execute("CREATE TABLE items(id INTEGER PRIMARY KEY, value TEXT)")
    conn.executemany("INSERT INTO items(value) VALUES (?)", [(f"row-{i}",) for i in range(20)])
    conn.commit()
    conn.close()

    result = vacuum_sqlite.vacuum_sqlite(db_path)

    conn = sqlite3.connect(db_path)
    try:
        count = conn.execute("SELECT COUNT(*) FROM items").fetchone()[0]
    finally:
        conn.close()

    assert count == 20
    assert result["bytes_before"] > 0
    assert result["bytes_after"] > 0
    assert result["bytes_reclaimed"] >= 0
