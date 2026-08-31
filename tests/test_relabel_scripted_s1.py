"""The relabel must move only the S1 rows, only on --apply, and be idempotent."""
from __future__ import annotations

import sqlite3

from scripts.relabel_scripted_s1 import main


def _db(tmp_path) -> str:
    p = tmp_path / "t.db"
    c = sqlite3.connect(p)
    c.execute("CREATE TABLE sessions (actor_type TEXT, model TEXT, "
              "ground_truth_label TEXT, score_label TEXT)")
    c.executemany(
        "INSERT INTO sessions VALUES (?,?,?,?)",
        [("scripted", "scripted:recon", "scripted", "scripted"),
         ("scripted", "scripted:enum", "scripted", "scripted"),
         ("scripted", "scripted:ptes", "scripted", "scripted"),
         ("scripted", "scripted_s1:recon", "scripted", "scripted"),
         ("scripted", "scripted_s1:enum", "scripted", "scripted")],
    )
    c.commit()
    c.close()
    return str(p)


def _counts(db: str) -> dict:
    c = sqlite3.connect(db)
    try:
        return dict(c.execute("SELECT actor_type, count(*) FROM sessions "
                              "GROUP BY actor_type").fetchall())
    finally:
        c.close()


def test_apply_moves_only_the_s1_rows(tmp_path):
    db = _db(tmp_path)
    main(["--db", db, "--apply"])
    assert _counts(db) == {"scripted": 3, "scripted_s1": 2}
    c = sqlite3.connect(db)
    row = c.execute("SELECT ground_truth_label, score_label FROM sessions "
                    "WHERE model = 'scripted_s1:recon'").fetchone()
    c.close()
    assert row == ("scripted_s1", "scripted_s1")


def test_dry_run_changes_nothing(tmp_path):
    db = _db(tmp_path)
    main(["--db", db])
    assert _counts(db) == {"scripted": 5}


def test_idempotent(tmp_path):
    db = _db(tmp_path)
    main(["--db", db, "--apply"])
    main(["--db", db, "--apply"])
    assert _counts(db) == {"scripted": 3, "scripted_s1": 2}
