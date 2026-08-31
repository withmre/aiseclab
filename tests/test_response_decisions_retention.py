"""response_decisions is 62% of the database and nothing ever deletes from it.

3.7 million rows on production, one per scored request, including OBSERVE.
No purge, no retention, no rotation anywhere in the repo, while both live
consumers look back six hours.

The rows cannot simply be dropped: OBSERVE is 97.4% of traffic and that ratio
is a published figure. So the aggregate is written before the delete, and the
tests below pin that order, because an interruption between them must cost a
rerun rather than the number.

The boundary-day tests exist because the first version of this script took its
cutoff from `datetime('now', '-N days')`, which lands mid-day. That split the
boundary day into a slice that was folded and a slice that was not, and the
next run replaced the bucket with only what had survived.
"""
from __future__ import annotations

import re
import sqlite3

import pytest

from scripts.prune_response_decisions import (
    KEEP_LEVELS,
    aggregate,
    prune,
    resolve_cutoff,
    summarize,
)

# Every fixture row predates this, so it stands in for "the retention boundary"
# without depending on the wall clock.
CUTOFF = "2026-06-02"


@pytest.fixture()
def db(tmp_path):
    path = tmp_path / "rd.db"
    conn = sqlite3.connect(str(path))
    conn.execute(
        "CREATE TABLE response_decisions ("
        " id INTEGER PRIMARY KEY AUTOINCREMENT, ip TEXT NOT NULL, score INTEGER NOT NULL,"
        " level TEXT NOT NULL, action TEXT NOT NULL, created_at TIMESTAMP)"
    )
    rows = []
    # Old OBSERVE: prunable. Spread across the day so a mid-day cutoff would
    # split them, which is the defect the boundary tests below pin.
    for i in range(40):
        hour = "02" if i % 2 else "20"
        rows.append((f"10.0.0.{i % 4}", 10 + i % 5, "OBSERVE", "log",
                     f"2026-06-01 {hour}:00:00"))
    # Old but escalated: kept forever, it is the response audit trail.
    for level in KEEP_LEVELS:
        rows.append(("10.0.1.1", 80, level, "act", "2026-06-01 12:00:00"))
    # Recent OBSERVE: inside the retention window.
    rows.append(("10.0.2.1", 12, "OBSERVE", "log", "2099-01-01 00:00:00"))
    conn.executemany(
        "INSERT INTO response_decisions (ip, score, level, action, created_at)"
        " VALUES (?,?,?,?,?)",
        rows,
    )
    conn.commit()
    conn.row_factory = sqlite3.Row
    return conn


def test_the_report_counts_what_each_rule_keeps(db):
    stats = summarize(db, CUTOFF)

    assert stats["total"] == 44
    assert stats["prunable"] == 40
    assert stats["kept_by_level"] == 3
    assert stats["kept_by_recency"] == 1


def test_the_ratio_survives_the_delete(db):
    """The 97.4% OBSERVE figure is a paper number. Deleting the rows without
    folding them into a daily bucket would silently destroy it."""
    aggregate(db, CUTOFF)
    prune(db, CUTOFF)

    row = db.execute(
        "SELECT decisions, distinct_ips, score_min, score_max"
        " FROM response_decisions_daily WHERE day = '2026-06-01' AND level = 'OBSERVE'"
    ).fetchone()
    assert row["decisions"] == 40
    assert row["distinct_ips"] == 4
    assert row["score_min"] == 10 and row["score_max"] == 14


def test_escalated_decisions_are_never_deleted(db):
    aggregate(db, CUTOFF)
    prune(db, CUTOFF)

    kept = {r["level"] for r in db.execute("SELECT level FROM response_decisions")}
    assert set(KEEP_LEVELS).issubset(kept)


def test_rows_inside_the_window_are_never_deleted(db):
    aggregate(db, CUTOFF)
    prune(db, CUTOFF)

    recent = db.execute(
        "SELECT COUNT(*) FROM response_decisions WHERE created_at = '2099-01-01 00:00:00'"
    ).fetchone()[0]
    assert recent == 1


def test_the_escalated_rows_are_not_aggregated(db):
    """They are kept in full, so summarising them too would double-count them
    against the OBSERVE ratio the aggregate exists to preserve."""
    aggregate(db, CUTOFF)

    levels = {r["level"] for r in db.execute("SELECT level FROM response_decisions_daily")}
    assert levels == {"OBSERVE"}


def test_the_cutoff_is_a_bare_date(db):
    """A time component splits the boundary day, which is what let a rerun
    overwrite a bucket with a fraction of itself."""
    cutoff = resolve_cutoff(db, keep_days=14)

    assert re.fullmatch(r"\d{4}-\d{2}-\d{2}", cutoff), cutoff


def test_a_day_is_never_split_by_the_cutoff(db):
    """Rows at 02:00 and 20:00 on the same day must move together."""
    assert summarize(db, "2026-06-01")["prunable"] == 0
    assert summarize(db, "2026-06-02")["prunable"] == 40


def test_a_rerun_cannot_deflate_an_existing_bucket(db):
    """The exact failure the midnight-aligned cutoff plus DO NOTHING prevents.

    Under the original ON CONFLICT DO UPDATE, re-aggregating after some of the
    day had already been deleted replaced the bucket with the surviving count,
    so the number was lost from both the raw table and the aggregate.
    """
    aggregate(db, CUTOFF)
    db.execute("DELETE FROM response_decisions WHERE level = 'OBSERVE' AND id <= 20")
    db.commit()

    aggregate(db, CUTOFF)

    total = db.execute(
        "SELECT decisions FROM response_decisions_daily WHERE level = 'OBSERVE'"
    ).fetchone()["decisions"]
    assert total == 40


def test_a_longer_window_prunes_nothing(db):
    """The retention window is a parameter, and widening it must be safe."""
    deleted = prune(db, "1970-01-01")

    assert deleted == 0
    assert db.execute("SELECT COUNT(*) FROM response_decisions").fetchone()[0] == 44


class TestBatching:
    """Three million rows in one DELETE is a WAL that grows for the whole
    operation and a write lock held throughout, against a live service.

    The batching is an operational property, so the tests are about the loop
    terminating and counting correctly, not about the batch size itself.
    """

    def test_a_batch_smaller_than_the_set_still_deletes_all_of_it(self, db):
        aggregate(db, CUTOFF)

        deleted = prune(db, CUTOFF, batch_size=7)

        assert deleted == 40
        assert db.execute(
            "SELECT COUNT(*) FROM response_decisions WHERE level = 'OBSERVE'"
            " AND created_at < ?", (CUTOFF,)
        ).fetchone()[0] == 0

    def test_batching_deletes_exactly_what_the_report_promised(self, db):
        expected = summarize(db, CUTOFF)["prunable"]

        assert prune(db, CUTOFF, batch_size=1) == expected

    def test_a_batch_larger_than_the_set_is_one_pass(self, db):
        assert prune(db, CUTOFF, batch_size=10_000) == 40

    def test_progress_is_reported_per_batch_as_a_running_total(self, db):
        seen: list[int] = []

        prune(db, CUTOFF, batch_size=10, on_progress=seen.append)

        assert seen == [10, 20, 30, 40]

    def test_a_non_positive_batch_is_refused_rather_than_looping(self, db):
        """LIMIT 0 deletes nothing forever, which would read as 'already clean'."""
        with pytest.raises(ValueError):
            prune(db, CUTOFF, batch_size=0)

    def test_the_escalated_rows_survive_batching_too(self, db):
        aggregate(db, CUTOFF)
        prune(db, CUTOFF, batch_size=3)

        kept = {r["level"] for r in db.execute("SELECT level FROM response_decisions")}
        assert set(KEEP_LEVELS).issubset(kept)
