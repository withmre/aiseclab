"""An annotator needs a sampling frame, not a review queue.

`human_override` is NULL on all 7,775 SOC decisions in production. The verdict
buttons work and the endpoint works; the surface is the problem. The listing
served the newest 50 by timestamp with no way to skip what was already judged,
no confidence band, and no way to exclude decisions a short-circuit made with
no LLM call. Labelling that sample measures the prefilter, not the agent, so
Cohen's kappa has never had a corpus to be computed on.
"""
from __future__ import annotations

import sqlite3

import pytest

from defensestack import database
from defensestack.database import list_soc_decisions


@pytest.fixture()
def decisions_db(tmp_path, monkeypatch):
    db_path = tmp_path / "soc.db"
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    conn.execute(
        "CREATE TABLE soc_decisions ("
        " id INTEGER PRIMARY KEY, ts TEXT, ip TEXT, status TEXT,"
        " confidence REAL, llm_provider TEXT, human_override TEXT)"
    )
    rows = [
        # id, ts, ip, status, confidence, llm_provider, human_override
        (1, "2026-07-01", "1.1.1.1", "True_Positive", 0.92, "", None),
        (2, "2026-07-02", "1.1.1.2", "False_Positive", 0.92, "", None),
        (3, "2026-07-03", "1.1.1.3", "True_Positive", 0.55, "groq", None),
        (4, "2026-07-04", "1.1.1.4", "Requires_Human", 0.40, "groq", None),
        (5, "2026-07-05", "1.1.1.5", "True_Positive", 0.75, "openrouter", "correct"),
        (6, "2026-07-06", "1.1.1.6", "True_Positive", 0.88, "openrouter", None),
    ]
    conn.executemany("INSERT INTO soc_decisions VALUES (?,?,?,?,?,?,?)", rows)
    conn.commit()
    conn.close()
    monkeypatch.setattr(database, "DB_PATH", db_path)
    return db_path


def _ids(rows):
    return sorted(r["id"] for r in rows)


def test_the_default_is_unchanged(decisions_db):
    """Existing callers must keep the newest-first behaviour they rely on."""
    rows = list_soc_decisions(limit=3)

    assert [r["id"] for r in rows] == [6, 5, 4]


def test_unlabeled_skips_what_has_already_been_judged(decisions_db):
    rows = list_soc_decisions(limit=50, unlabeled=True)

    assert 5 not in _ids(rows)
    assert _ids(rows) == [1, 2, 3, 4, 6]


def test_excluding_short_circuits_keeps_only_llm_decisions(decisions_db):
    """44 of the newest 50 in production were decided with no LLM call, so a
    label on them says nothing about the agent."""
    rows = list_soc_decisions(limit=50, exclude_short_circuit=True)

    assert _ids(rows) == [3, 4, 5, 6]


def test_confidence_bands_build_a_stratified_sample(decisions_db):
    low = list_soc_decisions(limit=50, min_confidence=0.0, max_confidence=0.6)
    high = list_soc_decisions(limit=50, min_confidence=0.9)

    assert _ids(low) == [3, 4]
    assert _ids(high) == [1, 2]


def test_the_filters_compose(decisions_db):
    rows = list_soc_decisions(
        limit=50, unlabeled=True, exclude_short_circuit=True, min_confidence=0.5
    )

    assert _ids(rows) == [3, 6]


def test_random_order_removes_the_recency_bias(decisions_db):
    """Ordered by ts DESC, a labelled corpus describes one afternoon of traffic."""
    seen = set()
    for _ in range(30):
        rows = list_soc_decisions(limit=3, order="random")
        seen.add(tuple(r["id"] for r in rows))

    assert len(seen) > 1, "random order returned the same page every time"


def test_an_unknown_order_falls_back_to_recent_rather_than_reaching_sql(decisions_db):
    """The order value is whitelisted, never interpolated from caller input."""
    rows = list_soc_decisions(limit=2, order="ts; DROP TABLE soc_decisions")

    assert [r["id"] for r in rows] == [6, 5]
    assert len(list_soc_decisions(limit=50)) == 6
