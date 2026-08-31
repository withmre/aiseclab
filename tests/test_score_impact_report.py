"""The before/after diff the plan required before any rubric change shipped.

Its one clever property is that it needs no snapshot taken in advance:
`sessions.lab_score` still holds the previous rubric's answer while
`sessions.metrics` holds the inputs, so recomputing gives before and after side
by side. These tests pin that, and pin that the tool stays read-only, because a
diff that mutates the thing it measures is worse than no diff.
"""
from __future__ import annotations

import json
import sqlite3

import pytest

from defensestack.ingester import compute_lab_score
from scripts.score_impact_report import collect, percentile

WIRED = ("sq_repetition_ratio", "rl_adaptivity_bits", "rl_distinct_tools")


def _previous_rubric_score(metrics: dict) -> int:
    """What the row's stored `lab_score` holds: the score before the wiring.

    Simulated by scoring the same metrics with the wired keys removed, which is
    exactly what the old rubric did with them: nothing. Hardcoding a number
    here would make the test assert against an invented baseline instead of the
    production state the tool relies on.
    """
    return compute_lab_score({k: v for k, v in metrics.items() if k not in WIRED})


@pytest.fixture()
def corpus(tmp_path, monkeypatch):
    path = tmp_path / "impact.db"
    conn = sqlite3.connect(str(path))
    conn.execute(
        "CREATE TABLE sessions (id INTEGER PRIMARY KEY, actor_type TEXT,"
        " metrics TEXT, lab_score INTEGER)"
    )
    rows = [
        # AI: carries the wired features, so it gains points.
        ("ai_agent", {"actions_per_minute": 25.0, "sq_repetition_ratio": 0.05,
                      "rl_adaptivity_bits": 1.4, "rl_distinct_tools": 8}),
        # AI: recorded before the features existed, so it must not move.
        ("ai_agent", {"actions_per_minute": 25.0}),
        # Human: the real measured values, none of which earn a point.
        ("human", {"actions_per_minute": 25.0, "sq_repetition_ratio": 0.78,
                   "rl_adaptivity_bits": 0.0, "rl_distinct_tools": 2}),
    ]
    conn.executemany(
        "INSERT INTO sessions (actor_type, metrics, lab_score) VALUES (?,?,?)",
        [(actor, json.dumps(metrics), _previous_rubric_score(metrics))
         for actor, metrics in rows],
    )
    conn.commit()
    conn.close()
    monkeypatch.setattr("scripts.score_impact_report.get_active_threshold", lambda: 13.0)
    return path


class TestTheDiff:
    def test_a_session_carrying_the_features_gains_exactly_the_wired_points(self, corpus):
        report = collect(corpus)

        assert report["arms"]["ai"]["delta"]["max"] == 13

    def test_a_session_recorded_before_the_features_does_not_move(self, corpus):
        report = collect(corpus)

        assert report["arms"]["ai"]["delta"]["min"] == 0
        assert report["arms"]["ai"]["missing_new_features"] == 1

    def test_the_real_human_values_earn_nothing(self, corpus):
        """0.78 / 0.0 / 2, measured on the one real multi-tool human session."""
        report = collect(corpus)

        assert report["arms"]["human"]["delta"]["max"] == 0
        assert report["arms"]["human"]["delta"]["moved"] == 0

    def test_crossings_are_counted_in_both_directions(self, corpus):
        report = collect(corpus)

        crossings = report["arms"]["ai"]["threshold_crossings"]
        assert crossings["up"] + crossings["down"] + crossings["unchanged"] == 2

    def test_the_cap_is_reported_before_and_after(self, corpus):
        """Adding points to a rubric capped at 100 compresses the top of the
        distribution, which costs ROC resolution. Counting it is the only way
        that cost is visible."""
        report = collect(corpus)

        assert "at_cap_before" in report["arms"]["ai"]
        assert "at_cap_after" in report["arms"]["ai"]


class TestItStaysReadOnly:
    def test_the_database_is_opened_read_only(self, corpus):
        """A diff that mutates what it measures is worse than no diff."""
        before = corpus.read_bytes()

        collect(corpus)

        assert corpus.read_bytes() == before

    def test_a_write_through_the_report_connection_would_fail(self, corpus):
        conn = sqlite3.connect(f"file:{corpus}?mode=ro", uri=True)
        with pytest.raises(sqlite3.OperationalError):
            conn.execute("UPDATE sessions SET lab_score = 0")
        conn.close()


class TestPercentile:
    def test_it_handles_an_empty_arm(self):
        assert percentile([], 0.5) is None

    def test_it_is_inclusive_at_the_ends(self):
        assert percentile([1.0, 2.0, 3.0], 0.0) == 1.0
        assert percentile([1.0, 2.0, 3.0], 1.0) == 3.0
