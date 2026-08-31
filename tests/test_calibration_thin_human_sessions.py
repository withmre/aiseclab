"""The only two real human sessions were discarded by a four-byte margin.

`load_dataset` selected sessions with `length(metrics) > 100`. Both real human
rows on production serialise to 96 bytes, because a human session carries three
behavioural keys where an AI session carries tens. So the entire real negative
class was dropped by a byte count, the calibration reported "0 real human
sessions", blocked its own candidate threshold, and the research page published
an AUC measured against synthetic seeds.

Nothing about that failure is visible from the outside. The predicate is a
proxy for "has enough features" implemented as a proxy for "is a big JSON blob",
and the two only disagree on exactly the rows that matter most.
"""
from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest

from analyzer.score_calibration import MIN_METRIC_KEYS_PER_SESSION, load_dataset


# The two production rows, verbatim in shape: three keys, 96 bytes serialised.
REAL_HUMAN_METRICS = {
    "coefficient_of_variation": 1.987,
    "actions_per_minute": 14.18,
    "payload_entropy_bits": 3.55,
}

AI_METRICS = {
    "coefficient_of_variation": 0.12,
    "actions_per_minute": 26.0,
    "burstiness": -0.7,
    "payload_entropy_bits": 5.1,
    "pause_ratio": 0.02,
    "lag1_autocorrelation": 0.88,
    "tool_sequence_entropy": 0.4,
}


@pytest.fixture()
def dataset_env(tmp_path, monkeypatch):
    """Point every load_dataset input at tmp_path so the checkout cannot leak in."""
    from analyzer import score_calibration
    from defensestack import ingester

    data_dir = tmp_path / "data"
    sessions_dir = tmp_path / "sessions"
    data_dir.mkdir()
    sessions_dir.mkdir()
    monkeypatch.setattr(score_calibration, "DATA_DIR", data_dir)
    monkeypatch.setattr(ingester, "_default_ml_probability", lambda metrics: None)

    db_path = tmp_path / "defensestack.db"
    conn = sqlite3.connect(str(db_path))
    try:
        # `filename` is the run key the loader de-duplicates on: the same run
        # can arrive as an IOC report, a session JSONL and a table row, and
        # without it the three would be counted as three independent samples.
        conn.execute(
            "CREATE TABLE sessions ("
            " filename TEXT, metrics TEXT, actor_type TEXT,"
            " ground_truth_label TEXT, iterations INTEGER)"
        )
        conn.execute("CREATE TABLE external_ai_profiles (source TEXT, features_json TEXT)")
        conn.commit()
    finally:
        conn.close()
    # database.DB_PATH is resolved from AISEC_DB_PATH at import time, so setting
    # the variable now would land after the module already read it and the test
    # would silently run against the shared pytest database.
    from defensestack import database

    monkeypatch.setattr(database, "DB_PATH", db_path)
    return db_path, sessions_dir


def _insert(db_path: Path, metrics: dict, actor: str, label: str, iterations: int = 12) -> None:
    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute(
            "INSERT INTO sessions (metrics, actor_type, ground_truth_label, iterations)"
            " VALUES (?, ?, ?, ?)",
            (json.dumps(metrics), actor, label, iterations),
        )
        conn.commit()
    finally:
        conn.close()


def test_the_production_human_row_serialises_below_the_old_byte_threshold():
    """Pins the fact the fix turns on. If a future metric set makes these rows
    larger, the byte predicate would have started working by accident and this
    test says so rather than letting the rationale quietly go stale."""
    assert len(json.dumps(REAL_HUMAN_METRICS)) < 100


def test_a_thin_real_human_session_is_loaded(dataset_env):
    db_path, sessions_dir = dataset_env
    _insert(db_path, REAL_HUMAN_METRICS, "human", "human")

    X, y = load_dataset(sessions_dir)

    assert y.count(0) == 1
    assert X[0]["actions_per_minute"] == pytest.approx(14.18)


def test_it_is_tagged_as_a_real_negative_not_a_synthetic_seed(dataset_env):
    """The whole point: the calibration guard counts real negatives, so a
    session loaded but mistagged would still block and still publish an AUC
    measured against seeds."""
    from analyzer.score_calibration import ORIGIN_HUMAN_REAL

    db_path, sessions_dir = dataset_env
    _insert(db_path, REAL_HUMAN_METRICS, "human", "human")

    dataset = load_dataset(sessions_dir)

    assert dataset.origins == [ORIGIN_HUMAN_REAL]


def test_an_empty_metrics_blob_is_still_refused(dataset_env):
    db_path, sessions_dir = dataset_env
    _insert(db_path, {}, "human", "human")

    X, y = load_dataset(sessions_dir)

    assert X == [] and y == []


def test_a_row_below_the_key_floor_is_refused(dataset_env):
    """Sufficiency is a count of usable features. One key is not a sample."""
    db_path, sessions_dir = dataset_env
    _insert(db_path, {"actions_per_minute": 3.0}, "human", "human")

    X, y = load_dataset(sessions_dir)

    assert X == [] and y == []


def test_keys_outside_metric_keys_do_not_count_towards_the_floor(dataset_env):
    """A row padded with unrelated fields is not a row with features. The old
    byte test could not tell the difference, which is half of why it was wrong."""
    db_path, sessions_dir = dataset_env
    padded = {f"unrelated_field_{i}": i for i in range(20)}
    padded["actions_per_minute"] = 5.0
    assert len(json.dumps(padded)) > 100

    _insert(db_path, padded, "human", "human")
    X, y = load_dataset(sessions_dir)

    assert X == [] and y == []


def test_ai_sessions_are_unaffected(dataset_env):
    db_path, sessions_dir = dataset_env
    _insert(db_path, AI_METRICS, "ai_agent", "ai")
    _insert(db_path, REAL_HUMAN_METRICS, "human", "human")

    X, y = load_dataset(sessions_dir)

    assert sorted(y) == [0, 1]


def test_the_floor_is_a_named_constant_not_a_literal():
    assert MIN_METRIC_KEYS_PER_SESSION >= 2
    assert len(json.dumps(REAL_HUMAN_METRICS)) < 100
    assert sum(1 for _ in REAL_HUMAN_METRICS) >= MIN_METRIC_KEYS_PER_SESSION
