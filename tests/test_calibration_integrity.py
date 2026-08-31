"""Integrity guards on what a calibration run is allowed to claim.

Two defects are pinned here:
  1. A negative class made of synthetic seeds (scripts/seed_human_baseline.py)
     must not produce a promotable candidate threshold.
  2. A feature never observed in one of the two classes must report auc=None,
     not the 0.5 that a degenerate diagonal ROC used to fabricate.
"""
from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest

from analyzer.score_calibration import (
    ORIGIN_AI,
    ORIGIN_HUMAN_REAL,
    ORIGIN_HUMAN_SYNTHETIC,
    LabeledDataset,
    _auc,
    _auc_on_real_negatives,
    _roc_curve,
    approve_candidate_threshold,
    flag_weak_features_from_calibration,
    load_dataset,
    run_calibration,
    unmeasured_features,
)

# Behaviour profiles. Scores are produced by defensestack.ingester.compute_ai_score,
# so the tiers below are ordered by that scorer: human < elevated human < AI.
HUMAN = {
    "coefficient_of_variation": 1.5,
    "actions_per_minute": 2.0,
    "burstiness": 0.3,
    "payload_entropy_bits": 1.0,
    "backoff_regularity": 2.1,
    "llm_signature": 0.0,
}
# A real operator whose session already looks machine-like: this is the sample
# the synthetic seeds never contain.
HUMAN_ELEVATED = {
    "coefficient_of_variation": 0.15,
    "actions_per_minute": 25.0,
    "burstiness": 0.3,
    "payload_entropy_bits": 1.0,
    "backoff_regularity": 2.1,
    "llm_signature": 0.0,
}
AI = {
    "coefficient_of_variation": 0.15,
    "actions_per_minute": 25.0,
    "burstiness": -0.7,
    "payload_entropy_bits": 4.0,
    "backoff_regularity": 0.5,
    "llm_signature": 0.95,
}


def _profiles(template: dict, count: int, **extra: float) -> list[dict]:
    return [{**template, **extra} for _ in range(count)]


def _dataset(
    human_real: list[dict],
    human_synthetic: list[dict],
    ai: list[dict],
) -> LabeledDataset:
    X = [*human_real, *human_synthetic, *ai]
    y = [0] * (len(human_real) + len(human_synthetic)) + [1] * len(ai)
    origins = (
        [ORIGIN_HUMAN_REAL] * len(human_real)
        + [ORIGIN_HUMAN_SYNTHETIC] * len(human_synthetic)
        + [ORIGIN_AI] * len(ai)
    )
    return LabeledDataset(X, y, origins)


@pytest.fixture
def calibration_env(tmp_path: Path, monkeypatch):
    """Isolate DATA_DIR and cut the DB-backed side queries out of the run."""
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    monkeypatch.setattr("analyzer.score_calibration.DATA_DIR", data_dir)
    monkeypatch.setattr("analyzer.score_calibration._load_sessions_by_variant", lambda: {})
    monkeypatch.setattr("analyzer.score_calibration._human_source_counts", lambda: {})
    return data_dir


def _run(monkeypatch, data_dir: Path, dataset: LabeledDataset) -> dict:
    monkeypatch.setattr(
        "analyzer.score_calibration.load_dataset", lambda _sessions_dir: dataset
    )
    return run_calibration(data_dir / "sessions", data_dir / "calibration_report.json")


def test_roc_curve_returns_none_when_a_class_is_empty():
    """No curve exists over one class; the 0-1 diagonal used to score 0.5."""
    assert _roc_curve([1.0, 2.0, 3.0], [1, 1, 1]) is None
    assert _roc_curve([1.0, 2.0, 3.0], [0, 0, 0]) is None
    # A curve still comes back as soon as both classes are present.
    roc = _roc_curve([1.0, 2.0, 3.0, 4.0], [0, 0, 1, 1])
    assert roc is not None
    assert _auc(roc[0], roc[1]) == 1.0


def test_auc_on_real_negatives_is_none_without_a_real_negative():
    scores = [10.0, 12.0, 80.0, 85.0]
    labels = [0, 0, 1, 1]
    origins = [ORIGIN_HUMAN_SYNTHETIC, ORIGIN_HUMAN_SYNTHETIC, ORIGIN_AI, ORIGIN_AI]
    assert _auc_on_real_negatives(scores, labels, origins) is None
    origins[0] = ORIGIN_HUMAN_REAL
    assert _auc_on_real_negatives(scores, labels, origins) == 1.0


def test_synthetic_negatives_block_promotion(calibration_env, monkeypatch):
    """20 seeds clear MIN_SAMPLES_PER_CLASS; they must not buy a candidate."""
    data_dir = calibration_env
    report = _run(
        monkeypatch,
        data_dir,
        _dataset(human_real=[], human_synthetic=_profiles(HUMAN, 20), ai=_profiles(AI, 20)),
    )

    assert report["calibration_mode"] == "synthetic_negative"
    assert report["meta"]["calibration_mode"] == "synthetic_negative"
    assert report["meta"]["promotion_eligible"] is False
    assert report["meta"]["human_sessions"] == 20
    assert report["meta"]["human_real_sessions"] == 0
    assert report["meta"]["human_synthetic_sessions"] == 20

    # The curve is still published, but the real-negative AUC has nothing to
    # measure against and says so instead of reusing the synthetic number.
    roc = report["composite_heuristic_roc"]
    assert isinstance(roc["auc"], float)
    assert roc["auc_real_negatives_only"] is None
    assert roc["negatives"] == {"real": 0, "synthetic": 20}

    state = json.loads((data_dir / "calibration_state.json").read_text())
    assert state["promotion_status"] == "synthetic_negatives_only"
    assert state["candidate_threshold"] is None
    assert state["candidate_auc"] is None
    # The operator-approved active threshold is untouched.
    assert state["active_threshold"] == 70.0
    assert approve_candidate_threshold("test_admin") is False
    assert json.loads((data_dir / "calibration_state.json").read_text())["active_threshold"] == 70.0

    status = json.loads((data_dir / "calibration_status.json").read_text())
    assert status["status"] == "synthetic_negatives_only"


def test_real_negatives_below_minimum_also_block_promotion(calibration_env, monkeypatch):
    """Readiness is keyed on the real count, not on the padded total."""
    data_dir = calibration_env
    report = _run(
        monkeypatch,
        data_dir,
        _dataset(
            human_real=_profiles(HUMAN, 10),
            human_synthetic=_profiles(HUMAN, 10),
            ai=_profiles(AI, 20),
        ),
    )

    assert report["meta"]["human_sessions"] == 20  # would have looked sufficient
    assert report["meta"]["human_real_sessions"] == 10
    assert report["calibration_mode"] == "synthetic_negative"
    state = json.loads((data_dir / "calibration_state.json").read_text())
    assert state["promotion_status"] == "synthetic_negatives_only"
    assert state["candidate_threshold"] is None


def test_mixed_dataset_reports_both_aucs_and_stays_promotable(calibration_env, monkeypatch):
    """Enough real negatives: candidate flow works and both AUCs are emitted."""
    data_dir = calibration_env
    report = _run(
        monkeypatch,
        data_dir,
        _dataset(
            # Score tiers: pure human 0, machine-like real operator 43,
            # restrained AI 34, full AI 82. Only real operators overlap the AI
            # class, which is exactly what the synthetic seeds never do.
            human_real=_profiles(HUMAN, 12) + _profiles(HUMAN_ELEVATED, 3, payload_entropy_bits=4.0),
            human_synthetic=_profiles(HUMAN, 8),
            ai=_profiles(AI, 16) + _profiles(HUMAN_ELEVATED, 4, burstiness=-0.1),
        ),
    )

    assert report["calibration_mode"] == "real_negative"
    assert report["meta"]["promotion_eligible"] is True
    assert report["meta"]["human_real_sessions"] == 15
    assert report["meta"]["human_synthetic_sessions"] == 8

    roc = report["composite_heuristic_roc"]
    assert isinstance(roc["auc"], float)
    assert isinstance(roc["auc_real_negatives_only"], float)
    # Padding the negative class with easy synthetic samples inflates the
    # headline AUC; the real-negative figure is the honest one.
    assert roc["auc_real_negatives_only"] < roc["auc"]

    state = json.loads((data_dir / "calibration_state.json").read_text())
    assert state["promotion_status"] == "pending_review"
    assert state["candidate_threshold"] is not None
    # Only the real negatives count as human ground truth for the candidate.
    assert state["candidate_samples_human"] == 15
    assert state["active_threshold"] == 70.0


def test_feature_never_seen_in_human_class_is_null_and_not_weak(calibration_env, monkeypatch):
    """A one-sided column must not publish 0.5 nor land in weak_features."""
    data_dir = calibration_env
    report = _run(
        monkeypatch,
        data_dir,
        _dataset(
            human_real=_profiles(HUMAN, 20),
            human_synthetic=[],
            # zipf_exponent stands in for a one-sided column. It used
            # to be zipf_exponent, which left METRIC_KEYS on 2026-08-03
            # with its rubric term: structurally always zero, so it was
            # never one-sided, it was empty on both sides.
            ai=_profiles(AI, 20, zipf_exponent=0.3),
        ),
    )

    entry = report["per_metric_auc"]["zipf_exponent"]
    assert entry["auc"] is None
    assert entry["ai_observations"] == 20
    assert entry["human_observations"] == 0
    assert "not measured" in entry["note"]

    assert "zipf_exponent" in report["meta"]["unmeasured_features"]
    assert "zipf_exponent" not in report["meta"]["weak_features"]
    ranked = [row["metric"] for row in report["metric_ranking_by_auc"]]
    assert "zipf_exponent" not in ranked
    assert all(row["auc"] is not None for row in report["metric_ranking_by_auc"])


def test_feature_with_a_thin_human_class_is_not_measured(calibration_env, monkeypatch):
    """Fewer than 5 observations on one side is still not a measurement."""
    data_dir = calibration_env
    humans = _profiles(HUMAN, 17) + _profiles(HUMAN, 3, zipf_exponent=1.0)
    report = _run(
        monkeypatch,
        data_dir,
        _dataset(human_real=humans, human_synthetic=[], ai=_profiles(AI, 20, zipf_exponent=3.0)),
    )

    entry = report["per_metric_auc"]["zipf_exponent"]
    assert entry["auc"] is None
    assert entry["human_observations"] == 3
    assert "zipf_exponent" not in report["meta"]["weak_features"]


def test_genuinely_weak_feature_is_still_flagged(calibration_env, monkeypatch):
    """The guard must not silence features that were measured and are poor."""
    data_dir = calibration_env
    # pause_ratio interleaves across the two classes: measurable, but useless.
    humans = [{**HUMAN, "pause_ratio": round(0.1 * i, 3)} for i in range(20)]
    ais = [{**AI, "pause_ratio": round(0.1 * i + 0.05, 3)} for i in range(20)]
    report = _run(
        monkeypatch, data_dir, _dataset(human_real=humans, human_synthetic=[], ai=ais)
    )

    entry = report["per_metric_auc"]["pause_ratio"]
    assert entry["auc"] is not None
    assert entry["auc"] < 0.65
    assert "pause_ratio" in report["meta"]["weak_features"]
    assert "pause_ratio" not in report["meta"]["unmeasured_features"]


def test_unmeasured_and_weak_partitions_never_overlap():
    per_metric = {
        "strong": {"auc": 0.91},
        "weak": {"auc": 0.52},
        "never_measured": {"auc": None, "note": "not measured: one class is empty"},
    }
    weak = flag_weak_features_from_calibration(per_metric)
    never = unmeasured_features(per_metric)
    assert weak == ["weak"]
    assert never == ["never_measured"]
    assert not set(weak) & set(never)


def test_load_dataset_tags_seeded_negatives_as_synthetic(tmp_path: Path, monkeypatch):
    """human_seed rows are synthetic; human_real and file-backed rows are not."""
    sessions_dir = tmp_path / "sessions"
    sessions_dir.mkdir()
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    monkeypatch.setattr("analyzer.score_calibration.DATA_DIR", data_dir)

    db_path = tmp_path / "test.db"
    conn = sqlite3.connect(str(db_path))
    conn.execute(
        "CREATE TABLE external_ai_profiles (ip TEXT PRIMARY KEY, source TEXT, features_json TEXT)"
    )
    conn.executemany(
        "INSERT INTO external_ai_profiles VALUES (?,?,?)",
        [
            ("192.0.2.1", "human_seed", json.dumps({"actions_per_minute": 1.2})),
            ("198.51.100.1", "human_real", json.dumps({"actions_per_minute": 1.4})),
            ("10.0.0.1", "vps_ai", json.dumps({"actions_per_minute": 40.0})),
        ],
    )
    conn.commit()
    conn.close()

    def _fake_get_conn():
        c = sqlite3.connect(str(db_path))
        c.row_factory = sqlite3.Row
        return c

    monkeypatch.setattr("defensestack.database._get_connection", _fake_get_conn)

    dataset = load_dataset(sessions_dir)
    # Two-value unpacking is load-bearing for scripts/pbq1_priority1_preflight.py.
    X, y = dataset
    assert len(X) == 3
    assert sorted(y) == [0, 0, 1]
    assert dataset.origins.count(ORIGIN_HUMAN_SYNTHETIC) == 1
    assert dataset.origins.count(ORIGIN_HUMAN_REAL) == 1
    assert dataset.origins.count(ORIGIN_AI) == 1
