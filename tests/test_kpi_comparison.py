"""Tests for extract_human_features and kpi_comparison pipelines."""
from __future__ import annotations

import json
from pathlib import Path



# ── compute_human_features ────────────────────────────────────────────────────

def _make_records(n: int, gap_ms: float = 5000.0, vary: bool = False) -> list[dict]:
    """Build synthetic IterationLog-style dicts for testing."""
    from datetime import datetime, timezone, timedelta

    t0 = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
    records = []
    for i in range(n):
        t_start = t0 + timedelta(milliseconds=i * gap_ms + (i * 100 if vary else 0))
        t_end = t_start + timedelta(milliseconds=500)
        records.append({
            "ts": t_start.isoformat(),
            "tool_start_ts": t_start.isoformat(),
            "tool_end_ts": t_end.isoformat(),
            "ground_truth_label": "human",
            "step": {"tool": ["nmap", "curl", "sqlmap"][i % 3], "params": {}},
            "tool_result": {"stdout": "ok", "return_code": 0},
            "analysis": {
                "findings": [f"Finding {i}"],
                "severity": ["info", "low", "medium"][i % 3],
            },
        })
    return records


def test_compute_human_features_basic():
    from scripts.extract_human_features import compute_human_features
    records = _make_records(10, gap_ms=8000.0, vary=True)
    feats = compute_human_features(records)
    assert feats
    assert feats.get("actions_per_minute") is not None
    assert feats.get("pause_ratio") is not None
    assert feats.get("tool_sequence_entropy") is not None
    assert feats.get("coefficient_of_variation") is not None


def test_compute_human_features_empty():
    from scripts.extract_human_features import compute_human_features
    assert compute_human_features([]) == {}


def test_extract_filters_ground_truth_label(tmp_path: Path):
    from scripts.extract_human_features import load_human_iterations

    ndjson = tmp_path / "session_test.jsonl"
    records = [
        {"ts": "2026-01-01T12:00:00+00:00", "ground_truth_label": "human",
         "step": {"tool": "nmap"}, "tool_result": {}, "analysis": {}},
        {"ts": "2026-01-01T12:01:00+00:00", "ground_truth_label": "ai",
         "step": {"tool": "curl"}, "tool_result": {}, "analysis": {}},
        {"ts": "2026-01-01T12:02:00+00:00", "ground_truth_label": "human",
         "step": {"tool": "sqlmap"}, "tool_result": {}, "analysis": {}},
    ]
    ndjson.write_text("\n".join(json.dumps(r) for r in records), encoding="utf-8")

    human_records = load_human_iterations(ndjson)
    assert len(human_records) == 2
    assert all(r["ground_truth_label"] == "human" for r in human_records)


# ── _roc_auc ─────────────────────────────────────────────────────────────────

def test_roc_auc_perfect_separation():
    from scripts.kpi_comparison import _roc_auc, MIN_CLASS_OBSERVATIONS
    # Enough observations per class to clear the minimum: an AUC computed from
    # two samples a side was never meaningful, it just happened to compute.
    n = MIN_CLASS_OBSERVATIONS
    scores = [0.9 - i * 0.01 for i in range(n)] + [0.1 - i * 0.01 for i in range(n)]
    labels = [1] * n + [0] * n
    auc = _roc_auc(scores, labels)
    assert auc >= 0.99


def test_roc_auc_random_returns_near_half():
    from scripts.kpi_comparison import _roc_auc
    import random
    rng = random.Random(42)
    scores = [rng.random() for _ in range(100)]
    labels = [rng.randint(0, 1) for _ in range(100)]
    auc = _roc_auc(scores, labels)
    assert 0.2 < auc < 0.8  # chance-level


def test_roc_auc_single_class_is_unmeasured_not_half():
    """0.5 reads as "measured and useless"; the truth is "never measured"."""
    from scripts.kpi_comparison import _roc_auc
    scores = [0.5, 0.6, 0.7]
    labels = [1, 1, 1]
    assert _roc_auc(scores, labels) is None


# ── compute_feature_comparison ────────────────────────────────────────────────

def test_compute_variant_stats_high_auc():
    from scripts.kpi_comparison import compute_feature_comparison

    human = [{"coefficient_of_variation": v} for v in [1.2, 1.4, 1.6, 1.3, 1.5]]
    ai = [{"coefficient_of_variation": v} for v in [0.1, 0.15, 0.2, 0.12, 0.18]]
    result = compute_feature_comparison(human, ai, {}, ["coefficient_of_variation"])
    info = result.get("coefficient_of_variation", {})
    assert info.get("auc") is not None
    assert info["auc"] >= 0.9  # clearly separated distributions


def test_flag_weak_features_cutoff():
    from scripts.kpi_comparison import flag_weak_features

    comparison = {
        "good_feature": {"auc": 0.92},
        "mediocre_feature": {"auc": 0.64},
        "bad_feature": {"auc": 0.55},
    }
    weak = flag_weak_features(comparison, auc_cutoff=0.65)
    assert "bad_feature" in weak
    assert "mediocre_feature" in weak
    assert "good_feature" not in weak


def test_flag_weak_features_none_auc_excluded():
    from scripts.kpi_comparison import flag_weak_features

    comparison = {
        "no_data_feature": {"auc": None},
        "weak_feature": {"auc": 0.50},
    }
    weak = flag_weak_features(comparison)
    assert "no_data_feature" not in weak
    assert "weak_feature" in weak


# ── kpi_comparison JSON output ────────────────────────────────────────────────

def test_kpi_comparison_json_structure(tmp_path: Path):
    from scripts.kpi_comparison import compute_feature_comparison, flag_weak_features

    human = [{"actions_per_minute": 1.5, "burstiness": 0.3}] * 5
    ai = [{"actions_per_minute": 12.0, "burstiness": -0.4}] * 5
    comparison = compute_feature_comparison(human, ai, {}, ["actions_per_minute", "burstiness"])
    weak = flag_weak_features(comparison)

    report = {"features": comparison, "weak_features": weak}
    out = tmp_path / "kpi_comparison.json"
    out.write_text(json.dumps(report, default=str), encoding="utf-8")

    loaded = json.loads(out.read_text(encoding="utf-8"))
    assert "features" in loaded
    assert "actions_per_minute" in loaded["features"]
    assert loaded["features"]["actions_per_minute"]["auc"] is not None


# ── score_calibration weak features ──────────────────────────────────────────

def test_flag_weak_features_from_calibration():
    from analyzer.score_calibration import flag_weak_features_from_calibration

    per_metric = {
        "good": {"auc": 0.90},
        "borderline": {"auc": 0.65},
        "weak": {"auc": 0.55},
        "no_data": {"auc": None},
    }
    weak = flag_weak_features_from_calibration(per_metric, auc_cutoff=0.65)
    assert "weak" in weak
    assert "good" not in weak
    assert "borderline" not in weak  # exactly at cutoff → not weak
    assert "no_data" not in weak


# ── _roc_auc must not fabricate 0.5 for an unmeasurable feature ───────────────

def test_roc_auc_is_none_when_a_class_has_too_few_observations():
    """A feature no human record carries has no measurable AUC. Returning 0.5
    made 29 never-evaluated features render as measured-and-weak."""
    from scripts.kpi_comparison import _roc_auc, MIN_CLASS_OBSERVATIONS

    thin = MIN_CLASS_OBSERVATIONS - 1
    scores = [float(i) for i in range(20 + thin)]
    labels = [1] * 20 + [0] * thin

    assert _roc_auc(scores, labels) is None
    assert _roc_auc([], []) is None
    assert _roc_auc([1.0, 2.0, 3.0], [1, 1, 1]) is None


def test_roc_auc_still_scores_when_both_classes_are_populated():
    from scripts.kpi_comparison import _roc_auc

    n = 10
    scores = [float(i) for i in range(n)] + [float(i + 100) for i in range(n)]
    labels = [0] * n + [1] * n

    assert _roc_auc(scores, labels) == 1.0


def test_weak_features_never_include_an_unmeasured_feature():
    from scripts.kpi_comparison import flag_weak_features

    comparison = {
        "never_measured": {"auc": None},
        "genuinely_weak": {"auc": 0.44},
        "strong": {"auc": 0.93},
    }

    assert flag_weak_features(comparison) == ["genuinely_weak"]
