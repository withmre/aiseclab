"""Tests for analyzer/ml_classifier.py — no real session files required."""

from __future__ import annotations

import pytest


def _make_session(is_ai: bool, variation: float = 0.0) -> dict:
    """Return a session-like dict with IOC metrics."""
    import random
    rng = random.Random(42 + int(variation * 100))
    if is_ai:
        return {
            "metrics": {
                "coefficient_of_variation": 0.1 + rng.uniform(0, 0.05),
                "actions_per_minute": 25.0 + rng.uniform(0, 5),
                "payload_entropy_bits": 3.0 + rng.uniform(0, 0.3),
                "pivot_speed_ms": 800.0,
                "burstiness": -0.8 + rng.uniform(0, 0.1),
                "lag1_autocorrelation": -0.4 + rng.uniform(0, 0.1),
                "tool_sequence_entropy": 0.2 + rng.uniform(0, 0.1),
                "hurst_exponent": 0.35 + rng.uniform(0, 0.05),
                "severity_escalation_slope": 0.1 + rng.uniform(0, 0.02),
                "decision_time_cov": 0.05 + rng.uniform(0, 0.02),
            }
        }
    else:
        return {
            "metrics": {
                "coefficient_of_variation": 1.5 + rng.uniform(0, 0.5),
                "actions_per_minute": 2.0 + rng.uniform(0, 1.0),
                "payload_entropy_bits": 1.0 + rng.uniform(0, 0.5),
                "pivot_speed_ms": 15000.0,
                "burstiness": 0.3 + rng.uniform(0, 0.2),
                "lag1_autocorrelation": 0.2 + rng.uniform(0, 0.1),
                "tool_sequence_entropy": 1.2 + rng.uniform(0, 0.3),
                "hurst_exponent": 0.75 + rng.uniform(0, 0.1),
                "severity_escalation_slope": -0.05 + rng.uniform(0, 0.04),
                "decision_time_cov": 1.5 + rng.uniform(0, 0.5),
            }
        }


# ── Import guard ──────────────────────────────────────────────────────

try:
    from analyzer.ml_classifier import (
        _extract_features,
        _FEATURE_KEYS,
        predict_ai_probability,
        train_classifier,
    )
    _ML_AVAILABLE = True
except ImportError:
    _ML_AVAILABLE = False

pytestmark = pytest.mark.skipif(not _ML_AVAILABLE, reason="sklearn not installed")


# ── _extract_features ─────────────────────────────────────────────────

def test_extract_features_length():
    session = _make_session(is_ai=True)
    features = _extract_features(session)
    assert len(features) == len(_FEATURE_KEYS)


def test_extract_features_all_float():
    session = _make_session(is_ai=False)
    features = _extract_features(session)
    assert all(isinstance(f, float) for f in features)


def test_extract_features_missing_values_default_zero():
    session = {"metrics": {}}
    features = _extract_features(session)
    assert all(f == 0.0 for f in features)


def test_extract_features_none_values_default_zero():
    session = {"metrics": {k: None for k in _FEATURE_KEYS}}
    features = _extract_features(session)
    assert all(f == 0.0 for f in features)


def test_extract_features_flat_dict():
    # Also accepts flat dict (not nested under 'metrics')
    flat = {k: 1.0 for k in _FEATURE_KEYS}
    features = _extract_features(flat)
    assert all(f == 1.0 for f in features)


# ── train_classifier ──────────────────────────────────────────────────

def test_train_classifier_empty_raises():
    with pytest.raises((ValueError, Exception)):
        train_classifier([], [])


def test_train_classifier_one_class_only():
    ai_sessions = [_make_session(is_ai=True, variation=float(i)) for i in range(5)]
    # Only AI sessions → no human class
    artifacts = train_classifier([], ai_sessions)
    assert "model" in artifacts
    assert "performance" in artifacts


def test_train_classifier_both_classes():
    human = [_make_session(is_ai=False, variation=float(i)) for i in range(10)]
    ai = [_make_session(is_ai=True, variation=float(i)) for i in range(10)]
    artifacts = train_classifier(human, ai)

    perf = artifacts["performance"]
    assert 0.0 <= perf["accuracy"] <= 1.0
    assert 0.0 <= perf["f1"] <= 1.0
    assert perf["n_train"] > 0
    assert len(perf["feature_importances"]) == len(_FEATURE_KEYS)


def test_train_classifier_feature_importances_sum_to_one():
    human = [_make_session(is_ai=False, variation=float(i)) for i in range(8)]
    ai = [_make_session(is_ai=True, variation=float(i)) for i in range(8)]
    artifacts = train_classifier(human, ai)
    total = sum(artifacts["performance"]["feature_importances"].values())
    assert total == pytest.approx(1.0, abs=1e-4)


# ── predict_ai_probability ────────────────────────────────────────────

def test_predict_ai_probability_range():
    human = [_make_session(is_ai=False, variation=float(i)) for i in range(8)]
    ai = [_make_session(is_ai=True, variation=float(i)) for i in range(8)]
    artifacts = train_classifier(human, ai)

    ai_session = _make_session(is_ai=True, variation=99.0)
    prob = predict_ai_probability(ai_session, artifacts)
    assert 0.0 <= prob <= 1.0


def test_predict_ai_probability_ai_higher_than_human():
    human_sessions = [_make_session(is_ai=False, variation=float(i)) for i in range(15)]
    ai_sessions = [_make_session(is_ai=True, variation=float(i)) for i in range(15)]
    artifacts = train_classifier(human_sessions, ai_sessions)

    ai_prob = predict_ai_probability(_make_session(is_ai=True, variation=50.0), artifacts)
    human_prob = predict_ai_probability(_make_session(is_ai=False, variation=50.0), artifacts)
    # With clearly separated training data, AI should score higher than human
    assert ai_prob > human_prob


def test_predict_ai_probability_flat_metrics():
    human = [_make_session(is_ai=False, variation=float(i)) for i in range(4)]
    ai = [_make_session(is_ai=True, variation=float(i)) for i in range(4)]
    artifacts = train_classifier(human, ai)
    prob = predict_ai_probability({"metrics": {}}, artifacts)
    assert 0.0 <= prob <= 1.0
