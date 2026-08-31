"""
test_external_ml_classifier.py — Tests for the external attacker RandomForest.
"""

from __future__ import annotations

import pytest
import numpy as np

from defensestack.external_ml_classifier import (
    _extract_features,
    _bootstrap_synthetic_data,
    train_external_classifier,
    predict_external_ai_probability,
    save_external_model,
    load_external_model,
    get_external_model,
    invalidate_external_model_cache,
    _EXTERNAL_FEATURE_KEYS,
)


def test_extract_features_length():
    features = {k: 1.0 for k in _EXTERNAL_FEATURE_KEYS}
    vec = _extract_features(features)
    assert len(vec) == len(_EXTERNAL_FEATURE_KEYS)
    assert all(isinstance(v, float) for v in vec)


def test_extract_features_with_none():
    features = {k: None for k in _EXTERNAL_FEATURE_KEYS}
    vec = _extract_features(features)
    assert all(v == 0.0 for v in vec)


def test_extract_features_with_bool():
    features = {k: True for k in _EXTERNAL_FEATURE_KEYS}
    vec = _extract_features(features)
    assert all(v == 1.0 for v in vec)


def test_bootstrap_synthetic_data():
    human, ai = _bootstrap_synthetic_data(n_per_class=50)
    assert len(human) == 50
    assert len(ai) == 50
    # Human should have higher variance on average
    human_cov = [p["cov"] for p in human]
    ai_cov = [p["cov"] for p in ai]
    assert np.mean(human_cov) > np.mean(ai_cov)


def test_train_and_predict():
    human, ai = _bootstrap_synthetic_data(n_per_class=50)
    artifacts = train_external_classifier(human, ai)
    assert "model" in artifacts
    assert "performance" in artifacts
    assert artifacts["performance"]["accuracy"] > 0.5

    # Human profile should have low AI prob
    human_prob = predict_external_ai_probability(human[0], artifacts)
    ai_prob = predict_external_ai_probability(ai[0], artifacts)
    assert 0.0 <= human_prob <= 1.0
    assert 0.0 <= ai_prob <= 1.0
    assert ai_prob > human_prob


def test_save_load_roundtrip(tmp_path):
    human, ai = _bootstrap_synthetic_data(n_per_class=20)
    artifacts = train_external_classifier(human, ai)
    path = tmp_path / "external_rf_test.joblib"
    save_external_model(artifacts, path)
    loaded = load_external_model(path)
    assert loaded is not None
    assert "model" in loaded
    # Prediction should be identical after load
    prob_before = predict_external_ai_probability(human[0], artifacts)
    prob_after = predict_external_ai_probability(human[0], loaded)
    assert prob_before == pytest.approx(prob_after, abs=1e-6)


def test_get_external_model_auto_bootstrap(tmp_path):
    invalidate_external_model_cache()
    # Point model path to temp dir so it trains fresh
    from defensestack.external_ml_classifier import MODEL_PATH
    original = MODEL_PATH
    try:
        from defensestack import external_ml_classifier as eml
        eml.MODEL_PATH = tmp_path / "external_rf_auto.joblib"
        eml._model_cache = None
        artifacts = get_external_model()
        assert artifacts is not None
        assert "model" in artifacts
        assert eml.MODEL_PATH.exists()
    finally:
        eml.MODEL_PATH = original
        eml._model_cache = None


def test_get_external_model_upgrades_bootstrap_when_real_labels_exist(monkeypatch):
    invalidate_external_model_cache()
    from defensestack import external_ml_classifier as eml

    synthetic = {
        "model": object(),
        "feature_keys": _EXTERNAL_FEATURE_KEYS,
        "performance": {},
        "metadata": {"training_source": "synthetic_bootstrap"},
    }
    upgraded = {
        "model": object(),
        "feature_keys": _EXTERNAL_FEATURE_KEYS,
        "performance": {"accuracy": 0.9},
        "metadata": {"training_source": "real_plus_synthetic"},
    }
    calls: list[str] = []

    monkeypatch.setattr(eml, "load_external_model", lambda path=None: upgraded if calls else synthetic)
    monkeypatch.setattr(
        eml,
        "collect_labeled_profiles",
        lambda min_samples_per_class=30: {"stats": {"sufficient": True}},
    )

    def _retrain():
        calls.append("retrain")
        eml._model_cache = None
        return {"retrained": True}

    monkeypatch.setattr(eml, "retrain_with_real_labels", _retrain)
    eml._model_cache = None

    artifacts = eml.get_external_model()
    assert calls == ["retrain"]
    assert artifacts["metadata"]["training_source"] == "real_plus_synthetic"
    eml._model_cache = None
