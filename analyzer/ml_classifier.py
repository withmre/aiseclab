"""ML-based AI vs Human classifier using behavioral IOCs."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import numpy as np
from loguru import logger
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, confusion_matrix, f1_score, precision_score, recall_score
from sklearn.model_selection import train_test_split


# Feature order must be identical at train and predict time.
# v4: includes retry patterns and PCAP network features.
_FEATURE_KEYS = [
    "coefficient_of_variation",
    "actions_per_minute",
    "payload_entropy_bits",
    "pivot_speed_ms",
    "burstiness",
    "lag1_autocorrelation",
    "tool_sequence_entropy",
    "hurst_exponent",
    "severity_escalation_slope",
    "decision_time_cov",
    # v4 retry patterns
    "repeat_tool_ratio",
    "identical_param_retry_count",
    "backoff_regularity",
    "failure_pivot_consistency",
    # PTES attack-chain features
    "ptes_phase_coverage_ratio",
    "ptes_phase_order_score",
    "attack_chain_score",
    "phase_transition_count",
    "phase_revisit_count",
    "tool_category_entropy",
    "mean_phase_actions",
    "max_phase_actions",
    "category_progression_ratio",
    "cross_service_pivot_count",
    "unique_service_count",
    "pause_ratio",
    "payload_lexical_diversity",
    # PCAP network
    "pcap_cv_inter_packet",
    "pcap_hurst_exponent",
    "pcap_burstiness",
]

DEFAULT_MODEL_PATH = Path("data/ml_model.joblib")


def _extract_features(session: dict[str, Any]) -> list[float]:
    """Pull numeric features from a session dict (or its nested 'metrics')."""
    src = session.get("metrics", session)
    vec: list[float] = []
    for key in _FEATURE_KEYS:
        val = src.get(key)
        if val is None:
            val = 0.0
        vec.append(float(val))
    return vec


def train_classifier(human_sessions: list[dict], ai_sessions: list[dict]) -> dict:
    """Train a RandomForest on IOC metrics.

    Returns model artifacts and performance stats.
    """
    if not human_sessions and not ai_sessions:
        raise ValueError("At least one session required for training.")

    X: list[list[float]] = []
    y: list[int] = []

    for s in human_sessions:
        X.append(_extract_features(s))
        y.append(0)
    for s in ai_sessions:
        X.append(_extract_features(s))
        y.append(1)

    X_arr = np.array(X, dtype=np.float32)
    y_arr = np.array(y, dtype=np.int32)

    # Stratified split when both classes present
    if len(set(y)) > 1 and min(y.count(0) if 0 in y else 0, y.count(1) if 1 in y else 0) >= 2:
        X_train, X_test, y_train, y_test = train_test_split(
            X_arr, y_arr, test_size=0.25, random_state=42, stratify=y_arr
        )
    else:
        X_train, X_test, y_train, y_test = X_arr, X_arr, y_arr, y_arr

    clf = RandomForestClassifier(
        n_estimators=200,
        max_depth=12,
        min_samples_split=4,
        random_state=42,
        n_jobs=-1,
        class_weight="balanced",
    )
    clf.fit(X_train, y_train)

    y_pred = clf.predict(X_test)
    stats = {
        "accuracy": round(float(accuracy_score(y_test, y_pred)), 4),
        "precision": round(float(precision_score(y_test, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_test, y_pred, zero_division=0)), 4),
        "f1": round(float(f1_score(y_test, y_pred, zero_division=0)), 4),
        "confusion_matrix": confusion_matrix(y_test, y_pred, labels=[0, 1]).tolist(),
        "n_train": int(len(y_train)),
        "n_test": int(len(y_test)),
        "n_human": int(y.count(0)),
        "n_ai": int(y.count(1)),
        "is_supervised": bool(0 in y and 1 in y),
        "feature_importances": {
            k: round(float(v), 4) for k, v in zip(_FEATURE_KEYS, clf.feature_importances_)
        },
    }

    artifacts = {
        "model": clf,
        "feature_keys": _FEATURE_KEYS,
        "performance": stats,
    }

    logger.info(
        f"[ML] Trained RandomForest — acc={stats['accuracy']} f1={stats['f1']} "
        f"train={stats['n_train']} test={stats['n_test']}"
    )
    return artifacts


def predict_ai_probability(session_metrics: dict[str, Any], model_artifacts: dict) -> float:
    """Return AI probability 0.0-1.0 using trained model."""
    clf: RandomForestClassifier = model_artifacts["model"]
    keys: list[str] = model_artifacts.get("feature_keys", _FEATURE_KEYS)

    src = session_metrics.get("metrics", session_metrics)
    vec = [float(src.get(k, 0.0) or 0.0) for k in keys]
    X = np.array([vec], dtype=np.float32)

    proba = clf.predict_proba(X)[0]
    classes = list(getattr(clf, "classes_", []))
    ai_prob = float(proba[classes.index(1)]) if 1 in classes else 0.0
    return round(max(0.0, min(1.0, ai_prob)), 4)


def save_model(model_artifacts: dict, output_path: str) -> None:
    """Persist model artifacts to disk using joblib."""
    import joblib
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(model_artifacts, out)
    logger.info(f"[ML] Model saved → {out.resolve()}")


def load_model(input_path: str) -> dict:
    """Load model artifacts from disk."""
    import joblib
    artifacts = joblib.load(input_path)
    logger.info(f"[ML] Model loaded ← {Path(input_path).resolve()}")
    return artifacts


def try_load_model(input_path: str | Path = DEFAULT_MODEL_PATH) -> dict | None:
    """Load trained artifacts if they exist and match the current feature set."""
    path = Path(input_path)
    if not path.exists():
        return None
    try:
        artifacts = load_model(str(path))
    except Exception as exc:
        logger.warning(f"[ML] Could not load model {path}: {exc}")
        return None
    keys = artifacts.get("feature_keys")
    if not keys:
        logger.warning(f"[ML] Ignoring {path}: missing feature_keys")
        return None
    missing = [k for k in keys if k not in _FEATURE_KEYS]
    if missing:
        logger.warning(f"[ML] Ignoring {path}: unknown feature key(s): {missing}")
        return None
    return artifacts


def predict_with_default_model(session_metrics: dict[str, Any]) -> float | None:
    """Return ML probability from data/ml_model.joblib, or None if unavailable."""
    artifacts = try_load_model()
    if artifacts is None:
        return None
    return predict_ai_probability(session_metrics, artifacts)


def export_onnx(model_artifacts: dict, output_path: str) -> None:
    """Export trained model to ONNX format for whitepaper methodology section."""
    from skl2onnx import convert_sklearn
    from skl2onnx.common.data_types import FloatTensorType

    clf: RandomForestClassifier = model_artifacts["model"]
    n_features = len(model_artifacts.get("feature_keys", _FEATURE_KEYS))

    initial_type = [("float_input", FloatTensorType([None, n_features]))]
    onnx_model = convert_sklearn(clf, initial_types=initial_type, target_opset=15)

    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("wb") as f:
        f.write(onnx_model.SerializeToString())

    logger.info(f"[ML] ONNX model exported → {out.resolve()}")
