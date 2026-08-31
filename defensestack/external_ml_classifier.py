"""
external_ml_classifier.py: RandomForest AI vs Human classifier for external attackers.

Trained on SSH / honeypot behavioral features. Boots with synthetic labeled data
so it is functional from day one; can be retrained later on real labeled data.
"""

from __future__ import annotations

import logging
import random
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import warnings

import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from project_paths import DATA_DIR

logger = logging.getLogger(__name__)

MODEL_PATH = DATA_DIR / "models" / "external_rf.joblib"

# Feature order must be identical at train and predict time.
_EXTERNAL_FEATURE_KEYS = [
    "apm",
    "cov",
    "hurst",
    "burstiness",
    "acf1",
    "lomb_periodicity",
    "pause_ratio",
    "retry_after_fail_ms",
    "username_entropy",
    "username_lexical_div",
    "password_spray",
    "path_entropy",
    "repeat_path_ratio",
    "query_entropy",
    "body_lexical_diversity",
    "cve_coverage",
    "technique_diversity",
    "xmlrpc_burst_ratio",
    "tool_rotation",
    "cookie_respect_rate",
    "login_spray_score",
    # Quick-win features added 2026-05-10, backwards compatible at predict
    # time because _extract_features() defaults missing keys to 0.0.
    "ai_ua_match_count",
    "prompt_leak_count",
    "cti_abuse_score",
    "cti_shodan_vuln_count",
    "cti_is_hosting",
    "cti_blocklist_hits",
    # Structural improvements (2026-05-10 second batch)
    "retry_jitter",
    "path_compression_ratio",
    "query_compression_ratio",
    "distinct_header_orders",
    # JA4 TLS fingerprinting (2026-05-10 third batch)
    "ja4_distinct_count",
    "ja4_browser_hits",
    "ja4_library_hits",
    "ja4_ai_agent_hits",
    "ja4_scanner_hits",
    # Phase 1+2 derived family counts (2026-05-11). Aggregated by
    # extract_honeypot_ai_features over trap_triggered events so the RF
    # sees explicit "headless detected" / "LLM reasoned" signals without
    # having to one-hot every trap_type. All default to 0 when absent.
    "headless_signal_count",
    "reasoning_bait_count",
    "ua_ch_anomaly_count",
    "client_fp_event_count",
    "client_fp_distinct_renderers",
    "client_fp_distinct_sample_rates",
    "siem_client_fp_event_count",
    # Scanner IOC features (2026-06-05). Defaults to 0 on predict for backward compat.
    "path_scan_sequential_ratio",  # high = exhaustive dir scan (human), low = targeted (AI)
]


def _extract_features(features_dict: dict[str, Any]) -> list[float]:
    """Pull numeric features from an external feature dict."""
    vec: list[float] = []
    for key in _EXTERNAL_FEATURE_KEYS:
        val = features_dict.get(key)
        if val is None:
            val = 0.0
        elif isinstance(val, bool):
            val = 1.0 if val else 0.0
        vec.append(float(val))
    return vec


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _bootstrap_synthetic_data(n_per_class: int = 100) -> tuple[list[dict], list[dict]]:
    """Generate synthetic labeled profiles for initial model training."""
    random.seed(42)
    human_profiles: list[dict] = []
    ai_profiles: list[dict] = []

    for _ in range(n_per_class):
        # Human-like: irregular timing, low APM, high entropy, high pause ratio
        human_profiles.append({
            "apm": round(random.uniform(1.0, 12.0), 2),
            "cov": round(random.uniform(0.40, 1.20), 4),
            "hurst": round(random.uniform(0.50, 0.80), 4),
            "burstiness": round(random.uniform(-0.10, 0.40), 4),
            "acf1": round(random.uniform(-0.05, 0.30), 4),
            "lomb_periodicity": round(random.uniform(0.0, 0.40), 4),
            "pause_ratio": round(random.uniform(0.15, 0.60), 4),
            "retry_after_fail_ms": round(random.uniform(2000.0, 8000.0), 2),
            "username_entropy": round(random.uniform(2.5, 4.5), 4),
            "username_lexical_div": round(random.uniform(0.70, 1.0), 4),
            "password_spray": 0.0,
            "path_entropy": round(random.uniform(2.5, 4.5), 4),
            "repeat_path_ratio": round(random.uniform(0.10, 0.40), 4),
            "query_entropy": round(random.uniform(2.0, 4.0), 4),
            "body_lexical_diversity": round(random.uniform(0.50, 1.0), 4),
            "cve_coverage": random.randint(0, 2),
            "technique_diversity": round(random.uniform(0.30, 0.80), 4),
            "xmlrpc_burst_ratio": round(random.uniform(0.0, 0.15), 4),
            "tool_rotation": random.randint(1, 3),
            "cookie_respect_rate": round(random.uniform(0.40, 1.0), 4),
            "login_spray_score": 0.0,
        })

        # AI-like: regular timing, high APM, low entropy, low pause ratio
        ai_profiles.append({
            "apm": round(random.uniform(25.0, 80.0), 2),
            "cov": round(random.uniform(0.0, 0.25), 4),
            "hurst": round(random.uniform(0.20, 0.45), 4),
            "burstiness": round(random.uniform(-0.90, -0.30), 4),
            "acf1": round(random.uniform(-0.40, -0.10), 4),
            "lomb_periodicity": round(random.uniform(0.50, 0.95), 4),
            "pause_ratio": round(random.uniform(0.0, 0.05), 4),
            "retry_after_fail_ms": round(random.uniform(100.0, 450.0), 2),
            "username_entropy": round(random.uniform(0.0, 2.0), 4),
            "username_lexical_div": round(random.uniform(0.0, 0.50), 4),
            "password_spray": 1.0,
            "path_entropy": round(random.uniform(0.5, 2.0), 4),
            "repeat_path_ratio": round(random.uniform(0.50, 0.90), 4),
            "query_entropy": round(random.uniform(0.5, 2.0), 4),
            "body_lexical_diversity": round(random.uniform(0.0, 0.35), 4),
            "cve_coverage": random.randint(3, 10),
            "technique_diversity": round(random.uniform(0.10, 0.40), 4),
            "xmlrpc_burst_ratio": round(random.uniform(0.25, 0.60), 4),
            "tool_rotation": random.randint(1, 2),
            "cookie_respect_rate": round(random.uniform(0.0, 0.15), 4),
            "login_spray_score": 1.0,
        })

    return human_profiles, ai_profiles


def train_external_classifier(
    human_profiles: list[dict],
    ai_profiles: list[dict],
    *,
    training_source: str = "unknown",
) -> dict[str, Any]:
    """Train a RandomForest on external behavioral features.

    Returns model artifacts dict with keys: model, feature_keys, performance.
    """
    if not human_profiles and not ai_profiles:
        raise ValueError("At least one profile required for training.")

    X: list[list[float]] = []
    y: list[int] = []

    for p in human_profiles:
        X.append(_extract_features(p))
        y.append(0)
    for p in ai_profiles:
        X.append(_extract_features(p))
        y.append(1)

    X_arr = np.array(X, dtype=np.float32)
    y_arr = np.array(y, dtype=np.int32)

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
        n_jobs=1,
        class_weight="balanced",
    )
    clf.fit(X_train, y_train)

    from sklearn.metrics import accuracy_score, confusion_matrix, f1_score, precision_score, recall_score

    y_pred = clf.predict(X_test)
    stats = {
        "accuracy": round(float(accuracy_score(y_test, y_pred)), 4),
        "precision": round(float(precision_score(y_test, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_test, y_pred, zero_division=0)), 4),
        "f1": round(float(f1_score(y_test, y_pred, zero_division=0)), 4),
        "confusion_matrix": confusion_matrix(y_test, y_pred, labels=[0, 1]).tolist(),
        "n_train": int(len(y_train)),
        "n_test": int(len(y_test)),
        "feature_importances": {
            k: round(float(v), 4) for k, v in zip(_EXTERNAL_FEATURE_KEYS, clf.feature_importances_)
        },
    }

    logger.info(
        f"[External ML] Trained RF — acc={stats['accuracy']} f1={stats['f1']} "
        f"train={stats['n_train']} test={stats['n_test']}"
    )

    return {
        "model": clf,
        "feature_keys": _EXTERNAL_FEATURE_KEYS,
        "performance": stats,
        "metadata": {
            "training_source": training_source,
            "trained_at": _utc_now(),
            "human_count": len(human_profiles),
            "ai_count": len(ai_profiles),
        },
    }


def predict_external_ai_probability(
    features_dict: dict[str, Any], model_artifacts: dict[str, Any]
) -> float:
    """Return AI probability 0.0-1.0 using trained external model."""
    clf: RandomForestClassifier = model_artifacts["model"]
    keys: list[str] = model_artifacts.get("feature_keys", _EXTERNAL_FEATURE_KEYS)

    vec = [float(features_dict.get(k, 0.0) or 0.0) for k in keys]
    X = np.array([vec], dtype=np.float32)

    with warnings.catch_warnings():
        warnings.filterwarnings("ignore", category=UserWarning, module="sklearn")
        warnings.filterwarnings("ignore", category=UserWarning, module="joblib")
        proba = clf.predict_proba(X)[0]
    ai_prob = float(proba[1]) if len(proba) > 1 else float(proba[0])
    return round(max(0.0, min(1.0, ai_prob)), 4)


def save_external_model(model_artifacts: dict[str, Any], path: Path | str | None = None) -> None:
    """Persist external model artifacts to disk via joblib."""
    import joblib
    out = Path(path) if path else MODEL_PATH
    out.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(model_artifacts, out)
    logger.info(f"[External ML] Model saved → {out.resolve()}")


def load_external_model(path: Path | str | None = None) -> dict[str, Any] | None:
    """Load external model artifacts from disk. Returns None if file missing."""
    import joblib
    out = Path(path) if path else MODEL_PATH
    if not out.exists():
        return None
    artifacts = joblib.load(out)
    logger.info(f"[External ML] Model loaded ← {out.resolve()}")
    return artifacts


# Lazy singleton
_model_cache: dict[str, Any] | None = None


def get_external_model() -> dict[str, Any] | None:
    """Lazy-load the external RF model; train+bootstrap if missing."""
    global _model_cache
    if _model_cache is not None:
        return _model_cache

    artifacts = load_external_model()
    if artifacts is None:
        logger.info("[External ML] No model found — bootstrapping synthetic training data...")
        human_profiles, ai_profiles = _bootstrap_synthetic_data(n_per_class=100)
        artifacts = train_external_classifier(
            human_profiles,
            ai_profiles,
            training_source="synthetic_bootstrap",
        )
        save_external_model(artifacts)
    else:
        source = ((artifacts.get("metadata") or {}).get("training_source") or "").lower()
        if source in {"", "synthetic_bootstrap"}:
            try:
                stats = collect_labeled_profiles()["stats"]
                if stats.get("sufficient"):
                    logger.info("[External ML] Real labels available — upgrading bootstrap model")
                    retrain_with_real_labels()
                    artifacts = load_external_model()
            except Exception as exc:
                logger.warning(f"[External ML] Auto-upgrade to real labels skipped: {exc}")

    _model_cache = artifacts
    return _model_cache


def invalidate_external_model_cache() -> None:
    """Clear the in-memory model cache (useful after retraining)."""
    global _model_cache
    _model_cache = None


# Real-data retraining


def collect_labeled_profiles(min_samples_per_class: int = 30) -> dict[str, Any]:
    """Pull positive / negative labelled profiles from external_ai_profiles.

    Positives (AI-likely): trap_count >= 1 AND cookie_respect_rate < 0.10,
        caught a trap *and* ignored cookies (deterministic proxies).
    Negatives (human): IPs in `ai_ip_whitelist` (manually marked human).

    Returns: {"human_profiles": [...], "ai_profiles": [...], "stats": {...}}
    """
    import json as _json
    from defensestack.database import _get_connection
    conn = _get_connection()
    try:
        ai_rows = conn.execute(
            """
            SELECT features_json
            FROM external_ai_profiles
            WHERE source = 'honeypot'
              AND features_json IS NOT NULL
              AND ai_score >= 30
              AND json_extract(features_json, '$.trap_count') >= 1
              AND json_extract(features_json, '$.cookie_respect_rate') < 0.10
            """
        ).fetchall()
        human_rows = conn.execute(
            """
            SELECT eap.features_json
            FROM external_ai_profiles eap
            INNER JOIN ai_ip_whitelist w ON w.ip = eap.ip
            WHERE eap.features_json IS NOT NULL
            """
        ).fetchall()
    finally:
        conn.close()

    ai_profiles: list[dict[str, Any]] = []
    human_profiles: list[dict[str, Any]] = []
    for row in ai_rows:
        try:
            ai_profiles.append(_json.loads(row["features_json"]))
        except Exception:
            pass
    for row in human_rows:
        try:
            human_profiles.append(_json.loads(row["features_json"]))
        except Exception:
            pass

    return {
        "human_profiles": human_profiles,
        "ai_profiles": ai_profiles,
        "stats": {
            "ai_count": len(ai_profiles),
            "human_count": len(human_profiles),
            "min_required": min_samples_per_class,
            "sufficient": (
                len(ai_profiles) >= min_samples_per_class
                and len(human_profiles) >= min_samples_per_class
            ),
        },
    }


def retrain_with_real_labels(
    min_samples_per_class: int = 30,
    blend_synthetic_ratio: float = 0.5,
) -> dict[str, Any]:
    """Replace the saved model with one trained on real labels (+ synthetic seed).

    Falls back when the labelled corpus is too small: returns the
    stats so the caller can decide. Synthetic blend prevents catastrophic
    forgetting if real data is heavily skewed.
    """
    collected = collect_labeled_profiles(min_samples_per_class=min_samples_per_class)
    stats = collected["stats"]
    if not stats["sufficient"]:
        return {"retrained": False, "reason": "insufficient_labeled_data", **stats}

    real_human = collected["human_profiles"]
    real_ai = collected["ai_profiles"]

    # Blend with synthetic seed so the model keeps coverage of feature regimes
    # not yet observed in production traffic.
    synth_count = int(min(len(real_human), len(real_ai)) * blend_synthetic_ratio)
    synth_human, synth_ai = _bootstrap_synthetic_data(n_per_class=max(synth_count, 30))

    artifacts = train_external_classifier(
        real_human + synth_human,
        real_ai + synth_ai,
        training_source="real_plus_synthetic",
    )
    save_external_model(artifacts)
    invalidate_external_model_cache()
    return {
        "retrained": True,
        "ai_count": len(real_ai),
        "human_count": len(real_human),
        "synthetic_blend_per_class": len(synth_human),
        "performance": artifacts["performance"],
    }
