"""ensemble_scorer.py: Fusion heuristic + z-score + ML classifier into a single AI probability.

This module addresses the fragmentation where three scoring systems existed
in parallel but were never combined:
  1. compute_ai_score()   → additive rubric 0-100 (ingester.py)
  2. compute_zscore_ai_probability() → sigmoid z-score 0.0-1.0 (ioc_extractor.py)
  3. ml_classifier.predict_ai_probability() → RandomForest 0.0-1.0 (ml_classifier.py)

The ensemble normalizes all three to [0, 1] and combines them with configurable
weights. If a model is unavailable (e.g. no trained ML classifier), its weight
is redistributed to the others.

STATUS: not wired into the live scoring path. Nothing imports this module. The
score that drives detection, response and the published threshold is
`compute_lab_score` in `defensestack/ingester.py`, exported there as
`compute_ai_score`. The README credited this module as the fusion producing the
AI probability, which was never true.

It is kept rather than deleted because it runs, and because adopting it is a
legitimate research question: it would change every score at once, so it has to
be evaluated against the same corpus as the rubric before it can replace it,
and that evaluation is blocked on the same real human sessions everything else
in PBQ1 is waiting for. Until then this is an alternative, not a component.
"""

from __future__ import annotations

from typing import Any

from loguru import logger

from analyzer.ioc_extractor import compute_zscore_ai_probability
from defensestack.ingester import compute_ai_score


# Default ensemble weights (sum need not be 1.0; we normalize internally)
_DEFAULT_WEIGHTS = {
    "heuristic": 0.40,
    "zscore": 0.30,
    "ml": 0.30,
}


def ensemble_ai_probability(
    metrics: dict[str, Any],
    baseline_stats: dict[str, Any] | None = None,
    ml_artifacts: dict[str, Any] | None = None,
    weights: dict[str, float] | None = None,
) -> dict[str, Any]:
    """Compute a fused AI probability from multiple scoring backends.

    Args:
        metrics: Flat dict of IOC metrics (same format used by compute_ai_score).
        baseline_stats: Human baseline for z-score computation (optional).
        ml_artifacts: Trained model artifacts from ml_classifier.train_classifier (optional).
        weights: Custom weights for heuristic / zscore / ml. Defaults to 40/30/30.

    Returns:
        Dict with "ensemble_prob" (0.0-1.0), individual scores, and metadata.
    """
    w = {**_DEFAULT_WEIGHTS, **(weights or {})}

    scores: dict[str, float] = {}
    available: dict[str, float] = {}

    # 1. Heuristic scorer (0-100 → 0.0-1.0)
    heuristic_raw = compute_ai_score(metrics)
    scores["heuristic"] = heuristic_raw / 100.0
    available["heuristic"] = w["heuristic"]

    # 2. Z-score sigmoid scorer
    zscore_prob = compute_zscore_ai_probability(metrics, baseline_stats)
    scores["zscore"] = zscore_prob
    # Z-score is only informative when baseline exists; otherwise it returns 0.5
    if baseline_stats:
        available["zscore"] = w["zscore"]
    else:
        available["zscore"] = 0.0
        logger.debug("[Ensemble] No baseline stats; z-score weight set to 0")

    # 3. ML classifier
    if ml_artifacts is not None:
        try:
            from analyzer.ml_classifier import predict_ai_probability

            ml_prob = predict_ai_probability(metrics, ml_artifacts)
            scores["ml"] = ml_prob
            available["ml"] = w["ml"]
        except Exception as exc:
            logger.warning(f"[Ensemble] ML prediction failed: {exc}")
            available["ml"] = 0.0
    else:
        available["ml"] = 0.0
        logger.debug("[Ensemble] No ML artifacts provided; ML weight set to 0")

    # Normalize weights across available scorers
    total_available = sum(available.values())
    if total_available == 0.0:
        logger.warning("[Ensemble] No scorers available; returning heuristic only")
        return {
            "ensemble_prob": scores["heuristic"],
            "heuristic_score": scores["heuristic"],
            "zscore_prob": scores["zscore"],
            "ml_prob": None,
            "weights_used": available,
            "baseline_available": baseline_stats is not None,
            "ml_available": ml_artifacts is not None,
        }

    normalized_weights = {k: v / total_available for k, v in available.items()}

    ensemble = sum(scores[k] * normalized_weights[k] for k in available if available[k] > 0)
    ensemble = max(0.0, min(1.0, ensemble))

    return {
        "ensemble_prob": round(ensemble, 4),
        "heuristic_score": round(scores["heuristic"], 4),
        "zscore_prob": round(scores["zscore"], 4),
        "ml_prob": round(scores.get("ml", 0.0), 4) if available["ml"] > 0 else None,
        "weights_used": {k: round(v, 4) for k, v in normalized_weights.items()},
        "baseline_available": baseline_stats is not None,
        "ml_available": ml_artifacts is not None,
    }


def ensemble_label(prob: float, threshold_uncertain: float = 0.40, threshold_ai: float = 0.70) -> str:
    """Convert ensemble probability to human-readable label.

    Thresholds are calibrated probabilities (not raw scores).
    """
    if prob >= threshold_ai:
        return "AI"
    if prob >= threshold_uncertain:
        return "UNCERTAIN"
    return "HUMAN"
