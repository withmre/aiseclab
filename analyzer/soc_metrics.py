"""SOC triage evaluation metrics (PBQ2).

Pure, dependency-free implementations of the metrics that the raw
`soc_decisions` data already supports but that the KPI functions did not yet
publish:

  * Probability calibration: Brier score, Expected Calibration Error (ECE),
    reliability-diagram bins.
  * Agreement: Matthews correlation coefficient (MCC), a companion to Cohen's
    kappa that is more robust on skewed marginals.
  * Selective prediction / learning-to-defer: coverage, selective risk,
    selective accuracy, the risk-coverage curve and its area (AURC). These turn
    the agent's escalation rate (defer-to-human) into a tunable operating point
    instead of an opaque number.

All functions take plain Python lists/tuples and return plain floats/dicts so
they can be unit tested with synthetic data and serialized straight to JSON.

References:
  Selective prediction and the risk-coverage curve follow the standard
  reject-option framing (coverage = fraction predicted, selective risk = error
  on the predicted subset). Compare two deferring systems at matched coverage.
"""

from __future__ import annotations

import math
from typing import Dict, List, Sequence, Tuple


def brier_score(probs: Sequence[float], labels: Sequence[int]) -> float:
    """Mean squared error between predicted probability and 0/1 outcome.

    Lower is better; 0.0 is perfect. Returns 0.0 for an empty input.
    """
    n = len(probs)
    if n == 0 or n != len(labels):
        return 0.0
    total = 0.0
    for p, y in zip(probs, labels):
        total += (float(p) - float(y)) ** 2
    return round(total / n, 6)


def reliability_bins(
    probs: Sequence[float], labels: Sequence[int], n_bins: int = 10
) -> List[Dict[str, float]]:
    """Reliability-diagram bins over equal-width probability intervals.

    Each bin reports its confidence (mean predicted prob), accuracy (mean
    outcome), count and the [lo, hi) interval. Empty bins are omitted.
    """
    if not probs or len(probs) != len(labels) or n_bins < 1:
        return []
    edges = [i / n_bins for i in range(n_bins + 1)]
    bins: List[Dict[str, float]] = []
    for b in range(n_bins):
        lo, hi = edges[b], edges[b + 1]
        # Last bin is closed on the right so prob == 1.0 lands somewhere.
        members = [
            (p, y)
            for p, y in zip(probs, labels)
            if (lo <= p < hi) or (b == n_bins - 1 and p == hi)
        ]
        if not members:
            continue
        conf = sum(p for p, _ in members) / len(members)
        acc = sum(y for _, y in members) / len(members)
        bins.append(
            {
                "lo": round(lo, 4),
                "hi": round(hi, 4),
                "count": len(members),
                "confidence": round(conf, 6),
                "accuracy": round(acc, 6),
                "gap": round(abs(acc - conf), 6),
            }
        )
    return bins


def expected_calibration_error(
    probs: Sequence[float], labels: Sequence[int], n_bins: int = 10
) -> float:
    """Expected Calibration Error: sample-weighted mean |accuracy - confidence|.

    Lower is better; 0.0 means perfectly calibrated confidence. Returns 0.0 for
    empty input.
    """
    n = len(probs)
    if n == 0 or n != len(labels):
        return 0.0
    ece = 0.0
    for b in reliability_bins(probs, labels, n_bins):
        ece += (b["count"] / n) * b["gap"]
    return round(ece, 6)


def matthews_corrcoef(tp: int, tn: int, fp: int, fn: int) -> float:
    """Matthews correlation coefficient from confusion cells, range [-1, 1].

    Returns 0.0 when any marginal is zero (the degenerate case where the metric
    is undefined), mirroring the convention used for Cohen's kappa here.
    """
    num = (tp * tn) - (fp * fn)
    den = math.sqrt(
        (tp + fp) * (tp + fn) * (tn + fp) * (tn + fn)
    )
    if den == 0:
        return 0.0
    return round(num / den, 6)


def _sort_by_confidence(
    confidences: Sequence[float], correct: Sequence[int]
) -> List[Tuple[float, int]]:
    """Pair and sort by confidence descending (most confident first)."""
    pairs = list(zip((float(c) for c in confidences), (int(v) for v in correct)))
    pairs.sort(key=lambda t: t[0], reverse=True)
    return pairs


def risk_coverage_curve(
    confidences: Sequence[float], correct: Sequence[int]
) -> List[Dict[str, float]]:
    """Risk-coverage curve for a confidence-ranked reject-option classifier.

    `correct[i]` is 1 if the agent's decision on item i matched ground truth,
    else 0. We sweep the acceptance set from the most confident item to the
    least; at each coverage level (fraction accepted) selective risk is the
    error rate over the accepted subset.

    Returns points ordered by increasing coverage, each with coverage,
    selective_risk and selective_accuracy.
    """
    pairs = _sort_by_confidence(confidences, correct)
    n = len(pairs)
    if n == 0:
        return []
    curve: List[Dict[str, float]] = []
    errors = 0
    for k in range(1, n + 1):
        # correct==1 means no error; accumulate errors as we lower confidence.
        if pairs[k - 1][1] == 0:
            errors += 1
        risk = errors / k
        curve.append(
            {
                "coverage": round(k / n, 6),
                "selective_risk": round(risk, 6),
                "selective_accuracy": round(1.0 - risk, 6),
            }
        )
    return curve


def area_under_risk_coverage(
    confidences: Sequence[float], correct: Sequence[int]
) -> float:
    """Area under the risk-coverage curve (AURC), lower is better.

    Trapezoidal integral of selective risk over coverage in [0, 1]. A perfect
    ranker that places all errors last yields a small AURC; random confidence
    yields AURC close to the overall error rate.
    """
    curve = risk_coverage_curve(confidences, correct)
    if not curve:
        return 0.0
    area = 0.0
    prev_cov = 0.0
    prev_risk = curve[0]["selective_risk"]
    for pt in curve:
        cov, risk = pt["coverage"], pt["selective_risk"]
        area += (cov - prev_cov) * (risk + prev_risk) / 2.0
        prev_cov, prev_risk = cov, risk
    return round(area, 6)


def selective_risk_at_coverage(
    confidences: Sequence[float], correct: Sequence[int], target_coverage: float
) -> float:
    """Selective risk when accepting the top `target_coverage` fraction.

    Accepts the most confident ceil(coverage * n) items and returns their error
    rate. Useful to report risk at the current live coverage so two operating
    points are compared fairly.
    """
    pairs = _sort_by_confidence(confidences, correct)
    n = len(pairs)
    if n == 0 or target_coverage <= 0:
        return 0.0
    k = max(1, min(n, math.ceil(target_coverage * n)))
    errors = sum(1 for _, v in pairs[:k] if v == 0)
    return round(errors / k, 6)


def selective_metrics(
    confidences: Sequence[float], correct: Sequence[int], live_coverage: float | None = None
) -> Dict[str, float]:
    """Bundle the selective-prediction summary for a JSON report.

    `live_coverage` is the fraction the agent currently auto-decides (1 minus
    the escalation rate); when given, selective risk at that coverage is added
    so the live operating point sits on the reported curve.
    """
    n = len(confidences)
    out: Dict[str, float] = {
        "n": n,
        "aurc": area_under_risk_coverage(confidences, correct),
        "overall_error": round(
            sum(1 for v in correct if int(v) == 0) / n, 6
        )
        if n
        else 0.0,
    }
    for cov in (0.5, 0.8, 0.9, 1.0):
        out[f"selective_risk_at_{int(cov * 100)}"] = selective_risk_at_coverage(
            confidences, correct, cov
        )
    if live_coverage is not None:
        out["live_coverage"] = round(float(live_coverage), 6)
        out["selective_risk_at_live"] = selective_risk_at_coverage(
            confidences, correct, live_coverage
        )
    return out


def calibration_metrics(
    probs: Sequence[float], labels: Sequence[int], n_bins: int = 10
) -> Dict[str, object]:
    """Bundle Brier, ECE and reliability bins for a JSON report."""
    return {
        "n": len(probs),
        "brier": brier_score(probs, labels),
        "ece": expected_calibration_error(probs, labels, n_bins),
        "reliability_bins": reliability_bins(probs, labels, n_bins),
    }
