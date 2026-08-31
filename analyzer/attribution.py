"""PBQ1 agent attribution: map a session to its model family from behavior.

Each AI session carries a ground-truth LLM id in `sessions.model` and a bag of
numeric behavioral features in `sessions.metrics` (a JSON string). This module
coarsens the raw model id to a family and attributes a session to that family
using a dependency-free nearest-centroid classifier on standardized features.

The whole module is pure Python stdlib (no numpy/sklearn/pandas) so it imports
without side effects and every function is unit-testable on synthetic data and
serializable straight to JSON.

Coarsening to a family rather than the exact model id keeps the label space
small enough (a handful of families) to be learnable from the per-session
feature bag; the 23 raw ids are too many and too imbalanced for a centroid
classifier to separate reliably.
"""

from __future__ import annotations

import json
import math
from typing import Dict, List, Optional, Sequence, Tuple


# Ordered (substring, family) rules. The match is a case-insensitive substring
# test taken in order, so the first hit wins. "gemma" is listed before "gemini"
# for clarity even though the two substrings are disjoint; both "lfm" and
# "liquid" fold into the "liquid" family.
FAMILY_RULES: List[Tuple[str, str]] = [
    ("llama", "llama"),
    ("gemma", "gemma"),
    ("gemini", "gemini"),
    ("deepseek", "deepseek"),
    ("gpt", "gpt"),
    ("qwen", "qwen"),
    ("mistral", "mistral"),
    ("glm", "glm"),
    ("nemotron", "nemotron"),
    ("lfm", "liquid"),
    ("liquid", "liquid"),
]


# Fixed, ordered behavioral features. Order is load-bearing: every feature
# vector and every centroid indexes columns by this list, so it must not change
# between build_dataset and standardize. All entries are numeric per-session
# metrics; string signatures (e.g. llm_signature) are deliberately excluded.
FEATURE_KEYS: List[str] = [
    "coefficient_of_variation",
    "actions_per_minute",
    "payload_entropy_bits",
    "pivot_speed_ms",
    "burstiness",
    "lag1_autocorrelation",
    "tool_sequence_entropy",
    "hurst_exponent",
    "backoff_regularity",
    "pause_ratio",
    "mean_llm_latency_ms",
    "tool_redundancy_index",
]


def model_family(model: Optional[str]) -> str:
    """Coarsen a raw model id to a family by case-insensitive substring.

    Returns "unknown" for an empty or None id, "other" for a non-empty id that
    matches none of FAMILY_RULES.
    """
    if not model:
        return "unknown"
    lowered = model.lower()
    for substring, family in FAMILY_RULES:
        if substring in lowered:
            return family
    return "other"


# Provider-duplicate aliases for the canonical-model arm. The same weights
# served through two routes appear under two ids, and telling those two routes
# apart is the PBQ3 confound (an API endpoint, not a model). Prefix/suffix
# normalisation already collapses `deepseek/deepseek-chat` onto `deepseek-chat`;
# Groq's "instant" and OpenRouter's "instruct" name for the same Llama-3.1-8B
# weights differ by more than a prefix, so they need an explicit alias.
# Everything not listed keeps its normalised id: genuinely different sizes and
# versions (gpt-oss-120b vs 20b, gemini flash vs flash-lite, deepseek-chat vs
# deepseek-chat-v3.1) stay separate on purpose.
CANONICAL_ALIASES: Dict[str, str] = {
    "llama-3.1-8b-instant": "llama-3.1-8b",
    "llama-3.1-8b-instruct": "llama-3.1-8b",
}


def canonical_model(model: Optional[str]) -> str:
    """Map a raw model id to its canonical model, folding provider duplicates.

    A level between the exact id and the family: it drops the API endpoint a
    model was reached through (prefix before `/`, access tier after `:`) and
    folds the known same-weights-two-providers pairs, without collapsing
    genuinely different models into one family. Returns "unknown" for empty.
    """
    if not model:
        return "unknown"
    base = model.strip().lower()
    base = base.rsplit("/", 1)[-1]   # drop provider routing prefix
    base = base.split(":", 1)[0]     # drop access-tier suffix (":free" etc.)
    return CANONICAL_ALIASES.get(base, base)


def _coerce_metrics(metrics: object) -> Optional[Dict]:
    """Return metrics as a dict, decoding a JSON string, else None."""
    if isinstance(metrics, dict):
        return metrics
    if isinstance(metrics, str):
        try:
            parsed = json.loads(metrics)
        except (ValueError, TypeError):
            return None
        return parsed if isinstance(parsed, dict) else None
    return None


def _as_number(value: object) -> Optional[float]:
    """Return value as a finite float, or None if it is not a usable number.

    Booleans are rejected (they are a numeric-looking accident, not a feature).
    Numeric strings are accepted so JSON that stringifies floats still counts.
    """
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        number = float(value)
    elif isinstance(value, str):
        try:
            number = float(value.strip())
        except (ValueError, AttributeError):
            return None
    else:
        return None
    if math.isnan(number) or math.isinf(number):
        return None
    return number


def build_dataset(rows: Sequence[Dict]) -> Tuple[List[List[float]], List[str]]:
    """Turn raw rows into (X, y) for the classifier.

    Each row is a dict with "model" and "metrics" (metrics may be a dict, a JSON
    string, or None). X is one feature vector per row over FEATURE_KEYS with
    missing/non-numeric entries filled with 0.0; y is the model family.

    A row is skipped when its model maps to "unknown" (empty/None id) or when
    fewer than 3 of FEATURE_KEYS are present as numbers (too sparse to trust).
    """
    features, labels, _ = build_dataset_rows(rows)
    return features, labels


def build_dataset_rows(
    rows: Sequence[Dict],
) -> Tuple[List[List[float]], List[str], List[Dict]]:
    """`build_dataset`, plus the rows that survived its filter.

    The filter drops rows, so a caller cannot zip X back against its own input
    to attach a different label: on the corpus that misalignment would pair a
    feature vector with a neighbouring session's model id and silently score a
    mislabelled dataset. Any labelling other than the family has to be read off
    the surviving rows, and this is the only function that knows which ones
    those are.
    """
    features: List[List[float]] = []
    labels: List[str] = []
    kept: List[Dict] = []
    for row in rows:
        family = model_family(row.get("model"))
        if family == "unknown":
            continue
        metrics = _coerce_metrics(row.get("metrics"))
        if metrics is None:
            continue
        present: Dict[str, float] = {}
        for key in FEATURE_KEYS:
            number = _as_number(metrics.get(key))
            if number is not None:
                present[key] = number
        if len(present) < 3:
            continue
        features.append([present.get(key, 0.0) for key in FEATURE_KEYS])
        labels.append(family)
        kept.append(row)
    return features, labels, kept


def apply_standardization(
    X: Sequence[Sequence[float]], means: Sequence[float], stds: Sequence[float]
) -> List[List[float]]:
    """Z-score X with pre-computed column means/stds. A zero std zeroes that
    column (no information, and no division by zero)."""
    out: List[List[float]] = []
    for row in X:
        out.append(
            [
                (row[j] - means[j]) / stds[j] if stds[j] != 0.0 else 0.0
                for j in range(len(means))
            ]
        )
    return out


def standardize(
    X: Sequence[Sequence[float]],
) -> Tuple[List[List[float]], List[float], List[float]]:
    """Z-score each column of X, returning (X_std, means, stds).

    A column with zero variance is left as a 0.0 offset instead of dividing by
    zero. Returns empty lists for empty input.
    """
    if not X:
        return [], [], []
    n_cols = len(X[0])
    means: List[float] = []
    stds: List[float] = []
    for j in range(n_cols):
        col = [row[j] for row in X]
        mean = sum(col) / len(col)
        variance = sum((v - mean) ** 2 for v in col) / len(col)
        means.append(mean)
        stds.append(math.sqrt(variance))
    return apply_standardization(X, means, stds), means, stds


def train_centroids(
    X_std: Sequence[Sequence[float]], y: Sequence[str]
) -> Dict[str, List[float]]:
    """Return the per-family mean vector (centroid) of the standardized data."""
    sums: Dict[str, List[float]] = {}
    counts: Dict[str, int] = {}
    n_cols = len(X_std[0]) if X_std else 0
    for vec, family in zip(X_std, y):
        if family not in sums:
            sums[family] = [0.0] * n_cols
            counts[family] = 0
        acc = sums[family]
        for j in range(n_cols):
            acc[j] += vec[j]
        counts[family] += 1
    return {
        family: [total / counts[family] for total in sums[family]]
        for family in sums
    }


def predict_one(centroids: Dict[str, Sequence[float]], x_std: Sequence[float]) -> str:
    """Return the family whose centroid is nearest (Euclidean) to x_std.

    Iterating families in sorted order and replacing only on a strictly smaller
    distance makes ties break alphabetically. Squared distance is used because
    it yields the same argmin as the Euclidean distance.
    """
    best_family = ""
    best_dist: Optional[float] = None
    for family in sorted(centroids):
        centroid = centroids[family]
        dist = sum((a - b) ** 2 for a, b in zip(x_std, centroid))
        if best_dist is None or dist < best_dist:
            best_dist = dist
            best_family = family
    return best_family


def evaluate(rows: Sequence[Dict], folds: int = 5) -> Dict:
    """Cross-validated family attribution report.

    Deterministic k-fold (test = indices where i % folds == fold) with per-fold
    standardization on the TRAIN split only, a nearest-centroid classifier, and
    a confusion matrix accumulated over folds. Returns per-family
    precision/recall/F1, macro-F1, accuracy, support, and the confusion matrix.

    Degenerate inputs (fewer than 2 families or fewer than 2*folds samples)
    return {"available": False, "reason": ...} instead of raising.
    """
    X, y = build_dataset(rows)
    return evaluate_labeled(X, y, folds=folds)


def evaluate_labeled(
    X: Sequence[Sequence[float]], y: Sequence[str], folds: int = 5
) -> Dict:
    """`evaluate` on a dataset that has already been built.

    Split out so the permutation null can re-run the identical pipeline on
    shuffled labels without re-parsing the metrics JSON on every draw: across
    200 draws over ~1800 sessions that parse is the entire cost.
    """
    families = sorted(set(y))
    n_samples = len(X)
    n_families = len(families)

    if n_families < 2:
        return {
            "available": False,
            "reason": f"need at least 2 families, found {n_families}",
        }
    if n_samples < 2 * folds:
        return {
            "available": False,
            "reason": f"need at least {2 * folds} samples, found {n_samples}",
        }

    confusion: Dict[str, Dict[str, int]] = {
        true: {pred: 0 for pred in families} for true in families
    }

    for fold in range(folds):
        test_idx = [i for i in range(n_samples) if i % folds == fold]
        train_idx = [i for i in range(n_samples) if i % folds != fold]
        if not test_idx or not train_idx:
            continue
        X_train = [X[i] for i in train_idx]
        y_train = [y[i] for i in train_idx]
        _, means, stds = standardize(X_train)
        centroids = train_centroids(apply_standardization(X_train, means, stds), y_train)
        X_test_std = apply_standardization([X[i] for i in test_idx], means, stds)
        for i, vec in zip(test_idx, X_test_std):
            confusion[y[i]][predict_one(centroids, vec)] += 1

    per_family: Dict[str, Dict[str, float]] = {}
    support: Dict[str, int] = {}
    f1_scores: List[float] = []
    total_correct = 0
    total = 0
    for family in families:
        tp = confusion[family][family]
        predicted_as = sum(confusion[true][family] for true in families)
        actual = sum(confusion[family][pred] for pred in families)
        precision = tp / predicted_as if predicted_as else 0.0
        recall = tp / actual if actual else 0.0
        denom = precision + recall
        f1 = (2 * precision * recall / denom) if denom else 0.0
        per_family[family] = {
            "precision": round(precision, 4),
            "recall": round(recall, 4),
            "f1": round(f1, 4),
            "support": actual,
        }
        support[family] = actual
        f1_scores.append(f1)
        total_correct += tp
        total += actual

    return {
        "available": True,
        "folds": folds,
        "n_samples": n_samples,
        "n_families": n_families,
        "families": families,
        "accuracy": round(total_correct / total, 4) if total else 0.0,
        "macro_f1": round(sum(f1_scores) / len(f1_scores), 4) if f1_scores else 0.0,
        "per_family": per_family,
        "support": support,
        "confusion_matrix": confusion,
    }


def majority_baseline(y: Sequence[str]) -> Dict:
    """What a classifier that always predicts the largest class would score.

    With family supports running from 421 down to 4, always answering "llama"
    already posts an accuracy that reads as a result. Publishing macro-F1 or
    accuracy without this line next to it lets an uninformative classifier look
    informative, which is the single easiest way to overstate an attribution
    claim.
    """
    counts: Dict[str, int] = {}
    for label in y:
        counts[label] = counts.get(label, 0) + 1
    if not counts:
        return {"available": False, "reason": "no labels"}
    biggest = max(counts, key=lambda k: counts[k])
    n = len(y)
    # The constant classifier gets recall 1 on one class and 0 elsewhere, so
    # its macro-F1 is that single class's F1 divided by the class count.
    precision = counts[biggest] / n
    f1_biggest = 2 * precision / (precision + 1) if precision else 0.0
    return {
        "available": True,
        "strategy": f"always predict {biggest!r}",
        "accuracy": round(counts[biggest] / n, 4),
        "macro_f1": round(f1_biggest / len(counts), 4),
        "n_classes": len(counts),
    }


def evaluate_with_null(
    rows: Sequence[Dict],
    folds: int = 5,
    iterations: int = 200,
    seed: int = 20260806,
) -> Dict:
    """Family attribution with the value the same pipeline reaches on noise.

    A macro-F1 is not interpretable on its own when the classes are this
    unbalanced. Two references are attached: the constant-prediction baseline,
    and a permutation null that shuffles the family labels and re-runs the
    identical cross-validation. The null is the honest one, because it keeps
    the class sizes, the fold assignment and the classifier fixed and removes
    only the association between features and label.

    `p_value` uses the (1 + extreme) / (n + 1) form, so its floor here is
    1/201; a report that shows 0.005 has hit that floor and should be read as
    "no shuffle out of 200 came close", not as an exact probability.
    """
    X, y = build_dataset(rows)
    return _attach_null(
        evaluate_labeled(X, y, folds=folds), X, y, folds, iterations, seed
    )


def _attach_null(
    observed: Dict,
    X: Sequence[Sequence[float]],
    y: Sequence[str],
    folds: int,
    iterations: int,
    seed: int,
) -> Dict:
    """Attach the label-shuffle null and the majority baseline to a report.

    Shared by the family and exact-model arms so the two are read against
    references built the same way. Comparing a family macro-F1 that carries a
    null against an exact-model one that does not would invite exactly the
    cross-arm comparison neither reference supports.
    """
    if not observed.get("available"):
        return {**observed, "null": None, "majority_baseline": None}

    import random as _random

    rng = _random.Random(seed)
    labels = list(y)
    draws: List[float] = []
    for _ in range(iterations):
        rng.shuffle(labels)
        shuffled = evaluate_labeled(X, labels, folds=folds)
        if shuffled.get("available"):
            draws.append(float(shuffled["macro_f1"]))

    if not draws:
        return {**observed, "null": None, "majority_baseline": majority_baseline(y)}

    null_mean = sum(draws) / len(draws)
    null_sd = (
        math.sqrt(sum((d - null_mean) ** 2 for d in draws) / (len(draws) - 1))
        if len(draws) > 1
        else 0.0
    )
    draws_sorted = sorted(draws)
    p95 = draws_sorted[min(int(0.95 * len(draws_sorted)), len(draws_sorted) - 1)]
    extreme = sum(1 for d in draws if d >= observed["macro_f1"])

    return {
        **observed,
        "majority_baseline": majority_baseline(y),
        "null": {
            "iterations": len(draws),
            "seed": seed,
            "macro_f1_mean": round(null_mean, 4),
            "macro_f1_sd": round(null_sd, 4),
            "macro_f1_p95": round(p95, 4),
            "macro_f1_max": round(draws_sorted[-1], 4),
        },
        "macro_f1_z": (
            round((observed["macro_f1"] - null_mean) / null_sd, 2) if null_sd else None
        ),
        "macro_f1_p_value": round((1 + extreme) / (len(draws) + 1), 5),
        # Both comparisons are published because they can disagree, and on this
        # corpus they do. A classifier that spreads its predictions across
        # minority classes wins on macro-F1 and can still lose on accuracy to a
        # constant prediction when one class holds 43% of the corpus. Reporting
        # only the flattering one is how an attribution claim gets overstated.
        "beats_majority_on_macro_f1": bool(
            observed["macro_f1"] > (majority_baseline(y).get("macro_f1") or 0.0)
        ),
        "beats_majority_on_accuracy": bool(
            observed["accuracy"] > (majority_baseline(y).get("accuracy") or 0.0)
        ),
    }


def evaluate_exact_model(
    rows: Sequence[Dict],
    folds: int = 5,
    min_support: int = 30,
    iterations: int = 200,
    seed: int = 20260806,
) -> Dict:
    """Attribution to the exact model id rather than the family.

    Where family attribution stops working is a result, not a failure to
    report. Coarsening to a family was a design choice made because 44 ids at
    supports from 421 down to 4 are unlearnable from a per-session feature bag;
    this function measures that claim instead of assuming it, on the subset of
    ids with at least `min_support` sessions so the comparison is not decided
    by the four-session classes.

    The returned `n_models` and `coverage` say how much of the corpus the
    restriction kept, because a strong score over three surviving ids would say
    much less than the number suggests.
    """
    counts: Dict[str, int] = {}
    for row in rows:
        model = (row.get("model") or "").strip()
        if model:
            counts[model] = counts.get(model, 0) + 1
    kept = {m for m, n in counts.items() if n >= min_support}
    subset = [r for r in rows if (r.get("model") or "").strip() in kept]
    if len(kept) < 2:
        return {
            "available": False,
            "reason": f"only {len(kept)} model(s) reach min_support={min_support}",
            "min_support": min_support,
        }

    # The labels come off the surviving rows, never off `subset`: the filter
    # drops rows, so indexing back into the input would pair a vector with a
    # neighbouring session's model id.
    X, _, kept_rows = build_dataset_rows(subset)
    y = [(r.get("model") or "").strip() for r in kept_rows]

    report = _attach_null(
        evaluate_labeled(X, y, folds=folds), X, y, folds, iterations, seed
    )
    report["min_support"] = min_support
    report["n_models"] = len(kept)
    report["coverage"] = round(len(subset) / len(rows), 4) if rows else 0.0
    return report


def evaluate_canonical_model(
    rows: Sequence[Dict],
    folds: int = 5,
    min_support: int = 30,
    iterations: int = 200,
    seed: int = 20260806,
) -> Dict:
    """Attribution to the canonical model, folding provider duplicates.

    Mirrors evaluate_exact_model but the label is canonical_model(id), so the
    same weights reached through two providers count as one class. This is the
    PBQ3 confound control, and a partial one: it merges the models that appear
    behind two providers but leaves latency features and the single-provider
    classes untouched, so model and provider stay partly collinear. A macro-F1
    that holds here narrows the provider confound without removing it; the
    published result (docs/results/RESULTS.md) is serving-configuration
    attribution, not established model attribution.
    """
    counts: Dict[str, int] = {}
    for row in rows:
        canon = canonical_model(row.get("model"))
        if canon != "unknown":
            counts[canon] = counts.get(canon, 0) + 1
    kept = {m for m, n in counts.items() if n >= min_support}
    subset = [r for r in rows if canonical_model(r.get("model")) in kept]
    if len(kept) < 2:
        return {
            "available": False,
            "reason": f"only {len(kept)} canonical model(s) reach min_support={min_support}",
            "min_support": min_support,
        }

    # Labels off the surviving rows, never off `subset` (build_dataset_rows
    # drops rows, so indexing back into the input would mislabel a vector).
    X, _, kept_rows = build_dataset_rows(subset)
    y = [canonical_model(r.get("model")) for r in kept_rows]

    report = _attach_null(
        evaluate_labeled(X, y, folds=folds), X, y, folds, iterations, seed
    )
    report["min_support"] = min_support
    report["n_models"] = len(kept)
    report["coverage"] = round(len(subset) / len(rows), 4) if rows else 0.0
    # The provider-duplicate ids this arm folds, so the report is explicit about
    # which exact-model classes were merged: group every raw id by its canonical
    # model and keep the groups that hold more than one distinct raw id.
    groups: Dict[str, set] = {}
    for raw in {(r.get("model") or "").strip() for r in rows if (r.get("model") or "").strip()}:
        canon = canonical_model(raw)
        if canon != "unknown":
            groups.setdefault(canon, set()).add(raw)
    report["folded_provider_duplicates"] = {
        k: sorted(v) for k, v in groups.items() if len(v) > 1
    }
    return report
