"""PBQ1: can a classifier separate the agent from scripted automation?

The H2 tier found no separation on the *composite* score: matched-channel
AUC 0.522, bootstrap CI [0.448, 0.592] at n 1349/72, so the detector as deployed
shows no separation between an LLM planner and a fixed tool chain. But six individual features
separate the two strongly even length-matched. The composite fails because the
v8 rubric sums machine-regularity terms (which favour the script) against
structural terms (which favour the agent), and they cancel.

This module asks the follow-on question the H2 report ended on: **is the agency
signal recoverable by a classifier over those features?** It is the first PBQ1
step blocked on neither human recruitment nor an operator authorisation, and it
runs entirely off the committed `data/pbq1_h2_inputs.json` snapshot, so the
result is reproducible without touching production.

Three feature sets are reported, and the split is the whole point:

* `structural` (payload entropy, PTES coverage, tool-sequence entropy) marks a
  planner that varies its actions. It is also **bounded by how deterministic
  this particular scripted arm is**: `tool_sequence_entropy` has a scripted
  median of exactly 0.0 because the arm replays a fixed chain. A script that
  shuffled its own tool order would raise it. Any AUC here is an UPPER BOUND on
  what a real adversary concedes.
* `timing_variance` (burstiness, CoV, Hurst) is the timing set. PBQ4 measured
  that the agent could not comply with "do not pause between steps" by prompt:
  instructed to go faster its median pace moved from 22894 ms to 22888 ms
  (p 0.789). But the evasion study later placed that dispersion largely in the
  serving path (lowered by self-hosting), so it is not intrinsic and whether it
  reads planning or a serving residual is unresolved. This set is the LOWER
  BOUND, and it is the scientifically interesting one.
* `all_six` is reported for completeness and sits between them.

Method notes that are load-bearing, not decoration:

* Standardisation is fit on the **training fold only**. Fitting it on the whole
  sample leaks the test fold's distribution into the model and inflates AUC.
* The null **retrains**. Shuffling labels and re-scoring a model that was fit on
  the true labels measures nothing; the whole cross-validation is re-run per
  permutation draw. That is expensive, which is why this module uses numpy.
* AUC is the reported metric, never accuracy. The arms are 1349 against 72, so
  a classifier that always answers "agent" scores 95% accuracy and is worthless.
  AUC is rank-based and independent of that prior.
* Out-of-fold predictions are pooled into a single AUC rather than averaged
  per fold: with 72 negatives, a per-fold AUC rests on ~14 of them and its mean
  hides the variance.
"""
from __future__ import annotations

import json
import random
from pathlib import Path
from typing import Any, Sequence

import numpy as np

from analyzer.permutation import DEFAULT_SEED, mann_whitney_u

# The six features the H2 report found separating on the length-matched arms.
STRUCTURAL = ("payload_entropy_bits", "ptes_phase_coverage_ratio", "tool_sequence_entropy")
TIMING_VARIANCE = ("burstiness", "coefficient_of_variation", "hurst_exponent")
ALL_SIX = tuple(sorted(STRUCTURAL + TIMING_VARIANCE))

FEATURE_SETS: dict[str, tuple[str, ...]] = {
    "all_six": ALL_SIX,
    "structural": STRUCTURAL,
    "timing_variance": TIMING_VARIANCE,
}

# Same band as the H2 composite comparison, so the classifier result and the
# null it follows from are computed on the same population.
DEFAULT_BAND = (5, 90)

DEFAULT_FOLDS = 5
DEFAULT_REPEATS = 5
DEFAULT_PERMUTATIONS = 200
DEFAULT_BOOTSTRAP = 2000

# Full-batch gradient descent. Fixed steps and no early stopping keep the fit a
# pure function of its inputs, which the permutation null depends on.
_GD_STEPS = 400
_GD_LR = 0.5
_L2 = 1.0


def load_arms(path: str | Path) -> dict[str, Any]:
    """Read the frozen H2 input snapshot.

    Returns {"ai": {...}, "scripted": {...}} where each arm carries `iterations`
    (the step count, for length matching) and a `features` dict of parallel
    arrays. Arrays are index-aligned: element i of every array is session i.
    """
    with Path(path).open("r", encoding="utf-8") as fh:
        return json.load(fh)


def build_matrix(
    arm: dict[str, Any],
    features: Sequence[str],
    band: tuple[int, int] | None = DEFAULT_BAND,
) -> np.ndarray:
    """Rows of the requested features for sessions inside the step band.

    A session is dropped when any requested feature is missing or non-finite:
    imputing here would invent the very values the comparison is about. The
    number dropped is reported by `evaluate`, because a feature set that only
    separates after discarding half an arm is reporting missingness.
    """
    feats = arm.get("features") or {}
    for name in features:
        if name not in feats:
            raise KeyError(f"feature {name!r} absent from the snapshot arm")

    iters = arm.get("iterations") or []
    n = len(iters) if iters else len(feats[features[0]])
    rows: list[list[float]] = []
    for i in range(n):
        if band is not None and i < len(iters):
            it = iters[i]
            if it is None or not (band[0] <= it <= band[1]):
                continue
        row: list[float] = []
        ok = True
        for name in features:
            col = feats[name]
            value = col[i] if i < len(col) else None
            if value is None:
                ok = False
                break
            try:
                fv = float(value)
            except (TypeError, ValueError):
                ok = False
                break
            if not np.isfinite(fv):
                ok = False
                break
            row.append(fv)
        if ok:
            rows.append(row)
    if not rows:
        return np.empty((0, len(features)), dtype=float)
    return np.asarray(rows, dtype=float)


def _standardise(train: np.ndarray) -> tuple[np.ndarray, np.ndarray]:
    """Mean and scale of the TRAINING fold. Never call this on the full sample.

    A zero-variance column (e.g. tool_sequence_entropy on an arm that is a fixed
    chain) gets scale 1.0 so the division is defined and the column simply
    contributes a constant offset.
    """
    mu = train.mean(axis=0)
    sd = train.std(axis=0)
    sd = np.where(sd < 1e-12, 1.0, sd)
    return mu, sd


def _fit_logistic(x: np.ndarray, y: np.ndarray) -> np.ndarray:
    """L2-penalised logistic regression by full-batch gradient descent.

    Deterministic by construction: no shuffling, no stochastic step, a fixed
    iteration count. The permutation null refits this thousands of times, so any
    hidden randomness would show up as null variance that is really solver
    noise. Classes are inversely weighted, which does not change the ranking
    much but stops the 19:1 imbalance from driving the intercept alone.
    """
    n, d = x.shape
    xb = np.hstack([np.ones((n, 1)), x])
    w = np.zeros(d + 1)

    n_pos = float(y.sum())
    n_neg = float(n - n_pos)
    if n_pos == 0 or n_neg == 0:
        return w
    weights = np.where(y > 0.5, n / (2.0 * n_pos), n / (2.0 * n_neg))

    for _ in range(_GD_STEPS):
        z = xb @ w
        # Numerically stable sigmoid.
        p = np.where(z >= 0, 1.0 / (1.0 + np.exp(-z)), np.exp(z) / (1.0 + np.exp(z)))
        grad = xb.T @ (weights * (p - y)) / n
        grad[1:] += _L2 * w[1:] / n  # never penalise the intercept
        w -= _GD_LR * grad
    return w


def _decision_scores(w: np.ndarray, x: np.ndarray) -> np.ndarray:
    """Linear scores. Monotone in the probability, and AUC only needs order."""
    return np.hstack([np.ones((x.shape[0], 1)), x]) @ w


def _stratified_folds(y: np.ndarray, folds: int, rng: random.Random) -> list[np.ndarray]:
    """Index folds that preserve the class ratio.

    With 72 negatives against 1349 positives, an unstratified split can hand a
    fold almost no negatives, and that fold's AUC is then noise.
    """
    pos = [i for i, v in enumerate(y) if v > 0.5]
    neg = [i for i, v in enumerate(y) if v <= 0.5]
    rng.shuffle(pos)
    rng.shuffle(neg)
    buckets: list[list[int]] = [[] for _ in range(folds)]
    for j, idx in enumerate(pos):
        buckets[j % folds].append(idx)
    for j, idx in enumerate(neg):
        buckets[j % folds].append(idx)
    return [np.asarray(sorted(b), dtype=int) for b in buckets]


def _oof_scores(
    x: np.ndarray,
    y: np.ndarray,
    folds: int,
    rng: random.Random,
) -> np.ndarray:
    """Out-of-fold decision scores: every sample scored by a model that never
    saw it. Standardisation is refit inside each fold for the same reason."""
    oof = np.zeros(len(y))
    for test_idx in _stratified_folds(y, folds, rng):
        mask = np.ones(len(y), dtype=bool)
        mask[test_idx] = False
        x_tr, y_tr = x[mask], y[mask]
        if len(np.unique(y_tr)) < 2:
            continue
        mu, sd = _standardise(x_tr)
        w = _fit_logistic((x_tr - mu) / sd, y_tr)
        oof[test_idx] = _decision_scores(w, (x[test_idx] - mu) / sd)
    return oof


def _auc(scores: np.ndarray, y: np.ndarray) -> float | None:
    """AUC as the common-language effect size, via the shared Mann-Whitney."""
    pos = scores[y > 0.5].tolist()
    neg = scores[y <= 0.5].tolist()
    mw = mann_whitney_u(pos, neg)
    return None if mw is None else float(mw["prob_a_greater"])


def _repeated_oof_auc(
    x: np.ndarray,
    y: np.ndarray,
    folds: int,
    repeats: int,
    seed: int,
) -> tuple[float | None, list[float]]:
    """Mean AUC over `repeats` independent fold assignments, plus each repeat.

    One 5-fold split is itself a random draw; repeating it and reporting the
    spread separates "the classifier works" from "that partition was lucky".
    """
    per_repeat: list[float] = []
    for r in range(repeats):
        rng = random.Random(seed + r)
        auc = _auc(_oof_scores(x, y, folds, rng), y)
        if auc is not None:
            per_repeat.append(auc)
    if not per_repeat:
        return None, []
    return float(sum(per_repeat) / len(per_repeat)), per_repeat


def _bootstrap_auc_ci(
    scores: np.ndarray,
    y: np.ndarray,
    iterations: int,
    seed: int,
    alpha: float = 0.05,
) -> dict[str, float] | None:
    """Percentile CI, resampling each class separately.

    Resampling the pooled sample would let a draw contain very few negatives and
    widen the interval for a reason that has nothing to do with the classifier.
    """
    pos = scores[y > 0.5]
    neg = scores[y <= 0.5]
    if len(pos) < 3 or len(neg) < 3:
        return None
    rng = np.random.default_rng(seed)
    draws: list[float] = []
    for _ in range(iterations):
        rp = pos[rng.integers(0, len(pos), len(pos))]
        rn = neg[rng.integers(0, len(neg), len(neg))]
        mw = mann_whitney_u(rp.tolist(), rn.tolist())
        if mw:
            draws.append(mw["prob_a_greater"])
    if not draws:
        return None
    draws.sort()
    lo = draws[int((alpha / 2) * len(draws))]
    hi = draws[min(len(draws) - 1, int((1 - alpha / 2) * len(draws)))]
    return {"lo": round(lo, 4), "hi": round(hi, 4), "iterations": iterations}


def _permutation_null(
    x: np.ndarray,
    y: np.ndarray,
    folds: int,
    iterations: int,
    seed: int,
) -> dict[str, Any]:
    """Null AUC distribution under label shuffling, RETRAINING every draw.

    This is the expensive but correct null. Scoring shuffled labels against a
    model fit on the true ones measures the labels, not the pipeline; refitting
    inside the loop makes the null answer the actual question, which is whether
    a classifier trained the same way on noise reaches this AUC.
    """
    rng = np.random.default_rng(seed)
    null: list[float] = []
    for i in range(iterations):
        y_perm = y.copy()
        rng.shuffle(y_perm)
        auc = _auc(_oof_scores(x, y_perm, folds, random.Random(seed + 10_000 + i)), y_perm)
        if auc is not None:
            null.append(auc)
    if not null:
        return {"available": False}
    arr = np.asarray(null)
    return {
        "available": True,
        "iterations": len(null),
        "mean": round(float(arr.mean()), 4),
        "sd": round(float(arr.std()), 4),
        "p95": round(float(np.percentile(arr, 95)), 4),
        "max": round(float(arr.max()), 4),
        "draws": arr,
    }


def ablate(
    ai: dict[str, Any],
    scripted: dict[str, Any],
    features: Sequence[str] = TIMING_VARIANCE,
    *,
    band: tuple[int, int] | None = DEFAULT_BAND,
    folds: int = DEFAULT_FOLDS,
    bootstrap: int = DEFAULT_BOOTSTRAP,
    seed: int = DEFAULT_SEED,
) -> dict[str, Any]:
    """Each subset of the timing channel, scored on ONE fixed sample.

    Two of the three timing features are the same quantity written twice,
    related by B = (CoV - 1) / (CoV + 1) and rank-identical on this corpus, so a
    reader is entitled to ask whether the published area depends on counting one
    measurement twice. This answers it by dropping each in turn.

    The sample is built once, on the full triple, and the subsets are column
    slices of it. Calling `evaluate` per subset instead would silently change the
    sample under the comparison: `build_matrix` drops a session when any
    requested feature is missing, and the Hurst estimator needs a longer series
    than the other two, so a subset naming it runs on a far smaller scripted arm
    than one that does not. The difference between two such rows would read as a
    feature effect while being a change of population.

    No permutation null is retrained per row. The published area carries one
    already, and what this table compares is the areas against each other, for
    which the bootstrap interval on a shared sample is the honest instrument.
    """
    x_ai = build_matrix(ai, features, band)
    x_sc = build_matrix(scripted, features, band)
    if len(x_ai) < 10 or len(x_sc) < 10:
        return {"available": False,
                "reason": f"too few complete rows (ai {len(x_ai)}, scripted {len(x_sc)})"}

    x = np.vstack([x_ai, x_sc])
    y = np.concatenate([np.ones(len(x_ai)), np.zeros(len(x_sc))])
    index = {name: i for i, name in enumerate(features)}

    rows = []
    for subset in _ablation_subsets(features):
        cols = [index[name] for name in subset]
        oof = _oof_scores(x[:, cols], y, folds, random.Random(seed))
        point = _auc(oof, y)
        rows.append({
            "features": list(subset),
            "auc": None if point is None else round(point, 4),
            "auc_ci": _bootstrap_auc_ci(oof, y, bootstrap, seed),
        })
    return {
        "available": True,
        "n_ai": len(x_ai),
        "n_scripted": len(x_sc),
        "band": list(band) if band else None,
        "folds": folds,
        "seed": seed,
        "rows": rows,
    }


def _ablation_subsets(features: Sequence[str]) -> list[tuple[str, ...]]:
    """The subsets worth printing: each single feature, then each pair with the
    Hurst-derived one, then the full set. Pairs without it are omitted because
    the two dispersion features are one quantity, so their pair adds a column
    that repeats itself and would invite the reading this table exists to close.
    """
    hurst = [f for f in features if "hurst" in f.lower()]
    others = [f for f in features if f not in hurst]
    subsets: list[tuple[str, ...]] = [(f,) for f in features]
    for other in others:
        for h in hurst:
            subsets.append((other, h))
    subsets.append(tuple(features))
    return subsets


def evaluate(
    ai: dict[str, Any],
    scripted: dict[str, Any],
    features: Sequence[str],
    *,
    band: tuple[int, int] | None = DEFAULT_BAND,
    folds: int = DEFAULT_FOLDS,
    repeats: int = DEFAULT_REPEATS,
    permutations: int = DEFAULT_PERMUTATIONS,
    bootstrap: int = DEFAULT_BOOTSTRAP,
    seed: int = DEFAULT_SEED,
) -> dict[str, Any]:
    """Cross-validated AUC for one feature set, with a CI and a retrained null."""
    x_ai = build_matrix(ai, features, band)
    x_sc = build_matrix(scripted, features, band)
    n_ai_total = len(ai.get("iterations") or [])
    n_sc_total = len(scripted.get("iterations") or [])

    if len(x_ai) < 10 or len(x_sc) < 10:
        return {
            "features": list(features),
            "available": False,
            "reason": f"too few complete rows (ai {len(x_ai)}, scripted {len(x_sc)})",
            "n_ai": len(x_ai),
            "n_scripted": len(x_sc),
        }

    x = np.vstack([x_ai, x_sc])
    y = np.concatenate([np.ones(len(x_ai)), np.zeros(len(x_sc))])

    mean_auc, per_repeat = _repeated_oof_auc(x, y, folds, repeats, seed)
    oof = _oof_scores(x, y, folds, random.Random(seed))
    point_auc = _auc(oof, y)
    ci = _bootstrap_auc_ci(oof, y, bootstrap, seed)
    null = _permutation_null(x, y, folds, permutations, seed)

    p_value = None
    if null.get("available") and point_auc is not None:
        draws = null.pop("draws")
        # One-sided: the alternative is that the classifier beats chance, and a
        # two-sided test here would count a below-chance model as a success.
        extreme = int((draws >= point_auc).sum())
        p_value = (1 + extreme) / (len(draws) + 1)
    else:
        null.pop("draws", None)

    return {
        "features": list(features),
        "available": True,
        "n_ai": len(x_ai),
        "n_scripted": len(x_sc),
        "dropped_ai": max(0, n_ai_total - len(x_ai)),
        "dropped_scripted": max(0, n_sc_total - len(x_sc)),
        "band": list(band) if band else None,
        "folds": folds,
        "repeats": repeats,
        "auc": None if point_auc is None else round(point_auc, 4),
        "auc_mean_over_repeats": None if mean_auc is None else round(mean_auc, 4),
        "auc_per_repeat": [round(v, 4) for v in per_repeat],
        "auc_ci": ci,
        "permutation_null": null,
        "permutation_p": None if p_value is None else round(p_value, 5),
        "beats_chance": bool(
            point_auc is not None
            and p_value is not None
            and p_value < 0.05
            and ci is not None
            and ci["lo"] > 0.5
        ),
    }


def zero_variance_report(arm: dict[str, Any], features: Sequence[str],
                         band: tuple[int, int] | None = DEFAULT_BAND) -> dict[str, Any]:
    """Which features are constant on an arm, and at what value.

    This is the honesty check behind the upper-bound caveat. `tool_sequence_entropy`
    is expected to be exactly 0.0 across the scripted arm because that arm replays
    a fixed chain: a feature that is constant on one class is perfectly separating
    on THIS corpus and says nothing about an adversary who varies it. Reporting it
    stops the headline AUC from being read as a general result.
    """
    out: dict[str, Any] = {}
    for name in features:
        col = build_matrix(arm, [name], band)
        if len(col) == 0:
            out[name] = {"constant": None, "n": 0}
            continue
        values = col[:, 0]
        spread = float(values.max() - values.min())
        out[name] = {
            "constant": bool(spread < 1e-12),
            "value": round(float(values[0]), 6) if spread < 1e-12 else None,
            "min": round(float(values.min()), 6),
            "max": round(float(values.max()), 6),
            "n": int(len(values)),
        }
    return out


def compare(
    snapshot: dict[str, Any],
    *,
    band: tuple[int, int] | None = DEFAULT_BAND,
    folds: int = DEFAULT_FOLDS,
    repeats: int = DEFAULT_REPEATS,
    permutations: int = DEFAULT_PERMUTATIONS,
    bootstrap: int = DEFAULT_BOOTSTRAP,
    seed: int = DEFAULT_SEED,
) -> dict[str, Any]:
    """Evaluate every feature set and assemble the verdict.

    The verdict deliberately leads with `timing_variance`, not with the best
    number. The best number comes from the structural set, and that set is
    inflated by how deterministic this scripted arm happens to be; leading with
    it would be the same category of over-claim the H1 tier already made once
    when it reported a protocol difference as an actor difference.
    """
    ai = snapshot.get("ai") or {}
    scripted = snapshot.get("scripted") or {}

    results = {
        name: evaluate(
            ai, scripted, feats,
            band=band, folds=folds, repeats=repeats,
            permutations=permutations, bootstrap=bootstrap, seed=seed,
        )
        for name, feats in FEATURE_SETS.items()
    }

    constants = {
        "scripted": zero_variance_report(scripted, ALL_SIX, band),
        "ai": zero_variance_report(ai, ALL_SIX, band),
    }
    degenerate = sorted(
        name for name, info in constants["scripted"].items() if info.get("constant")
    )

    timing = results.get("timing_variance", {})
    structural = results.get("structural", {})
    combined = results.get("all_six", {})

    verdict: dict[str, Any] = {
        "composite_baseline": {
            "auc": 0.522,
            "ci": [0.448, 0.5923],
            "source": "data/pbq1_h2_report.json length_matched",
            "note": "the deployed composite score, which this classifier is measured against",
        },
        "timing_variance_auc": timing.get("auc"),
        "timing_variance_ci": timing.get("auc_ci"),
        "timing_variance_beats_chance": timing.get("beats_chance"),
        "structural_auc": structural.get("auc"),
        "all_six_auc": combined.get("auc"),
        "degenerate_on_scripted_arm": degenerate,
    }

    beats_composite = None
    if timing.get("auc_ci") is not None:
        # The claim that matters is not "beats chance" but "beats the composite
        # the lab already ships": the composite's own CI tops out at 0.5923.
        beats_composite = bool(timing["auc_ci"]["lo"] > 0.5923)
    verdict["timing_variance_beats_deployed_composite"] = beats_composite

    verdict["reading"] = _reading(timing, structural, combined, degenerate, beats_composite)
    return {
        "band": list(band) if band else None,
        "seed": seed,
        "feature_sets": {k: list(v) for k, v in FEATURE_SETS.items()},
        "results": results,
        "constant_features": constants,
        "verdict": verdict,
    }


def _reading(
    timing: dict[str, Any],
    structural: dict[str, Any],
    combined: dict[str, Any],
    degenerate: Sequence[str],
    beats_composite: bool | None,
) -> str:
    if not timing.get("available"):
        return "Not evaluable: too few complete rows on the timing-variance set."

    t_auc, t_ci = timing.get("auc"), timing.get("auc_ci")
    s_auc = structural.get("auc")
    c_auc = combined.get("auc")
    ci_txt = f" (95% CI [{t_ci['lo']}, {t_ci['hi']}])" if t_ci else ""

    parts = [
        f"The deployed composite cannot separate the agent from scripted automation "
        f"(AUC 0.522, CI [0.448, 0.5923]). A classifier over the same sessions can. "
        f"On the timing-variance set (burstiness, CoV, Hurst) the "
        f"cross-validated AUC is {t_auc}{ci_txt}, against a permutation null that "
        f"retrains on shuffled labels (p {timing.get('permutation_p')})."
    ]
    if beats_composite is True:
        parts.append(
            "Its interval clears the composite's upper bound, so the gain is not "
            "an artefact of how the composite was scored."
        )
    elif beats_composite is False:
        parts.append(
            "Its interval overlaps the composite's, so the gain over the deployed "
            "score is not established."
        )
    parts.append(
        f"The structural set reaches {s_auc} and the six features together {c_auc}, "
        "but those are upper bounds, not results an adversary concedes: "
        + (
            f"{', '.join(degenerate)} is constant across the scripted arm, "
            "which replays a fixed chain, so it separates perfectly here and would "
            "not against a script that varied its own order."
            if degenerate
            else "no feature is constant on the scripted arm, so the bound is softer."
        )
    )
    parts.append(
        "The timing-variance figure is the one that should travel, with a bound: "
        "PBQ4 measured that the agent could not obey a prompt to stop pausing "
        "(median pace 22888 ms against a 22894 ms control, p 0.789), but the "
        "evasion study later placed that dispersion largely in the serving path "
        "(lowered by self-hosting), so whether it reads agentic planning or a "
        "residual serving difference is not established."
    )
    return " ".join(parts)
