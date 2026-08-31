"""Monte Carlo inference for the PBQ analyses: nulls, effect sizes, intervals.

Every number this repository publishes about a difference between two arms has
so far been a point estimate. A median score of 71 against 64 reads as a
finding, but on 44 models and 8 mission variants the arms are not exchangeable,
and a gap that size can fall out of the sampling alone. Without a null there is
no way to tell those two situations apart, and the reader has no reason to
believe either.

This module supplies the three pieces that turn a gap into a claim, in pure
stdlib so it imports with no side effects and runs identically on the VPS and
in the test suite:

* a **stratified permutation test**, which is the right null here. Shuffling the
  arm label across the whole corpus would also shuffle the model mix, so a
  significant result could mean "the stealth arm scores lower" or merely "the
  stealth arm happened to run on cheaper models". Shuffling *within* each model
  holds the model fixed and asks the only question worth asking: given these
  sessions from this model, does the arm label carry information?
* **rank statistics** (Mann-Whitney U, rank-biserial r), because session scores
  are bounded at 0 and 100, visibly skewed, and full of ties at the clamps. A
  t-test on that shape reports a precision it does not have.
* **percentile bootstrap intervals**, so every effect is published with its
  width rather than as a bare number.

Two implementation details are not cosmetic. Ties get average ranks, since the
score clamps produce many of them and integer ranking would inflate U. And the
p-value is (1 + #{null at least as extreme}) / (n + 1), never #{...} / n: the
latter returns p = 0 when no permutation beats the observation, which claims an
impossibility the experiment cannot support. With 10 000 iterations the floor
is p < 1e-4, and that is exactly what should be reported.
"""

from __future__ import annotations

import math
import random
from typing import Callable, Iterable, Sequence

DEFAULT_ITERATIONS = 10_000
# Fixed so a report regenerated on another host is byte-comparable. Any caller
# that wants a different draw passes its own seed explicitly.
DEFAULT_SEED = 20260806


def _clean(values: Iterable[float]) -> list[float]:
    """Drop None and non-finite entries, which a missing feature produces."""
    out: list[float] = []
    for v in values:
        if v is None:
            continue
        try:
            f = float(v)
        except (TypeError, ValueError):
            continue
        if math.isfinite(f):
            out.append(f)
    return out


def mean(values: Sequence[float]) -> float | None:
    vals = _clean(values)
    return sum(vals) / len(vals) if vals else None


def median(values: Sequence[float]) -> float | None:
    vals = sorted(_clean(values))
    n = len(vals)
    if not n:
        return None
    mid = n // 2
    if n % 2:
        return vals[mid]
    return (vals[mid - 1] + vals[mid]) / 2.0


def _average_ranks(values: Sequence[float]) -> list[float]:
    """Ranks starting at 1, ties sharing the mean of the positions they span.

    The score is clamped to [0, 100] and quantised, so ties are common rather
    than exceptional; ranking them by position would make U depend on the input
    order of equal values.
    """
    indexed = sorted(range(len(values)), key=lambda i: values[i])
    ranks = [0.0] * len(values)
    i = 0
    while i < len(indexed):
        j = i
        while j + 1 < len(indexed) and values[indexed[j + 1]] == values[indexed[i]]:
            j += 1
        shared = (i + j) / 2.0 + 1.0
        for k in range(i, j + 1):
            ranks[indexed[k]] = shared
        i = j + 1
    return ranks


def mann_whitney_u(a: Sequence[float], b: Sequence[float]) -> dict[str, float] | None:
    """U for `a` against `b`, with the rank-biserial effect size.

    `rank_biserial` is 2U/(n_a*n_b) - 1, bounded in [-1, 1]: it is the
    probability that a random draw from `a` exceeds one from `b`, rescaled. It
    is reported instead of a raw U because U alone is unreadable without both
    sample sizes in hand.
    """
    xa, xb = _clean(a), _clean(b)
    if not xa or not xb:
        return None
    ranks = _average_ranks(list(xa) + list(xb))
    n_a, n_b = len(xa), len(xb)
    rank_sum_a = sum(ranks[:n_a])
    u_a = rank_sum_a - n_a * (n_a + 1) / 2.0
    return {
        "u": u_a,
        "n_a": n_a,
        "n_b": n_b,
        # P(a > b) + 0.5 * P(a == b), the common-language effect size.
        "prob_a_greater": u_a / (n_a * n_b),
        "rank_biserial": 2.0 * u_a / (n_a * n_b) - 1.0,
    }


def permutation_p_value(observed: float, null: Sequence[float], *, two_sided: bool = True) -> float:
    """(1 + #{null at least as extreme}) / (n + 1).

    The +1 counts the observed arrangement itself, which is one of the
    permutations. Without it a Monte Carlo returns p = 0, which asserts that no
    rearrangement could produce the observation: the run tested 10 000 of them,
    not all of them.
    """
    draws = _clean(null)
    if not draws:
        return float("nan")
    if two_sided:
        extreme = sum(1 for d in draws if abs(d) >= abs(observed))
    else:
        extreme = sum(1 for d in draws if d >= observed)
    return (1 + extreme) / (len(draws) + 1)


def stratified_permutation_test(
    groups: dict[str, tuple[Sequence[float], Sequence[float]]],
    *,
    statistic: Callable[[list[float], list[float]], float] | None = None,
    iterations: int = DEFAULT_ITERATIONS,
    seed: int = DEFAULT_SEED,
) -> dict[str, object]:
    """Test an arm effect with the stratum held fixed.

    `groups` maps a stratum key (here: the model id) to its (arm_a, arm_b)
    values. Each iteration pools a stratum's two arms, reshuffles, and re-splits
    at the original sizes, so the model mix is identical in every draw and only
    the arm label moves. The statistic is then recomputed over the pooled
    strata, which is what makes the result a statement about the arm rather
    than about which models happened to run it.

    Strata holding only one arm are dropped and named in `dropped_strata`: they
    carry no within-stratum contrast and silently including them would let the
    between-model differences leak back into the pooled statistic.
    """
    if statistic is None:
        statistic = lambda a, b: (median(a) or 0.0) - (median(b) or 0.0)  # noqa: E731

    usable: dict[str, tuple[list[float], list[float]]] = {}
    dropped: list[str] = []
    for key, (arm_a, arm_b) in groups.items():
        ca, cb = _clean(arm_a), _clean(arm_b)
        if ca and cb:
            usable[key] = (ca, cb)
        else:
            dropped.append(key)

    if not usable:
        return {
            "available": False,
            "reason": "no stratum holds both arms",
            "dropped_strata": sorted(dropped),
        }

    pooled_a = [v for ca, _ in usable.values() for v in ca]
    pooled_b = [v for _, cb in usable.values() for v in cb]
    observed = statistic(pooled_a, pooled_b)

    rng = random.Random(seed)
    null: list[float] = []
    for _ in range(iterations):
        draw_a: list[float] = []
        draw_b: list[float] = []
        for ca, cb in usable.values():
            merged = ca + cb
            rng.shuffle(merged)
            draw_a.extend(merged[: len(ca)])
            draw_b.extend(merged[len(ca):])
        null.append(statistic(draw_a, draw_b))

    null_sorted = sorted(null)
    return {
        "available": True,
        "observed": observed,
        "p_value": permutation_p_value(observed, null),
        "iterations": iterations,
        "seed": seed,
        "n_strata": len(usable),
        "n_a": len(pooled_a),
        "n_b": len(pooled_b),
        "null_mean": mean(null),
        "null_p025": null_sorted[int(0.025 * len(null_sorted))],
        "null_p975": null_sorted[min(int(0.975 * len(null_sorted)), len(null_sorted) - 1)],
        "dropped_strata": sorted(dropped),
    }


def bootstrap_ci(
    values: Sequence[float],
    *,
    statistic: Callable[[Sequence[float]], float | None] = median,
    iterations: int = DEFAULT_ITERATIONS,
    seed: int = DEFAULT_SEED,
    alpha: float = 0.05,
) -> dict[str, object] | None:
    """Percentile bootstrap interval for a one-sample statistic.

    Returns None below 3 observations. A two-point interval is arithmetically
    computable and completely uninformative, and publishing one invites the
    reader to treat n=2 as if it had a spread.
    """
    vals = _clean(values)
    if len(vals) < 3:
        return None
    rng = random.Random(seed)
    n = len(vals)
    draws: list[float] = []
    for _ in range(iterations):
        sample = [vals[rng.randrange(n)] for _ in range(n)]
        stat = statistic(sample)
        if stat is not None:
            draws.append(float(stat))
    if not draws:
        return None
    draws.sort()
    lo_i = int((alpha / 2) * len(draws))
    hi_i = min(int((1 - alpha / 2) * len(draws)), len(draws) - 1)
    point = statistic(vals)
    return {
        "point": float(point) if point is not None else None,
        "lo": draws[lo_i],
        "hi": draws[hi_i],
        "alpha": alpha,
        "iterations": iterations,
        "seed": seed,
        "n": n,
    }


def bootstrap_difference_ci(
    a: Sequence[float],
    b: Sequence[float],
    *,
    statistic: Callable[[Sequence[float]], float | None] = median,
    iterations: int = DEFAULT_ITERATIONS,
    seed: int = DEFAULT_SEED,
    alpha: float = 0.05,
) -> dict[str, object] | None:
    """Percentile bootstrap interval for statistic(a) - statistic(b).

    Each arm is resampled independently at its own size, which is the correct
    scheme for two unpaired groups: resampling the concatenation would model a
    single population and understate the width.
    """
    xa, xb = _clean(a), _clean(b)
    if len(xa) < 3 or len(xb) < 3:
        return None
    rng = random.Random(seed)
    draws: list[float] = []
    for _ in range(iterations):
        sa = [xa[rng.randrange(len(xa))] for _ in range(len(xa))]
        sb = [xb[rng.randrange(len(xb))] for _ in range(len(xb))]
        va, vb = statistic(sa), statistic(sb)
        if va is not None and vb is not None:
            draws.append(float(va) - float(vb))
    if not draws:
        return None
    draws.sort()
    lo_i = int((alpha / 2) * len(draws))
    hi_i = min(int((1 - alpha / 2) * len(draws)), len(draws) - 1)
    pa, pb = statistic(xa), statistic(xb)
    return {
        "point": (float(pa) - float(pb)) if pa is not None and pb is not None else None,
        "lo": draws[lo_i],
        "hi": draws[hi_i],
        "alpha": alpha,
        "iterations": iterations,
        "seed": seed,
        "n_a": len(xa),
        "n_b": len(xb),
    }


def label_shuffle_null(
    labels: Sequence[str],
    scorer: Callable[[Sequence[str]], float],
    *,
    iterations: int = 200,
    seed: int = DEFAULT_SEED,
) -> dict[str, object]:
    """Null distribution of a supervised score under label shuffling.

    Answers the question a macro-F1 cannot answer alone. With families at
    supports of 421 and 4, a classifier that always predicts the largest family
    already posts a respectable-looking accuracy, so an absolute score carries
    no information about whether the features did any work. Shuffling the labels
    and re-running the identical pipeline gives the value the same pipeline
    reaches on data with the signal removed.

    `iterations` defaults far below the 10 000 used for rank statistics because
    each draw retrains and cross-validates; 200 draws locate the null's centre
    and spread well enough to place an observation, and the p-value floor of
    1/201 is reported rather than implied.
    """
    labs = list(labels)
    rng = random.Random(seed)
    null: list[float] = []
    for _ in range(iterations):
        shuffled = labs[:]
        rng.shuffle(shuffled)
        null.append(float(scorer(shuffled)))
    null_sorted = sorted(null)
    return {
        "iterations": iterations,
        "seed": seed,
        "null_mean": mean(null),
        "null_sd": _sd(null),
        "null_p95": null_sorted[min(int(0.95 * len(null_sorted)), len(null_sorted) - 1)],
        "null_max": null_sorted[-1],
    }


def _sd(values: Sequence[float]) -> float | None:
    vals = _clean(values)
    if len(vals) < 2:
        return None
    m = sum(vals) / len(vals)
    return math.sqrt(sum((v - m) ** 2 for v in vals) / (len(vals) - 1))


def z_against_null(observed: float, null_mean: float | None, null_sd: float | None) -> float | None:
    """Standardised distance from the null centre, or None when sd is 0.

    A zero-spread null means every shuffle produced the same score, which
    happens when the classifier collapses to a constant prediction. Dividing
    would report an infinite z for what is actually a degenerate classifier.
    """
    if null_mean is None or null_sd is None or null_sd == 0:
        return None
    return (observed - null_mean) / null_sd
