"""Monte Carlo power analysis: what the current corpus can and cannot resolve.

Every open question in the study is bottlenecked by sample size, not by the
detector. Nothing here measures the world. Each function measures how many
observations a claim would need before it is expressible at all, so the
recruitment targets in RECH-PROT-001 stop being round numbers and become
derived ones.

Three questions, three tools:

  1. Human false-positive rate at a detection threshold (H3 / operating point,
     RECH-PLAN-001 #119, #135). With two real human sessions the estimate has
     no resolution. `required_n_for_proportion` reports the n that bounds it
     within a target precision, from the Wilson score interval.

  2. AI-vs-human separation power. Given the empirical AI score distribution and
     a human distribution modelled from the sessions we have, `required_n_for_power`
     returns the n_human for a target power under a Mann-Whitney test. It is run
     in two spaces on purpose: the full lab-score space the threshold operates
     on (AI ~81 vs human ~44-50, a provenance gap that powers on a handful of
     sessions) and the behaviour-only space (AI ~47 vs human ~50, where the gap
     collapses or reverses and no realistic n recovers it). The distance between
     those two answers is the point.

  3. PBQ2 inter-annotator kappa precision (#131). `required_n_for_kappa`
     returns the number of double-labelled alerts for a kappa confidence
     interval of a target width, under an agreement model matched to the
     current label marginals.

Determinism: every draw comes from a seeded `random.Random`, never the module
RNG, so a report is reproducible and a test pins a number rather than a range.
"""
from __future__ import annotations

import math
import random
from collections import Counter
from typing import Sequence

from analyzer.permutation import DEFAULT_SEED, _average_ranks, _clean

Z_95 = 1.959963984540054  # two-sided 95%


def _phi(z: float) -> float:
    """Standard normal CDF via erf."""
    return 0.5 * (1.0 + math.erf(z / math.sqrt(2.0)))


def _two_sided_p(z: float) -> float:
    return 2.0 * (1.0 - _phi(abs(z)))


# ── 1. Proportion precision (human false-positive rate) ──────────────────────

def wilson_interval(k: float, n: int, z: float = Z_95) -> tuple[float, float]:
    """Wilson score interval for k successes in n trials.

    Chosen over the normal (Wald) interval because at the sample sizes here
    (n of 2 to a few dozen) and proportions near 0 or 1, Wald produces bounds
    outside [0, 1] and a zero width at k=0 or k=n, which is exactly the regime
    the human corpus sits in.
    """
    if n <= 0:
        return (0.0, 1.0)
    p = k / n
    denom = 1.0 + z * z / n
    centre = (p + z * z / (2.0 * n)) / denom
    margin = (z / denom) * math.sqrt(p * (1.0 - p) / n + z * z / (4.0 * n * n))
    return (max(0.0, centre - margin), min(1.0, centre + margin))


def wilson_halfwidth_at(p: float, n: int, z: float = Z_95) -> float:
    """Expected Wilson half-width at true proportion p and sample size n.

    Evaluated at the continuous k = p*n rather than an integer, which is the
    planning quantity: it does not depend on which particular draw you get.
    """
    lo, hi = wilson_interval(p * n, n, z)
    return (hi - lo) / 2.0


def required_n_for_proportion(
    p: float, target_halfwidth: float, *, z: float = Z_95, n_max: int = 20_000
) -> int | None:
    """Smallest n whose Wilson half-width at true proportion p is <= target.

    Monotone in n, so a linear scan is enough and exact. Returns None if n_max
    is reached without meeting the target.
    """
    for n in range(1, n_max + 1):
        if wilson_halfwidth_at(p, n, z) <= target_halfwidth:
            return n
    return None


def fp_rate_estimate(human_scores: Sequence[float], threshold: float, z: float = Z_95) -> dict:
    """Human false-positive rate at a threshold, with its Wilson interval.

    A false positive is a human session scoring at or above the detection
    threshold. Reports the point estimate, the interval, and the interval's
    half-width so the caller can see the resolution, not just the number.
    """
    xs = _clean(human_scores)
    n = len(xs)
    k = sum(1 for s in xs if s >= threshold)
    lo, hi = wilson_interval(k, n, z) if n else (0.0, 1.0)
    return {
        "threshold": threshold,
        "n_human": n,
        "flagged": k,
        "fp_rate": (k / n) if n else None,
        "wilson_low": lo,
        "wilson_high": hi,
        "wilson_halfwidth": (hi - lo) / 2.0,
    }


# ── 2. AI-vs-human separation power (Mann-Whitney) ───────────────────────────

def mann_whitney_z(a: Sequence[float], b: Sequence[float]) -> float | None:
    """Tie-corrected normal-approximation z for U of `a` against `b`.

    The permutation p-value in analyzer.permutation is the right tool for a
    single reported claim; for a power simulation that resamples thousands of
    times the analytic z is the appropriate and far cheaper choice. Ties matter:
    the scores are integers, so the tie correction on the variance is not
    optional.
    """
    xa, xb = _clean(a), _clean(b)
    n_a, n_b = len(xa), len(xb)
    if n_a == 0 or n_b == 0:
        return None
    combined = list(xa) + list(xb)
    ranks = _average_ranks(combined)
    rank_sum_a = sum(ranks[:n_a])
    u_a = rank_sum_a - n_a * (n_a + 1) / 2.0
    n = n_a + n_b
    mu = n_a * n_b / 2.0
    tie_term = sum(t ** 3 - t for t in Counter(combined).values())
    var = (n_a * n_b / 12.0) * ((n + 1) - tie_term / (n * (n - 1)))
    if var <= 0:
        return 0.0
    return (u_a - mu) / math.sqrt(var)


def separation_power(
    ai_scores: Sequence[float],
    human_mean: float,
    human_sd: float,
    n_human: int,
    *,
    alpha: float = 0.05,
    trials: int = 1000,
    seed: int = DEFAULT_SEED,
    alternative: str = "human_below_ai",
    lo: float = 0.0,
    hi: float = 100.0,
) -> float:
    """Fraction of simulated studies that reject H0, at alpha.

    The AI arm is the empirical distribution (used whole). Each trial draws
    n_human scores from a Normal(human_mean, human_sd) clipped to [lo, hi] and
    runs a Mann-Whitney test against the AI arm.

    `alternative` decides what "detected" means. The default `human_below_ai`
    is one-sided and is the only alternative a detector cares about: it rejects
    only when humans score *lower* than AI. A two-sided test would count
    "humans score higher" as a success, which in the behaviour space (where they
    do) would report a spurious separation. Pass `two_sided` for the neutral
    difference test.
    """
    ai = _clean(ai_scores)
    if not ai or n_human < 1 or human_sd < 0:
        return 0.0
    rng = random.Random(seed)
    reject = 0
    for _ in range(trials):
        draw = [min(hi, max(lo, rng.gauss(human_mean, human_sd))) for _ in range(n_human)]
        z = mann_whitney_z(draw, ai)  # z of U for the human arm
        if z is None:
            continue
        if alternative == "two_sided":
            hit = _two_sided_p(z) < alpha
        else:  # human_below_ai: human U is significantly small, z very negative
            hit = _phi(z) < alpha
        if hit:
            reject += 1
    return reject / trials


def required_n_for_power(
    ai_scores: Sequence[float],
    human_mean: float,
    human_sd: float,
    *,
    target_power: float = 0.80,
    alpha: float = 0.05,
    trials: int = 1000,
    seed: int = DEFAULT_SEED,
    n_grid: Sequence[int] = (2, 3, 4, 5, 6, 8, 10, 12, 15, 20, 30, 50, 80, 120, 200),
    lo: float = 0.0,
    hi: float = 100.0,
) -> dict:
    """Smallest n_human on the grid reaching target power, plus the full curve.

    Returns None for `required_n` when the grid tops out below target, which is
    the honest answer for the behaviour space where the effect is near zero or
    the wrong sign.
    """
    curve = []
    hit = None
    for n in n_grid:
        pw = separation_power(
            ai_scores, human_mean, human_sd, n,
            alpha=alpha, trials=trials, seed=seed, lo=lo, hi=hi,
        )
        curve.append({"n_human": n, "power": round(pw, 4)})
        if hit is None and pw >= target_power:
            hit = n
    return {"required_n": hit, "target_power": target_power, "curve": curve}


# ── 3. PBQ2 inter-annotator kappa precision ──────────────────────────────────

def _cohen_kappa(pairs: Sequence[tuple[str, str]]) -> float | None:
    if not pairs:
        return None
    labels = sorted({x for pair in pairs for x in pair})
    total = len(pairs)
    observed = sum(1 for a, b in pairs if a == b) / total
    a_counts = Counter(a for a, _ in pairs)
    b_counts = Counter(b for _, b in pairs)
    expected = sum((a_counts[l] / total) * (b_counts[l] / total) for l in labels)
    if expected >= 1.0:
        return 1.0
    return (observed - expected) / (1.0 - expected)


def kappa_precision(
    marginals: dict[str, float],
    target_kappa: float,
    n: int,
    *,
    trials: int = 600,
    seed: int = DEFAULT_SEED,
) -> dict:
    """Sampling spread of Cohen's kappa for n double-labelled items.

    Agreement model: rater 1 draws from the label marginals; rater 2 copies
    rater 1 with probability `target_kappa`, else draws independently from the
    marginals. Under that model the expected observed-minus-chance agreement is
    exactly target_kappa, so the parameter is interpretable. The half-width is
    1.96 times the across-dataset standard deviation of kappa, i.e. the sampling
    error, not a bootstrap of a single dataset.
    """
    labels = list(marginals)
    weights = [marginals[l] for l in labels]
    rng = random.Random(seed)
    kappas = []
    for _ in range(trials):
        pairs = []
        for _ in range(n):
            r1 = rng.choices(labels, weights)[0]
            r2 = r1 if rng.random() < target_kappa else rng.choices(labels, weights)[0]
            pairs.append((r1, r2))
        k = _cohen_kappa(pairs)
        if k is not None:
            kappas.append(k)
    if not kappas:
        return {"n": n, "kappa_mean": None, "kappa_sd": None, "ci_halfwidth": None}
    mean = sum(kappas) / len(kappas)
    var = sum((k - mean) ** 2 for k in kappas) / len(kappas)
    sd = math.sqrt(var)
    return {"n": n, "kappa_mean": round(mean, 4), "kappa_sd": round(sd, 4),
            "ci_halfwidth": round(Z_95 * sd, 4)}


def required_n_for_kappa(
    marginals: dict[str, float],
    target_kappa: float,
    target_halfwidth: float,
    *,
    trials: int = 600,
    seed: int = DEFAULT_SEED,
    n_grid: Sequence[int] = (30, 50, 75, 100, 150, 200, 300, 500, 800),
) -> dict:
    """Smallest n on the grid whose kappa CI half-width is <= target."""
    curve = []
    hit = None
    for n in n_grid:
        r = kappa_precision(marginals, target_kappa, n, trials=trials, seed=seed)
        curve.append({"n": n, "ci_halfwidth": r["ci_halfwidth"]})
        if hit is None and r["ci_halfwidth"] is not None and r["ci_halfwidth"] <= target_halfwidth:
            hit = n
    return {"required_n": hit, "target_kappa": target_kappa,
            "target_halfwidth": target_halfwidth, "curve": curve}
