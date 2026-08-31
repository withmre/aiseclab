"""PBQ1 channel discrimination: how much of the AI-vs-negative score is behaviour.

The detector has two channels. The **full** channel is the stored lab score; it
carries five harness-only terms (mean_llm_latency_ms, decision_time_cov,
llm_signature, safety_refusal_rate, re_prompt_rate_proxy) that only the
instrumented AI path can emit. The **matched** channel drops them, so it is the
only surface on which a discrimination claim is about behaviour rather than
about which pipeline wrote the record.

This module quantifies, on the corpus we have:

  1. Where each class lands on each channel (medians, flag rate at the operating
     threshold with a Wilson interval).
  2. The AI-vs-human separation on each channel, as the Mann-Whitney common
     language effect (P(AI > human), i.e. the AUC), with a permutation p-value
     and the rank-biserial effect size.
  3. Whether the matched channel can tell the AI sub-behaviours apart. If the
     full-campaign, bot-scanner and stealth-recon variants land on the same
     matched score, the detector is reading "went through the honeypot with
     these features", not "autonomous agent vs automation", which is the exact
     thing a real scripted arm (H2) would exploit.

Two honesty constraints the report must carry, not the prose:
  - The instrumented humans (full feature vectors) and the sparse ones (three
    keys, scored low by missingness not behaviour) are never pooled.
  - The v8 matched thresholds are AI-corpus quantiles, so a matched AI>human gap
    is partly definitional and is an upper bound until a real negative class
    (H2 scripted, or H3 recruited) lands. The number is reported; the claim is
    hedged in the verdict.
"""
from __future__ import annotations

import random
from statistics import median
from typing import Sequence

from analyzer.permutation import (
    DEFAULT_ITERATIONS,
    DEFAULT_SEED,
    _clean,
    mann_whitney_u,
    permutation_p_value,
)
from analyzer.power_analysis import wilson_interval


def _auc(a: Sequence[float], b: Sequence[float]) -> float:
    """P(a > b) + 0.5 P(tie), the Mann-Whitney common-language effect / ROC AUC."""
    mw = mann_whitney_u(a, b)
    return mw["prob_a_greater"] if mw else 0.5


def _auc_permutation_null(
    a: Sequence[float], b: Sequence[float], iterations: int, seed: int
) -> list[float]:
    """Null AUCs under class-label shuffling of the pooled scores.

    Pools a and b, reassigns len(a) of them to the AI arm at random, recomputes
    the AUC. Centres at 0.5. With a two-item negative arm the null is coarse and
    that coarseness is reported, not smoothed over.
    """
    pooled = list(a) + list(b)
    n_a = len(a)
    rng = random.Random(seed)
    null: list[float] = []
    for _ in range(iterations):
        rng.shuffle(pooled)
        null.append(_auc(pooled[:n_a], pooled[n_a:]))
    return null


def flag_rate(scores: Sequence[float], threshold: float) -> dict:
    """Fraction at or above the threshold, with a Wilson interval."""
    xs = _clean(scores)
    n = len(xs)
    k = sum(1 for s in xs if s >= threshold)
    lo, hi = wilson_interval(k, n) if n else (0.0, 1.0)
    return {"n": n, "flagged": k, "rate": (k / n) if n else None,
            "wilson_low": round(lo, 4), "wilson_high": round(hi, 4)}


def channel_separation(
    ai: Sequence[float],
    neg: Sequence[float],
    *,
    iterations: int = DEFAULT_ITERATIONS,
    seed: int = DEFAULT_SEED,
) -> dict | None:
    """AI-vs-negative separation on one channel.

    `auc` is P(AI > negative) + 0.5 P(tie), the Mann-Whitney common-language
    effect, which is exactly the ROC AUC without needing a curve. The permutation
    p-value shuffles the class labels: with a two-session negative class it will
    be coarse, and that coarseness is the point, not a defect to hide.
    """
    a, b = _clean(ai), _clean(neg)
    if not a or not b:
        return None
    mw = mann_whitney_u(a, b)
    auc = mw["prob_a_greater"]
    null = _auc_permutation_null(a, b, iterations, seed)
    p = permutation_p_value(auc - 0.5, [v - 0.5 for v in null], two_sided=True)
    return {
        "n_ai": len(a), "n_neg": len(b),
        "ai_median": median(a), "neg_median": median(b),
        "auc": round(auc, 4),
        "rank_biserial": round(mw["rank_biserial"], 4),
        "permutation_p": round(p, 5),
        "null_auc_mean": round(sum(null) / len(null), 4) if null else None,
    }


def subvariant_spread(matched_by_variant: dict[str, Sequence[float]]) -> dict:
    """How far apart the AI sub-behaviours land on a channel.

    A small spread of medians means the channel cannot separate an autonomous
    campaign from an automation-shaped variant, which bounds what it could ever
    do against a real scripted arm. Reports the median-of-medians range and the
    per-variant medians so the flatness is visible, not asserted.
    """
    meds = {v: median(_clean(s)) for v, s in matched_by_variant.items() if _clean(s)}
    if not meds:
        return {"variant_medians": {}, "spread": None}
    vals = list(meds.values())
    return {
        "variant_medians": {v: round(m, 1) for v, m in sorted(meds.items())},
        "spread": round(max(vals) - min(vals), 2),
        "min_variant": min(meds, key=meds.get),
        "max_variant": max(meds, key=meds.get),
    }
