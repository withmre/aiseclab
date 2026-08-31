"""PBQ1 tier H2: the LLM agent against scripted automation on the same job.

This is the comparison PBQ1 was always about. H1 (commodity attack traffic)
could only ever separate on provenance or protocol, and it did: hold the
protocol fixed and nothing survived. H2 holds everything fixed except the one
variable of interest. Both arms run a PTES-shaped WordPress pentest, over HTTP,
against the same honeypot, and both are scored through the same `extract_iocs`
pipeline, so the comparison lives on the full matched channel rather than a
six-feature shared subspace. What differs is agency: an LLM planner choosing the
next action against a shell script replaying a fixed chain.

Two things this design gets right that H1 could not.

The channel is full. Because the scripted arm is recorded exactly like the AI
arm, every matched-channel feature is computed on both sides by the same code.
There is no namespace mismatch to bridge and no estimator-floor asymmetry to
correct; the only lab-only terms dropped are the five harness-telemetry ones the
matched channel always drops, and a script legitimately does not emit them.

The protocol is matched by construction, so the one confound left is series
length. A scripted run and an agent run need not take the same number of steps,
and several timing estimators are length-biased, so the separation is re-checked
with both arms held to a common step-count band. A result that survives that is a
statement about agency, not about how long each arm happened to run.

The headline is the composite matched score, because that is the number the
detector actually emits. The per-feature breakdown is reported for diagnosis:
which behaviours, if any, carry the separation.
"""
from __future__ import annotations

from typing import Any, Sequence

from analyzer.pbq1_discrimination import channel_separation, flag_rate
from analyzer.pbq1_h1_baseline import EFFECT_FLOOR, auc_interval
from analyzer.permutation import DEFAULT_ITERATIONS, DEFAULT_SEED, _clean, median


def _band(values: Sequence[float], iters: Sequence[Any], lo: int, hi: int) -> list[float]:
    """Keep values whose session had a step count inside [lo, hi]."""
    out: list[float] = []
    for v, n in zip(values, iters):
        if v is None or n is None:
            continue
        try:
            n_i = int(n)
        except (TypeError, ValueError):
            continue
        if lo <= n_i <= hi:
            out.extend(_clean([v]))
    return out


def compare(
    ai_scores: Sequence[float],
    scripted_scores: Sequence[float],
    ai_iters: Sequence[Any],
    scripted_iters: Sequence[Any],
    *,
    threshold: float = 13.0,
    band: tuple[int, int] = (5, 90),
    iterations: int = DEFAULT_ITERATIONS,
    seed: int = DEFAULT_SEED,
) -> dict[str, Any]:
    """AI-vs-scripted separation on the composite matched channel.

    `full` is the separation on every eligible session; `length_matched` repeats
    it with both arms held to a common step-count band, which is the only
    confound left once the protocol is fixed. The verdict is built from the
    length-matched result, not the full one.
    """
    full = channel_separation(ai_scores, scripted_scores, iterations=iterations, seed=seed)

    lo, hi = band
    ai_band = _band(ai_scores, ai_iters, lo, hi)
    sc_band = _band(scripted_scores, scripted_iters, lo, hi)
    matched = channel_separation(ai_band, sc_band, iterations=iterations, seed=seed)

    # A null on a small scripted arm is ambiguous between "no effect" and "no
    # power". The interval decides: a tight interval around 0.5 supports the
    # null, a wide one only says the data cannot resolve it.
    ci = auc_interval(ai_band, sc_band, seed=seed)

    verdict = _verdict(full, matched, band, ci)
    if matched is not None and ci is not None:
        matched = {**matched, "auc_ci": {"lo": ci["lo"], "hi": ci["hi"], "n_scripted": ci["n_h1"]}}
    return {
        "threshold": threshold,
        "band_steps": [lo, hi],
        "full": full,
        "flag_rate_at_threshold": {
            "ai": flag_rate(ai_scores, threshold),
            "scripted": flag_rate(scripted_scores, threshold),
        },
        "length_matched": matched,
        "verdict": verdict,
    }


def _verdict(
    full: dict | None, matched: dict | None, band: tuple[int, int], ci: dict | None = None
) -> dict[str, Any]:
    lo, hi = band
    if not matched:
        return {
            "separates": None,
            "reading": "Too few sessions in one arm inside the step band to compare.",
        }
    auc = matched.get("auc", 0.5)
    p = matched.get("permutation_p", 1.0)
    separates = bool(p < 0.05 and abs(auc - 0.5) > EFFECT_FLOOR)
    # The null is only "supported" (rather than merely unproven) if the interval
    # is tight enough to exclude a separation-sized effect on at least one side.
    null_supported = bool(
        not separates and ci is not None
        and (ci["hi"] < 0.5 + EFFECT_FLOOR or ci["lo"] > 0.5 - EFFECT_FLOOR)
    )
    survives_length = (
        full is not None
        and separates
        and (matched["auc"] - 0.5) * (full.get("auc", 0.5) - 0.5) > 0
    )
    ai_med = matched.get("ai_median")
    sc_med = matched.get("neg_median")
    direction = (
        "the agent scores higher" if (ai_med or 0) > (sc_med or 0)
        else "the scripted arm scores higher" if (sc_med or 0) > (ai_med or 0)
        else "the two land together"
    )
    if separates:
        reading = (
            f"On the composite matched channel, holding both arms to {lo}-{hi} steps, "
            f"the agent separates from scripted automation: AUC {auc}, p {p} "
            f"(n {matched.get('n_ai')}/{matched.get('n_neg')}). {direction.capitalize()} "
            f"(medians {ai_med} vs {sc_med}). This is agency, not protocol or provenance: "
            "same job, same target, same HTTP, same feature pipeline, only the operator "
            "differs. It is the first PBQ1 tier to hold everything but agency fixed."
        )
    else:
        ci_txt = ""
        if ci is not None:
            ci_txt = (
                f" The bootstrap 95% CI on the AUC is [{ci['lo']}, {ci['hi']}] "
                f"(n_scripted {ci['n_h1']}), which "
                + (f"is bounded and straddles chance. No separation is detected, "
                   f"and the interval rules out a large effect, but it stays "
                   f"compatible with a modest one up to {ci['hi']}. That is a "
                   f"bounded null, not an equivalence test: it does not license "
                   f"the claim that the two arms are the same." if null_supported else
                   "is wide, so the null is not yet resolved: more scripted sessions "
                   "would tighten it.")
            )
        reading = (
            f"On the composite matched channel, holding both arms to {lo}-{hi} steps, "
            f"the agent does NOT separate from scripted automation: AUC {auc}, p {p} "
            f"(n {matched.get('n_ai')}/{matched.get('n_neg')}, medians {ai_med} vs {sc_med}). "
            "With the job, target, protocol and feature pipeline all held fixed, the "
            "detector's matched-channel score shows no separation between an LLM planner "
            "and a fixed tool chain. Its commodity separation is not evidence of agency."
            + ci_txt
        )
    return {
        "separates_on_matched_channel": separates,
        "survives_length_control": bool(survives_length),
        "null_supported_by_interval": null_supported,
        "matched_auc": auc,
        "matched_p": p,
        "matched_auc_ci": ({"lo": ci["lo"], "hi": ci["hi"]} if ci else None),
        "ai_median": ai_med,
        "scripted_median": sc_med,
        "reading": reading,
    }


def per_feature(
    ai_by_feature: dict[str, Sequence[float]],
    scripted_by_feature: dict[str, Sequence[float]],
    *,
    ai_iters: Sequence[Any] | None = None,
    scripted_iters: Sequence[Any] | None = None,
    band: tuple[int, int] = (5, 90),
    iterations: int = 2000,
    seed: int = DEFAULT_SEED,
) -> dict[str, Any]:
    """Which individual matched features, if any, carry a separation.

    Diagnosis only, and length-matched like the composite: several of these
    estimators (burstiness, Hurst, lag-1 autocorrelation) are length-biased, so
    an unmatched per-feature separation would re-make exactly the mistake the H1
    tier already caught. When iteration counts are supplied both arms are held
    to the step band before comparison. Structural features (tool-sequence
    entropy, PTES coverage) are not length-biased and are the credible signal if
    anything separates.
    """
    lo, hi = band
    rows: dict[str, Any] = {}
    for feat in sorted(set(ai_by_feature) | set(scripted_by_feature)):
        ai_vals = list(ai_by_feature.get(feat, []))
        sc_vals = list(scripted_by_feature.get(feat, []))
        if ai_iters is not None and scripted_iters is not None:
            ai_vals = _band(ai_vals, ai_iters, lo, hi)
            sc_vals = _band(sc_vals, scripted_iters, lo, hi)
        sep = channel_separation(ai_vals, sc_vals, iterations=iterations, seed=seed)
        if not sep:
            rows[feat] = {"available": False}
            continue
        rows[feat] = {
            "auc": sep["auc"],
            "permutation_p": sep["permutation_p"],
            "ai_median": sep["ai_median"],
            "scripted_median": sep["neg_median"],
            "separates": bool(sep["permutation_p"] < 0.05 and abs(sep["auc"] - 0.5) > EFFECT_FLOOR),
        }
    sep_feats = sorted(k for k, v in rows.items() if v.get("separates"))
    return {
        "length_matched": ai_iters is not None,
        "per_feature": rows,
        "separating_features": sep_feats,
        "n_separating": len(sep_feats),
    }
