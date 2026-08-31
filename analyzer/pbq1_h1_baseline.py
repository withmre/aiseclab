"""PBQ1 tier H1: the LLM agent against commodity attack traffic.

Every PBQ1 separation figure published so far rests on **two** negative
sessions, because the negative class was read as "human pentester" (tier H3).
The power analysis sized that gap at 93 humans to bound the false-positive rate
to +/-10 points, so the H3 tier cannot carry a claim and will not for a long
time.

Tier H1 is already in the database and has never been used: 7320 profiles of
real attack traffic that reached the host (`external_ai_profiles`, sources
`ssh` and `honeypot`). It is not a substitute for H3 (commodity traffic is not
a human pentester) but it is the tier PBQ1 names first, and it answers a
question the corpus can actually support: does the agent separate from the
automated attack traffic a host receives anyway?

Three things make this comparison honest rather than a second provenance
result, and all three are enforced here rather than described in prose.

**The shared subspace is small and is reported as such.** The two arms are
scored by different pipelines with different feature namespaces. Exactly six
features are computed on both sides, against 35 in the matched channel, so this
subspace is 17% of the behavioural surface. A separation found here is a
separation on a sixth of the evidence; that number belongs next to every AUC.

**Rate features are excluded from the headline.** An `external_ai_profiles` row
aggregates one IP over its whole observed lifetime (median 29 hours), while an
AI row is a single session (median 11 minutes). Actions-per-minute therefore
differs by construction: the same behaviour observed over a 150x longer window
divides by a 150x larger denominator. `actions_per_minute` and `pause_ratio`
are computed and reported, but as `window_dependent`, and the verdict is built
only from the scale-free shape statistics that survive the window difference.

**The estimator floors are equalised.** `external_ai_detector` imports
`_hurst_exponent`, `_lag1_autocorrelation` and `_burstiness` straight from
`analyzer.ioc_extractor`, so the arithmetic is identical on both arms. The
guards around them are not: the AI path suppresses burstiness below 5 records
and Hurst below 10, the external path below 2 and 8. Left alone, that asymmetry
would let a feature be estimated from two points on one arm and ten on the
other, and the resulting "difference" would be estimator noise. `MIN_EVENTS`
takes the stricter floor of the two and applies it to both.
"""
from __future__ import annotations

from typing import Any, Sequence

import random

from analyzer.permutation import (
    DEFAULT_ITERATIONS,
    DEFAULT_SEED,
    _average_ranks,
    _clean,
    mann_whitney_u,
    median,
    permutation_p_value,
)

# External feature name -> the canonical name the lab pipeline uses. Only pairs
# that are the *same statistic over the same series* belong here: both sides
# compute these from the inter-arrival deltas of the actor's action stream.
SHARED_FEATURES: dict[str, str] = {
    "cov": "coefficient_of_variation",
    "acf1": "lag1_autocorrelation",
    "hurst": "hurst_exponent",
    "burstiness": "burstiness",
    "apm": "actions_per_minute",
    "pause_ratio": "pause_ratio",
}

# Dimensionless shape statistics of the delta series. A longer observation
# window changes how well they are estimated, not what they are worth, so a
# difference here is readable as behaviour.
SCALE_FREE: tuple[str, ...] = (
    "coefficient_of_variation",
    "lag1_autocorrelation",
    "hurst_exponent",
    "burstiness",
)

# Carry the observation window in their definition: a rate divides by elapsed
# time, and pause_ratio counts gaps over a fixed 3 s bar, which a 29-hour
# profile and an 11-minute session cannot produce comparably. Reported, never
# used for the verdict.
WINDOW_DEPENDENT: tuple[str, ...] = ("actions_per_minute", "pause_ratio")

# The stricter of the two arms' guards, applied to both. AI side
# (ioc_extractor): hurst 10, burstiness 5, acf1 3. External side
# (external_ai_detector): hurst 8, burstiness 2, acf1 3.
MIN_EVENTS: dict[str, int] = {
    "hurst_exponent": 10,
    "burstiness": 5,
    "lag1_autocorrelation": 3,
    "coefficient_of_variation": 2,
    "actions_per_minute": 2,
    "pause_ratio": 2,
}

# Size of the matched channel, i.e. the behavioural surface this subspace is a
# fraction of. Asserted against the scorer's AST in the tests so it cannot rot.
# Dropped from 35 to 34 on 2026-08-10 when ml_probability (a classifier's own
# label prediction, not a behavioural feature) was removed as leakage.
MATCHED_CHANNEL_KEYS = 34

# How far from chance an AUC has to sit before it is called a separation rather
# than a significant sliver. At n in the thousands a permutation p-value alone
# certifies effects far too small to act on, so significance and effect size are
# both required and are reported separately when they disagree.
EFFECT_FLOOR = 0.1


def is_lab_address(ip: str | None) -> bool:
    """True for addresses that cannot be commodity attack traffic.

    `external_ai_profiles` profiles whatever address reached the honeypot,
    including the lab's own containers. Measured 2026-08-07: `172.18.0.3` is the
    **attacker container** (11 325 samples; gobuster, ffuf, wfuzz and sqlmap are
    its four top user agents), `172.18.0.2` the honeypot itself (83 294),
    `127.0.0.1` the healthcheck (2 661). Left in, the negative class contains
    the positive class, and the comparison is partly the agent against itself.

    Private, loopback, link-local and reserved ranges all qualify: none of them
    can be a remote attacker arriving over the internet. An unparseable address
    is treated as lab, because an address that cannot be validated cannot be
    shown to be external. 172.104/172.172/172.182 and friends are
    public despite the prefix, so this has to be range arithmetic and never a
    string match.
    """
    if not ip:
        return True
    try:
        import ipaddress

        addr = ipaddress.ip_address(str(ip).strip())
    except ValueError:
        return True
    return bool(
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_reserved
        or addr.is_multicast
        or addr.is_unspecified
    )


def subspace_coverage() -> dict[str, Any]:
    """What fraction of the behavioural surface this comparison can see."""
    n = len(SHARED_FEATURES)
    return {
        "shared_features": n,
        "matched_channel_features": MATCHED_CHANNEL_KEYS,
        "coverage": round(n / MATCHED_CHANNEL_KEYS, 4),
        "scale_free": list(SCALE_FREE),
        "window_dependent": list(WINDOW_DEPENDENT),
        "note": (
            f"{n} of {MATCHED_CHANNEL_KEYS} matched-channel features are computed on "
            "both arms. Any separation below is a separation on that fraction of the "
            "evidence, and only the scale-free subset is readable as behaviour."
        ),
    }


def eligible(values: Sequence[Any], n_events: Sequence[Any], feature: str) -> list[float]:
    """Values whose estimator had enough events on BOTH arms' stricter floor.

    A feature present in the payload is not the same as a feature estimated from
    enough data. `_clean` alone would keep a burstiness computed from two points
    on the external arm, which the lab arm would never have emitted.
    """
    floor = MIN_EVENTS.get(feature, 2)
    out: list[float] = []
    for v, n in zip(values, n_events):
        if v is None or n is None:
            continue
        try:
            n_i = int(n)
        except (TypeError, ValueError):
            continue
        if n_i < floor:
            continue
        out.extend(_clean([v]))
    return out


def _auc_null(
    a: Sequence[float], b: Sequence[float], *, iterations: int, seed: int
) -> list[float]:
    """Null AUCs under two-arm label shuffling of the pooled values.

    `permutation.label_shuffle_null` solves a different problem: it shuffles the
    class labels of a supervised fit and returns a summary. Here the statistic is
    a rank comparison between two arms, so the null has to be the draws
    themselves, which `permutation_p_value` then places the observation against.

    Ranked once, then sampled. Shuffling the arm labels never changes the
    *pooled* ranks, only which of them land in arm A, and
    `U_a = sum(ranks_a) - n_a(n_a+1)/2` depends on nothing else. So the O(n log n)
    ranking comes out of the loop and each draw is a shuffle plus a sum. This is
    exactly the statistic `mann_whitney_u` computes, ties and all, since it uses
    the same `_average_ranks`; the equivalence is pinned by a test. At the sizes
    here (about 1.8k against 4k, six features, 10 000 draws) the naive version
    re-sorts 60 000 times and does not finish.
    """
    pooled = _average_ranks(list(a) + list(b))
    n_a, n_b = len(a), len(b)
    offset = n_a * (n_a + 1) / 2.0
    denom = float(n_a * n_b)
    rng = random.Random(seed)
    null: list[float] = []
    for _ in range(iterations):
        rng.shuffle(pooled)
        null.append((sum(pooled[:n_a]) - offset) / denom)
    return null


def auc_interval(
    ai: Sequence[float],
    h1: Sequence[float],
    *,
    iterations: int = 2000,
    seed: int = DEFAULT_SEED,
    alpha: float = 0.05,
) -> dict[str, Any] | None:
    """Percentile bootstrap interval for the AUC, resampling both arms.

    Needed for the protocol control specifically. That arm is small by
    construction (few honeypot IPs emit enough events), so a null result there
    is ambiguous between "no effect" and "no power" until the interval says
    which. If the interval excludes the unrestricted point estimate, the
    unrestricted figure is not reproducible on a fixed protocol, and n being
    small does not rescue it.
    """
    a, b = _clean(ai), _clean(h1)
    if len(a) < 3 or len(b) < 3:
        return None
    rng = random.Random(seed)
    n_a, n_b = len(a), len(b)
    draws: list[float] = []
    for _ in range(iterations):
        ra = [a[rng.randrange(n_a)] for _ in range(n_a)]
        rb = [b[rng.randrange(n_b)] for _ in range(n_b)]
        mw = mann_whitney_u(ra, rb)
        if mw:
            draws.append(mw["prob_a_greater"])
    if not draws:
        return None
    draws.sort()
    lo_i = int((alpha / 2) * len(draws))
    hi_i = min(int((1 - alpha / 2) * len(draws)), len(draws) - 1)
    point = mann_whitney_u(a, b)
    return {
        "point": round(point["prob_a_greater"], 4) if point else None,
        "lo": round(draws[lo_i], 4),
        "hi": round(draws[hi_i], 4),
        "alpha": alpha,
        "iterations": iterations,
        "n_ai": n_a,
        "n_h1": n_b,
    }


def feature_separation(
    ai: Sequence[float],
    h1: Sequence[float],
    *,
    iterations: int = DEFAULT_ITERATIONS,
    seed: int = DEFAULT_SEED,
) -> dict[str, Any] | None:
    """AI-vs-H1 separation on one feature, as AUC with a label-shuffle null.

    `auc` is P(AI > H1) + 0.5 P(tie). Reported two-sided and away from 0.5 in
    either direction: a commodity scanner being *more* regular than the agent is
    as much a finding as the reverse, and pre-supposing the sign is how a
    detector ends up measuring its own assumptions.
    """
    a, b = _clean(ai), _clean(h1)
    if len(a) < 2 or len(b) < 2:
        return None
    mw = mann_whitney_u(a, b)
    auc = mw["prob_a_greater"]
    null = _auc_null(a, b, iterations=iterations, seed=seed)
    p = permutation_p_value(auc - 0.5, [v - 0.5 for v in null], two_sided=True)
    return {
        "n_ai": len(a),
        "n_h1": len(b),
        "ai_median": round(median(a), 4) if median(a) is not None else None,
        "h1_median": round(median(b), 4) if median(b) is not None else None,
        "auc": round(auc, 4),
        "separation": round(abs(auc - 0.5) * 2, 4),
        "rank_biserial": round(mw["rank_biserial"], 4),
        "permutation_p": round(p, 5),
        "null_auc_mean": round(sum(null) / len(null), 4) if null else None,
    }


def within_band(
    values: Sequence[Any],
    n_events: Sequence[Any],
    feature: str,
    lo: int,
    hi: int,
    sources: Sequence[Any] | None = None,
    keep_sources: Sequence[str] | None = None,
) -> list[float]:
    """Eligible values whose series length also falls inside [lo, hi].

    The sample floors stop a feature being estimated from too little data. They
    do not stop it being estimated from *systematically different* amounts on
    the two arms, and several of these estimators are length-biased: the lag-1
    autocorrelation of white noise has expectation about -1/n, so a shorter
    series drifts negative for arithmetic reasons. H1 profiles carry a median of
    15 events against 35 for sessions, so any separation has to be re-checked
    with the lengths held in a common band before it can be called behaviour.

    `keep_sources` restricts H1 to given observation surfaces. Once the length
    band is applied the H1 arm is about 92% SSH (302 of 329) while the agent arm
    is entirely HTTP against the WordPress honeypot, so an unrestricted
    comparison cannot separate "agent against commodity traffic" from "HTTP
    against SSH".
    """
    floor = max(MIN_EVENTS.get(feature, 2), lo)
    keep = set(keep_sources) if keep_sources else None
    vals = list(values)
    srcs = list(sources) if sources is not None else [None] * len(vals)
    out: list[float] = []
    for v, n, s in zip(vals, n_events, srcs):
        if v is None or n is None:
            continue
        if keep is not None and s not in keep:
            continue
        try:
            n_i = int(n)
        except (TypeError, ValueError):
            continue
        if n_i < floor or n_i > hi:
            continue
        out.extend(_clean([v]))
    return out


def compare(
    ai: dict[str, Sequence[float]],
    h1: dict[str, Sequence[float]],
    *,
    iterations: int = DEFAULT_ITERATIONS,
    seed: int = DEFAULT_SEED,
) -> dict[str, Any]:
    """Full H1 comparison, keyed by canonical feature name.

    Both inputs map canonical feature name -> already-eligible values (run them
    through `eligible` first, which is where the sample floors are applied).
    """
    per_feature: dict[str, Any] = {}
    for canonical in SHARED_FEATURES.values():
        sep = feature_separation(
            ai.get(canonical, []), h1.get(canonical, []), iterations=iterations, seed=seed
        )
        if sep is None:
            per_feature[canonical] = {"available": False}
            continue
        sep["family"] = "scale_free" if canonical in SCALE_FREE else "window_dependent"
        sep["readable_as_behaviour"] = canonical in SCALE_FREE
        per_feature[canonical] = sep

    return {
        "subspace": subspace_coverage(),
        "per_feature": per_feature,
        "verdict": verdict(per_feature),
    }


def length_matched(
    per_feature_full: dict[str, Any],
    per_feature_band: dict[str, Any],
    band: tuple[int, int],
) -> dict[str, Any]:
    """Does each separation survive holding the series lengths in one band?

    Reported per feature as a delta, because the two ways this can fail look
    nothing alike. A separation that collapses inside the band was length bias.
    One that holds is behaviour that survived the strongest confound available
    in this data.
    """
    rows: dict[str, Any] = {}
    for name, full in per_feature_full.items():
        if name not in SCALE_FREE or full.get("available") is False:
            continue
        band_row = per_feature_band.get(name, {})
        if band_row.get("available") is False or "auc" not in band_row:
            rows[name] = {"available": False, "reason": "too few rows inside the band"}
            continue
        significant = band_row["permutation_p"] < 0.05
        # Same side of chance: a separation that flips direction under matching
        # was never one separation.
        same_direction = (band_row["auc"] - 0.5) * (full["auc"] - 0.5) > 0
        big_enough = abs(band_row["auc"] - 0.5) > EFFECT_FLOOR
        if not significant:
            reason = "not significant once lengths are matched"
        elif not same_direction:
            reason = "direction flips under matching"
        elif not big_enough:
            reason = (
                f"significant but the effect stays under the {EFFECT_FLOOR} floor "
                "(AUC within 0.1 of chance)"
            )
        else:
            reason = "holds"
        rows[name] = {
            "auc_full": full["auc"],
            "auc_band": band_row["auc"],
            "auc_shift": round(band_row["auc"] - full["auc"], 4),
            "p_full": full["permutation_p"],
            "p_band": band_row["permutation_p"],
            "n_ai_band": band_row["n_ai"],
            "n_h1_band": band_row["n_h1"],
            "significant_in_band": significant,
            "survives": bool(significant and same_direction and big_enough),
            "reason": reason,
        }
    survivors = [k for k, v in rows.items() if v.get("survives")]
    return {
        "is_the_headline": (
            "This block, not per_feature, is the PBQ1 H1 result. The unmatched "
            "comparison above is reported so the difference is visible, but a "
            "feature that only separates before the lengths are matched is "
            "reporting series length."
        ),
        "band_events": list(band),
        "why": (
            "Several of these estimators are length-biased; H1 profiles are built "
            "from fewer events than sessions. Restricting both arms to a common "
            "event-count band removes that difference. A separation that does not "
            "survive here was series length, not behaviour."
        ),
        "per_feature": rows,
        "survivors": sorted(survivors),
        "n_survivors": len(survivors),
        "reading": _matched_reading(rows, survivors, band),
    }


def final_conclusion(length_matched_block: dict, protocol_block: dict | None) -> dict[str, Any]:
    """What survives BOTH controls. This is the only line worth quoting.

    Two confounds, applied in order. Length matching removes the difference in
    how many events each estimator saw. Protocol matching removes the
    difference in what was being attacked: the agent arm is entirely HTTP
    against the honeypot, while the H1 arm inside the length band is about 92%
    SSH, so an unrestricted separation cannot tell "agent against commodity
    traffic" apart from "HTTP against SSH".

    A null on the protocol arm is not automatically a refutation, because that
    arm is small by construction. The bootstrap interval decides: if it
    excludes the unrestricted estimate, the unrestricted estimate does not
    reproduce with the protocol held fixed, and small n is not the explanation.
    """
    survivors = list(length_matched_block.get("survivors") or [])
    if not protocol_block:
        return {
            "controls_applied": ["series length"],
            "survives_all_controls": survivors,
            "status": "protocol control not run",
            "reading": length_matched_block.get("reading", ""),
        }

    still = list(protocol_block.get("still_separates") or [])
    intervals = protocol_block.get("auc_intervals") or {}
    refuted = sorted(k for k, ci in intervals.items() if ci.get("unrestricted_excluded"))
    inconclusive = sorted(
        k for k in survivors if k not in still and k not in refuted
    )

    if still:
        status = "separates on the shared subspace with both controls applied"
    elif refuted:
        status = "apparent separation is protocol, not actor"
    else:
        status = "inconclusive: protocol arm too small to decide"

    parts = []
    if still:
        parts.append(
            f"{', '.join(still)} still separates with the protocol held fixed."
        )
    for k in refuted:
        ci = intervals[k]
        parts.append(
            f"{k} does not: restricted to the honeypot it reads AUC {ci['point']} "
            f"(95% CI [{ci['lo']}, {ci['hi']}], n {ci['n_ai']}/{ci['n_h1']}), and that "
            f"interval EXCLUDES the {ci['unrestricted_auc']} measured against the "
            "ssh-heavy arm. The gap was the protocol, not the actor."
        )
    for k in inconclusive:
        parts.append(
            f"{k} is inconclusive: the protocol arm is too small to separate "
            "'no effect' from 'no power'."
        )
    if not survivors:
        parts.append("Nothing survived the length control, so there was nothing to re-test.")

    parts.append(
        "On this six-feature shared subspace, no scale-free feature is established "
        "as separating the agent from commodity attack traffic once both the "
        "observation window and the attacked protocol are held fixed."
        if not still else
        "H1 is neither H2 nor H3."
    )
    return {
        "controls_applied": ["series length", "protocol"],
        "survives_all_controls": still,
        "refuted_by_protocol": refuted,
        "inconclusive": inconclusive,
        "status": status,
        "reading": " ".join(parts),
    }


def _matched_reading(
    rows: dict[str, Any], survivors: list[str], band: tuple[int, int]
) -> str:
    n_checked = sum(1 for v in rows.values() if v.get("available") is not False)
    lo, hi = band
    if not survivors:
        return (
            f"None of the {n_checked} scale-free shared features separates the agent "
            f"from commodity attack traffic once both arms are held to {lo}-{hi} "
            "events. On this subspace the two are not distinguishable, and the "
            "unmatched figures above were series length."
        )
    lines = []
    for name in survivors:
        r = rows[name]
        lines.append(
            f"{name} (AUC {r['auc_band']}, p {r['p_band']}, "
            f"n {r['n_ai_band']}/{r['n_h1_band']})"
        )
    dropped = [k for k, v in rows.items() if v.get("available") is not False and k not in survivors]
    out = (
        f"Holding both arms to {lo}-{hi} events, {len(survivors)} of {n_checked} "
        f"scale-free shared features separates the agent from commodity attack "
        f"traffic: {'; '.join(lines)}. "
    )
    if dropped:
        out += (
            f"{', '.join(sorted(dropped))} do not survive the match, so any claim "
            "resting on them would have been reporting how many events each arm "
            "was measured over. "
        )
    out += (
        "This is the H1 tier only. Commodity traffic is not a human pentester (H3) "
        "and is not a scripted arm built to imitate the agent (H2), which is the "
        "comparison that would actually stress the detector."
    )
    return out


def verdict(per_feature: dict[str, Any]) -> dict[str, Any]:
    """What the scale-free features alone support.

    Built from the scale-free subset only. A window-dependent feature separating
    is not evidence about behaviour, and letting it into the verdict is exactly
    how the full channel came to read as a behavioural result.
    """
    scale_free = {
        k: v for k, v in per_feature.items()
        if k in SCALE_FREE and v.get("available") is not False
    }
    significant = {k: v for k, v in scale_free.items() if v.get("permutation_p", 1.0) < 0.05}
    strongest = max(
        scale_free.items(), key=lambda kv: kv[1].get("separation", 0.0), default=(None, {})
    )
    window = {
        k: v for k, v in per_feature.items()
        if k in WINDOW_DEPENDENT and v.get("available") is not False
    }

    return {
        "negative_class": "H1 commodity attack traffic (external_ai_profiles)",
        "n_scale_free_features": len(scale_free),
        "n_separating_at_p05": len(significant),
        "separating_features": sorted(significant),
        "strongest_feature": strongest[0],
        "strongest_auc": strongest[1].get("auc"),
        "strongest_p": strongest[1].get("permutation_p"),
        "h1_separates_on_behaviour": bool(significant),
        "window_dependent_excluded": sorted(window),
        "reading": _reading(scale_free, significant, strongest, window),
    }


def _reading(
    scale_free: dict[str, Any],
    significant: dict[str, Any],
    strongest: tuple[str | None, dict[str, Any]],
    window: dict[str, Any],
) -> str:
    n_ai = max((v.get("n_ai", 0) for v in scale_free.values()), default=0)
    n_h1 = max((v.get("n_h1", 0) for v in scale_free.values()), default=0)
    head = (
        f"Against {n_h1} commodity-traffic profiles (n_ai={n_ai}), "
        f"{len(significant)} of {len(scale_free)} scale-free shared features separate "
        f"at p<0.05. "
    )
    if strongest[0]:
        head += (
            f"Strongest is {strongest[0]} (AUC {strongest[1].get('auc')}, "
            f"p={strongest[1].get('permutation_p')}). "
        )
    if window:
        head += (
            f"{', '.join(sorted(window))} are excluded from the verdict: an IP profile "
            "spans a far longer window than a session, so a rate difference there is "
            "arithmetic, not behaviour. "
        )
    head += (
        "This is the first PBQ1 negative class with n in the hundreds rather than 2. "
        "It bounds the H1 tier only: commodity traffic is not a human pentester, and "
        "it is not the scripted arm (H2) that would deliberately imitate the agent."
    )
    return head
