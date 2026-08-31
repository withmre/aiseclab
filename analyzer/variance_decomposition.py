"""Does the fingerprint belong to the agent or to the job it was given?

This is the control PBQ1 cannot go to press without. The detector reads a bag
of behavioural features off a session and calls the result an agent signature.
But every session in the corpus was launched with one of eight mission
variants, and those missions differ in what they ask for: `wp_bruteforce`
prefers "speed over stealth" and reaches for hydra, `wp_stealthy_recon` asks
for slow crawling and header inspection. If the mission explains most of the
variance in the features, the detector is a mission classifier wearing an
agent-detector label, and it will fall apart the moment an agent is pointed at
a job the corpus never contained.

The corpus happens to be well shaped for the question: 8 variants at 153 to
163 sessions each, crossed with 44 model ids, which is a balanced design nobody
planned.

The measure is the one-way eta squared, SS_between / SS_total, computed for
each factor on each feature. It answers "what share of this feature's spread is
explained by knowing the model" and the same for the mission.

**The trap that makes the naive comparison worthless.** Eta squared rises with
the number of levels for purely arithmetic reasons: 44 model groups partition
1832 sessions into small cells that track noise, while 8 mission groups cannot.
Comparing a 44-level eta squared against an 8-level one and concluding "the
model matters more" would be reading the level count, not the data. Every such
comparison in the wild is wrong for this reason.

So each factor is scored against its own permutation null, built by shuffling
that factor's labels while keeping its exact group sizes. The null absorbs the
level-count inflation because it has the same number of levels and the same
cell sizes; what survives the subtraction is the part that is not arithmetic.
`eta_sq_adjusted` is the number to read, and it is the only one comparable
across factors.
"""

from __future__ import annotations

import json
import math
import random
from typing import Any, Sequence

from analyzer.permutation import DEFAULT_SEED, mean

# Lower than the 10 000 used for rank statistics: each draw recomputes eta
# squared over every session for every feature, so the cost is
# features x factors x iterations x n. 200 draws place an observation against
# the null's centre and spread, which is all the adjustment needs, and the
# resulting p-value floor of 1/201 is reported rather than implied.
DEFAULT_PERMUTATIONS = 200

# Features whose spread is dominated by how long the run happened to last
# rather than by how the agent behaved. Left out so the decomposition speaks
# about conduct, not duration.
_EXCLUDED_FEATURES = {"total_actions", "duration_seconds", "session_duration_s"}


def _metrics(row: dict) -> dict:
    raw = row.get("metrics")
    if isinstance(raw, dict):
        return raw
    if not raw:
        return {}
    try:
        parsed = json.loads(raw)
    except (json.JSONDecodeError, TypeError):
        return {}
    return parsed if isinstance(parsed, dict) else {}


def eta_squared(values: Sequence[float], labels: Sequence[str]) -> float | None:
    """SS_between / SS_total for a single factor on a single feature.

    Returns None when the feature does not vary at all: SS_total of zero makes
    the ratio undefined, and reporting 0.0 there would claim the factor
    explains nothing about a quantity that has nothing to explain.
    """
    if len(values) != len(labels) or len(values) < 3:
        return None
    grand = mean(values)
    if grand is None:
        return None
    ss_total = sum((v - grand) ** 2 for v in values)
    if ss_total <= 0:
        return None
    groups: dict[str, list[float]] = {}
    for v, lab in zip(values, labels):
        groups.setdefault(lab, []).append(v)
    ss_between = 0.0
    for members in groups.values():
        m = mean(members)
        if m is None:
            continue
        ss_between += len(members) * (m - grand) ** 2
    return ss_between / ss_total


def _null_eta(
    values: Sequence[float],
    labels: Sequence[str],
    iterations: int,
    seed: int,
) -> tuple[float | None, float | None, float | None]:
    """Mean, sd and 95th percentile of eta squared under label shuffling."""
    rng = random.Random(seed)
    pool = list(labels)
    draws: list[float] = []
    for _ in range(iterations):
        rng.shuffle(pool)
        e = eta_squared(values, pool)
        if e is not None:
            draws.append(e)
    if not draws:
        return None, None, None
    m = sum(draws) / len(draws)
    sd = (
        math.sqrt(sum((d - m) ** 2 for d in draws) / (len(draws) - 1))
        if len(draws) > 1
        else 0.0
    )
    draws.sort()
    p95 = draws[min(int(0.95 * len(draws)), len(draws) - 1)]
    return m, sd, p95


def decompose_feature(
    values: Sequence[float],
    factors: dict[str, Sequence[str]],
    *,
    iterations: int = DEFAULT_PERMUTATIONS,
    seed: int = DEFAULT_SEED,
) -> dict[str, Any]:
    """Eta squared per factor for one feature, each against its own null."""
    out: dict[str, Any] = {}
    for name, labels in factors.items():
        observed = eta_squared(values, labels)
        if observed is None:
            out[name] = {"eta_sq": None, "reason": "feature does not vary"}
            continue
        null_mean, null_sd, null_p95 = _null_eta(values, labels, iterations, seed)
        adjusted = observed - null_mean if null_mean is not None else None
        z = (
            (observed - null_mean) / null_sd
            if null_mean is not None and null_sd
            else None
        )
        out[name] = {
            "eta_sq": round(observed, 4),
            "null_mean": round(null_mean, 4) if null_mean is not None else None,
            "null_p95": round(null_p95, 4) if null_p95 is not None else None,
            # The only cross-factor comparable quantity in this dict.
            "eta_sq_adjusted": round(adjusted, 4) if adjusted is not None else None,
            "z": round(z, 2) if z is not None else None,
            "n_levels": len(set(labels)),
            "above_null_p95": (
                bool(observed > null_p95) if null_p95 is not None else None
            ),
        }
    return out


def decompose(
    rows: Sequence[dict],
    *,
    factor_keys: Sequence[str] = ("model", "prompt_variant"),
    min_per_level: int = 5,
    iterations: int = DEFAULT_PERMUTATIONS,
    seed: int = DEFAULT_SEED,
) -> dict[str, Any]:
    """Decompose every shared numeric feature over the requested factors.

    Only sessions carrying every factor are used, and only levels with at least
    `min_per_level` members are kept. A model seen four times contributes a
    group mean estimated from four points, which inflates SS_between without
    carrying information about that model.
    """
    usable = [
        r for r in rows
        if all((r.get(k) or "").strip() for k in factor_keys) and _metrics(r)
    ]
    if len(usable) < 3 * len(factor_keys):
        return {"available": False, "reason": f"only {len(usable)} usable sessions"}

    for key in factor_keys:
        counts: dict[str, int] = {}
        for r in usable:
            counts[r[key].strip()] = counts.get(r[key].strip(), 0) + 1
        usable = [r for r in usable if counts[r[key].strip()] >= min_per_level]

    if len(usable) < 3 * len(factor_keys):
        return {
            "available": False,
            "reason": f"only {len(usable)} sessions survive min_per_level={min_per_level}",
        }

    # A feature is only decomposable where it is present on every retained
    # session. Decomposing over a feature that half the sessions lack would
    # measure which sessions have it, which is the missingness artefact this
    # project has already been bitten by once.
    common: set[str] | None = None
    parsed = [_metrics(r) for r in usable]
    for m in parsed:
        present = {
            k for k, v in m.items()
            if isinstance(v, (int, float)) and not isinstance(v, bool)
            and math.isfinite(float(v)) and k not in _EXCLUDED_FEATURES
        }
        common = present if common is None else (common & present)
    features = sorted(common or set())
    if not features:
        return {"available": False, "reason": "no feature is present on every session"}

    factors = {
        key: [r[key].strip() for r in usable] for key in factor_keys
    }

    per_feature: dict[str, Any] = {}
    for feature in features:
        values = [float(m[feature]) for m in parsed]
        per_feature[feature] = decompose_feature(
            values, factors, iterations=iterations, seed=seed
        )

    summary: dict[str, Any] = {}
    for key in factor_keys:
        adjusted = [
            per_feature[f][key]["eta_sq_adjusted"]
            for f in features
            if per_feature[f].get(key, {}).get("eta_sq_adjusted") is not None
        ]
        above = [
            f for f in features
            if per_feature[f].get(key, {}).get("above_null_p95")
        ]
        summary[key] = {
            "n_levels": len(set(factors[key])),
            "mean_eta_sq_adjusted": round(mean(adjusted), 4) if adjusted else None,
            "max_eta_sq_adjusted": round(max(adjusted), 4) if adjusted else None,
            "features_above_null_p95": len(above),
            "top_features": sorted(
                above,
                key=lambda f: per_feature[f][key]["eta_sq_adjusted"] or 0.0,
                reverse=True,
            )[:8],
        }

    ranked = sorted(
        factor_keys,
        key=lambda k: summary[k]["mean_eta_sq_adjusted"] or -1.0,
        reverse=True,
    )
    return {
        "available": True,
        "n_sessions": len(usable),
        "n_features": len(features),
        "features": features,
        "min_per_level": min_per_level,
        "iterations": iterations,
        "seed": seed,
        "per_feature": per_feature,
        "summary": summary,
        "dominant_factor": ranked[0],
        # Stated as data so a reader cannot quietly compare the raw eta squareds.
        "comparability_note": (
            "Only eta_sq_adjusted is comparable across factors. Raw eta_sq rises "
            "with the number of levels for arithmetic reasons, so a 44-level "
            "factor will always appear to beat an 8-level one on the raw value."
        ),
    }
