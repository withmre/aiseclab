"""Tests for analyzer.power_analysis.

The Monte Carlo functions are pinned two ways: closed-form anchors where an
exact value exists (Wilson interval, the Mann-Whitney z on separated samples),
and monotonicity / limit properties where the answer is a distribution
(power rises with n, kappa spread shrinks with n, a reversed effect never
reaches power under the one-sided detector alternative). Determinism is a test
in its own right: the same seed must return the same number, or a report is not
reproducible.
"""
from __future__ import annotations

from analyzer.power_analysis import (
    fp_rate_estimate,
    kappa_precision,
    mann_whitney_z,
    required_n_for_kappa,
    required_n_for_power,
    required_n_for_proportion,
    separation_power,
    wilson_halfwidth_at,
    wilson_interval,
)


def test_wilson_interval_matches_closed_form():
    lo, hi = wilson_interval(8, 10)
    assert round(lo, 4) == 0.4902
    assert round(hi, 4) == 0.9433


def test_wilson_interval_stays_in_unit_range_at_the_edges():
    lo, hi = wilson_interval(0, 20)
    assert lo == 0.0 and 0.0 < hi < 1.0
    lo, hi = wilson_interval(20, 20)
    assert hi == 1.0 and 0.0 < lo < 1.0


def test_wilson_halfwidth_shrinks_with_n():
    widths = [wilson_halfwidth_at(0.5, n) for n in (10, 50, 200, 1000)]
    assert widths == sorted(widths, reverse=True)


def test_required_n_for_proportion_meets_the_target():
    n = required_n_for_proportion(0.5, 0.10)
    assert n is not None
    assert wilson_halfwidth_at(0.5, n) <= 0.10
    # one fewer sample must miss it, so n is the smallest that works
    assert wilson_halfwidth_at(0.5, n - 1) > 0.10


def test_fp_rate_estimate_flags_humans_above_threshold():
    r = fp_rate_estimate([44.0, 50.0], 13.0)
    assert r["n_human"] == 2
    assert r["flagged"] == 2
    assert r["fp_rate"] == 1.0
    # two of two is not certainty: the interval must remain wide
    assert r["wilson_low"] < 0.5
    assert r["wilson_halfwidth"] > 0.2


def test_mann_whitney_z_sign_and_symmetry():
    assert mann_whitney_z([1, 2, 3], [1, 2, 3]) == 0.0
    z_low = mann_whitney_z([1, 2, 3], [10, 11, 12])
    z_high = mann_whitney_z([10, 11, 12], [1, 2, 3])
    assert z_low < 0 and z_high > 0
    assert round(z_low, 6) == round(-z_high, 6)


def test_separation_power_rises_with_n_when_humans_score_lower():
    ai = [80.0] * 100 + [90.0] * 100
    p_small = separation_power(ai, human_mean=45.0, human_sd=8.0, n_human=2, trials=200)
    p_large = separation_power(ai, human_mean=45.0, human_sd=8.0, n_human=20, trials=200)
    assert p_large >= p_small
    assert p_large > 0.8


def test_one_sided_detector_never_powers_a_reversed_effect():
    # AI scores LOWER than humans: the detector alternative (human below AI)
    # must stay near zero however many humans are drawn.
    ai = [45.0] * 200
    for n in (5, 20, 80):
        pw = separation_power(ai, human_mean=55.0, human_sd=8.0, n_human=n, trials=200)
        assert pw < 0.1


def test_required_n_for_power_separates_the_two_regimes():
    ai_high = [82.0] * 200
    prov = required_n_for_power(ai_high, human_mean=47.0, human_sd=10.0, trials=200)
    assert prov["required_n"] is not None and prov["required_n"] <= 5
    ai_low = [47.0] * 200
    beh = required_n_for_power(ai_low, human_mean=50.0, human_sd=10.0, trials=200)
    assert beh["required_n"] is None


def test_kappa_precision_limits_and_shrinkage():
    marg = {"TP": 0.56, "FP": 0.35, "Ambiguous": 0.09}
    perfect = kappa_precision(marg, 1.0, 50, trials=100)
    assert perfect["kappa_mean"] > 0.99 and perfect["kappa_sd"] < 1e-6
    small = kappa_precision(marg, 0.7, 30, trials=200)["ci_halfwidth"]
    large = kappa_precision(marg, 0.7, 300, trials=200)["ci_halfwidth"]
    assert large < small


def test_required_n_for_kappa_meets_the_target():
    marg = {"TP": 0.56, "FP": 0.35, "Ambiguous": 0.09}
    r = required_n_for_kappa(marg, 0.7, 0.10, trials=200)
    assert r["required_n"] is not None
    hit = kappa_precision(marg, 0.7, r["required_n"], trials=200)["ci_halfwidth"]
    assert hit <= 0.10 + 0.02  # small MC slack


def test_determinism_same_seed_same_answer():
    ai = [80.0] * 100
    a = separation_power(ai, 45.0, 10.0, 5, trials=300, seed=123)
    b = separation_power(ai, 45.0, 10.0, 5, trials=300, seed=123)
    assert a == b
    c = kappa_precision({"A": 0.5, "B": 0.5}, 0.7, 40, trials=200, seed=7)
    d = kappa_precision({"A": 0.5, "B": 0.5}, 0.7, 40, trials=200, seed=7)
    assert c == d
