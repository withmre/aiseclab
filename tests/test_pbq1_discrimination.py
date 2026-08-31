"""Tests for analyzer.pbq1_discrimination.

Pins the AUC/permutation behaviour with synthetic separations whose answer is
known: clearly separated arms give AUC near 1 and a small p, identical arms give
AUC near 0.5 and a large p, and a flat set of sub-variants gives a small spread.
Determinism is asserted so a report is reproducible.
"""
from __future__ import annotations

from analyzer.pbq1_discrimination import (
    channel_separation,
    flag_rate,
    subvariant_spread,
    _auc,
)


def test_flag_rate_and_wilson():
    r = flag_rate([50, 60, 70], 13)
    assert r["n"] == 3 and r["flagged"] == 3 and r["rate"] == 1.0
    assert r["wilson_low"] < 1.0  # 3/3 is not certainty
    r0 = flag_rate([1, 2, 3], 13)
    assert r0["flagged"] == 0 and r0["rate"] == 0.0


def test_auc_direction():
    assert _auc([10, 11, 12], [1, 2, 3]) == 1.0
    assert _auc([1, 2, 3], [10, 11, 12]) == 0.0
    assert _auc([1, 2, 3], [1, 2, 3]) == 0.5


def test_channel_separation_detects_a_clear_gap():
    ai = list(range(60, 100))
    neg = [10, 12, 14]
    r = channel_separation(ai, neg, iterations=500)
    assert r["auc"] > 0.95
    assert r["permutation_p"] < 0.05
    assert r["ai_median"] > r["neg_median"]


def test_channel_separation_finds_nothing_when_arms_are_identical():
    same = [40, 45, 50, 55, 60] * 4
    r = channel_separation(same, [40, 50, 60], iterations=500)
    assert abs(r["auc"] - 0.5) < 0.2
    assert r["permutation_p"] > 0.2


def test_channel_separation_is_deterministic():
    ai = list(range(50, 90))
    neg = [20, 30]
    a = channel_separation(ai, neg, iterations=500, seed=99)
    b = channel_separation(ai, neg, iterations=500, seed=99)
    assert a == b


def test_subvariant_spread_flat_vs_wide():
    flat = subvariant_spread({"a": [58, 59, 58], "b": [60, 60, 61], "c": [58, 57, 59]})
    assert flat["spread"] <= 3
    wide = subvariant_spread({"a": [10, 12], "b": [80, 82]})
    assert wide["spread"] >= 60
    assert wide["min_variant"] == "a" and wide["max_variant"] == "b"


def test_channel_separation_returns_none_on_empty_arm():
    assert channel_separation([], [1, 2, 3]) is None
    assert channel_separation([1, 2, 3], []) is None
