"""Unit tests for analyzer/soc_metrics.py (PBQ2 calibration + selective prediction)."""

import math

from analyzer import soc_metrics as sm


def test_brier_perfect_and_worst():
    assert sm.brier_score([1.0, 0.0, 1.0], [1, 0, 1]) == 0.0
    assert sm.brier_score([1.0, 1.0], [0, 0]) == 1.0
    # A single p=0.5 on a positive label: (0.5-1)^2 = 0.25
    assert sm.brier_score([0.5], [1]) == 0.25


def test_brier_empty_and_mismatch():
    assert sm.brier_score([], []) == 0.0
    assert sm.brier_score([0.5], [1, 0]) == 0.0


def test_ece_perfectly_calibrated_is_low():
    # In each bin, accuracy matches confidence exactly.
    probs = [0.05, 0.15, 0.95, 0.85]
    labels = [0, 0, 1, 1]
    # bin containing 0.05 -> acc 0 conf 0.05 gap .05; 0.15 -> acc0 conf.15 gap.15;
    # 0.95 -> acc1 conf.95 gap.05; 0.85 -> acc1 conf.85 gap.15. mean gap = 0.10
    assert abs(sm.expected_calibration_error(probs, labels, n_bins=10) - 0.10) < 1e-6


def test_ece_overconfident_high():
    # Always says 0.99 but only right half the time -> large ECE.
    probs = [0.99] * 10
    labels = [1, 0] * 5
    ece = sm.expected_calibration_error(probs, labels, n_bins=10)
    assert ece > 0.45


def test_reliability_bins_shape():
    bins = sm.reliability_bins([0.1, 0.2, 0.9], [0, 0, 1], n_bins=10)
    assert all("confidence" in b and "accuracy" in b and "count" in b for b in bins)
    assert sum(b["count"] for b in bins) == 3


def test_mcc_perfect_inverse_degenerate():
    assert sm.matthews_corrcoef(tp=5, tn=5, fp=0, fn=0) == 1.0
    assert sm.matthews_corrcoef(tp=0, tn=0, fp=5, fn=5) == -1.0
    # All predicted positive -> tn=fp... one marginal zero -> 0.0
    assert sm.matthews_corrcoef(tp=5, tn=0, fp=5, fn=0) == 0.0


def test_risk_coverage_all_correct_is_zero_risk():
    curve = sm.risk_coverage_curve([0.9, 0.8, 0.7], [1, 1, 1])
    assert all(pt["selective_risk"] == 0.0 for pt in curve)
    assert sm.area_under_risk_coverage([0.9, 0.8, 0.7], [1, 1, 1]) == 0.0


def test_risk_coverage_all_wrong_is_full_risk():
    assert sm.area_under_risk_coverage([0.9, 0.8], [0, 0]) == 1.0


def test_risk_coverage_good_ranker_beats_bad_ranker():
    # Errors placed on the LEAST confident items -> low AURC.
    conf = [0.9, 0.8, 0.7, 0.6]
    correct_good = [1, 1, 1, 0]  # only the least-confident item is wrong
    correct_bad = [0, 1, 1, 1]   # the most-confident item is wrong
    aurc_good = sm.area_under_risk_coverage(conf, correct_good)
    aurc_bad = sm.area_under_risk_coverage(conf, correct_bad)
    assert aurc_good < aurc_bad


def test_selective_risk_at_coverage():
    conf = [0.9, 0.8, 0.7, 0.6]
    correct = [1, 1, 0, 0]
    # Top 50% (2 most confident) are both correct -> risk 0.
    assert sm.selective_risk_at_coverage(conf, correct, 0.5) == 0.0
    # Full coverage -> 2/4 wrong -> risk 0.5.
    assert sm.selective_risk_at_coverage(conf, correct, 1.0) == 0.5


def test_selective_metrics_bundle_keys():
    conf = [0.9, 0.8, 0.7, 0.6]
    correct = [1, 1, 0, 1]
    out = sm.selective_metrics(conf, correct, live_coverage=0.5)
    for k in ("n", "aurc", "overall_error", "selective_risk_at_50", "live_coverage", "selective_risk_at_live"):
        assert k in out
    assert out["n"] == 4
    assert out["live_coverage"] == 0.5


def test_calibration_metrics_bundle_keys():
    out = sm.calibration_metrics([0.2, 0.8], [0, 1])
    assert set(out.keys()) == {"n", "brier", "ece", "reliability_bins"}
    assert out["n"] == 2


def test_empty_inputs_are_safe():
    assert sm.risk_coverage_curve([], []) == []
    assert sm.area_under_risk_coverage([], []) == 0.0
    assert sm.selective_risk_at_coverage([], [], 0.5) == 0.0
    assert sm.reliability_bins([], []) == []
