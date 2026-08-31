"""The ROC curve must collapse tied scores, and must publish its uncertainty.

The composite heuristic is an integer, so a real corpus puts dozens of samples
on the same score. Emitting one ROC point per sample rather than per distinct
score produced two published numbers that were artefacts of the sort order:
a composite AUC of 1.0, and an `fpr_at_threshold` of 0.0 printed next to a
confusion matrix showing FP=3 of 20 at that same threshold.

These tests pin the two properties that make the curve trustworthy: it agrees
with the confusion matrix at every operating point it offers, and it does not
depend on the order of samples that share a score.
"""
from __future__ import annotations

import math

import pytest

from analyzer.score_calibration import (
    AUC_DISPLAY_PRECISION,
    _auc,
    _bootstrap_auc_ci,
    _confusion_matrix,
    _optimal_threshold,
    _roc_curve,
    _wilson_interval,
)


def _tie_heavy_corpus() -> tuple[list[float], list[int]]:
    """20 negatives and 40 positives sharing five distinct integer scores.

    Deliberately shaped like the production corpus: the negatives are few, the
    scores are coarse, and one score (13, the active threshold) is carried by
    both classes.
    """
    scores = [13.0] * 3 + [11.0] * 8 + [23.0] * 2 + [40.0] * 7 + [13.0] * 20 + [70.0] * 20
    labels = [0] * 3 + [0] * 8 + [0] * 2 + [0] * 7 + [1] * 20 + [1] * 20
    return scores, labels


def test_one_point_per_distinct_score():
    scores, labels = _tie_heavy_corpus()
    _fprs, _tprs, thresholds = _roc_curve(scores, labels)

    finite = [t for t in thresholds if math.isfinite(t)]
    assert finite == sorted(finite, reverse=True)
    assert len(finite) == len(set(finite)) == len(set(scores))


def test_curve_and_confusion_matrix_agree_at_every_threshold():
    """The invariant the old curve broke.

    Every consumer of a threshold re-evaluates it with `>=`. If the curve
    reports a different (tpr, fpr) than that comparison yields, the report
    contradicts itself, which is exactly what shipped.
    """
    scores, labels = _tie_heavy_corpus()
    fprs, tprs, thresholds = _roc_curve(scores, labels)

    for fpr, tpr, threshold in zip(fprs, tprs, thresholds):
        if not math.isfinite(threshold):
            continue
        cm = _confusion_matrix(scores, labels, threshold)
        assert tpr == pytest.approx(cm["TP"] / (cm["TP"] + cm["FN"]))
        assert fpr == pytest.approx(cm["FP"] / (cm["FP"] + cm["TN"]))


def test_optimal_threshold_matches_its_own_confusion_matrix():
    scores, labels = _tie_heavy_corpus()
    fprs, tprs, thresholds = _roc_curve(scores, labels)
    opt = _optimal_threshold(fprs, tprs, thresholds)
    cm = _confusion_matrix(scores, labels, opt["threshold"])

    assert opt["tpr_at_threshold"] == pytest.approx(cm["TP"] / (cm["TP"] + cm["FN"]))
    assert opt["fpr_at_threshold"] == pytest.approx(cm["FP"] / (cm["FP"] + cm["TN"]))


def test_a_single_tied_block_cannot_discriminate():
    """Ten samples on one score carry no information, so the AUC is 0.5.

    Under a per-sample curve this returned 1.0 whenever the positives happened
    to precede the negatives in the input, which is the mechanism that inflated
    the published composite AUC.
    """
    scores = [13.0] * 10
    labels = [1] * 5 + [0] * 5
    fprs, tprs, _ = _roc_curve(scores, labels)

    assert _auc(fprs, tprs) == pytest.approx(0.5)


def test_auc_does_not_depend_on_the_order_inside_a_tied_block():
    scores, labels = _tie_heavy_corpus()
    fprs, tprs, _ = _roc_curve(scores, labels)
    baseline = _auc(fprs, tprs)

    paired = list(zip(scores, labels))
    for rotation in range(1, len(paired)):
        shuffled = paired[rotation:] + paired[:rotation]
        rot_scores = [s for s, _ in shuffled]
        rot_labels = [label for _, label in shuffled]
        rot_fprs, rot_tprs, _ = _roc_curve(rot_scores, rot_labels)
        assert _auc(rot_fprs, rot_tprs) == pytest.approx(baseline)


def test_the_published_contradiction_cannot_recur():
    """Reproduces the shape that put `fpr_at_threshold: 0.0` in the report next
    to a confusion matrix showing FP=3 of 20 at the same threshold.

    Every positive shares score 13 with three of the twenty negatives. Walking
    per sample, the positives are consumed first, so the curve reaches TPR 1.0
    while FPR still reads 0, and 13 is offered as the operating point. Any
    consumer then applies `>= 13`, sweeps in all three negatives, and measures
    15% against a max_fpr of 0.05.

    Collapsed, there is no feasible operating point at all: with 20 negatives a
    single false positive is already 5%, so a block holding three of them can
    never satisfy the constraint. Reporting that honestly is the fix.
    """
    scores = [13.0] * 40 + [13.0] * 3 + [11.0] * 9 + [5.0] * 8
    labels = [1] * 40 + [0] * 3 + [0] * 9 + [0] * 8

    fprs, tprs, thresholds = _roc_curve(scores, labels)
    opt = _optimal_threshold(fprs, tprs, thresholds, max_fpr=0.05)
    cm = _confusion_matrix(scores, labels, opt["threshold"])

    assert opt["feasible"] is False
    assert opt["fpr_at_threshold"] == pytest.approx(cm["FP"] / (cm["FP"] + cm["TN"]))
    # 1.0 was the number the per-sample curve published for this corpus.
    assert _auc(fprs, tprs) < 1.0


def test_roc_returns_none_when_a_class_is_empty():
    assert _roc_curve([1.0, 2.0], [1, 1]) is None
    assert _roc_curve([1.0, 2.0], [0, 0]) is None


def test_optimal_threshold_is_always_a_finite_number():
    """No operating point clears max_fpr here, and the answer still has to be
    JSON-serialisable: `float('inf')` would be written as the bare token
    Infinity and then land in the state file the scoring path reads."""
    scores = [50.0] * 5 + [50.0] * 5
    labels = [0] * 5 + [1] * 5
    fprs, tprs, thresholds = _roc_curve(scores, labels)
    opt = _optimal_threshold(fprs, tprs, thresholds, max_fpr=0.05)

    assert opt["feasible"] is False
    assert math.isfinite(opt["threshold"])
    assert opt["tpr_at_threshold"] == 0.0


class TestWilsonInterval:
    def test_a_zero_count_still_has_width(self):
        """0 false positives in 20 negatives does not mean the FPR is 0."""
        interval = _wilson_interval(0, 20)
        assert interval["point"] == 0.0
        assert interval["lo"] == 0.0
        assert interval["hi"] > 0.15

    def test_a_perfect_count_still_has_width(self):
        interval = _wilson_interval(20, 20)
        assert interval["point"] == 1.0
        assert interval["hi"] == 1.0
        assert interval["lo"] < 0.9

    def test_more_samples_narrow_the_interval(self):
        narrow = _wilson_interval(500, 1000)
        wide = _wilson_interval(5, 10)
        assert (narrow["hi"] - narrow["lo"]) < (wide["hi"] - wide["lo"])

    def test_empty_denominator_is_none_not_a_division_error(self):
        assert _wilson_interval(0, 0) is None


class TestBootstrapAucInterval:
    def test_interval_brackets_the_point_estimate(self):
        scores, labels = _tie_heavy_corpus()
        fprs, tprs, _ = _roc_curve(scores, labels)
        point = _auc(fprs, tprs)
        interval = _bootstrap_auc_ci(scores, labels, replicates=400)

        assert interval["lo"] <= point <= interval["hi"]
        assert interval["lo"] < interval["hi"]
        assert interval["n_pos"] == 40
        assert interval["n_neg"] == 20

    def test_same_seed_gives_the_same_interval(self):
        scores, labels = _tie_heavy_corpus()
        first = _bootstrap_auc_ci(scores, labels, replicates=200, seed=7)
        second = _bootstrap_auc_ci(scores, labels, replicates=200, seed=7)
        assert first == second

    def test_a_class_of_one_yields_no_interval(self):
        assert _bootstrap_auc_ci([1.0, 2.0, 3.0], [0, 0, 1]) is None


class TestDegenerateInterval:
    """An interval narrower than the precision the AUC is printed at is not a
    measurement, and showing it as one is worse than showing nothing.

    Confirmed on production the same day the interval shipped: 6,405 AI
    sessions against 20 synthetic seeds gave AUC 1.0 with a 95% interval of
    [0.9999, 1.0], which the research page rendered as "95% CI 1.000 to 1.000"
    directly beneath the headline figure. The interval was added so a point
    estimate would stop reading as settled. Degenerate, it did the opposite.

    A bootstrap cannot manufacture uncertainty a resample cannot express: when
    the classes barely overlap, every resample of separated points stays
    separated and returns the same area. What is missing is not sampling noise
    but whether 20 manufactured sessions stand in for human pentesters at all,
    and no resampling scheme can answer that.
    """

    def test_separated_classes_flag_the_interval_degenerate(self):
        scores = [90.0] * 30 + [10.0] * 30
        labels = [1] * 30 + [0] * 30

        interval = _bootstrap_auc_ci(scores, labels, replicates=200)

        assert interval["lo"] == interval["hi"] == 1.0
        assert interval["degenerate"] is True

    def test_overlapping_classes_keep_a_usable_interval(self):
        scores, labels = _tie_heavy_corpus()

        interval = _bootstrap_auc_ci(scores, labels, replicates=400)

        assert interval["hi"] - interval["lo"] >= AUC_DISPLAY_PRECISION
        assert interval["degenerate"] is False

    def test_near_separation_is_degenerate_even_though_the_bounds_differ(self):
        """The production shape is near-perfect separation, not perfect.

        A few pairs tied across the boundary pull the lower percentile off 1.0
        by a ten-thousandth, so a flag keyed on `lo == hi` would wave through
        exactly the corpus that produced the misleading figure. The criterion
        has to be the width against the published precision.
        """
        scores = [50.0] * 1000 + [20.0] * 2 + [20.0] * 2 + [10.0] * 18
        labels = [1] * 1002 + [0] * 20

        interval = _bootstrap_auc_ci(scores, labels, replicates=300)

        assert interval["lo"] < interval["hi"]
        assert interval["hi"] - interval["lo"] < AUC_DISPLAY_PRECISION
        assert interval["degenerate"] is True
        # This is the whole point: rounded for display, the bounds are equal.
        assert f"{interval['lo']:.3f}" == f"{interval['hi']:.3f}"
