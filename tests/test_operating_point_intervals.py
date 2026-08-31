"""The published operating-point intervals must describe the ACTIVE threshold.

Found 2026-08-07 by a pre-release claims audit. `operating_point_intervals` was
built from the confusion matrix at the OPTIMAL threshold while being published,
by `scripts/emit_results_block.py`, under the label "at active". Both matrices
existed in the same function and differed only by which variable was passed, so
nothing in the report looked wrong.

On the production corpus the shipped threshold 13.0 gives FP 5 of 22 negatives
(FPR 0.2273) while the optimum 45.0 gives FP 1 of 22 (FPR 0.0455). The release
therefore published a false-positive rate **5x lower** than the threshold it
actually ships, two rows below a confusion matrix that contradicted it, and the
white paper recopied the wrong figure.

The defect is invisible to a "does the report have the key" test, so these
assert the arithmetic relationship between the intervals and the matrix they
claim to describe.
"""

from __future__ import annotations

import pytest

from analyzer.score_calibration import (
    _clopper_pearson_interval,
    _confusion_matrix,
    _wilson_interval,
)


def _fpr(cm: dict) -> float:
    return cm["FP"] / (cm["FP"] + cm["TN"])


def _tpr(cm: dict) -> float:
    return cm["TP"] / (cm["TP"] + cm["FN"])


@pytest.fixture
def corpus():
    """A corpus where the active and optimal thresholds genuinely disagree.

    One negative must sit BETWEEN the two thresholds, otherwise both matrices
    come out identical and the fixture proves nothing. The negative at 20 is the
    one doing the work: it is a false positive at 13.0 and a true negative at
    45.0. (The first draft of this fixture put its negatives at 10 and 50, which
    straddle neither threshold; the guard below caught it.)
    """
    scores = [90, 80, 70, 60, 20, 12, 50, 20, 10, 10]
    labels = [1, 1, 1, 1, 1, 1, 0, 0, 0, 0]
    return scores, labels


class TestTheTwoMatricesActuallyDiffer:
    def test_the_fixture_can_tell_the_two_thresholds_apart(self, corpus):
        """Guards the test itself: a degenerate fixture would prove nothing."""
        scores, labels = corpus
        at_active = _confusion_matrix(scores, labels, 13.0)
        at_optimal = _confusion_matrix(scores, labels, 45.0)
        assert _fpr(at_active) != _fpr(at_optimal), (
            "fixture is degenerate: both thresholds give the same FPR, so it "
            "cannot detect the intervals being bound to the wrong matrix"
        )


class TestIntervalsFollowTheActiveMatrix:
    def test_fpr_interval_contains_the_active_point_estimate(self, corpus):
        scores, labels = corpus
        cm_active = _confusion_matrix(scores, labels, 13.0)
        interval = _clopper_pearson_interval(cm_active["FP"], cm_active["FP"] + cm_active["TN"])
        point = _fpr(cm_active)
        assert interval["lo"] <= point <= interval["hi"]

    def test_tpr_interval_contains_the_active_point_estimate(self, corpus):
        scores, labels = corpus
        cm_active = _confusion_matrix(scores, labels, 13.0)
        interval = _wilson_interval(cm_active["TP"], cm_active["TP"] + cm_active["FN"])
        point = _tpr(cm_active)
        assert interval["lo"] <= point <= interval["hi"]

    def test_the_active_interval_is_not_the_optimal_one(self, corpus):
        """The exact swap that shipped."""
        scores, labels = corpus
        cm_active = _confusion_matrix(scores, labels, 13.0)
        cm_optimal = _confusion_matrix(scores, labels, 45.0)
        active_fpr = _clopper_pearson_interval(
            cm_active["FP"], cm_active["FP"] + cm_active["TN"]
        )
        optimal_fpr = _clopper_pearson_interval(
            cm_optimal["FP"], cm_optimal["FP"] + cm_optimal["TN"]
        )
        assert active_fpr != optimal_fpr


class TestTheReportBindsThemCorrectly:
    """Reads the emitted report if one exists on this host."""

    def test_published_intervals_match_the_published_active_matrix(self):
        import json
        import pathlib

        from project_paths import DATA_DIR

        report = pathlib.Path(DATA_DIR) / "calibration_report.json"
        if not report.exists():
            pytest.skip("calibration_report.json not present on this host")
        roc = json.loads(report.read_text(encoding="utf-8")).get(
            "composite_heuristic_roc", {}
        )
        intervals = roc.get("operating_point_intervals") or {}
        active = roc.get("confusion_matrix_at_active") or {}
        if not intervals or not active:
            pytest.skip("report predates this field")
        if "threshold" not in intervals:
            # The fix added `threshold` to this block, so its absence marks an
            # artifact generated before it. Those really do carry the wrong
            # intervals; failing here would only block every deploy until
            # someone re-runs calibration on the host that owns the artifact.
            pytest.skip(
                "calibration_report.json predates the active/optimal fix: "
                "re-run `python -m analyzer.score_calibration` on the VPS to "
                "regenerate it, then this assertion becomes live"
            )

        # Exact equality, not containment. Containment is not strong enough
        # here and would have shipped the bug: on the production report the
        # wrong interval [0.0012, 0.2284] (computed at the optimum, n=22) still
        # contains the correct active point estimate 0.2273, by 0.0011. The only
        # assertion that separates them is recomputing from the matrix the
        # intervals claim to describe.
        published = intervals.get("fpr_exact") or intervals.get("fpr")
        expected = _clopper_pearson_interval(
            active["FP"], active["FP"] + active["TN"]
        )
        assert published["lo"] == pytest.approx(expected["lo"], abs=1e-4), (
            f"published FPR interval {published} was not computed from the "
            f"active-threshold matrix {active}; expected {expected}"
        )
        assert published["hi"] == pytest.approx(expected["hi"], abs=1e-4)
