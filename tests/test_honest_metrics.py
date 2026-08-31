"""Tests for the honest-reporting metrics added after the 2026-08-02 review.

These guard the four corrections the literature review identified as mandatory
for a corpus that is 318:1 imbalanced with a negative class of 20:

  1. AUPRC instead of ROC AUC as the headline, with its no-skill baseline.
  2. Clopper-Pearson exact intervals where TPR sits at 1.0.
  3. An operating point chosen by an explicit cost ratio (F-beta).
  4. A permanent missingness baseline, so the instrumentation confound cannot
     be reintroduced silently.

See docs/rd_ia/05_Recherche_Scientifique/Plan_Action_PBQ1_Post_Recherche_2026-08-02.md
(items 1 to 14).
"""
from __future__ import annotations

import pytest

from analyzer.score_calibration import (
    _auprc,
    _binom_cdf,
    _clopper_pearson_interval,
    _fbeta_operating_point,
    _missingness_baseline_auc,
    _precision_recall_block,
    _precision_recall_curve,
    _wilson_interval,
    run_calibration,
)


class TestPrecisionRecallCurve:
    def test_perfect_separation_gives_auprc_one(self):
        scores = [9.0, 8.0, 7.0, 3.0, 2.0, 1.0]
        labels = [1, 1, 1, 0, 0, 0]
        recalls, precisions, _ = _precision_recall_curve(scores, labels)
        assert _auprc(recalls, precisions) == 1.0

    def test_all_tied_collapses_to_prevalence(self):
        """A single tied block cannot separate anything.

        This is the PR-space twin of the ROC tie defect: emitting a point inside
        the block would report precision on the part consumed so far, while any
        consumer re-evaluates the threshold with `>=` and takes the block whole.
        """
        scores = [5.0, 5.0, 5.0, 5.0]
        labels = [1, 0, 1, 0]
        recalls, precisions, thresholds = _precision_recall_curve(scores, labels)
        assert len(thresholds) == 1, "tied scores must collapse to one point"
        assert _auprc(recalls, precisions) == 0.5

    def test_returns_none_when_a_class_is_empty(self):
        assert _precision_recall_curve([1.0, 2.0], [1, 1]) is None
        assert _precision_recall_curve([1.0, 2.0], [0, 0]) is None

    def test_step_rule_not_trapezoid(self):
        """Linear interpolation between PR points overstates the area.

        With one positive above one negative above one positive, the trapezoid
        rule credits an operating point no classifier can reach.
        """
        scores = [3.0, 2.0, 1.0]
        labels = [1, 0, 1]
        recalls, precisions, _ = _precision_recall_curve(scores, labels)
        # Steps: recall 0.5 at precision 1.0, then recall 1.0 at precision 2/3.
        assert _auprc(recalls, precisions) == pytest.approx(0.5 * 1.0 + 0.5 * (2 / 3), abs=1e-4)


class TestPrecisionRecallBlock:
    def test_auprc_is_reported_against_its_no_skill_baseline(self):
        """The finding this whole block exists to make visible.

        Under heavy imbalance a near-perfect AUPRC can be almost worthless: the
        no-skill baseline is the positive prevalence. Reporting the area without
        it is how a classifier that barely beats chance reads as excellent.
        """
        scores = [50.0] * 100 + [10.0] * 2
        labels = [1] * 100 + [0] * 2
        block = _precision_recall_block(scores, labels)
        assert block["auprc"] == 1.0
        assert block["no_skill_baseline"] == pytest.approx(100 / 102, abs=1e-4)
        assert block["lift"] < 0.02, "lift must expose how little the area is worth"

    def test_rare_class_as_positive_is_the_informative_direction(self):
        scores = [50.0] * 100 + [10.0] * 2
        labels = [1] * 100 + [0] * 2
        flipped = _precision_recall_block(
            [-s for s in scores], [1 - label for label in labels]
        )
        assert flipped["no_skill_baseline"] == pytest.approx(2 / 102, abs=1e-4)
        assert flipped["lift"] > 0.9
        assert flipped["n_pos"] == 2

    def test_counts_are_carried_so_the_area_can_be_judged(self):
        block = _precision_recall_block([3.0, 2.0, 1.0], [1, 0, 0])
        assert block["n_pos"] == 1
        assert block["n_neg"] == 2


class TestClopperPearson:
    def test_five_of_five_is_not_certainty(self):
        """The exact case the methodology review names.

        Wald reports [1.0, 1.0] here, which is a statistical illusion. The
        published bound must say that 5 of 5 is compatible with a true rate
        below one half.
        """
        interval = _clopper_pearson_interval(5, 5)
        assert interval["point"] == 1.0
        assert interval["lo"] == pytest.approx(0.478, abs=0.002)
        assert interval["hi"] == 1.0

    def test_is_conservative_against_wilson(self):
        exact = _clopper_pearson_interval(5, 5)
        wilson = _wilson_interval(5, 5)
        assert exact["lo"] < wilson["lo"], "exact interval must be the wider bound"

    def test_zero_successes_has_a_real_upper_bound(self):
        """Zero false positives in 20 is not proof of a zero rate."""
        interval = _clopper_pearson_interval(0, 20)
        assert interval["lo"] == 0.0
        assert interval["hi"] == pytest.approx(0.168, abs=0.002)

    def test_interior_proportion(self):
        interval = _clopper_pearson_interval(3, 20)
        assert interval["point"] == 0.15
        assert 0.0 < interval["lo"] < 0.15 < interval["hi"] < 1.0

    def test_returns_none_on_empty_sample(self):
        assert _clopper_pearson_interval(0, 0) is None

    def test_bounds_stay_inside_the_unit_interval(self):
        for successes, total in ((0, 1), (1, 1), (7, 13), (20, 20), (0, 6368)):
            interval = _clopper_pearson_interval(successes, total)
            assert 0.0 <= interval["lo"] <= interval["hi"] <= 1.0


class TestBinomialCdf:
    def test_boundaries(self):
        assert _binom_cdf(-1, 10, 0.5) == 0.0
        assert _binom_cdf(10, 10, 0.5) == 1.0
        assert _binom_cdf(3, 10, 0.0) == 1.0
        assert _binom_cdf(3, 10, 1.0) == 0.0

    def test_known_value(self):
        # P(X <= 1) for Binomial(4, 0.5) = (1 + 4) / 16.
        assert _binom_cdf(1, 4, 0.5) == pytest.approx(5 / 16, abs=1e-9)

    def test_is_monotonically_decreasing_in_p(self):
        previous = 1.0
        for step in range(1, 10):
            value = _binom_cdf(3, 10, step / 10)
            assert value <= previous
            previous = value

    def test_does_not_underflow_on_a_production_sized_class(self):
        """6368 positives: a direct pmf product underflows, log space does not."""
        assert 0.0 <= _binom_cdf(3000, 6368, 0.5) <= 1.0


class TestFbetaOperatingPoint:
    def test_threshold_moves_with_the_stated_cost(self):
        """beta is the cost ratio, and it must actually change the answer.

        Otherwise the operating point is still an implicit constant wearing a
        parameter's name.
        """
        scores = [90.0, 70.0, 50.0, 30.0, 20.0, 10.0]
        labels = [1, 1, 0, 1, 0, 0]
        recall_heavy = _fbeta_operating_point(scores, labels, 2.0)
        precision_heavy = _fbeta_operating_point(scores, labels, 0.5)
        assert recall_heavy["threshold"] <= precision_heavy["threshold"]

    def test_reports_the_precision_and_recall_it_chose(self):
        scores = [9.0, 8.0, 7.0, 3.0, 2.0, 1.0]
        labels = [1, 1, 1, 0, 0, 0]
        point = _fbeta_operating_point(scores, labels, 1.0)
        assert point["precision"] == 1.0
        assert point["recall"] == 1.0
        assert point["fbeta"] == 1.0
        assert point["beta"] == 1.0

    def test_returns_none_when_a_class_is_empty(self):
        assert _fbeta_operating_point([1.0, 2.0], [1, 1], 1.0) is None


class TestMissingnessBaseline:
    def test_detects_a_pure_instrumentation_split(self):
        """The confound, reproduced in miniature.

        The AI arm carries keys the human arm never emits. A classifier reading
        no VALUE at all separates the classes perfectly, which is what the
        production corpus does at AUC 0.9976.
        """
        ai = [{"actions_per_minute": 5.0, "ptes_phase_coverage_ratio": 1.0}] * 5
        human = [{"actions_per_minute": 5.0}] * 5
        result = _missingness_baseline_auc(ai + human, [1] * 5 + [0] * 5)
        assert result["auc"] == 1.0

    def test_is_uninformative_when_instrumentation_matches(self):
        """Same keys on both arms: presence alone can no longer separate."""
        both = [{"actions_per_minute": 5.0, "burstiness": 0.1}] * 10
        result = _missingness_baseline_auc(both, [1] * 5 + [0] * 5)
        assert result["auc"] == pytest.approx(0.5, abs=1e-9)

    def test_reads_no_feature_value(self):
        """Wildly different values, identical presence: the AUC must not move."""
        ai = [{"actions_per_minute": 9999.0}] * 5
        human = [{"actions_per_minute": 0.001}] * 5
        result = _missingness_baseline_auc(ai + human, [1] * 5 + [0] * 5)
        assert result["auc"] == pytest.approx(0.5, abs=1e-9)

    def test_returns_none_on_empty_or_mismatched_input(self):
        assert _missingness_baseline_auc([], []) is None
        assert _missingness_baseline_auc([{"a": 1}], [1, 0]) is None


def _instrumented_dataset():
    """A corpus shaped like production: the AI arm carries keys the humans do not."""
    human = {
        "coefficient_of_variation": 1.5,
        "actions_per_minute": 2.0,
        "burstiness": 0.3,
        "payload_entropy_bits": 1.0,
    }
    ai = {
        "coefficient_of_variation": 0.15,
        "actions_per_minute": 25.0,
        "burstiness": -0.7,
        "payload_entropy_bits": 4.0,
        # Harness-only keys: the human arm structurally cannot emit these.
        "mean_llm_latency_ms": 8000.0,
        "llm_signature": 0.95,
        "ptes_phase_coverage_ratio": 1.0,
        "attack_chain_score": 1.0,
    }
    X = [human.copy() for _ in range(15)] + [ai.copy() for _ in range(15)]
    return X, [0] * 15 + [1] * 15


class TestReportWiring:
    """The blocks must reach the published report, not just exist as functions."""

    def _report(self, tmp_path, monkeypatch):
        sessions_dir = tmp_path / "sessions"
        sessions_dir.mkdir()
        data_dir = tmp_path / "data"
        data_dir.mkdir()
        monkeypatch.setattr(
            "analyzer.score_calibration.load_dataset",
            lambda _dir: _instrumented_dataset(),
        )
        monkeypatch.setattr("analyzer.score_calibration.DATA_DIR", data_dir)
        return run_calibration(sessions_dir, data_dir / "calibration_report.json")

    def test_every_honest_block_is_published(self, tmp_path, monkeypatch):
        composite = self._report(tmp_path, monkeypatch)["composite_heuristic_roc"]
        for key in (
            "precision_recall",
            "precision_recall_human_positive",
            "fbeta_operating_points",
            "missingness_baseline",
        ):
            assert key in composite, f"{key} missing from the published report"

    def test_auprc_never_ships_without_its_baseline(self, tmp_path, monkeypatch):
        composite = self._report(tmp_path, monkeypatch)["composite_heuristic_roc"]
        for block_key in ("precision_recall", "precision_recall_human_positive"):
            block = composite[block_key]
            assert "no_skill_baseline" in block
            assert "lift" in block

    def test_operating_point_carries_both_interval_methods(self, tmp_path, monkeypatch):
        intervals = self._report(tmp_path, monkeypatch)["composite_heuristic_roc"][
            "operating_point_intervals"
        ]
        assert intervals["tpr_exact"]["method"] == "clopper-pearson"
        assert intervals["fpr_exact"]["method"] == "clopper-pearson"
        # Wilson stays: it is the everyday estimate, the exact one is the bound.
        assert intervals["tpr"] is not None

    def test_three_cost_ratios_are_offered(self, tmp_path, monkeypatch):
        points = self._report(tmp_path, monkeypatch)["composite_heuristic_roc"][
            "fbeta_operating_points"
        ]
        assert sorted(point["beta"] for point in points) == [0.5, 1.0, 2.0]

    def test_missingness_gate_exposes_the_instrumentation_split(
        self, tmp_path, monkeypatch
    ):
        """The whole point of the gate.

        This corpus is separable on presence alone. The report must say so, next
        to whatever the composite AUC claims.
        """
        composite = self._report(tmp_path, monkeypatch)["composite_heuristic_roc"]
        assert composite["missingness_baseline"]["auc"] == 1.0

    def test_active_threshold_is_untouched_by_any_of_this(
        self, tmp_path, monkeypatch
    ):
        """Non-negotiable: these are reporting additions, not a recalibration."""
        report = self._report(tmp_path, monkeypatch)
        active = report["composite_heuristic_roc"]["confusion_matrix_at_active"]["threshold"]
        assert active == pytest.approx(70.0), "default active threshold must persist"
