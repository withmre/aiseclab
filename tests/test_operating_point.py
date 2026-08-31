"""Tests for the deployment operating point (analyzer/operating_point.py).

Two concerns: the pure analytics behave on known distributions, and the
two-tier candidate machine never moves the active threshold on its own and
never collides with the research calibration's candidate slot.
"""

import json

import pytest

from analyzer import operating_point as op
from defensestack import calibration_source as cs


# --------------------------------------------------------------------------- #
# Pure analytics
# --------------------------------------------------------------------------- #
class TestSeparationMargin:
    def test_clear_band_when_ai_floor_above_commodity_ceiling(self):
        ai = [40, 55, 70, 83, 100]
        neg = [0, 0, 3, 12, 15]
        m = op.separation_margin(ai, neg)
        assert m["measurable"] is True
        assert m["clear_band"] is True
        assert m["neg_max"] == 15
        assert m["ai_min"] == 40
        assert m["band_width"] == 25

    def test_overlap_when_a_negative_reaches_the_agent_floor(self):
        ai = [30, 60, 90]
        neg = [0, 5, 35]
        m = op.separation_margin(ai, neg)
        assert m["clear_band"] is False
        assert m["band_width"] < 0

    def test_unmeasurable_without_both_classes(self):
        assert op.separation_margin([], [1, 2])["measurable"] is False
        assert op.separation_margin([1, 2], [])["measurable"] is False


class TestSweepAndRates:
    def test_sweep_is_monotone_in_the_expected_direction(self):
        ai = [33, 50, 83, 100]
        commodity = [0, 3, 12, 15]
        sweep = op.threshold_sweep(ai, commodity, scripted_scores=None, thresholds=(13, 33, 50))
        by_thr = {r["threshold"]: r for r in sweep}
        # FPR falls as the threshold rises; TPR falls too.
        assert by_thr[13]["fpr_commodity"] >= by_thr[33]["fpr_commodity"] >= by_thr[50]["fpr_commodity"]
        assert by_thr[13]["tpr_agent"] >= by_thr[33]["tpr_agent"] >= by_thr[50]["tpr_agent"]
        # A clean 33 cut: no commodity above it, every agent at or above it.
        assert by_thr[33]["fpr_commodity"] == 0.0
        assert by_thr[33]["tpr_agent"] == 1.0

    def test_scripted_column_present_only_when_supplied(self):
        ai, com = [50, 80], [1, 2]
        assert "scripted_flag_rate" not in op.threshold_sweep(ai, com, None, (33,))[0]
        assert "scripted_flag_rate" in op.threshold_sweep(ai, com, [40, 60], (33,))[0]

    def test_error_rates_carry_wilson_intervals(self):
        ai = [33] * 50
        commodity = [0] * 50
        rates = op.error_rates(ai, commodity, (33,))
        fnr = rates["false_negative_rate"]["33"]
        fpr = rates["false_positive_rate"]["33"]
        assert fnr["point"] == 0.0 and fnr["n"] == 50
        assert fpr["point"] == 0.0 and fpr["n"] == 50
        # Wilson keeps a non-zero upper bound even at a zero point estimate.
        assert fnr["hi"] > 0.0


class TestBootstrapAndReport:
    def test_bootstrap_floor_holds_on_perfectly_separated_data(self):
        ai = [40, 55, 70, 83, 100] * 20
        commodity = [0, 3, 8, 12, 15] * 40
        boot = op.bootstrap_optimal_threshold(ai, commodity, replicates=200, seed=1)
        assert boot is not None
        # The optimal never needs to drop below the commodity ceiling.
        assert boot["lo_p2_5"] >= 15
        assert boot["median"] >= 15

    def test_bootstrap_is_deterministic_under_a_fixed_seed(self):
        ai = [40, 60, 90] * 10
        com = [0, 5, 12] * 10
        a = op.bootstrap_optimal_threshold(ai, com, replicates=100, seed=7)
        b = op.bootstrap_optimal_threshold(ai, com, replicates=100, seed=7)
        assert a == b

    def test_build_report_recommends_a_threshold_in_the_clear_band(self):
        ai = [40, 55, 70, 83, 100] * 10
        report = op.build_report(
            ai_scores=ai,
            source_scores={"ssh": [0, 3, 12, 15] * 10, "honeypot": [0, 0, 2, 5] * 10},
            scripted_scores=[50, 60] * 5,
            active_threshold=13.0,
        )
        rec = report["recommended"]["threshold"]
        assert 15 <= rec <= 40  # inside the band, at or below the agent floor
        assert report["recommended"]["auc_vs_commodity"] == 1.0
        assert report["meta"]["negative_basis"] == op.OPERATING_POINT_BASIS
        assert report["meta"]["n_commodity"] == 80


# --------------------------------------------------------------------------- #
# Two-tier candidate machine
# --------------------------------------------------------------------------- #
@pytest.fixture
def state_dir(tmp_path):
    d = tmp_path / "data"
    d.mkdir()
    # Seed an operator-approved active threshold of 13, the production value.
    cs.set_active_threshold(13.0, approved_by="seed", reason="test-seed", data_dir=d)
    cs.invalidate_cache()
    return d


def _read(d):
    return json.loads((d / cs.STATE_FILENAME).read_text())


class TestTwoTierCandidate:
    def test_stage_candidate_never_touches_active(self, state_dir):
        ok = op.write_operating_point_candidate(33.0, n_ai=1600, n_negative=8000,
                                                 auc=1.0, data_dir=state_dir)
        assert ok is True
        s = _read(state_dir)
        assert s["op_candidate_threshold"] == 33.0
        assert s["op_promotion_status"] == "pending_review"
        assert s["op_candidate_negative_basis"] == op.OPERATING_POINT_BASIS
        assert s["active_threshold"] == 13.0  # unchanged

    def test_candidate_below_floor_is_rejected(self, state_dir):
        # With only 3 negatives the floor is 40.0, so 33 is rejected.
        ok = op.write_operating_point_candidate(33.0, n_ai=10, n_negative=3,
                                                 auc=1.0, data_dir=state_dir)
        assert ok is False
        assert _read(state_dir)["op_promotion_status"] == "rejected"

    def test_approve_moves_active_and_marks_approved(self, state_dir):
        op.write_operating_point_candidate(33.0, n_ai=1600, n_negative=8000,
                                           auc=1.0, data_dir=state_dir)
        ok = op.approve_operating_point("operator@test", data_dir=state_dir)
        assert ok is True
        cs.invalidate_cache()
        assert cs.get_active_threshold(data_dir=state_dir, use_cache=False) == 33.0
        assert _read(state_dir)["op_promotion_status"] == "approved"

    def test_approve_without_candidate_is_a_noop(self, state_dir):
        assert op.approve_operating_point("x", data_dir=state_dir) is False
        assert cs.get_active_threshold(data_dir=state_dir, use_cache=False) == 13.0

    def test_reject_clears_pending_without_moving_active(self, state_dir):
        op.write_operating_point_candidate(33.0, n_ai=1600, n_negative=8000,
                                           auc=1.0, data_dir=state_dir)
        assert op.reject_operating_point("prefer 25", data_dir=state_dir) is True
        s = _read(state_dir)
        assert s["op_promotion_status"] == "rejected"
        assert s["active_threshold"] == 13.0

    def test_approve_at_midband_value_moves_active_there(self, state_dir):
        # The operator's max-margin choice (25) is a normal staged value.
        op.write_operating_point_candidate(25.0, n_ai=1626, n_negative=8000,
                                           auc=1.0, data_dir=state_dir)
        assert op.approve_operating_point("operator@test", data_dir=state_dir) is True
        cs.invalidate_cache()
        assert cs.get_active_threshold(data_dir=state_dir, use_cache=False) == 25.0

    def test_research_synthetic_branch_does_not_clobber_op_candidate(self, state_dir, monkeypatch):
        """The weekly research cron must not erase a pending operating-point candidate.

        The research path owns candidate_* (no op_ prefix); this proves the two
        namespaces are disjoint, so _block_promotion_synthetic_negatives leaves
        op_candidate_threshold intact.
        """
        from analyzer import score_calibration as sc
        monkeypatch.setattr(sc, "DATA_DIR", state_dir)
        op.write_operating_point_candidate(33.0, n_ai=1600, n_negative=8000,
                                           auc=1.0, data_dir=state_dir)
        # Simulate a research calibration run that finds only synthetic negatives.
        sc._block_promotion_synthetic_negatives(n_human_real=0, n_human_synthetic=20, n_ai=15)
        s = _read(state_dir)
        # Research candidate is blocked...
        assert s["candidate_threshold"] is None
        assert s["promotion_status"] == "synthetic_negatives_only"
        # ...but the operating-point candidate survives untouched.
        assert s["op_candidate_threshold"] == 33.0
        assert s["op_promotion_status"] == "pending_review"
        assert s["active_threshold"] == 13.0


class TestRunnerThresholdOverride:
    def test_override_wins_over_roc_optimal(self):
        from scripts.calibrate_operating_point import _chosen_threshold
        report = {"recommended": {"threshold": 33.0}}
        assert _chosen_threshold(report, 25.0) == 25.0
        assert _chosen_threshold(report, None) == 33.0
