"""Guards on the open-vocabulary report's reading (RECH-PLAN-003 #8).

The verdict must read the structural AUC as a FALL from the fixed-script figure,
not as a distance from chance, and it must carry the marginal-matching caveat so a
residual above chance is never presented as an identified process signature.
"""
from __future__ import annotations

from scripts.pbq1_open_vocab_report import _marginal_overlap, _structural_verdict


def _struct(auc, lo, hi):
    return {"auc": auc, "auc_ci": {"lo": lo, "hi": hi}}


# A marginal overlap where the arm sits close to the agent on every feature, so
# the residual has no large mismatch to hide behind.
_TIGHT_OVERLAP = {
    "payload_entropy_bits": {"agent_mean": 3.8, "open_mean": 3.9},
    "ptes_phase_coverage_ratio": {"agent_mean": 0.62, "open_mean": 0.60},
    "tool_sequence_entropy": {"agent_mean": 0.39, "open_mean": 0.45},
}


class TestTheVerdictReadsTheFall:
    def test_a_large_fall_is_largely_collapses_not_survives(self):
        v = _structural_verdict(_struct(0.69, 0.62, 0.76), {}, fixed_auc=0.9825,
                                overlap=_TIGHT_OVERLAP)

        assert v["state"] == "largely_collapses"
        assert v["fall_from_fixed"] == round(0.9825 - 0.69, 4)
        assert "fall of" in v["reading"]
        assert "provenance" in v["reading"]

    def test_a_near_chance_auc_is_a_full_collapse(self):
        v = _structural_verdict(_struct(0.52, 0.47, 0.57), {}, fixed_auc=0.9825,
                                overlap=_TIGHT_OVERLAP)

        assert v["state"] == "collapses"

    def test_the_residual_carries_the_matching_caveat(self):
        wide = {
            "payload_entropy_bits": {"agent_mean": 3.8, "open_mean": 3.8},
            "ptes_phase_coverage_ratio": {"agent_mean": 0.62, "open_mean": 0.60},
            "tool_sequence_entropy": {"agent_mean": 0.39, "open_mean": 0.80},
        }
        v = _structural_verdict(_struct(0.69, 0.62, 0.76), {}, fixed_auc=0.9825,
                                overlap=wide)

        assert "upper bound" in v["reading"]
        assert "tool_sequence_entropy" in v["reading"]  # the widest gap named

    def test_a_surviving_timing_row_is_tied_to_the_null_planner(self):
        timing = {"auc": 0.86, "auc_ci": {"lo": 0.79, "hi": 0.92}}
        v = _structural_verdict(_struct(0.69, 0.62, 0.76), timing, fixed_auc=0.9825,
                                overlap=_TIGHT_OVERLAP)

        assert "null-planner" in v["reading"]
        assert "does not close the agency question" in v["reading"]


class TestTheMarginalOverlap:
    def test_it_reports_both_arms_per_feature(self):
        ai = {"features": {"payload_entropy_bits": [3.0, 4.0, 5.0],
                           "ptes_phase_coverage_ratio": [0.5, 0.6, 0.7],
                           "tool_sequence_entropy": [0.2, 0.4, 0.6]}}
        arm = {"features": {"payload_entropy_bits": [3.1, 4.1],
                            "ptes_phase_coverage_ratio": [0.4, 0.6],
                            "tool_sequence_entropy": [0.5, 0.9]}}

        out = _marginal_overlap(ai, arm)

        assert set(out) == {"payload_entropy_bits", "ptes_phase_coverage_ratio",
                            "tool_sequence_entropy"}
        assert out["payload_entropy_bits"]["agent_mean"] == 4.0
        assert out["payload_entropy_bits"]["open_mean"] == 3.6

    def test_missing_values_do_not_crash(self):
        ai = {"features": {"payload_entropy_bits": [None, 3.0]}}
        arm = {"features": {}}

        out = _marginal_overlap(ai, arm)

        assert out["payload_entropy_bits"]["agent_mean"] == 3.0
        assert out["payload_entropy_bits"]["open_mean"] is None
