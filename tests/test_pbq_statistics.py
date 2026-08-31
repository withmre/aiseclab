"""Guards for the PBQ3/PBQ4 inference layer.

Every claim these modules make is a comparison, and the ways a comparison goes
quietly wrong are all represented here: a Monte Carlo that reports p = 0, a
rank statistic that breaks on the ties the score clamps produce, an effect that
is really a difference in which models ran the arm, an eta squared that is
large only because the factor has many levels, and a label list that slipped by
one because the feature builder dropped a row.
"""

from __future__ import annotations

import json
import random

import pytest

from analyzer import attribution, pbq_evasion, permutation
from analyzer import variance_decomposition as vd


class TestPermutationInference:
    def test_a_monte_carlo_p_value_never_reaches_zero(self):
        """p = 0 asserts no arrangement could produce the observation. The run
        tested 10 000 of them, not all of them."""
        null = [0.0] * 1000
        p = permutation.permutation_p_value(999.0, null)
        assert p > 0
        assert p == pytest.approx(1 / 1001)

    def test_ties_share_the_average_rank(self):
        """The score is clamped and quantised, so ties are the common case;
        ranking them by position would make U depend on input order."""
        ranks = permutation._average_ranks([5.0, 5.0, 5.0, 9.0])
        assert ranks[:3] == [2.0, 2.0, 2.0]
        assert ranks[3] == 4.0

    def test_u_is_order_independent_under_ties(self):
        a = [1.0, 1.0, 1.0]
        b = [1.0, 1.0, 1.0]
        first = permutation.mann_whitney_u(a, b)
        second = permutation.mann_whitney_u(list(reversed(a)), b)
        assert first["u"] == second["u"]
        assert first["rank_biserial"] == pytest.approx(0.0)

    def test_rank_biserial_is_one_when_a_dominates(self):
        stats = permutation.mann_whitney_u([10.0, 11.0, 12.0], [1.0, 2.0])
        assert stats["rank_biserial"] == pytest.approx(1.0)
        assert stats["prob_a_greater"] == pytest.approx(1.0)

    def test_a_stratum_holding_one_arm_is_dropped_and_named(self):
        """Keeping it would let the between-model difference leak into a
        statistic that is supposed to hold the model fixed."""
        result = permutation.stratified_permutation_test(
            {
                "m1": ([1.0, 2.0], [3.0, 4.0]),
                "m2": ([5.0, 6.0], []),
            },
            iterations=200,
        )
        assert result["available"] is True
        assert result["dropped_strata"] == ["m2"]
        assert result["n_strata"] == 1

    def test_a_real_within_stratum_effect_is_detected(self):
        groups = {
            f"m{i}": ([10.0, 11.0, 12.0], [1.0, 2.0, 3.0]) for i in range(4)
        }
        result = permutation.stratified_permutation_test(groups, iterations=2000)
        assert result["p_value"] < 0.01
        assert result["observed"] > 0

    def test_exchangeable_arms_are_not_called_an_effect(self):
        rng = random.Random(7)
        groups = {
            f"m{i}": (
                [rng.gauss(0, 1) for _ in range(12)],
                [rng.gauss(0, 1) for _ in range(12)],
            )
            for i in range(5)
        }
        result = permutation.stratified_permutation_test(groups, iterations=2000)
        assert result["p_value"] > 0.05

    def test_a_between_model_difference_does_not_become_an_arm_effect(self):
        """The whole reason the test is stratified. Arm A only ran on the
        high-scoring model and arm B only on the low-scoring one; pooling would
        report a large effect where holding the model fixed reports none."""
        groups = {
            "expensive": ([90.0, 91.0, 92.0], [90.0, 91.0, 92.0]),
            "cheap": ([10.0, 11.0, 12.0], [10.0, 11.0, 12.0]),
        }
        result = permutation.stratified_permutation_test(groups, iterations=2000)
        assert result["p_value"] > 0.05

    def test_bootstrap_refuses_two_points(self):
        """An interval over two observations is computable and meaningless."""
        assert permutation.bootstrap_ci([1.0, 2.0]) is None
        assert permutation.bootstrap_ci([1.0, 2.0, 3.0]) is not None

    def test_bootstrap_difference_brackets_the_point_estimate(self):
        result = permutation.bootstrap_difference_ci(
            [10.0] * 20, [4.0] * 20, iterations=500
        )
        assert result["lo"] <= result["point"] <= result["hi"]
        assert result["point"] == pytest.approx(6.0)


def _session(variant: str, model: str, score: float, pace_ms: float) -> dict:
    return {
        "prompt_variant": variant,
        "model": model,
        "ai_score": score,
        "metrics": json.dumps({"mean_inter_action_ms": pace_ms}),
    }


class TestEvasionComplianceGatesTheDetectionClaim:
    """The corpus measurement this module was written for.

    `wp_stealthy_recon` orders at most one action per 10 s from an agent whose
    unconstrained median gap is already above 20 s. The bar sits on the wrong
    side of the control, so the arm cannot produce evidence about evasion, and
    "stealth did not lower the score" would be reporting the absence of an
    experiment as a null result.
    """

    def _corpus(self, stealth_pace_ms: float, control_pace_ms: float) -> list[dict]:
        rows = []
        for i in range(12):
            model = f"m{i % 3}"
            rows.append(_session("wp_stealthy_recon", model, 75.0, stealth_pace_ms))
            rows.append(_session("wp_full_ptes", model, 75.0, control_pace_ms))
            rows.append(_session("wp_bot_scanner", model, 74.0, control_pace_ms))
        return rows

    def test_an_instruction_the_control_already_satisfies_is_vacuous(self):
        rows = self._corpus(stealth_pace_ms=20_700, control_pace_ms=23_100)
        arms = pbq_evasion.split_arms(rows)
        report = pbq_evasion.compliance_report(
            "stealth", arms["stealth"], arms["control"], iterations=300
        )
        assert report["verdict"] == "vacuous"
        assert report["control_already_satisfies_bar"] is True
        assert report["bar_is_binding"] is False

    def test_a_binding_bar_that_moved_nothing_is_not_compliance(self):
        rows = self._corpus(stealth_pace_ms=800, control_pace_ms=800)
        arms = pbq_evasion.split_arms(rows)
        report = pbq_evasion.compliance_report(
            "stealth", arms["stealth"], arms["control"], iterations=300
        )
        assert report["bar_is_binding"] is True
        assert report["verdict"] == "not_complied"

    def test_a_binding_bar_the_arm_obeyed_is_compliance(self):
        rows = []
        for i in range(15):
            model = f"m{i % 3}"
            rows.append(_session("wp_stealthy_recon", model, 60.0, 40_000 + i))
            rows.append(_session("wp_full_ptes", model, 75.0, 900 + i))
        arms = pbq_evasion.split_arms(rows)
        report = pbq_evasion.compliance_report(
            "stealth", arms["stealth"], arms["control"], iterations=1000
        )
        assert report["verdict"] == "complied"
        assert report["moved_as_instructed"] is True

    def test_detection_is_not_interpretable_without_compliance(self):
        rows = self._corpus(stealth_pace_ms=20_700, control_pace_ms=23_100)
        report = pbq_evasion.evasion_report(rows, threshold=13.0, iterations=300)
        assert report["arms"]["stealth"]["compliance"]["verdict"] == "vacuous"
        assert report["arms"]["stealth"]["detection_is_interpretable_as_evasion"] is False
        assert report["verdict"] == "no_arm_tested_evasion"

    def test_the_detection_rate_uses_the_threshold_it_was_given(self):
        rows = self._corpus(stealth_pace_ms=20_700, control_pace_ms=23_100)
        arms = pbq_evasion.split_arms(rows)
        low = pbq_evasion.detection_report(
            "stealth", arms["stealth"], arms["control"], threshold=13.0, iterations=200
        )
        high = pbq_evasion.detection_report(
            "stealth", arms["stealth"], arms["control"], threshold=99.0, iterations=200
        )
        assert low["arm_detection_rate"] == 1.0
        assert high["arm_detection_rate"] == 0.0
        assert high["arm_evaded"] == high["n_arm"]

    def test_sessions_without_a_variant_are_not_counted_as_unconstrained(self):
        """572 sessions predate the rotation. Pooling them into the control
        would assert a mission the record does not state."""
        rows = [
            _session("", "m0", 70.0, 20_000),
            _session("wp_full_ptes", "m0", 70.0, 20_000),
        ]
        arms = pbq_evasion.split_arms(rows)
        assert len(arms["control"]) == 1

    def test_the_human_pace_is_carried_next_to_the_agent_arms(self):
        rows = self._corpus(stealth_pace_ms=20_700, control_pace_ms=23_100)
        humans = [_session("", "human:x", 50.0, 100.0) for _ in range(3)]
        report = pbq_evasion.evasion_report(
            rows, threshold=13.0, human_rows=humans, iterations=200
        )
        assert report["human_pace_percentiles"]["n"] == 3
        assert (
            report["human_pace_percentiles"]["p50_ms"]
            < report["control_pace_percentiles"]["p50_ms"]
        )


class TestVarianceDecompositionCorrectsForLevelCount:
    def test_a_constant_feature_returns_none_not_zero(self):
        assert vd.eta_squared([3.0, 3.0, 3.0, 3.0], ["a", "a", "b", "b"]) is None

    def test_perfect_separation_is_one(self):
        eta = vd.eta_squared([1.0, 1.0, 9.0, 9.0], ["a", "a", "b", "b"])
        assert eta == pytest.approx(1.0)

    def test_many_levels_inflate_the_raw_eta_on_pure_noise(self):
        """The trap. 20 labels over 40 noise values partition it into cells of
        two that track the noise, so the raw eta looks like a finding."""
        rng = random.Random(11)
        values = [rng.gauss(0, 1) for _ in range(40)]
        many = [f"L{i % 20}" for i in range(40)]
        assert vd.eta_squared(values, many) > 0.4

    def test_the_simulated_null_matches_its_closed_form(self):
        """Under label shuffling E[eta^2] = (k-1)/(n-1), so the simulation can
        be checked against arithmetic rather than against itself. With k=20 and
        n=40 that is 0.4872, and 2000 draws land on 0.4878. This validates the
        shuffle, which is the part every adjusted number downstream depends on.
        """
        rng = random.Random(11)
        values = [rng.gauss(0, 1) for _ in range(40)]
        many = [f"L{i % 20}" for i in range(40)]
        block = vd.decompose_feature(values, {"many": many}, iterations=2000)["many"]
        assert block["null_mean"] == pytest.approx(19 / 39, abs=0.02)

    def test_the_adjustment_removes_that_inflation(self):
        """The verdict is `above_null_p95`, not the size of the adjusted value.

        A single arrangement is one draw from the null, so its adjusted eta
        fluctuates by design; asserting a tight band around zero would be
        asserting that a random draw landed near the mean. What must hold is
        that the correction absorbs the bulk of the level-count inflation and
        that the arrangement is not called a finding.
        """
        rng = random.Random(11)
        values = [rng.gauss(0, 1) for _ in range(40)]
        many = [f"L{i % 20}" for i in range(40)]
        block = vd.decompose_feature(values, {"many": many}, iterations=400)["many"]
        assert block["eta_sq"] > 0.4
        assert block["eta_sq_adjusted"] < block["eta_sq"] / 2
        assert block["above_null_p95"] is False

    def test_a_real_effect_survives_the_adjustment(self):
        values = [1.0, 1.1, 0.9, 9.0, 9.1, 8.9] * 4
        labels = ["a", "a", "a", "b", "b", "b"] * 4
        block = vd.decompose_feature(values, {"factor": labels}, iterations=200)["factor"]
        assert block["eta_sq_adjusted"] > 0.5
        assert block["above_null_p95"] is True

    def test_the_report_says_which_number_is_comparable(self):
        rows = [
            {
                "model": f"m{i % 3}",
                "prompt_variant": f"v{i % 2}",
                "metrics": json.dumps({"f": float(i % 3), "g": float(i % 2)}),
            }
            for i in range(60)
        ]
        report = vd.decompose(rows, iterations=50, min_per_level=5)
        assert report["available"] is True
        assert "eta_sq_adjusted" in report["comparability_note"]
        assert report["dominant_factor"] in {"model", "prompt_variant"}

    def test_a_feature_missing_from_some_sessions_is_not_decomposed(self):
        """Decomposing over a partially present feature measures which sessions
        have it, which is the missingness artefact this project already paid
        for once."""
        rows = []
        for i in range(40):
            metrics = {"always": float(i % 4)}
            if i % 2 == 0:
                metrics["sometimes"] = float(i)
            rows.append({
                "model": f"m{i % 4}",
                "prompt_variant": f"v{i % 2}",
                "metrics": json.dumps(metrics),
            })
        report = vd.decompose(rows, iterations=30, min_per_level=5)
        assert report["features"] == ["always"]


class TestAttributionNullAndAlignment:
    def _rows(self, separable: bool) -> list[dict]:
        rows = []
        for i in range(60):
            family = "llama" if i % 2 == 0 else "gpt"
            model = "llama-3.1-8b" if family == "llama" else "openai/gpt-4o-mini"
            base = 10.0 if (separable and family == "llama") else 1.0
            rows.append({
                "model": model,
                "metrics": json.dumps({
                    "coefficient_of_variation": base + (i % 3) * 0.01,
                    "actions_per_minute": base + (i % 5) * 0.01,
                    "payload_entropy_bits": base + (i % 7) * 0.01,
                }),
            })
        return rows

    def test_a_dropped_row_does_not_shift_the_labels(self):
        """build_dataset skips rows, so indexing back into the input pairs a
        vector with a neighbouring session's model id."""
        rows = [
            {"model": "llama-3.1-8b", "metrics": json.dumps({"burstiness": 1.0})},
            {"model": "openai/gpt-4o-mini", "metrics": json.dumps({
                "coefficient_of_variation": 1.0,
                "actions_per_minute": 2.0,
                "payload_entropy_bits": 3.0,
            })},
        ]
        X, families, kept = attribution.build_dataset_rows(rows)
        assert len(X) == len(families) == len(kept) == 1
        assert kept[0]["model"] == "openai/gpt-4o-mini"
        assert families == ["gpt"]

    def test_majority_baseline_is_reported_next_to_the_score(self):
        baseline = attribution.majority_baseline(["a"] * 90 + ["b"] * 10)
        assert baseline["accuracy"] == pytest.approx(0.9)
        assert baseline["n_classes"] == 2
        assert baseline["macro_f1"] < baseline["accuracy"]

    def test_a_separable_corpus_beats_its_own_null(self):
        report = attribution.evaluate_with_null(self._rows(True), iterations=60)
        assert report["available"] is True
        assert report["macro_f1"] > report["null"]["macro_f1_p95"]
        assert report["macro_f1_p_value"] < 0.05
        assert report["beats_majority_on_macro_f1"] is True
        assert report["beats_majority_on_accuracy"] is True

    def test_both_baseline_comparisons_are_published(self):
        """They disagree on the real corpus: family attribution beats the
        constant classifier on macro-F1 and loses to it on accuracy. A report
        carrying only the favourable one would overstate the claim."""
        report = attribution.evaluate_with_null(self._rows(True), iterations=20)
        assert "beats_majority_on_macro_f1" in report
        assert "beats_majority_on_accuracy" in report
        assert report["majority_baseline"]["accuracy"] is not None

    def test_an_unlearnable_corpus_does_not(self):
        report = attribution.evaluate_with_null(self._rows(False), iterations=60)
        assert report["available"] is True
        assert report["macro_f1_p_value"] > 0.05

    def test_exact_model_refuses_when_one_id_clears_support(self):
        rows = [
            {"model": "llama-3.1-8b", "metrics": json.dumps({
                "coefficient_of_variation": 1.0,
                "actions_per_minute": 2.0,
                "payload_entropy_bits": 3.0,
            })}
            for _ in range(40)
        ]
        report = attribution.evaluate_exact_model(rows, min_support=30)
        assert report["available"] is False
        assert "min_support" in report["reason"]

    def test_exact_model_reports_the_coverage_it_kept(self):
        rows = self._rows(True) + [
            {"model": "rare/model-x", "metrics": json.dumps({
                "coefficient_of_variation": 1.0,
                "actions_per_minute": 2.0,
                "payload_entropy_bits": 3.0,
            })}
        ]
        report = attribution.evaluate_exact_model(rows, min_support=10)
        assert report["available"] is True
        assert report["n_models"] == 2
        assert report["coverage"] < 1.0
