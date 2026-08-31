"""Guards on the PBQ1 agency classifier.

The claim this module supports is that a classifier recovers a signal the
deployed composite score misses. That claim is only worth anything if the
pipeline cannot manufacture a signal from noise, so the load-bearing test here
is `TestNoLeakage`: pure noise, with the same 19:1 imbalance as the real arms,
must come back at chance. A pipeline that standardises on the full sample, or
whose null re-scores a model fit on the true labels, passes every other test in
this file and fails that one.
"""
from __future__ import annotations

import random

import numpy as np
import pytest

from analyzer.pbq1_agency_classifier import (
    ALL_SIX,
    FEATURE_SETS,
    STRUCTURAL,
    TIMING_VARIANCE,
    build_matrix,
    compare,
    evaluate,
    zero_variance_report,
    _stratified_folds,
)


def _arm(n, features, *, iterations=None, rng=None, loc=0.0, scale=1.0):
    """Build a snapshot-shaped arm with normally distributed features."""
    rng = rng or np.random.default_rng(0)
    return {
        "n": n,
        "iterations": list(iterations if iterations is not None else [20] * n),
        "features": {name: rng.normal(loc, scale, n).tolist() for name in features},
    }


# Small settings everywhere: correctness of the machinery, not precision of a
# figure. The real report runs 200 permutations and 2000 bootstrap draws.
# permutations>=50 so a clean separation can reach p<0.05 (min p is 1/(perm+1),
# which is 0.077 at 12 and would make beats_chance unreachable by construction);
# bootstrap>=400 so the 2.5th percentile of the AUC CI is stable enough that a
# noise draw straddles chance instead of excluding it by sampling jitter.
FAST = {"folds": 3, "repeats": 2, "permutations": 50, "bootstrap": 400}


class TestFeatureSets:
    def test_the_two_families_partition_the_six_features(self):
        assert set(STRUCTURAL) | set(TIMING_VARIANCE) == set(ALL_SIX)
        assert not set(STRUCTURAL) & set(TIMING_VARIANCE)
        assert len(ALL_SIX) == 6

    def test_timing_variance_holds_only_the_evasion_robust_features(self):
        # These three are the ones PBQ4 showed the operator cannot move: the
        # agent failed to comply with an instruction to stop pausing.
        assert set(TIMING_VARIANCE) == {
            "burstiness", "coefficient_of_variation", "hurst_exponent",
        }

    def test_every_named_set_is_registered(self):
        assert set(FEATURE_SETS) == {"all_six", "structural", "timing_variance"}


class TestBuildMatrix:
    def test_drops_rows_with_a_missing_feature(self):
        arm = {
            "iterations": [20, 20, 20],
            "features": {"a": [1.0, None, 3.0], "b": [1.0, 2.0, 3.0]},
        }
        x = build_matrix(arm, ["a", "b"], band=None)
        assert x.shape == (2, 2)

    def test_drops_non_finite_values(self):
        arm = {
            "iterations": [20, 20, 20],
            "features": {"a": [1.0, float("nan"), 3.0], "b": [1.0, 2.0, float("inf")]},
        }
        x = build_matrix(arm, ["a", "b"], band=None)
        assert x.shape == (1, 2)

    def test_band_excludes_sessions_outside_the_step_range(self):
        arm = {
            "iterations": [3, 20, 200],
            "features": {"a": [1.0, 2.0, 3.0]},
        }
        x = build_matrix(arm, ["a"], band=(5, 90))
        assert x.shape == (1, 1)
        assert x[0][0] == pytest.approx(2.0)

    def test_unknown_feature_is_an_error_not_a_silent_empty_result(self):
        arm = {"iterations": [20], "features": {"a": [1.0]}}
        with pytest.raises(KeyError):
            build_matrix(arm, ["does_not_exist"], band=None)


class TestStratifiedFolds:
    def test_every_fold_receives_negatives(self):
        # 19:1 imbalance, the real ratio. An unstratified split can hand a fold
        # zero negatives, and that fold's AUC is then undefined noise.
        y = np.concatenate([np.ones(1349), np.zeros(72)])
        folds = _stratified_folds(y, 5, random.Random(1))
        assert len(folds) == 5
        for f in folds:
            assert (y[f] <= 0.5).sum() > 0, "a fold got no negatives"

    def test_folds_partition_the_sample_exactly(self):
        y = np.concatenate([np.ones(50), np.zeros(20)])
        folds = _stratified_folds(y, 4, random.Random(2))
        allidx = sorted(int(i) for f in folds for i in f)
        assert allidx == list(range(70))


class TestNoLeakage:
    """The test the whole result rests on."""

    def test_pure_noise_at_the_real_imbalance_returns_chance(self):
        rng = np.random.default_rng(20260809)
        ai = _arm(600, TIMING_VARIANCE, rng=rng)
        scripted = _arm(32, TIMING_VARIANCE, rng=rng)

        res = evaluate(ai, scripted, TIMING_VARIANCE, band=None, **FAST)

        assert res["available"]
        # Both arms are drawn from the same distribution, so nothing is there.
        # Leakage (standardising on the pooled sample, or a null that does not
        # retrain) shows up here as an AUC comfortably above chance.
        assert res["auc"] == pytest.approx(0.5, abs=0.15), (
            f"noise produced AUC {res['auc']}: the pipeline is manufacturing signal"
        )
        assert res["auc_ci"]["lo"] < 0.5 < res["auc_ci"]["hi"], (
            "the CI on noise should straddle chance"
        )
        assert not res["beats_chance"]

    def test_the_permutation_null_sits_at_chance_on_separable_data(self):
        # Even when the true labels ARE separable, shuffling them must destroy
        # the signal. A null centred well above 0.5 means it is re-scoring a
        # model that saw the real labels.
        rng = np.random.default_rng(7)
        ai = _arm(300, TIMING_VARIANCE, rng=rng, loc=3.0)
        scripted = _arm(40, TIMING_VARIANCE, rng=rng, loc=0.0)

        res = evaluate(ai, scripted, TIMING_VARIANCE, band=None, **FAST)

        null = res["permutation_null"]
        assert null["available"]
        assert null["mean"] == pytest.approx(0.5, abs=0.15), (
            f"null mean {null['mean']} is not chance: the null is not retraining"
        )


class TestSeparableData:
    def test_a_real_separation_is_found(self):
        rng = np.random.default_rng(11)
        ai = _arm(300, TIMING_VARIANCE, rng=rng, loc=2.5)
        scripted = _arm(40, TIMING_VARIANCE, rng=rng, loc=0.0)

        res = evaluate(ai, scripted, TIMING_VARIANCE, band=None, **FAST)

        assert res["auc"] > 0.85
        assert res["beats_chance"]
        assert res["permutation_p"] < 0.05

    def test_accuracy_is_never_the_reported_metric(self):
        # At 19:1, always answering "agent" is 95% accurate and useless, so the
        # report must not carry an accuracy field that invites that reading.
        rng = np.random.default_rng(3)
        res = evaluate(
            _arm(200, TIMING_VARIANCE, rng=rng, loc=2.0),
            _arm(20, TIMING_VARIANCE, rng=rng),
            TIMING_VARIANCE, band=None, **FAST,
        )
        assert "accuracy" not in res


class TestDeterminism:
    def test_same_seed_same_answer(self):
        rng = np.random.default_rng(5)
        ai = _arm(200, TIMING_VARIANCE, rng=rng, loc=1.5)
        rng2 = np.random.default_rng(6)
        scripted = _arm(30, TIMING_VARIANCE, rng=rng2)

        a = evaluate(ai, scripted, TIMING_VARIANCE, band=None, seed=42, **FAST)
        b = evaluate(ai, scripted, TIMING_VARIANCE, band=None, seed=42, **FAST)

        assert a["auc"] == b["auc"]
        assert a["permutation_p"] == b["permutation_p"]
        assert a["auc_ci"] == b["auc_ci"]


class TestDegenerateFeatureHonesty:
    def test_a_constant_feature_on_one_arm_is_reported(self):
        # tool_sequence_entropy really is exactly 0.0 across the production
        # scripted arm, because that arm replays a fixed chain. A feature that
        # is constant on one class separates perfectly on this corpus and says
        # nothing about an adversary who varies it, so it must be surfaced.
        arm = {
            "iterations": [20, 20, 20],
            "features": {
                "tool_sequence_entropy": [0.0, 0.0, 0.0],
                "burstiness": [0.1, 0.2, 0.3],
            },
        }
        rep = zero_variance_report(arm, ["tool_sequence_entropy", "burstiness"], band=None)
        assert rep["tool_sequence_entropy"]["constant"] is True
        assert rep["tool_sequence_entropy"]["value"] == pytest.approx(0.0)
        assert rep["burstiness"]["constant"] is False


class TestCompare:
    def test_verdict_names_the_degenerate_features_and_leads_on_timing(self):
        rng = np.random.default_rng(13)
        ai = {
            "n": 200,
            "iterations": [20] * 200,
            "features": {
                **{f: rng.normal(2.0, 1.0, 200).tolist() for f in TIMING_VARIANCE},
                **{f: rng.normal(2.0, 1.0, 200).tolist() for f in STRUCTURAL},
            },
        }
        scripted = {
            "n": 30,
            "iterations": [20] * 30,
            "features": {
                **{f: rng.normal(0.0, 1.0, 30).tolist() for f in TIMING_VARIANCE},
                # constant on the scripted arm, mirroring the real corpus
                "tool_sequence_entropy": [0.0] * 30,
                "ptes_phase_coverage_ratio": rng.normal(0.0, 1.0, 30).tolist(),
                "payload_entropy_bits": rng.normal(0.0, 1.0, 30).tolist(),
            },
        }

        report = compare(
            {"ai": ai, "scripted": scripted}, band=None, **FAST
        )

        assert set(report["results"]) == {"all_six", "structural", "timing_variance"}
        verdict = report["verdict"]
        assert "tool_sequence_entropy" in verdict["degenerate_on_scripted_arm"]
        # The prose must not lead with the biggest number; it must lead with the
        # composite it is measured against and the timing-variance set.
        assert "0.522" in verdict["reading"]
        assert "upper bound" in verdict["reading"]
        assert verdict["composite_baseline"]["auc"] == 0.522

    def test_report_states_the_deployed_composite_it_is_measured_against(self):
        rng = np.random.default_rng(17)
        report = compare(
            {
                "ai": _arm(120, ALL_SIX, rng=rng, loc=1.0),
                "scripted": _arm(24, ALL_SIX, rng=rng),
            },
            band=None, **FAST,
        )
        base = report["verdict"]["composite_baseline"]
        assert base["ci"] == [0.448, 0.5923]
        assert "pbq1_h2_report.json" in base["source"]


class TestInsufficientData:
    def test_tiny_arms_are_refused_rather_than_reported(self):
        rng = np.random.default_rng(19)
        res = evaluate(
            _arm(5, TIMING_VARIANCE, rng=rng),
            _arm(3, TIMING_VARIANCE, rng=rng),
            TIMING_VARIANCE, band=None, **FAST,
        )
        assert res["available"] is False
        assert "too few" in res["reason"]
