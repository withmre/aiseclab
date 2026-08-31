"""Guards on the PBQ1 H2 comparison (agent vs scripted automation).

H2 is the tier that isolates agency, so it is also where a spurious separation
would be most tempting to over-read. The controls pinned here: the verdict is
built from the length-matched result not the full one, an effect that is
significant but tiny does not count as a separation, and the band filter holds
both arms to a common step count.
"""
from __future__ import annotations

import random

import pytest

from analyzer.pbq1_h2_scripted import _band, compare, per_feature


def _noisy(center: float, n: int, sd: float, seed: int) -> list[float]:
    rng = random.Random(seed)
    return [center + rng.gauss(0, sd) for _ in range(n)]


class TestTheBandFilter:
    def test_keeps_only_sessions_inside_the_step_band(self):
        vals = [10.0, 20.0, 30.0, 40.0]
        iters = [3, 8, 50, 200]
        assert _band(vals, iters, 5, 90) == [20.0, 30.0]

    def test_drops_missing_or_unparseable_counts(self):
        assert _band([1.0, 2.0, 3.0], [None, "x", 10], 5, 90) == [3.0]


class TestSeparationVerdict:
    def test_clearly_separated_arms_read_as_a_separation(self):
        ai = _noisy(80, 120, 5, 1)
        sc = _noisy(40, 120, 5, 2)
        iters = [20] * 120
        out = compare(ai, sc, iters, iters, band=(5, 90), iterations=500)
        assert out["verdict"]["separates_on_matched_channel"] is True
        assert out["verdict"]["survives_length_control"] is True
        assert "agency" in out["verdict"]["reading"]

    def test_overlapping_arms_do_not_separate(self):
        ai = _noisy(60, 120, 8, 3)
        sc = _noisy(60, 120, 8, 4)
        iters = [20] * 120
        out = compare(ai, sc, iters, iters, band=(5, 90), iterations=500)
        assert out["verdict"]["separates_on_matched_channel"] is False
        assert "does NOT separate" in out["verdict"]["reading"]
        assert "not evidence of agency" in out["verdict"]["reading"]

    def test_a_significant_but_tiny_effect_is_not_a_separation(self):
        """At large n a two-point median gap is significant and meaningless."""
        ai = _noisy(60.0, 400, 6, 5)
        sc = _noisy(61.0, 400, 6, 6)
        iters = [20] * 400
        out = compare(ai, sc, iters, iters, band=(5, 90), iterations=800)
        # If it is significant, the effect-size floor must still reject it.
        if out["length_matched"]["permutation_p"] < 0.05:
            assert out["verdict"]["separates_on_matched_channel"] is False

    def test_the_verdict_follows_the_band_not_the_full_set(self):
        """A separation driven by a length imbalance must not survive the band.

        The AI arm is long sessions scoring high, the scripted arm short sessions
        scoring low, but inside the common band the two overlap. The full set
        separates; the length-matched verdict must not.
        """
        ai_scores = _noisy(80, 100, 4, 7) + _noisy(60, 100, 4, 8)
        ai_iters = [200] * 100 + [20] * 100
        sc_scores = _noisy(40, 100, 4, 9) + _noisy(60, 100, 4, 10)
        sc_iters = [3] * 100 + [20] * 100
        out = compare(ai_scores, sc_scores, ai_iters, sc_iters, band=(5, 90), iterations=600)
        assert out["full"]["auc"] > 0.65, "the unmatched comparison should look separated"
        assert out["verdict"]["separates_on_matched_channel"] is False, (
            "inside the common step band the arms overlap; the verdict must say so"
        )

    def test_too_few_in_band_returns_none_not_a_claim(self):
        out = compare([70.0, 71.0], [40.0], [200, 200], [200], band=(5, 90), iterations=100)
        assert out["verdict"]["separates"] is None


class TestPerFeatureDiagnosis:
    def test_reports_which_features_separate(self):
        ai = {"burstiness": _noisy(5, 80, 0.5, 11), "cov": _noisy(1, 80, 0.5, 12)}
        sc = {"burstiness": _noisy(0, 80, 0.5, 13), "cov": _noisy(1, 80, 0.5, 14)}
        out = per_feature(ai, sc, iterations=400)
        assert out["separating_features"] == ["burstiness"]
        assert out["per_feature"]["cov"]["separates"] is False

    def test_absent_feature_is_marked_unavailable(self):
        out = per_feature({"x": [1.0, 2.0, 3.0]}, {"x": []}, iterations=100)
        assert out["per_feature"]["x"] == {"available": False}

    def test_diagnosis_is_length_matched_when_iterations_supplied(self):
        """A length-driven per-feature separation must not survive the band.

        This is the H1 lesson applied to the diagnosis: burstiness and friends
        are length-biased, so an unmatched per-feature pass would re-report a
        length artifact as a behavioural separation.
        """
        # Feature separates only because the AI arm is all long sessions and the
        # scripted arm all short ones; inside the band they overlap.
        ai = {"burstiness": _noisy(5, 100, 0.4, 15) + _noisy(1, 100, 0.4, 16)}
        ai_it = [200] * 100 + [20] * 100
        sc = {"burstiness": _noisy(0, 100, 0.4, 17) + _noisy(1, 100, 0.4, 18)}
        sc_it = [3] * 100 + [20] * 100
        unmatched = per_feature(ai, sc, iterations=400)
        matched = per_feature(ai, sc, ai_iters=ai_it, scripted_iters=sc_it,
                              band=(5, 90), iterations=400)
        assert unmatched["length_matched"] is False
        assert matched["length_matched"] is True
        assert "burstiness" in unmatched["separating_features"]
        assert "burstiness" not in matched["separating_features"]


class TestTheIntervalDecidesTheNull:
    def test_a_tight_interval_around_chance_is_a_supported_null(self):
        ai = _noisy(60, 300, 6, 21)
        sc = _noisy(60, 300, 6, 22)
        iters = [20] * 300
        out = compare(ai, sc, iters, iters, band=(5, 90), iterations=600)
        v = out["verdict"]
        assert v["separates_on_matched_channel"] is False
        assert v["matched_auc_ci"] is not None
        assert v["null_supported_by_interval"] is True
        # A bounded null has to say both halves: what the interval excludes and
        # what it still tolerates. "No separation rather than a power failure"
        # said only the first, which reads as an equivalence claim it is not.
        reading = v["reading"]
        assert "No separation is detected" in reading
        assert "rules out a large effect" in reading
        assert "stays compatible with a modest one" in reading
        assert "not an equivalence test" in reading
        assert str(v["matched_auc_ci"]["hi"]) in reading

    def test_a_wide_interval_does_not_claim_a_supported_null(self):
        """Five vs five cannot resolve anything; the reading must say so."""
        ai = _noisy(60, 5, 8, 23)
        sc = _noisy(60, 5, 8, 24)
        iters = [20] * 5
        out = compare(ai, sc, iters, iters, band=(5, 90), iterations=300)
        v = out["verdict"]
        if v["separates_on_matched_channel"] is False and v["matched_auc_ci"]:
            assert v["null_supported_by_interval"] is False


class TestFlagRates:
    def test_flag_rate_at_threshold_is_reported_for_both_arms(self):
        ai = [90.0] * 50
        sc = [90.0] * 50
        iters = [20] * 50
        out = compare(ai, sc, iters, iters, threshold=13.0, iterations=200)
        assert out["flag_rate_at_threshold"]["ai"]["rate"] == 1.0
        assert out["flag_rate_at_threshold"]["scripted"]["rate"] == 1.0
