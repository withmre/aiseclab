"""The S1 ladder rung reuses the frozen agency classifier; its own logic is the
verdict and the arm pull. The classifier itself is tested elsewhere, so these
guard the two things this script adds: an honest verdict and a matching snapshot
shape that keeps S1 isolated from the published S0 arm."""
from __future__ import annotations

import scripts.pbq1_ladder_report as ladder_report
from scripts.pbq1_ladder_report import (
    _verdict, _structural_reading, _adaptive_structural_verdict, build_report, PULL_FEATURES,
)
from analyzer.pbq1_agency_classifier import TIMING_VARIANCE, STRUCTURAL


def _row(auc, lo, hi, available=True):
    return {"auc": auc, "auc_ci": {"lo": lo, "hi": hi}, "available": available,
            "n_ai": 1229, "n_scripted": 12}


def _srow(auc, lo, hi, n_scripted=72):
    return {"auc": auc, "auc_ci": {"lo": lo, "hi": hi}, "available": True,
            "permutation_p": 0.00498, "n_ai": 1349, "n_scripted": n_scripted}


class TestTheVerdictReadsTheEvidence:
    def test_survives_when_s1_interval_clears_chance(self):
        v = _verdict(_row(0.86, 0.79, 0.92), _row(0.84, 0.72, 0.93))
        assert v["agency_survives"] is True
        assert "SURVIVES" in v["reading"]

    def test_collapses_when_s1_no_longer_excludes_chance(self):
        v = _verdict(_row(0.86, 0.79, 0.92), _row(0.55, 0.44, 0.66))
        assert v["agency_survives"] is False
        assert v["state"] == "collapses"
        assert "COLLAPSES" in v["reading"]

    def test_eroded_when_s1_above_chance_but_below_s0(self):
        # Lower bound between 0.5 and 0.6: above chance, but not agency-level.
        v = _verdict(_row(0.86, 0.79, 0.92), _row(0.66, 0.58, 0.74))
        assert v["agency_survives"] is None
        assert v["state"] == "eroded_underpowered"
        assert v["s1_excludes_chance"] is True
        assert "ERODES" in v["reading"]

    def test_unavailable_s1_is_reported_not_guessed(self):
        v = _verdict(_row(0.86, 0.79, 0.92), {"auc": None, "available": False,
                                              "reason": "too few sessions"})
        assert v["agency_survives"] is None
        assert "unavailable" in v["reading"]


class TestTheSnapshotStaysIsolatedAndMatched:
    def test_pull_features_are_the_classifier_timing_and_structural_set(self):
        # The pulled arm must carry the exact features the classifier reads, so
        # the S1 arm matches the frozen arm shape and no feature is silently None.
        # Both channels are load-bearing: the report reads timing and structural.
        for feat in TIMING_VARIANCE + STRUCTURAL:
            assert feat in PULL_FEATURES

    def test_s1_pull_targets_the_isolated_actor_type(self):
        # The pull must read scripted_s1, never scripted, so it cannot touch the
        # published S0 arm.
        import inspect
        from scripts import pbq1_ladder_report
        src = inspect.getsource(pbq1_ladder_report.pull)
        assert '_pull_arm(conn, "scripted_s1")' in src
        # S0 is read from the frozen file, never queried, so the pull cannot
        # re-derive or perturb the published S0 arm.
        assert '_pull_arm(conn, "scripted")' not in src


class TestTheStructuralChannelIsReadAsProvenanceNotAgency:
    """The structural set separates more strongly than timing, but S1 shuffles
    order and payloads while the structural estimators are order-independent, so
    it is a weak control there. The report must say so, not sell it as a second
    agency result."""

    def test_it_reports_both_arms_and_both_erosions(self):
        r = _structural_reading(
            _srow(0.9825, 0.976, 0.9882),
            _srow(0.9575, 0.9479, 0.9667, n_scripted=144),
            _row(0.86, 0.79, 0.92), _row(0.78, 0.71, 0.85))
        assert r["struct_ai_vs_s0_auc"] == 0.9825
        assert r["struct_ai_vs_s1_auc"] == 0.9575
        assert r["struct_erosion"] == 0.025
        assert r["timing_erosion"] == 0.08

    def test_the_reading_refuses_to_call_it_a_second_agency_result(self):
        r = _structural_reading(
            _srow(0.98, 0.97, 0.99),
            _srow(0.96, 0.95, 0.97, n_scripted=144),
            _row(0.86, 0.79, 0.92), _row(0.78, 0.71, 0.85))
        low = r["reading"].lower()
        assert "not a second agency result" in low
        assert "weak control" in low
        assert "order-independent" in low
        # It must point at the adaptive rung as the real structural test.
        assert "adaptive" in low

    def test_build_report_carries_both_channels(self, monkeypatch):
        # Feed fixed channel rows so the test does not run the slow classifier.
        def fake_channels(ai, scripted, **kw):
            return {"timing_variance": _row(0.8, 0.7, 0.9),
                    "structural": _srow(0.97, 0.96, 0.98)}
        monkeypatch.setattr(ladder_report, "_channels", fake_channels)
        rep = build_report({"ai": {}, "scripted_s0": {}, "scripted_s1": {}})
        assert set(rep) >= {"timing_ai_vs_s0", "timing_ai_vs_s1",
                            "structural_ai_vs_s0", "structural_ai_vs_s1",
                            "verdict", "structural_channel"}
        assert rep["structural_ai_vs_s1"]["auc"] == 0.97
        assert rep["structural_channel"]["struct_ai_vs_s1_auc"] == 0.97


class TestTheAdaptiveStructuralVerdict:
    """The S2 rung reads the structural channel across S0/S1/S2. Invariance means
    the separation is the shared fixed vocabulary (provenance), not the script's
    sequencing; a collapse would mean it was sequencing. The verdict must never
    call the structural channel agency or planning."""

    def test_it_survives_and_reads_invariance_as_provenance(self):
        v = _adaptive_structural_verdict(
            _srow(0.9825, 0.976, 0.9882),
            _srow(0.9575, 0.9479, 0.9667, n_scripted=144),
            _srow(0.9848, 0.979, 0.9902, n_scripted=120),
            {"auc": None}, {"auc": None})   # timing unavailable for S2
        assert v["survives"] is True and v["state"] == "survives"
        low = v["reading"].lower()
        assert "provenance" in low and "vocabulary" in low and "sequencing" in low
        # It must not claim agency for the structural channel, and after the
        # fifth external review it must not claim provenance for it either. The
        # invariance across S0, S1 and S2 licenses an inference, not a result:
        # all three arms draw from a repertoire written in advance, so the
        # reading has to name itself as an inference and name the arm that
        # would identify it.
        assert "rather than on planning" in low
        assert "an inference" in low
        # The reading must name itself an inference and name the arm that would
        # identify it, without asserting that arm's run state. It used to end on
        # "has not been run", which the ladder does not measure and which went
        # stale the day the open-vocabulary arm ran (2026-08-18); the reading now
        # points at that control instead of dating its absence.
        assert "is not identified" in low
        assert "open-vocabulary control" in low
        assert "has not been run" not in low
        assert "unavailable for s2" in v["timing_consistency"].lower()

    def test_it_collapses_when_the_adaptive_arm_closes_the_gap(self):
        v = _adaptive_structural_verdict(
            _srow(0.98, 0.97, 0.99), _srow(0.96, 0.95, 0.97),
            _srow(0.55, 0.46, 0.64), {"auc": None}, {"auc": None})
        assert v["survives"] is False and v["state"] == "collapses"
        assert "sequencing" in v["reading"].lower()

    def test_an_unavailable_s2_arm_is_reported_not_guessed(self):
        v = _adaptive_structural_verdict(
            _srow(0.98, 0.97, 0.99), _srow(0.96, 0.95, 0.97),
            {"auc": None, "available": False, "reason": "too few sessions"},
            {"auc": None}, {"auc": None})
        assert v["state"] == "unavailable"
        assert "unavailable" in v["reading"].lower()
