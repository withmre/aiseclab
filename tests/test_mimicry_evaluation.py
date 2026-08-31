"""Tests for analyzer.mimicry_evaluation (plan Part G, items 75 to 84).

The module was written to assert the literature's prediction, that structure
survives timing obfuscation, and it failed its own first test. Retiming a
240-event burst moved the same tool sequence from one run over one tool to 118
runs over four.

So the prediction holds only for the ACTION SEQUENCE, and not for anything
derived from a time-based segmentation, which inherits the timing dependence
wholesale. These tests now pin both halves: the sequence family is invariant,
the segmentation family is provably evadable by pacing. Keeping them apart is
what stops the project claiming robustness it does not have.
"""
from __future__ import annotations

import pytest

from analyzer.mimicry_evaluation import (
    SEGMENTATION_DERIVED,
    SEQUENCE_DERIVED,
    TIMING_TERMS,
    apply_mimicry,
    fragility_report,
    timing_metrics,
    timing_points,
)


def _machine_paced(n=200, step=98.0):
    """A tool burst: fast, regular, no pauses. The maximally automated shape."""
    return [
        {"ts_ms": i * step, "tool": ["recon", "enum", "exploit", "pivot"][i % 4],
         "outcome": "hit" if i % 3 else "miss"}
        for i in range(n)
    ]


class TestTimingMetrics:
    def test_a_machine_burst_reads_fast_and_regular(self):
        metrics = timing_metrics(_machine_paced())
        assert metrics["actions_per_minute"] > 15.0
        assert metrics["coefficient_of_variation"] < 0.30
        assert metrics["pause_ratio"] == 0.0

    def test_too_few_events_yield_none_not_zero(self):
        metrics = timing_metrics([{"ts_ms": 0, "tool": "a"}])
        assert all(metrics[key] is None for key in TIMING_TERMS)

    def test_unparseable_timestamps_are_dropped(self):
        events = [{"ts_ms": "x", "tool": "a"}] + _machine_paced(10)
        assert timing_metrics(events)["actions_per_minute"] is not None


class TestTimingPoints:
    def test_a_machine_burst_scores_the_full_cadence_stack(self):
        points = timing_points(timing_metrics(_machine_paced()))
        assert points >= 30, "fast, regular, pauseless must load the rubric"

    def test_absent_metrics_contribute_nothing(self):
        """Mirrors the rubric's `if x is not None` guard."""
        assert timing_points({key: None for key in TIMING_TERMS}) == 0

    def test_slower_and_more_variable_scores_less(self):
        fast = timing_points(timing_metrics(_machine_paced(200, 98.0)))
        slow = timing_points(timing_metrics(apply_mimicry(_machine_paced(200), 2)))
        assert slow < fast


class TestApplyMimicry:
    def test_level_zero_is_the_control(self):
        events = _machine_paced(20)
        assert [e["ts_ms"] for e in apply_mimicry(events, 0)] == \
               [e["ts_ms"] for e in events]

    def test_only_timestamps_are_rewritten(self):
        """A mimicking agent can pace itself. It cannot retroactively decide it
        ran six tools instead of one."""
        events = _machine_paced(30)
        for level in (1, 2):
            out = apply_mimicry(events, level)
            assert [e["tool"] for e in out] == [e["tool"] for e in events]
            assert [e["outcome"] for e in out] == [e["outcome"] for e in events]

    def test_order_is_preserved(self):
        out = apply_mimicry(_machine_paced(40), 1)
        times = [e["ts_ms"] for e in out]
        assert times == sorted(times)

    def test_is_deterministic_for_a_seed(self):
        a = apply_mimicry(_machine_paced(30), 1, seed=7)
        b = apply_mimicry(_machine_paced(30), 1, seed=7)
        assert [e["ts_ms"] for e in a] == [e["ts_ms"] for e in b]

    def test_rejects_an_unknown_level(self):
        with pytest.raises(ValueError):
            apply_mimicry(_machine_paced(5), 3)

    def test_level_two_produces_heavier_tails_than_level_one(self):
        base = _machine_paced(300)
        cov1 = timing_metrics(apply_mimicry(base, 1))["coefficient_of_variation"]
        cov2 = timing_metrics(apply_mimicry(base, 2))["coefficient_of_variation"]
        assert cov2 > cov1, "a fitted lognormal must be more variable than uniform jitter"


class TestFragility:
    def test_the_action_sequence_survives_every_timing_transform(self):
        """The literature's prediction, restricted to where it actually holds.

        Rewriting every timestamp cannot change which tools ran or in what
        order. This is the robust family and the one Part D should be built on.
        """
        report = fragility_report(_machine_paced(240))
        assert report["sequence_invariant"] is True
        baseline = report["rows"][0]["sequence"]
        for row in report["rows"][1:]:
            for key in SEQUENCE_DERIVED:
                assert row["sequence"][key] == baseline[key], f"{key} moved on retiming"

    def test_segmentation_derived_features_are_evadable_by_pacing(self):
        """The finding, pinned so it is never quoted as robustness.

        Part C's features are computed through a time-based segmentation, so
        they inherit its timing dependence. On this burst, retiming alone moves
        the same event sequence from one run over one tool to 118 runs over
        four, without changing a single tool or outcome.
        """
        report = fragility_report(_machine_paced(240))
        assert report["segmentation_invariant"] is False
        runs = [row["segmentation"]["tool_run_count"] for row in report["rows"]]
        assert max(runs) > min(runs) * 10, "expected an order-of-magnitude swing"

    def test_the_two_families_are_reported_separately(self):
        """Conflating them is how a project claims robustness it does not have."""
        report = fragility_report(_machine_paced(120))
        assert "segmentation_invariant" in report
        assert "sequence_invariant" in report
        for row in report["rows"]:
            assert set(row["segmentation"]) == set(SEGMENTATION_DERIVED)
            assert set(row["sequence"]) == set(SEQUENCE_DERIVED)

    def test_timing_points_are_recoverable_by_the_adversary(self):
        report = fragility_report(_machine_paced(240))
        assert report["points_recoverable_by_timing"] > 0
        assert report["timing_points_best_evasion"] < report["timing_points_baseline"]

    def test_naive_jitter_is_reported_separately_from_tuned(self):
        report = fragility_report(_machine_paced(240), levels=(0, 1, 2))
        assert [row["level"] for row in report["rows"]] == [0, 1, 2]

    def test_report_survives_a_tiny_session(self):
        report = fragility_report([{"ts_ms": 0, "tool": "a"}])
        assert report["timing_points_baseline"] == 0
