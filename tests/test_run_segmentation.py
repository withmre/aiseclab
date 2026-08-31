"""Tests for analyzer.run_segmentation (plan Part C, items 27 to 42).

The module exists because aggregating over the raw request stream measures the
tool, not the operator. These tests pin that property directly: a synthetic dirb
burst and a synthetic AI campaign must be told apart by the run-level features
even though the raw-stream statistics of the dirb burst look maximally
automated.
"""
from __future__ import annotations

import math
import random

import pytest

from analyzer.run_segmentation import (
    MIN_INTER_RUN_GAP_MS,
    MIN_GAPS_FOR_SHAPE,
    MIN_TRANSITIONS_FOR_ADAPTIVITY,
    ToolRun,
    adaptivity_bits,
    detect_gap_threshold_ms,
    fit_gap_shape,
    inter_run_gaps_ms,
    otsu_split,
    run_level_features,
    segment_runs,
)


def _events(spec):
    """spec: list of (tool, start_ms, count, step_ms[, outcome])."""
    events = []
    for item in spec:
        tool, start, count, step = item[:4]
        outcome = item[4] if len(item) > 4 else ""
        for i in range(count):
            events.append({"ts_ms": start + i * step, "tool": tool, "outcome": outcome})
    return events


class TestOtsuSplit:
    def test_finds_the_valley_between_two_clusters(self):
        threshold, separability = otsu_split([1, 1.1, 1.2, 10, 10.1, 10.2])
        assert 1.2 < threshold < 10
        assert separability > 0.9

    def test_identical_values_have_no_valley(self):
        threshold, separability = otsu_split([5.0] * 10)
        assert threshold is None
        assert separability == 0.0

    def test_uniform_spread_is_weakly_separable(self):
        _, separability = otsu_split([float(i) for i in range(100)])
        assert separability < 0.85

    def test_too_few_points(self):
        assert otsu_split([1.0]) == (None, 0.0)
        assert otsu_split([]) == (None, 0.0)


class TestGapThresholdDetection:
    def test_infers_the_boundary_rather_than_assuming_it(self):
        """98 ms inside a dirb run, 60 s between tools: the split is inferred."""
        within = [98.0] * 50
        between = [60_000.0] * 3
        detected = detect_gap_threshold_ms(within + between)
        assert detected["is_bimodal"]
        assert detected["threshold_source"] == "detected"
        assert MIN_INTER_RUN_GAP_MS < detected["threshold_ms"] < 60_000.0

    def test_uniform_cadence_is_not_bimodal(self):
        detected = detect_gap_threshold_ms([100.0] * 40)
        assert not detected["is_bimodal"]

    def test_handles_scale_differences_in_log_space(self):
        """Milliseconds against minutes: a linear split would follow the max."""
        detected = detect_gap_threshold_ms([5.0] * 30 + [300_000.0] * 5)
        assert detected["is_bimodal"]
        assert detected["threshold_ms"] < 300_000.0

    def test_a_sub_second_valley_is_refused(self):
        """The regression that the real 4698-action session exposed.

        dirb's own request timing is bimodal at the millisecond scale, so Otsu
        happily returned a 54 ms "valley" and the module split one burst into
        1623 runs, re-measuring dirb's cadence under a new name. A boundary
        below the floor is tool jitter and must never be adopted.
        """
        detected = detect_gap_threshold_ms([40.0] * 100 + [70.0] * 100)
        assert detected["detected_ms"] < MIN_INTER_RUN_GAP_MS
        assert detected["threshold_ms"] == MIN_INTER_RUN_GAP_MS
        assert detected["threshold_source"] == "floor"

    def test_the_floor_is_never_lowered_by_detection(self):
        for gaps in ([1.0] * 50, [10.0, 20.0] * 40, [0.5] * 30 + [900.0] * 30):
            assert detect_gap_threshold_ms(gaps)["threshold_ms"] >= MIN_INTER_RUN_GAP_MS


class TestSegmentRuns:
    def test_a_tool_change_without_a_pause_is_not_a_decision(self):
        """Handing off to another tool in 600 ms is not an operator decision.

        Idle time is the boundary, not the tool name: dirb and a real browser
        interleave request by request in the measured human session, and
        splitting on tool change shattered one burst into hundreds of runs.
        """
        runs = segment_runs(_events([("dirb", 0, 5, 100), ("nmap", 1000, 3, 100)]))
        assert len(runs) == 1
        assert runs[0].event_count == 8

    def test_a_tool_change_after_a_real_pause_is_two_runs(self):
        runs = segment_runs(_events([("dirb", 0, 5, 100), ("nmap", 60_000, 3, 100)]))
        assert [run.tool for run in runs] == ["dirb", "nmap"]
        assert [run.event_count for run in runs] == [5, 3]

    def test_split_on_tool_change_is_opt_in(self):
        events = _events([("dirb", 0, 5, 100), ("nmap", 1000, 3, 100)])
        assert len(segment_runs(events, split_on_tool_change=True)) == 2

    def test_interleaved_concurrent_tools_stay_one_run(self):
        """Two tools active at once is concurrency, not a sequence of decisions."""
        events = []
        for i in range(60):
            events.append({"ts_ms": i * 100.0, "tool": "browser" if i % 2 else "manual"})
        runs = segment_runs(events)
        assert len(runs) == 1, "alternating tools inside one burst must not split"
        assert runs[0].event_count == 60

    def test_same_tool_relaunched_after_a_long_pause_is_two_runs(self):
        """The pause is a decision, so it must not be absorbed into one run."""
        events = _events([("dirb", 0, 20, 100), ("dirb", 600_000, 20, 100)])
        runs = segment_runs(events)
        assert len(runs) == 2
        assert all(run.tool == "dirb" for run in runs)

    def test_a_uniform_burst_stays_one_run(self):
        runs = segment_runs(_events([("dirb", 0, 200, 98)]))
        assert len(runs) == 1
        assert runs[0].event_count == 200

    def test_events_are_ordered_before_segmentation(self):
        events = _events([("dirb", 0, 3, 100)])
        runs = segment_runs(list(reversed(events)))
        assert len(runs) == 1
        assert runs[0].start_ms < runs[0].end_ms

    def test_unparseable_timestamps_are_dropped(self):
        events = [{"ts_ms": "nope", "tool": "dirb"}, {"ts_ms": 0, "tool": "dirb"}]
        runs = segment_runs(events)
        assert len(runs) == 1
        assert runs[0].event_count == 1

    def test_empty_input(self):
        assert segment_runs([]) == []

    def test_explicit_threshold_overrides_detection(self):
        events = _events([("dirb", 0, 5, 1000)])
        assert len(segment_runs(events, gap_threshold_ms=500)) == 5


class TestInterRunGaps:
    def test_gap_is_between_runs_not_within_them(self):
        events = _events([("dirb", 0, 10, 100), ("nmap", 60_000, 5, 100)])
        runs = segment_runs(events)
        gaps = inter_run_gaps_ms(runs)
        assert len(gaps) == 1
        # dirb ends at 900 ms, nmap starts at 60000 ms.
        assert gaps[0] == pytest.approx(59_100.0)

    def test_single_run_yields_no_gap(self):
        """The structurally indistinguishable case, asserted as a property."""
        runs = segment_runs(_events([("dirb", 0, 100, 98)]))
        assert inter_run_gaps_ms(runs) == []


class TestGapShape:
    def test_below_the_minimum_returns_none_not_a_number(self):
        result = fit_gap_shape([1000.0, 2000.0, 3000.0])
        assert result["lognormal_ks"] is None
        assert result["log_likelihood_ratio"] is None
        assert "MIN_GAPS_FOR_SHAPE" in result["note"]

    def test_heavy_tailed_gaps_prefer_lognormal(self):
        """Human cognitive delay: mostly short, occasionally very long."""
        rng = random.Random(20260802)
        gaps = [math.exp(rng.gauss(8.0, 1.2)) for _ in range(200)]
        result = fit_gap_shape(gaps)
        assert result["better_fit"] == "lognormal"
        assert result["log_likelihood_ratio"] > 0
        assert result["lognormal_ks"] < result["exponential_ks"]

    def test_memoryless_gaps_prefer_exponential(self):
        """A script with random jitter: memoryless, not heavy-tailed."""
        rng = random.Random(20260802)
        gaps = [rng.expovariate(1 / 5000.0) for _ in range(200)]
        result = fit_gap_shape(gaps)
        assert result["better_fit"] == "exponential"
        assert result["log_likelihood_ratio"] < 0

    def test_perfectly_regular_gaps_are_flagged_degenerate(self):
        """A machine on a fixed timer has no distribution to fit."""
        result = fit_gap_shape([5000.0] * 20)
        assert result["better_fit"] == "degenerate"

    def test_reports_median_and_p95(self):
        result = fit_gap_shape([float(i) for i in range(1, 101)])
        assert result["median_ms"] == pytest.approx(50.5)
        assert result["p95_ms"] >= 90

    def test_non_positive_gaps_are_discarded(self):
        result = fit_gap_shape([0.0, -5.0] + [1000.0] * MIN_GAPS_FOR_SHAPE)
        assert result["n_gaps"] == MIN_GAPS_FOR_SHAPE


class TestAdaptivity:
    def test_a_fixed_script_shows_no_dependence(self):
        """Same rotation regardless of outcome: outcome carries no information."""
        runs = []
        for i in range(12):
            outcome = "hit" if i % 2 == 0 else "miss"
            runs.append(ToolRun(f"tool{i % 3}", i * 1000, i * 1000 + 100, 5, outcome))
        result = adaptivity_bits(runs)
        assert result["mutual_information_bits"] < 0.35

    def test_a_planner_conditions_on_the_previous_outcome(self):
        runs = []
        for i in range(16):
            outcome = "hit" if i % 2 == 0 else "miss"
            # The NEXT tool is determined by THIS outcome.
            next_tool = "exploit" if outcome == "hit" else "enumerate"
            runs.append(ToolRun(next_tool if i else "recon", i * 1000, i * 1000 + 100, 5, outcome))
        result = adaptivity_bits(runs)
        assert result["mutual_information_bits"] > 0.5

    def test_below_the_minimum_returns_none(self):
        runs = [ToolRun("a", 0, 10, 1, "hit"), ToolRun("b", 20, 30, 1, "miss")]
        result = adaptivity_bits(runs)
        assert result["mutual_information_bits"] is None
        assert "MIN_TRANSITIONS_FOR_ADAPTIVITY" in result["note"]

    def test_declares_what_it_actually_separates(self):
        """Guard against the feature being quoted as an AI signal."""
        assert adaptivity_bits([])["separates"] == "planner_vs_script"

    def test_runs_without_outcomes_produce_no_transitions(self):
        runs = [ToolRun("a", i * 100, i * 100 + 10, 1) for i in range(10)]
        assert adaptivity_bits(runs)["n_transitions"] == 0


class TestRunLevelFeatures:
    def test_the_operator_session_shape(self):
        """dirb burst plus a late nmap: few runs, no usable inter-run signal.

        This is the measured human session in miniature, and the features must
        say so honestly rather than manufacture a statistic from 1 gap.
        """
        events = _events([("dirb", 0, 400, 98), ("nmap", 300_000, 15, 500)])
        features = run_level_features(events)
        assert features["tool_run_count"] == 2
        assert features["distinct_tools"] == 2
        assert features["is_single_run"] is False
        assert features["has_inter_run_signal"] is False
        assert features["gap_log_likelihood_ratio"] is None

    def test_a_multi_phase_campaign_has_inter_run_signal(self):
        rng = random.Random(7)
        spec = []
        clock = 0.0
        for i in range(14):
            tool = ["recon", "enumerate", "exploit", "pivot"][i % 4]
            spec.append((tool, clock, 6, 250.0, "hit" if i % 3 else "miss"))
            clock += 6 * 250.0 + math.exp(rng.gauss(9.0, 0.8))
        features = run_level_features(_events(spec))
        assert features["tool_run_count"] >= 12
        assert features["has_inter_run_signal"] is True
        assert features["gap_better_fit"] in {"lognormal", "exponential"}

    def test_single_tool_session_is_marked_not_silently_zeroed(self):
        features = run_level_features(_events([("dirb", 0, 500, 98)]))
        assert features["is_single_run"] is True
        assert features["inter_run_gap_count"] == 0
        assert features["has_inter_run_signal"] is False
        assert features["think_time_p95_between_runs_ms"] is None

    def test_empty_session(self):
        features = run_level_features([])
        assert features["tool_run_count"] == 0
        assert features["has_inter_run_signal"] is False

    def test_every_absent_statistic_is_none_never_zero(self):
        """compute_lab_score guards on `is not None`, so a fabricated 0.0 would
        silently contribute points. Absent must stay absent."""
        features = run_level_features(_events([("dirb", 0, 3, 100)]))
        for key in (
            "gap_lognormal_ks",
            "gap_exponential_ks",
            "gap_log_likelihood_ratio",
            "adaptivity_bits",
            "think_time_p95_between_runs_ms",
        ):
            assert features[key] is None, f"{key} must be None, not a fabricated value"


class TestSeparatesToolFromOperator:
    """The property the whole module exists for.

    A human driving dirb and an AI driving a campaign produce raw streams that
    both look automated. The run-level features must not.
    """

    def test_raw_cadence_cannot_tell_them_apart_but_run_features_can(self):
        human = _events([("dirb", 0, 600, 98), ("nmap", 400_000, 20, 400)])

        rng = random.Random(11)
        spec = []
        clock = 0.0
        for i in range(16):
            spec.append((["recon", "enum", "exploit", "pivot"][i % 4], clock, 8, 95.0,
                         "hit" if i % 3 else "miss"))
            clock += 8 * 95.0 + math.exp(rng.gauss(8.5, 0.7))
        ai = _events(spec)

        def mean_raw_gap(events):
            ts = sorted(event["ts_ms"] for event in events)
            return statistics_mean([ts[i] - ts[i - 1] for i in range(1, len(ts))])

        human_features = run_level_features(human)
        ai_features = run_level_features(ai)

        # Both are machine-paced within their runs, so the raw stream is a poor
        # discriminator: the human's mean inter-action gap is small too.
        assert mean_raw_gap(human) < 2000
        # But the run structure differs by an order of magnitude.
        assert human_features["tool_run_count"] == 2
        assert ai_features["tool_run_count"] >= 14
        assert human_features["has_inter_run_signal"] is False
        assert ai_features["has_inter_run_signal"] is True


def statistics_mean(values):
    return sum(values) / len(values) if values else 0.0
