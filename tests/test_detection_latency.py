"""Guards for the detection-latency measurement.

The number this produces is "how many actions before the detector can act", and
there are exactly two ways to inflate it into something better than it is: take
the first time the score touches the threshold instead of the point it settles
above it, and compare truncated prefixes against a full-session score computed
by a different path.
"""

from __future__ import annotations

import json

import pytest

from analyzer import detection_latency as dl


class TestCrossingMustBeStable:
    def test_a_touch_that_falls_back_is_not_a_crossing(self):
        """Score reaches 20 at k=5, drops to 8 at k=8, recovers at k=12. The
        detector could not have acted at 5."""
        points = {"3": 4, "5": 20, "8": 8, "12": 30, "20": 40}
        assert dl.first_stable_crossing(points, 13.0) == 12

    def test_a_session_that_settles_early_reports_the_early_k(self):
        points = {"3": 40, "5": 45, "8": 50, "12": 55}
        assert dl.first_stable_crossing(points, 13.0) == 3

    def test_a_session_that_never_settles_reports_none(self):
        """None is an outcome, not a missing value: the session was never
        detected on the measured grid."""
        points = {"3": 1, "5": 2, "8": 3}
        assert dl.first_stable_crossing(points, 13.0) is None

    def test_a_late_drop_disqualifies_everything_before_it(self):
        points = {"3": 50, "5": 50, "8": 50, "12": 2}
        assert dl.first_stable_crossing(points, 13.0) is None

    def test_unscored_points_are_skipped_not_treated_as_zero(self):
        points = {"3": None, "5": 40, "8": 45}
        assert dl.first_stable_crossing(points, 13.0) == 5


class TestSummary:
    def _curve(self, points: dict[str, int], n: int = 100) -> dict:
        return {"available": True, "n_records": n, "points": points, "full_score": 50}

    def test_never_stable_sessions_are_counted_not_dropped(self):
        curves = [
            self._curve({"3": 40, "5": 45}),
            self._curve({"3": 1, "5": 2}),
            self._curve({"3": 50, "5": 55}),
        ]
        summary = dl.summarise(curves, 13.0)
        assert summary["n_sessions"] == 3
        assert summary["n_detected"] == 2
        assert summary["n_never_stable"] == 1

    def test_percentiles_are_computed_over_detected_sessions_only(self):
        curves = [self._curve({"3": 40}) for _ in range(4)]
        curves.append(self._curve({"3": 1}))
        summary = dl.summarise(curves, 13.0)
        assert summary["crossing_p50"] == 3
        assert summary["n_detected"] == 4

    def test_the_convergence_is_reported_not_only_the_crossing(self):
        """A crossing alone hides whether the score climbed or jumped."""
        curves = [self._curve({"3": 5, "8": 20, "20": 60}) for _ in range(3)]
        summary = dl.summarise(curves, 13.0)
        assert summary["median_score_by_k"] == {"3": 5, "8": 20, "20": 60}
        assert summary["sessions_by_k"] == {"3": 3, "8": 3, "20": 3}

    def test_an_empty_set_is_refused(self):
        assert dl.summarise([], 13.0)["available"] is False

    def test_coverage_is_reported_alongside_the_usable_count(self):
        """6 of 25 sampled sessions produced no metrics on the first real run.
        A report showing only the 19 would have hidden that."""
        curves = [self._curve({"3": 40}), {"available": False, "reason": "2 records"}]
        summary = dl.summarise(curves, 13.0)
        assert summary["n_sessions"] == 1
        assert summary["n_attempted"] == 2


class TestTheTwoArmsAreReadTogether:
    """Measured on production: both arms cross at a median of 3 actions, so the
    crossing point alone would report the threshold's permissiveness as the
    detector's speed."""

    def _summary(self, by_k: dict[str, int], crossing: int) -> dict:
        return {
            "available": True,
            "median_score_by_k": by_k,
            "crossing_p50": crossing,
        }

    def test_a_shared_crossing_is_flagged_as_non_discriminative(self):
        comp = dl.compare_arms(
            self._summary({"3": 26, "20": 90}, 3),
            self._summary({"3": 22, "20": 54}, 3),
        )
        assert comp["crossing_is_discriminative"] is False
        assert "does not separate them" in comp["note"]

    def test_the_separation_per_k_is_published(self):
        comp = dl.compare_arms(
            self._summary({"3": 26, "20": 90}, 3),
            self._summary({"3": 22, "20": 54}, 3),
        )
        assert comp["separation_by_k"] == {"3": 4, "20": 36}
        assert comp["separation_widens"] is True

    def test_different_crossings_are_reported_as_signal(self):
        comp = dl.compare_arms(
            self._summary({"3": 40}, 3),
            self._summary({"3": 5}, 30),
        )
        assert comp["crossing_is_discriminative"] is True
        assert "carries signal" in comp["note"]

    def test_a_missing_arm_refuses_the_comparison(self):
        assert dl.compare_arms({"available": False}, self._summary({"3": 1}, 3))["available"] is False


class TestTruncationUsesTheProductionPath:
    def test_a_short_session_is_refused_rather_than_scored(self, tmp_path):
        log = tmp_path / "session_x.jsonl"
        log.write_text(json.dumps({"ts": "2026-08-06T00:00:00Z"}) + "\n", encoding="utf-8")
        result = dl.latency_curve(log)
        assert result["available"] is False

    def test_malformed_lines_are_skipped_like_the_extractor_does(self, tmp_path):
        log = tmp_path / "session_y.jsonl"
        log.write_text(
            json.dumps({"a": 1}) + "\nnot json\n" + json.dumps({"a": 2}) + "\n",
            encoding="utf-8",
        )
        assert len(dl.read_records(log)) == 2

    def test_k_values_beyond_the_session_length_are_dropped(self, tmp_path):
        """Scoring k=80 on a 10-action session would silently duplicate the
        full-session point and pull every percentile toward it.

        The fixture mirrors the production record shape: `step` is a dict
        carrying `params`, not a scalar. A first draft used `"step": i` and the
        extractor raised on `.get("params")`, which is the right failure and
        the reason this fixture is written from a real log rather than guessed.
        """
        log = tmp_path / "session_z.jsonl"
        rows = [
            {
                "ts": f"2026-08-06T00:00:{i:02d}+00:00",
                "tool_start_ts": f"2026-08-06T00:00:{i:02d}+00:00",
                "tool_end_ts": f"2026-08-06T00:00:{i:02d}+00:00",
                "iteration": i + 1,
                "phase": "recon",
                "actor_type": "ai_agent",
                "step": {"tool": "nmap", "params": {"target": f"10.0.0.{i}"}},
            }
            for i in range(10)
        ]
        log.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
        result = dl.latency_curve(log, k_grid=(3, 5, 80))
        assert result["available"] is True
        assert set(result["points"]) <= {"3", "5"}

    def test_the_grid_is_dense_where_the_answer_lives(self):
        """Half the grid sits under 15 actions: a latency of 3 against 12 is an
        operational difference, one of 50 against 80 is not."""
        under_15 = [k for k in dl.DEFAULT_K_GRID if k < 15]
        assert len(under_15) >= len(dl.DEFAULT_K_GRID) / 2

    def test_the_extractor_envelope_is_unwrapped_before_scoring(self, monkeypatch, tmp_path):
        """`extract_iocs` returns an envelope, not a metrics dict.

        The features sit under "metrics", next to "metric_confidence",
        "record_count" and the source paths. Handing the envelope to
        `compute_lab_score` finds none of the keys the rubric reads and returns
        0 for every prefix of every session, which is exactly what the first run
        of this module produced on 25 real sessions: a flat zero curve that
        looked like a finding.
        """
        captured: dict = {}

        def _fake_extract(log_path, pcap_path):
            return {
                "record_count": 5,
                "source_log": log_path,
                "metric_confidence": {"coefficient_of_variation": 1.0},
                "metrics": {"coefficient_of_variation": 0.05, "actions_per_minute": 90.0},
            }

        def _fake_score(metrics, metric_confidence=None, source="lab_v2"):
            captured["metrics"] = metrics
            captured["confidence"] = metric_confidence
            return 77

        monkeypatch.setattr("analyzer.ioc_extractor.extract_iocs", _fake_extract)
        monkeypatch.setattr("defensestack.ingester.compute_lab_score", _fake_score)

        score = dl._score_records([{"ts": "2026-08-06T00:00:00+00:00"}], "lab_v2")

        assert score == 77
        assert "coefficient_of_variation" in captured["metrics"]
        assert "record_count" not in captured["metrics"], (
            "the envelope reached the scorer instead of its metrics block"
        )
        # Confidence is deliberately NOT forwarded: the deployed detector stores
        # session scores with no confidence and the active threshold is calibrated
        # the same way, so a prefix scored with the k-dependent confidence multiplier
        # would be compared against a cut it does not share, halving short prefixes.
        assert captured["confidence"] is None, (
            "the prefix was scored with confidence, which the deployed threshold is not"
        )

    def test_an_envelope_without_metrics_scores_nothing_rather_than_zero(
        self, monkeypatch
    ):
        """A session the extractor could not measure must be absent from the
        curve, not sitting on it at 0 and dragging every percentile down."""
        monkeypatch.setattr(
            "analyzer.ioc_extractor.extract_iocs",
            lambda log_path, pcap_path: {"record_count": 2, "metrics": {}},
        )
        assert dl._score_records([{"ts": "2026-08-06T00:00:00+00:00"}], "lab_v2") is None

    def test_the_full_reference_is_recomputed_not_read_from_the_db(self):
        source = (
            __import__("pathlib").Path(dl.__file__).read_text(encoding="utf-8")
        )
        assert "full = _score_records(records, source)" in source, (
            "the full-session endpoint must go through the same no-pcap path as "
            "the truncated points, or the curve is compared against a score "
            "that included five JA4 terms the prefixes cannot have"
        )
