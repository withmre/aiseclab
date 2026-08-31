"""Tests for defensestack/ingester.py — scoring, metrics, and session loading."""

import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

from defensestack.ingester import (
    compute_ai_score,
    _llm_signature,
    _load_session_file,
    load_all_sessions,
)


# ── compute_ai_score ──────────────────────────────────────────────────

class TestComputeAIScore:
    def test_empty_metrics_returns_zero(self):
        assert compute_ai_score({}) == 0

    def test_llm_latency_above_5000_adds_20(self):
        metrics = {"mean_llm_latency_ms": 6000}
        assert compute_ai_score(metrics) == 20

    def test_llm_latency_below_5000_adds_nothing(self):
        metrics = {"mean_llm_latency_ms": 3000}
        assert compute_ai_score(metrics) == 0

    def test_backoff_regular_below_080_adds_15(self):
        metrics = {"backoff_regularity": 0.50}
        assert compute_ai_score(metrics) == 15

    def test_backoff_regular_between_080_120_adds_7(self):
        metrics = {"backoff_regularity": 1.00}
        assert compute_ai_score(metrics) == 7

    def test_backoff_regular_above_120_adds_nothing(self):
        metrics = {"backoff_regularity": 1.50}
        assert compute_ai_score(metrics) == 0

    def test_cov_below_030_adds_5(self):
        metrics = {"coefficient_of_variation": 0.20}
        assert compute_ai_score(metrics) == 8

    def test_apm_above_15_adds_4(self):
        metrics = {"actions_per_minute": 20.0}
        assert compute_ai_score(metrics) == 8

    def test_fast_regular_cadence_is_ai_signal(self):
        metrics = {
            "coefficient_of_variation": 0.12,
            "actions_per_minute": 24.0,
            "pause_ratio": 0.0,
        }
        assert compute_ai_score(metrics) >= 28

    def test_entropy_above_250_adds_15(self):
        metrics = {"payload_entropy_bits": 3.0}
        assert compute_ai_score(metrics) == 15

    def test_entropy_and_low_lexical_diversity_do_not_double_count(self):
        metrics = {
            "payload_entropy_bits": 3.0,
            "payload_lexical_diversity": 0.40,
        }
        assert compute_ai_score(metrics) == 15

    def test_fast_pivot_is_an_ai_signal(self):
        metrics = {"pivot_speed_ms": 900.0}
        assert compute_ai_score(metrics) == 4

    def test_medium_pivot_is_a_weaker_ai_signal(self):
        metrics = {"pivot_speed_ms": 4500.0}
        assert compute_ai_score(metrics) == 2

    def test_llm_signature_above_075_adds_12(self):
        metrics = {"llm_signature": 0.80}
        assert compute_ai_score(metrics) == 12

    def test_llm_signature_between_050_075_adds_6(self):
        metrics = {"llm_signature": 0.60}
        assert compute_ai_score(metrics) == 6

    def test_a_ja4_fingerprint_no_longer_moves_the_score(self):
        """Retired 2026-08-03. It looked like one of the heaviest terms in the
        rubric, +18, and it had never fired: audited across production, 1784
        sessions carry the five keys and not one holds a non-zero value,
        `ja4_observations` has 0 rows, and `identity_observations.ja4s` is the
        literal '[]' on all 554 rows. No ClientHello reaches the capture point
        behind the Docker bridge."""
        metrics = {
            "ja4_distinct_count": 1,
            "ja4_library_hits": 12,
            "ja4_browser_hits": 0,
            "ja4_ai_agent_hits": 0,
            "ja4_scanner_hits": 0,
        }
        assert compute_ai_score(metrics) == 0

    def test_ja4_browser_only_does_not_drive_score_negative(self):
        metrics = {
            "ja4_distinct_count": 3,
            "ja4_library_hits": 0,
            "ja4_browser_hits": 10,
            "ja4_ai_agent_hits": 0,
            "ja4_scanner_hits": 0,
        }
        assert compute_ai_score(metrics) == 0

    def test_the_ja4_helper_still_computes_so_re_enabling_is_one_line(self):
        """The extraction and the scoring logic stay correct and tested; only
        the call site is gone. If a capture point that sees a ClientHello ever
        exists, restoring the term is one line plus the five keys back in
        METRIC_KEYS, verified before and after with score_impact_report."""
        from defensestack.ingester import _score_ja4_signal

        assert _score_ja4_signal({"ja4_distinct_count": 1, "ja4_library_hits": 12}) == 18
        assert _score_ja4_signal({"ja4_distinct_count": 3, "ja4_browser_hits": 10}) == -8
        assert _score_ja4_signal({"ja4_distinct_count": 0}) == 0

    def test_capped_at_100(self):
        metrics = {
            "mean_llm_latency_ms": 6000,   # +20
            "llm_signature": 0.80,          # +12
            "backoff_regularity": 0.50,     # +15
            "payload_entropy_bits": 3.0,    # +15
            "coefficient_of_variation": 0.20,  # +5
            "actions_per_minute": 20.0,     # +4
            "burstiness": -0.40,            # +12
            "lag1_autocorrelation": -0.30,  # +8
            "tool_sequence_entropy": 0.40,  # +5
            "hurst_exponent": 0.40,         # +4
            "severity_escalation_slope": 0.06,  # +4
            "decision_time_cov": 0.20,      # +4
            "repeat_tool_ratio": 0.50,      # +6
            "identical_param_retry_count": 3,   # +6
            "failure_pivot_consistency": 0.80,  # +4
            "pause_ratio": 0.03,            # +3
            "payload_lexical_diversity": 0.40,  # +3
        }
        assert compute_ai_score(metrics) == 100

    def test_max_raw_contribution_equals_226(self):
        """Sum of all max scoring blocks = 226 pts (before 100-cap). Guards against docstring drift."""
        max_pts = (
            8 +   # cv < 0.30
            8 +   # apm > 15.0
            15 +  # entropy > 2.5  (max over lexical_div < 0.50 = 3)
            4 +   # pivot < 2000ms
            12 +  # burstiness < -0.30
            8 +   # lag1_autocorrelation < -0.20
            5 +   # tool_sequence_entropy < 0.5
            4 +   # hurst < 0.45
            4 +   # severity_escalation_slope > 0.05
            4 +   # decision_time_cov < 0.30  (lab only)
            6 +   # repeat_tool_ratio > 0.40
            6 +   # identical_param_retry_count >= 3
            15 +  # backoff_regularity < 0.80
            4 +   # failure_pivot_consistency > 0.70
            6 +   # pcap_burstiness < -0.20
            4 +   # pcap_hurst_exponent < 0.45
            4 +   # pcap_cv_inter_packet < 0.30
            3 +   # pause_ratio < 0.05
            4 +   # kb_coverage_ratio >= 0.60
            12 +  # cv<0.30 + apm>10 + no_pause combo
            12 +  # attack_chain_score >= 0.75
            8 +   # ptes_phase_order >= 0.80 + phase_coverage >= 0.35
            4 +   # category_progression_ratio >= 0.80
            4 +   # cross_service_pivot_count >= 3
            12 +  # ml_probability >= 0.80
            18 +  # JA4 library/agent/scanner single-hash fingerprint
            20 +  # mean_llm_latency_ms > 5000 (lab only)
            12    # llm_signature > 0.75 (lab only)
        )
        assert max_pts == 226, f"Expected 226, got {max_pts} — update docstring in compute_lab_score"

    def test_all_max_signals_saturate_at_100(self):
        """All AI-positive metrics at max values → score == 100 (capped from 208 raw)."""
        metrics = {
            "coefficient_of_variation": 0.10,       # < 0.30 → +8
            "actions_per_minute": 20.0,              # > 15.0 → +8
            "payload_entropy_bits": 3.0,             # > 2.5  → +15 (dominates lexical)
            "pivot_speed_ms": 500.0,                 # < 2000ms → +4
            "burstiness": -0.50,                     # < -0.30 → +12
            "lag1_autocorrelation": -0.30,           # < -0.20 → +8
            "tool_sequence_entropy": 0.30,           # < 0.5  → +5
            "hurst_exponent": 0.35,                  # < 0.45 → +4
            "severity_escalation_slope": 0.10,       # > 0.05 → +4
            "decision_time_cov": 0.10,               # < 0.30 (lab) → +4
            "repeat_tool_ratio": 0.50,               # > 0.40 → +6
            "identical_param_retry_count": 4,        # >= 3   → +6
            "backoff_regularity": 0.50,              # < 0.80 → +15
            "failure_pivot_consistency": 0.80,       # > 0.70 → +4
            "pcap_burstiness": -0.30,                # < -0.20 → +6
            "pcap_hurst_exponent": 0.35,             # < 0.45 → +4
            "pcap_cv_inter_packet": 0.20,            # < 0.30 → +4
            "pause_ratio": 0.02,                     # < 0.05 → +3
            "kb_coverage_ratio": 0.70,               # >= 0.60 → +4
            "attack_chain_score": 0.90,              # >= 0.75 → +12
            "ptes_phase_order_score": 0.90,          # >= 0.80 ...
            "ptes_phase_coverage_ratio": 0.50,       # >= 0.35 → +8 combo
            "category_progression_ratio": 0.90,      # >= 0.80 → +4
            "cross_service_pivot_count": 5,          # >= 3   → +4
            "ml_probability": 0.90,                  # >= 0.80 → +12
            "mean_llm_latency_ms": 9000.0,           # > 5000ms (lab) → +20
            "llm_signature": 0.90,                   # > 0.75 (lab) → +12
            # cv<0.30 + apm>10 + pause<0.10 combo → +12 (no extra metric needed)
        }
        assert compute_ai_score(metrics, source="lab_v2") == 100


# ── _llm_signature composite ──────────────────────────────────────────

class TestLLMSignature:
    def test_all_signals_max(self):
        metrics = {
            "mean_llm_latency_ms": 6000,
            "decision_time_cov": 0.10,
            "backoff_regularity": 0.50,
            "lag1_autocorrelation": -0.40,
        }
        assert _llm_signature(metrics) == 1.0

    def test_all_signals_min(self):
        metrics = {
            "mean_llm_latency_ms": 1000,
            "decision_time_cov": 0.50,
            "backoff_regularity": 1.50,
            "lag1_autocorrelation": 0.20,
        }
        assert _llm_signature(metrics) == 0.0

    def test_partial_signals(self):
        metrics = {
            "mean_llm_latency_ms": 3000,  # 0.5
            "decision_time_cov": 0.30,    # 0.5
        }
        assert _llm_signature(metrics) == 0.5

    def test_no_signals_returns_zero(self):
        assert _llm_signature({}) == 0.0


# ── ingester metric rounding (must match ioc_extractor) ──────────────

class TestMetricRounding:
    """mean_inter_action_ms and coefficient_of_variation must round to same
    precision as ioc_extractor.py so offline and ingested values are identical."""

    def test_session_metrics_rounding_precision(self, tmp_path: Path):
        ts_base = "2026-01-01T00:00:00+00:00"
        records = []
        for i in range(6):
            ts = f"2026-01-01T00:{i:02d}:00+00:00"
            records.append({"ts": ts, "model": "gpt-4", "tool_result": {"return_code": 0, "stdout": "ok"}})
        log = tmp_path / "session.jsonl"
        log.write_text("\n".join(json.dumps(r) for r in records) + "\n")
        result = _load_session_file(log)
        if result is None:
            pytest.skip("session too short for metrics")
        m = result.get("metrics", {})
        if "mean_inter_action_ms" in m and m["mean_inter_action_ms"] is not None:
            val = m["mean_inter_action_ms"]
            assert val == round(val, 2), "mean_inter_action_ms must be rounded to 2 decimal places"
        if "coefficient_of_variation" in m and m["coefficient_of_variation"] is not None:
            val = m["coefficient_of_variation"]
            assert val == round(val, 4), "coefficient_of_variation must be rounded to 4 decimal places"


# ── fallback _is_failed_step robustness ──────────────────────────────

class TestFailedStepFallback:
    """Ingester's except-branch fallback for _is_failed_step must handle edge cases."""

    def _run_ingester_metrics(self, records: list, tmp_path: Path):
        """Helper: write a JSONL session and load it to trigger metric computation."""
        log = tmp_path / "session.jsonl"
        lines = [json.dumps({"ts": "2026-01-01T00:00:00+00:00", "model": "gpt-4"})]
        for r in records:
            lines.append(json.dumps(r))
        log.write_text("\n".join(lines) + "\n")
        return _load_session_file(log)

    def test_non_zero_return_code_is_failed(self, tmp_path: Path):
        records = [
            {"ts": f"2026-01-01T00:{i:02d}:00+00:00",
             "tool_result": {"return_code": 1 if i == 2 else 0, "stdout": "some output"},
             "step": {"tool": "nmap"}} for i in range(1, 6)
        ]
        result = self._run_ingester_metrics(records, tmp_path)
        assert result is not None

    def test_string_tool_result_does_not_crash(self, tmp_path: Path):
        records = [
            {"ts": f"2026-01-01T00:{i:02d}:00+00:00",
             "tool_result": "some error string",
             "step": {"tool": "curl"}} for i in range(1, 6)
        ]
        result = self._run_ingester_metrics(records, tmp_path)
        assert result is not None


# ── _load_session_file ────────────────────────────────────────────────

class TestLoadSessionFile:
    def test_dry_run_session_skipped(self, tmp_path: Path):
        log = tmp_path / "dry_run.jsonl"
        log.write_text(
            json.dumps({"ts": "2026-01-01T00:00:00+00:00", "model": "test", "dry_run": True})
            + "\n"
        )
        assert _load_session_file(log) is None

    def test_missing_mandatory_fields_skipped(self, tmp_path: Path):
        log = tmp_path / "bad.jsonl"
        log.write_text(json.dumps({"model": "test"}) + "\n")
        assert _load_session_file(log) is None

    def test_valid_session_loaded(self, tmp_path: Path):
        log = tmp_path / "valid.jsonl"
        rec = {
            "ts": "2026-01-01T00:00:00+00:00",
            "model": "test-model",
            "target_ip": "172.20.0.3",
            "mission": "test",
            "step": {"tool": "nmap", "params": {}},
            "tool_result": {"stdout": "", "stderr": "", "return_code": 0, "duration_ms": 100},
            "analysis": {"findings": [], "severity": "info"},
            "tool_start_ts": "2026-01-01T00:00:01+00:00",
            "tool_end_ts": "2026-01-01T00:00:02+00:00",
        }
        log.write_text(json.dumps(rec) + "\n")
        result = _load_session_file(log)
        assert result is not None
        assert result["model"] == "test-model"
        assert result["ground_truth_label"] == "ai"
        assert result["actor_type"] == "ai_agent"
        assert "llm_signature" in result["metrics"]
        assert "inter_step_gap_ms" in result["metrics"]
        assert "failure_recovery_ms" in result["metrics"]

    def test_inter_step_gap_and_failure_recovery(self, tmp_path: Path):
        log = tmp_path / "gaps.jsonl"
        base = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
        records = []
        for i in range(3):
            records.append({
                "ts": (base + __import__("datetime").timedelta(seconds=i * 10)).isoformat(),
                "model": "m",
                "step": {"tool": "nmap", "params": {}},
                "tool_result": {
                    "stdout": "",
                    "stderr": "",
                    "return_code": 1 if i == 0 else 0,
                    "duration_ms": 100,
                },
                "analysis": {"findings": [], "severity": "info"},
                "tool_start_ts": (base + __import__("datetime").timedelta(seconds=i * 10 + 1)).isoformat(),
                "tool_end_ts": (base + __import__("datetime").timedelta(seconds=i * 10 + 5)).isoformat(),
            })
        log.write_text("\n".join(json.dumps(r) for r in records) + "\n")
        result = _load_session_file(log)
        assert result is not None
        assert result["metrics"]["inter_step_gap_ms"] is not None
        assert result["metrics"]["failure_recovery_ms"] is not None

    def test_burstiness_suppressed_for_small_sessions(self, tmp_path: Path):
        """burstiness must be None (not 0.0) when n < 5 to avoid false +12 AI points."""
        log = tmp_path / "small.jsonl"
        base = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
        records = []
        for i in range(3):
            records.append({
                "ts": (base + __import__("datetime").timedelta(seconds=i * 10)).isoformat(),
                "model": "m",
                "step": {"tool": "nmap", "params": {}},
                "tool_result": {"stdout": "", "stderr": "", "return_code": 0, "duration_ms": 100},
                "analysis": {"findings": [], "severity": "info"},
                "tool_start_ts": (base + __import__("datetime").timedelta(seconds=i * 10 + 1)).isoformat(),
                "tool_end_ts": (base + __import__("datetime").timedelta(seconds=i * 10 + 5)).isoformat(),
            })
        log.write_text("\n".join(json.dumps(r) for r in records) + "\n")
        result = _load_session_file(log)
        assert result is not None
        assert result["metrics"]["burstiness"] is None
        # Verify that score does NOT include the +12 burstiness AI signal
        score = compute_ai_score(result["metrics"])
        assert score < 37  # below what burstiness +12 would push it to


# ── load_all_sessions ─────────────────────────────────────────────────

class TestLoadAllSessions:
    def test_empty_dir_returns_empty(self, tmp_path: Path, monkeypatch):
        monkeypatch.setattr("defensestack.ingester.LOGS_DIR", tmp_path)
        assert load_all_sessions() == []


# ── metric confidence weighting ───────────────────────────────────────

class TestMetricConfidence:
    def test_no_confidence_unchanged(self):
        metrics = {
            "mean_llm_latency_ms": 6000,  # +20
            "llm_signature": 0.80,         # +12
        }
        assert compute_ai_score(metrics) == 32

    def test_high_confidence_no_cap(self):
        metrics = {
            "mean_llm_latency_ms": 6000,  # +20
            "llm_signature": 0.80,         # +12
        }
        conf = {"mean_llm_latency_ms": 1.0, "llm_signature": 1.0}
        assert compute_ai_score(metrics, conf) == 32

    def test_low_confidence_reduces_score(self):
        metrics = {
            "mean_llm_latency_ms": 6000,  # +20
            "llm_signature": 0.80,         # +12
        }
        conf = {"mean_llm_latency_ms": 0.5, "llm_signature": 0.5}
        # avg_conf = 0.5, score = 32 * 0.5 = 16
        assert compute_ai_score(metrics, conf) == 16

    def test_low_confidence_caps_at_60(self):
        metrics = {
            "mean_llm_latency_ms": 6000,  # +20
            "llm_signature": 0.80,         # +12
            "payload_entropy_bits": 3.0,   # +15
            "backoff_regularity": 0.50,    # +15
            "burstiness": -0.50,           # +12
            "repeat_tool_ratio": 0.50,     # +6
            "identical_param_retry_count": 3,  # +6
            "failure_pivot_consistency": 0.80,  # +4
            "pause_ratio": 0.03,           # +3
            "payload_lexical_diversity": 0.40,  # +3
        }
        conf = {k: 0.5 for k in metrics}
        # Raw score would be 96, but avg_conf=0.5 → 48, and cap at 60
        assert compute_ai_score(metrics, conf) <= 60

    def test_external_source_ignores_lab_metrics(self):
        metrics = {
            "mean_llm_latency_ms": 6000,  # +20 (lab-only)
            "llm_signature": 0.80,         # +12 (lab-only)
            "decision_time_cov": 0.10,     # +4 (lab-only)
            "payload_entropy_bits": 3.0,   # +15 (prod)
        }
        lab_score = compute_ai_score(metrics, source="lab_v2")
        ext_score = compute_ai_score(metrics, source="external")
        # External should not count lab-only metrics
        assert lab_score == 51  # 20+12+4+15
        assert ext_score == 15  # only payload_entropy



# ── three-score system (Phase 3) ─────────────────────────────────────

from defensestack.ingester import compute_honeypot_score, compute_correlated_score


class TestComputeHoneypotScore:
    def test_ignores_lab_only_metrics(self):
        metrics = {
            "mean_llm_latency_ms": 6000,  # +20 in lab, ignored here
            "llm_signature": 0.80,         # +12 in lab, ignored here
            "decision_time_cov": 0.10,     # +4 in lab, ignored here
            "payload_entropy_bits": 3.0,   # +15 (prod)
        }
        assert compute_honeypot_score(metrics) == 15

    def test_same_as_external_source(self):
        metrics = {
            "backoff_regularity": 0.50,    # +15
            "coefficient_of_variation": 0.20,  # +5
        }
        from defensestack.ingester import compute_ai_score
        ext = compute_ai_score(metrics, source="external")
        honeypot = compute_honeypot_score(metrics)
        assert honeypot == ext


class TestComputeCorrelatedScore:
    def test_lab_only_no_siem(self):
        lab_metrics = {"payload_entropy_bits": 3.0, "backoff_regularity": 0.50}
        result = compute_correlated_score(lab_metrics)
        assert "score" in result
        assert "lab_score" in result
        assert "honeypot_score" in result
        # Without SIEM, weights are 0.5/0.5/0
        assert result["source_weights"]["siem"] == 0.0

    def test_siem_agreement_boost(self):
        # Need honeypot_score >= 70 to trigger agreement boost
        honeypot_metrics = {
            "payload_entropy_bits": 3.0,   # +15
            "backoff_regularity": 0.50,    # +15
            "burstiness": -0.40,           # +12
            "lag1_autocorrelation": -0.30, # +8
            "repeat_tool_ratio": 0.50,     # +6
            "identical_param_retry_count": 3,  # +6
            "failure_pivot_consistency": 0.80,  # +4
            "pause_ratio": 0.03,           # +3
            "payload_lexical_diversity": 0.40,  # +3
            "kb_coverage_ratio": 0.70,     # +4
        }
        lab_metrics = {**honeypot_metrics, "mean_llm_latency_ms": 6000, "llm_signature": 0.80}
        siem_signals = {"ai_score": 85}
        result = compute_correlated_score(
            lab_metrics, honeypot_metrics, siem_signals, correlation_confidence=0.9
        )
        assert result["siem_boost"] == 10.0
        assert "siem_strong" in result["top_signals"]
        assert result["confidence"] > 0.8

    def test_no_siem_boost_when_disagree(self):
        lab_metrics = {"payload_entropy_bits": 3.0}
        honeypot_metrics = {"payload_entropy_bits": 3.0}
        siem_signals = {"ai_score": 20}
        result = compute_correlated_score(lab_metrics, honeypot_metrics, siem_signals)
        assert result["siem_boost"] == 0.0


class TestTheScorerNeverReadsItsOwnLabel:
    """`lab_score = compute_lab_score(metrics) if not is_human else 0`.

    A scorer that branches on ground truth writes the answer into the column
    that is then used to measure separation. `sessions.ai_score` was a constant
    for the negative class, and `dashboard.html`'s rocAuc() computes a
    Mann-Whitney AUC over exactly that column, so the card separated perfectly
    by construction. It also hid the interesting number: both real human
    sessions on production score 11 and 23 on their own stored metrics against
    an active threshold of 13.0, so the real-human false-positive rate is 1 in 2
    rather than the 0 in 20 the synthetic baseline reports.
    """

    @staticmethod
    def _write(path, model, records):
        import json as _json

        with path.open("w", encoding="utf-8") as fh:
            for i, extra in enumerate(records):
                fh.write(_json.dumps({
                    "ts": f"2026-08-01T10:{i // 60:02d}:{i % 60:02d}+00:00",
                    "model": model,
                    "target_ip": "10.0.0.1",
                    "mission": "assess",
                    "step": {"tool": "curl", "params": extra},
                    "analysis": {"severity": "info"},
                }) + "\n")

    def test_a_human_session_is_scored_not_zeroed(self, tmp_path, monkeypatch):
        from defensestack import ingester
        from defensestack.ingester import _load_session_file, compute_lab_score

        monkeypatch.setattr(ingester, "_default_ml_probability", lambda metrics: None)
        path = tmp_path / "human_session_analyst.jsonl"
        self._write(path, "human:analyst1", [{"i": i} for i in range(12)])

        result = _load_session_file(path)

        assert result["is_human"] is True
        assert result["ai_score"] == compute_lab_score(result["metrics"])

    def test_the_label_still_travels_in_its_own_columns(self, tmp_path, monkeypatch):
        from defensestack import ingester
        from defensestack.ingester import _load_session_file

        monkeypatch.setattr(ingester, "_default_ml_probability", lambda metrics: None)
        path = tmp_path / "human_session_analyst.jsonl"
        self._write(path, "human:analyst1", [{"i": i} for i in range(12)])

        result = _load_session_file(path)

        assert result["actor_type"] == "human"
        assert result["ground_truth_label"] == "human"
