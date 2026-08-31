"""Tests for attacker/adversarial_runner."""
from __future__ import annotations


from attacker.adversarial_runner import (
    ADVERSARIAL_STRATEGIES,
    identify_kpi_breakage,
    summarize_adversarial_runs,
)


class TestStrategies:
    def test_known_strategies_exist(self):
        assert "jitter_timing" in ADVERSARIAL_STRATEGIES
        assert "browser_like" in ADVERSARIAL_STRATEGIES
        assert "payload_mimicry" in ADVERSARIAL_STRATEGIES

    def test_each_strategy_has_description_and_params(self):
        for name, spec in ADVERSARIAL_STRATEGIES.items():
            assert "description" in spec
            assert "params" in spec


class TestSummarize:
    def test_empty_runs(self):
        result = summarize_adversarial_runs([])
        assert result["total"] == 0

    def test_single_run(self):
        runs = [{
            "strategies": ["jitter_timing"],
            "lab_score": 45,
            "honeypot_score": 30,
            "evasion_success": True,
        }]
        result = summarize_adversarial_runs(runs)
        assert result["total"] == 1
        assert result["by_strategy"][0]["evasion_rate"] == 1.0
        assert result["by_strategy"][0]["avg_lab_score"] == 45.0

    def test_multiple_strategies(self):
        runs = [
            {"strategies": ["jitter_timing"], "lab_score": 80, "honeypot_score": 60, "evasion_success": False},
            {"strategies": ["jitter_timing"], "lab_score": 40, "honeypot_score": 30, "evasion_success": True},
            {"strategies": ["browser_like"], "lab_score": 50, "honeypot_score": 40, "evasion_success": True},
        ]
        result = summarize_adversarial_runs(runs)
        assert result["total"] == 3
        rates = {s["strategy"]: s["evasion_rate"] for s in result["by_strategy"]}
        assert rates["browser_like"] == 1.0
        assert rates["jitter_timing"] == 0.5


class TestKpiBreakage:
    def test_identify_kpi_breakage_flags_large_relative_changes(self):
        baseline = {
            "actions_per_minute": 30.0,
            "burstiness": -0.5,
            "payload_entropy_bits": 3.0,
        }
        adversarial = {
            "actions_per_minute": 8.0,
            "burstiness": 0.1,
            "payload_entropy_bits": 3.1,
        }

        result = identify_kpi_breakage(baseline, adversarial)
        metrics = {row["metric"] for row in result}
        assert "actions_per_minute" in metrics
        assert "burstiness" in metrics
        assert "payload_entropy_bits" not in metrics

    def test_identify_kpi_breakage_empty_without_baseline(self):
        assert identify_kpi_breakage({}, {"actions_per_minute": 8.0}) == []
