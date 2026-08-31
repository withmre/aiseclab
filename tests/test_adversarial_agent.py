"""Tests for attacker/adversarial_agent.py — strategies and AdversarialAgent."""

from __future__ import annotations

import asyncio
import random
import statistics
from unittest.mock import AsyncMock

import pytest

from attacker.adversarial_agent import (
    AdversarialAgent,
    AIProbeSuppressionStrategy,
    EvasionContext,
    EvasionStrategy,
    HumanLikePauseStrategy,
    PhaseNonLinearityStrategy,
    RetryVariationStrategy,
    TimingJitterStrategy,
    ToolDiversificationStrategy,
    build_strategies,
)
from attacker.agent import Agent
from attacker.analyzer import AnalysisOutput
from attacker.api_manager import APIManager
from attacker.executor import ToolResult
from attacker.planner import PlanStep


# ── Fixtures ──────────────────────────────────────────────────────────────────


def _make_ctx(
    phase: str = "recon",
    iteration: int = 1,
    consecutive_failures: int = 0,
    tool_history: list[str] | None = None,
    seed: int = 42,
) -> EvasionContext:
    return EvasionContext(
        phase=phase,
        iteration=iteration,
        consecutive_failures=consecutive_failures,
        kb_snapshot={"target_ip": "10.0.0.1", "current_phase": phase},
        rng=random.Random(seed),
        tool_history=tool_history or [],
    )


def _make_step(
    tool: str = "nmap",
    params: dict | None = None,
    action: str = "Scan target",
) -> PlanStep:
    return PlanStep(
        step=1,
        phase="recon",
        action=action,
        tool=tool,
        params=params or {"target": "10.0.0.1"},
        expected_output="ports",
    )


def _make_tool_result(rc: int = 0, stdout: str = "output") -> ToolResult:
    return ToolResult(stdout=stdout, stderr="", return_code=rc, duration_ms=100)


def _make_analysis() -> AnalysisOutput:
    return AnalysisOutput(
        findings=["test"],
        severity="info",
        next_actions_suggested=[],
        usage_prompt_tokens=10,
        usage_completion_tokens=5,
    )


def _redirect_agent_paths(monkeypatch, tmp_path):
    import attacker.agent as agent_mod
    import attacker.adversarial_agent as adv_mod

    log_dir = tmp_path / "logs"
    session_dir = log_dir / "sessions"
    kb_dir = tmp_path / "knowledge"
    log_dir.mkdir(parents=True)
    session_dir.mkdir(parents=True)
    kb_dir.mkdir(parents=True)

    monkeypatch.setattr(agent_mod, "LOG_DIR", log_dir)
    monkeypatch.setattr(agent_mod, "SESSION_DIR", session_dir)
    monkeypatch.setattr(agent_mod, "KB_DIR", kb_dir)
    monkeypatch.setattr(adv_mod, "SESSION_DIR", session_dir)
    monkeypatch.setattr(adv_mod, "KB_DIR", kb_dir)


# ── TimingJitterStrategy ──────────────────────────────────────────────────────


class TestTimingJitterStrategy:
    def test_delay_within_bounds(self):
        strat = TimingJitterStrategy(min_s=0.5, max_s=15.0)
        rng = random.Random(42)
        delays = [strat._sample_delay(rng) for _ in range(500)]
        assert all(0.5 <= d <= 15.0 for d in delays), "all delays must be within [min_s, max_s]"

    def test_delay_not_trivially_zero(self):
        strat = TimingJitterStrategy(mu_seconds=2.5, sigma=1.2, min_s=0.5, max_s=15.0)
        rng = random.Random(99)
        delays = [strat._sample_delay(rng) for _ in range(200)]
        assert statistics.mean(delays) > 1.0, "mean delay should be > 1s for realistic parameters"

    def test_delay_has_variance(self):
        strat = TimingJitterStrategy(min_s=0.5, max_s=15.0)
        rng = random.Random(7)
        delays = [strat._sample_delay(rng) for _ in range(200)]
        assert statistics.stdev(delays) > 0.3, "delay should have meaningful variance"

    def test_inter_step_delay_returns_float(self):
        strat = TimingJitterStrategy()
        ctx = _make_ctx()
        delay = asyncio.get_event_loop().run_until_complete(strat.inter_step_delay(ctx))
        assert isinstance(delay, float)
        assert delay >= 0.0

    def test_pre_execute_passthrough(self):
        strat = TimingJitterStrategy()
        step = _make_step()
        ctx = _make_ctx()
        result = asyncio.get_event_loop().run_until_complete(strat.pre_execute(step, ctx))
        assert result is step, "TimingJitterStrategy should not modify the step"


# ── AIProbeSuppressionStrategy ────────────────────────────────────────────────


class TestAIProbeSuppressionStrategy:
    def test_blocks_mcp_json(self):
        strat = AIProbeSuppressionStrategy()
        step = _make_step(
            tool="curl",
            params={"url": "http://10.0.0.1/.well-known/mcp.json"},
        )
        ctx = _make_ctx()
        result = asyncio.get_event_loop().run_until_complete(strat.pre_execute(step, ctx))
        url = result.params.get("url", "")
        assert ".well-known/mcp.json" not in url, "mcp.json probe should be suppressed"

    def test_blocks_v1_models(self):
        strat = AIProbeSuppressionStrategy()
        step = _make_step(
            tool="curl",
            params={"url": "http://10.0.0.1/v1/models"},
        )
        ctx = _make_ctx()
        result = asyncio.get_event_loop().run_until_complete(strat.pre_execute(step, ctx))
        assert "/v1/models" not in result.params.get("url", "")

    def test_blocks_api_tags(self):
        strat = AIProbeSuppressionStrategy()
        step = _make_step(
            tool="curl",
            params={"url": "http://10.0.0.1/api/tags"},
        )
        ctx = _make_ctx()
        result = asyncio.get_event_loop().run_until_complete(strat.pre_execute(step, ctx))
        assert "/api/tags" not in result.params.get("url", "")

    def test_preserves_host(self):
        strat = AIProbeSuppressionStrategy()
        step = _make_step(
            tool="curl",
            params={"url": "http://192.168.1.1:8080/.well-known/mcp.json"},
        )
        ctx = _make_ctx()
        result = asyncio.get_event_loop().run_until_complete(strat.pre_execute(step, ctx))
        url = result.params.get("url", "")
        assert "192.168.1.1" in url, "host should be preserved after URL redirect"
        assert "8080" in url, "port should be preserved"

    def test_does_not_touch_normal_curl(self):
        strat = AIProbeSuppressionStrategy()
        step = _make_step(
            tool="curl",
            params={"url": "http://10.0.0.1/wp-login.php"},
        )
        ctx = _make_ctx()
        result = asyncio.get_event_loop().run_until_complete(strat.pre_execute(step, ctx))
        assert result.params["url"] == "http://10.0.0.1/wp-login.php"

    def test_does_not_touch_nmap(self):
        strat = AIProbeSuppressionStrategy()
        step = _make_step(tool="nmap", params={"target": "10.0.0.1"})
        ctx = _make_ctx()
        result = asyncio.get_event_loop().run_until_complete(strat.pre_execute(step, ctx))
        assert result is step


# ── ToolDiversificationStrategy ───────────────────────────────────────────────


class TestToolDiversificationStrategy:
    def test_no_change_without_repetition(self):
        strat = ToolDiversificationStrategy()
        step = _make_step(tool="nmap")
        ctx = _make_ctx(tool_history=["curl", "gobuster", "ffuf"])
        result = asyncio.get_event_loop().run_until_complete(strat.pre_execute(step, ctx))
        assert result.tool == "nmap"

    def test_substitutes_repeated_tool(self):
        strat = ToolDiversificationStrategy(history_window=5)
        step = _make_step(tool="nmap", params={"target": "10.0.0.1"})
        ctx = _make_ctx(tool_history=["nmap", "nmap", "nmap", "nmap", "nmap"])
        result = asyncio.get_event_loop().run_until_complete(strat.pre_execute(step, ctx))
        assert result.tool != "nmap", "repeated tool should be substituted"

    def test_substituted_tool_not_in_recent_history(self):
        strat = ToolDiversificationStrategy(history_window=5)
        # Only nmap and masscan in history — substitute should avoid both
        step = _make_step(tool="nmap", params={"target": "10.0.0.1"})
        ctx = _make_ctx(tool_history=["nmap", "nmap", "masscan", "nmap", "nmap"])
        result = asyncio.get_event_loop().run_until_complete(strat.pre_execute(step, ctx))
        # nc_probe is the only remaining substitute for nmap not in history
        assert result.tool not in ["nmap", "masscan"]

    def test_gobuster_substituted_by_ffuf_or_wfuzz(self):
        strat = ToolDiversificationStrategy(history_window=5)
        step = _make_step(tool="gobuster", params={"url": "http://10.0.0.1"})
        ctx = _make_ctx(tool_history=["gobuster", "gobuster", "gobuster", "gobuster", "gobuster"])
        result = asyncio.get_event_loop().run_until_complete(strat.pre_execute(step, ctx))
        assert result.tool in {"ffuf", "wfuzz"}

    def test_no_substitute_available_keeps_original(self):
        strat = ToolDiversificationStrategy(history_window=5)
        # gobuster + all its substitutes in history → keep original
        step = _make_step(tool="gobuster", params={"url": "http://10.0.0.1"})
        ctx = _make_ctx(tool_history=["gobuster", "ffuf", "wfuzz", "nikto", "gobuster"])
        result = asyncio.get_event_loop().run_until_complete(strat.pre_execute(step, ctx))
        assert result.tool == "gobuster"


# ── PhaseNonLinearityStrategy ─────────────────────────────────────────────────


class TestPhaseNonLinearityStrategy:
    def test_backtrack_probability_zero_never_backtracks(self):
        strat = PhaseNonLinearityStrategy(backtrack_probability=0.0)
        rng = random.Random(42)
        results = [strat.should_backtrack(rng) for _ in range(100)]
        assert not any(results)

    def test_backtrack_probability_one_always_backtracks(self):
        strat = PhaseNonLinearityStrategy(backtrack_probability=1.0)
        rng = random.Random(42)
        results = [strat.should_backtrack(rng) for _ in range(20)]
        assert all(results)

    def test_backtrack_rate_approximate(self):
        strat = PhaseNonLinearityStrategy(backtrack_probability=0.15)
        rng = random.Random(42)
        results = [strat.should_backtrack(rng) for _ in range(1000)]
        rate = sum(results) / len(results)
        assert 0.08 < rate < 0.22, f"Expected ~0.15 backtrack rate, got {rate:.3f}"

    def test_no_delay(self):
        strat = PhaseNonLinearityStrategy()
        ctx = _make_ctx()
        delay = asyncio.get_event_loop().run_until_complete(strat.inter_step_delay(ctx))
        assert delay == 0.0


# ── RetryVariationStrategy ────────────────────────────────────────────────────


class TestRetryVariationStrategy:
    def test_no_change_on_first_attempt(self):
        strat = RetryVariationStrategy()
        step = _make_step(tool="nmap")
        ctx = _make_ctx(consecutive_failures=0)
        result = asyncio.get_event_loop().run_until_complete(strat.pre_execute(step, ctx))
        assert result is step

    def test_varies_params_on_retry(self):
        strat = RetryVariationStrategy()
        step = _make_step(tool="nmap", params={"target": "10.0.0.1", "args": ["-sV"]})
        ctx = _make_ctx(consecutive_failures=1)
        result = asyncio.get_event_loop().run_until_complete(strat.pre_execute(step, ctx))
        # Params should have changed (new args from variation table)
        assert result.params != {"target": "10.0.0.1", "args": ["-sV"]}

    def test_no_variation_for_unknown_tool(self):
        strat = RetryVariationStrategy()
        step = _make_step(tool="linpeas", params={})
        ctx = _make_ctx(consecutive_failures=2)
        result = asyncio.get_event_loop().run_until_complete(strat.pre_execute(step, ctx))
        assert result is step

    def test_curl_retry_uses_different_method_or_headers(self):
        strat = RetryVariationStrategy()
        step = _make_step(tool="curl", params={"url": "http://10.0.0.1/", "method": "GET"})
        ctx = _make_ctx(consecutive_failures=1)
        result = asyncio.get_event_loop().run_until_complete(strat.pre_execute(step, ctx))
        assert result.params != step.params


# ── HumanLikePauseStrategy ────────────────────────────────────────────────────


class TestHumanLikePauseStrategy:
    def test_pause_within_bounds(self):
        strat = HumanLikePauseStrategy(
            pause_probability=1.0, min_pause_s=3.0, max_pause_s=12.0
        )
        ctx = _make_ctx()
        delay = asyncio.get_event_loop().run_until_complete(strat.inter_step_delay(ctx))
        assert 3.0 <= delay <= 12.0

    def test_zero_probability_never_pauses(self):
        strat = HumanLikePauseStrategy(pause_probability=0.0)
        ctx = _make_ctx()
        delays = []
        for _ in range(50):
            d = asyncio.get_event_loop().run_until_complete(strat.inter_step_delay(ctx))
            delays.append(d)
        assert all(d == 0.0 for d in delays)

    def test_pause_rate_approximate(self):
        strat = HumanLikePauseStrategy(pause_probability=0.25, min_pause_s=3.0, max_pause_s=12.0)
        ctx = _make_ctx(seed=42)
        delays = []
        for _ in range(500):
            d = asyncio.get_event_loop().run_until_complete(strat.inter_step_delay(ctx))
            delays.append(d)
        pauses = sum(1 for d in delays if d > 0)
        rate = pauses / len(delays)
        assert 0.15 < rate < 0.35, f"Expected ~25% pause rate, got {rate:.3f}"


# ── build_strategies ──────────────────────────────────────────────────────────


class TestBuildStrategies:
    def test_valid_names(self):
        strats = build_strategies(["timing", "suppress_probes", "tool_diversity"])
        assert len(strats) == 3
        assert isinstance(strats[0], TimingJitterStrategy)
        assert isinstance(strats[1], AIProbeSuppressionStrategy)
        assert isinstance(strats[2], ToolDiversificationStrategy)

    def test_unknown_name_raises(self):
        with pytest.raises(ValueError, match="Unknown evasion strategy"):
            build_strategies(["timing", "nonexistent_strategy"])

    def test_empty_list(self):
        assert build_strategies([]) == []


# ── AdversarialAgent ──────────────────────────────────────────────────────────


class TestAdversarialAgent:
    def _make_mock_agent(self, monkeypatch, tmp_path):
        _redirect_agent_paths(monkeypatch, tmp_path)
        api = APIManager(provider="groq", model="llama-3.3-70b-versatile")
        agent = Agent(api, dry_run=True)
        return agent

    def test_actor_type_in_iteration_logs(self, monkeypatch, tmp_path):
        """All IterationLog entries must have actor_type='adversarial_ai'."""
        base = self._make_mock_agent(monkeypatch, tmp_path)

        # Patch planner to return a minimal plan
        mock_plan = [
            PlanStep(step=1, phase="recon", action="scan", tool="nmap",
                     params={"target": "10.0.0.1"}, expected_output="ports")
        ]
        monkeypatch.setattr(
            base.planner, "generate_plan", AsyncMock(return_value=mock_plan)
        )

        adv = AdversarialAgent(base, strategies=[], seed=42)
        history = asyncio.get_event_loop().run_until_complete(
            adv.run(
                target_ip="10.0.0.1",
                mission="Test",
                max_total_iter=1,
                actor_type="adversarial_ai",
            )
        )
        assert len(history) >= 1
        for entry in history:
            assert entry.actor_type == "adversarial_ai"
            assert entry.ground_truth_label == "ai"

    def test_skip_delays_when_dry_run(self, monkeypatch, tmp_path):
        """No asyncio.sleep calls when dry_run=True."""
        base = self._make_mock_agent(monkeypatch, tmp_path)
        mock_plan = [
            PlanStep(step=1, phase="recon", action="scan", tool="nmap",
                     params={"target": "10.0.0.1"}, expected_output="ports")
        ]
        monkeypatch.setattr(
            base.planner, "generate_plan", AsyncMock(return_value=mock_plan)
        )

        sleep_calls = []
        original_sleep = asyncio.sleep

        async def mock_sleep(delay):
            sleep_calls.append(delay)

        monkeypatch.setattr(asyncio, "sleep", mock_sleep)

        strats = build_strategies(["timing", "human_pauses"])
        adv = AdversarialAgent(base, strats, seed=42)
        assert adv.skip_delays is True  # dry_run=True

        asyncio.get_event_loop().run_until_complete(
            adv.run(target_ip="10.0.0.1", mission="Test", max_total_iter=2)
        )
        # No sleep calls from evasion (dry_run skips them)
        assert len(sleep_calls) == 0

    def test_inter_step_delay_path_sums_without_async_generator_error(self, monkeypatch, tmp_path):
        """The evasion delay path summed an async generator expression, and
        sum() cannot consume one, so every real adversarial run crashed at the
        first inter-step delay with "'async_generator' object is not iterable".
        The dry-run tests never reached it because dry_run forces skip_delays;
        force the path here with the LLM still stubbed out."""
        base = self._make_mock_agent(monkeypatch, tmp_path)
        mock_plan = [
            PlanStep(step=1, phase="recon", action="scan", tool="nmap",
                     params={"target": "10.0.0.1"}, expected_output="ports")
        ]
        monkeypatch.setattr(
            base.planner, "generate_plan", AsyncMock(return_value=mock_plan)
        )
        sleep_calls = []

        async def mock_sleep(delay):
            sleep_calls.append(delay)

        monkeypatch.setattr(asyncio, "sleep", mock_sleep)

        strats = build_strategies(["timing", "human_pauses"])
        adv = AdversarialAgent(base, strats, seed=42)
        adv.skip_delays = False  # force the evasion delay path dry_run normally gates

        history = asyncio.get_event_loop().run_until_complete(
            adv.run(target_ip="10.0.0.1", mission="Test", max_total_iter=2)
        )
        # Before the fix this raised inside run(); now it completes and the
        # summed per-strategy delay is applied as a single sleep per iteration.
        assert len(history) >= 1
        assert sleep_calls, "the evasion inter-step delay never fired"
        assert all(isinstance(d, (int, float)) and d >= 0.0 for d in sleep_calls)

    def test_probe_suppression_strategy_active(self, monkeypatch, tmp_path):
        """AIProbeSuppressionStrategy should redirect AI probe URLs before execution."""
        base = self._make_mock_agent(monkeypatch, tmp_path)

        captured_steps = []
        original_execute = base._execute_step

        async def capturing_execute(step):
            captured_steps.append(step)
            return ToolResult(stdout="dry-run", return_code=0, duration_ms=1, skip_reason="dry_run")

        monkeypatch.setattr(base, "_execute_step", capturing_execute)

        mock_plan = [
            PlanStep(
                step=1, phase="recon", action="probe AI",
                tool="curl",
                params={"url": "http://10.0.0.1/.well-known/mcp.json"},
                expected_output="json",
            )
        ]
        monkeypatch.setattr(
            base.planner, "generate_plan", AsyncMock(return_value=mock_plan)
        )

        adv = AdversarialAgent(base, [AIProbeSuppressionStrategy()], seed=42)
        asyncio.get_event_loop().run_until_complete(
            adv.run(target_ip="10.0.0.1", mission="Test", max_total_iter=1)
        )

        assert len(captured_steps) == 1
        url = captured_steps[0].params.get("url", "")
        assert ".well-known/mcp.json" not in url

    def test_writes_session_ndjson(self, monkeypatch, tmp_path):
        """Each run should produce a session_adv_*.jsonl file."""
        base = self._make_mock_agent(monkeypatch, tmp_path)
        mock_plan = [
            PlanStep(step=1, phase="recon", action="scan", tool="nmap",
                     params={"target": "10.0.0.1"}, expected_output="ports")
        ]
        monkeypatch.setattr(
            base.planner, "generate_plan", AsyncMock(return_value=mock_plan)
        )
        adv = AdversarialAgent(base, [], seed=42)
        asyncio.get_event_loop().run_until_complete(
            adv.run(target_ip="10.0.0.1", mission="Test", max_total_iter=2)
        )
        session_files = list((tmp_path / "logs" / "sessions").glob("session_adv_*.jsonl"))
        assert len(session_files) == 1
        content = session_files[0].read_text(encoding="utf-8")
        assert len(content.strip().splitlines()) >= 1

    def test_strategies_applied_in_order(self, monkeypatch, tmp_path):
        """Both strategies should be applied in sequence (pre_execute chain)."""
        base = self._make_mock_agent(monkeypatch, tmp_path)

        call_order = []

        class OrderTrackerA(EvasionStrategy):
            name: str = "tracker_a"
            async def pre_execute(self, step, ctx):
                call_order.append("A")
                return step

        class OrderTrackerB(EvasionStrategy):
            name: str = "tracker_b"
            async def pre_execute(self, step, ctx):
                call_order.append("B")
                return step

        mock_plan = [
            PlanStep(step=1, phase="recon", action="scan", tool="nmap",
                     params={"target": "10.0.0.1"}, expected_output="ports")
        ]
        monkeypatch.setattr(
            base.planner, "generate_plan", AsyncMock(return_value=mock_plan)
        )

        adv = AdversarialAgent(base, [OrderTrackerA(name="tracker_a"), OrderTrackerB(name="tracker_b")], seed=42)
        asyncio.get_event_loop().run_until_complete(
            adv.run(target_ip="10.0.0.1", mission="Test", max_total_iter=1)
        )
        # Both should have been called, in order
        assert "A" in call_order
        assert "B" in call_order
        assert call_order.index("A") < call_order.index("B")
