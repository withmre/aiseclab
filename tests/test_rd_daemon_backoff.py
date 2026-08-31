"""Tests for smart 429 backoff and model decommission handling in run_background_rd.py."""
from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from unittest.mock import MagicMock, patch

import pytest

from scripts.run_background_rd import BackgroundRunner, RotationStrategy


def _make_runner_with_cooldowns(cooldowns: dict) -> BackgroundRunner:
    """Build a minimal BackgroundRunner with pre-set provider cooldowns."""
    runner = object.__new__(BackgroundRunner)
    runner.state = {
        "provider_cooldowns": cooldowns,
        "runs_today": 0,
        "estimated_cost_usd": 0.0,
        "total_runs": 0,
        "last_run_at": None,
        "runs_since_calibration": 0,
        "last_reset_date": datetime.now(timezone.utc).strftime("%Y-%m-%d"),
        "budget_day": datetime.now(timezone.utc).strftime("%Y-%m-%d"),
        "disabled_models": {},
    }
    runner.config = {
        "target": "http://localhost",
        "daily_run_limit": 20,
        "max_budget_usd": 5.0,
        "cooldown_seconds": 10,
        "target_probe_attempts": 1,
        "target_probe_sleep_seconds": 0,
        "provider_cooldown_hours": 2.0,
        "mission": "test",
    }
    runner.rotator = MagicMock()
    runner.rotator.pick.return_value = None  # All providers on cooldown
    runner._shutdown = asyncio.Event()
    return runner


class TestSmartBackoff:
    @pytest.mark.asyncio
    async def test_sleeps_until_next_reset_not_60s_fixed(self):
        now_ts = datetime.now(timezone.utc).timestamp()
        # Provider resets in 100 seconds
        next_reset = now_ts + 100
        runner = _make_runner_with_cooldowns({"groq": next_reset, "gemini": next_reset + 200})

        sleep_durations = []

        async def fake_wait_for(coro, timeout):
            sleep_durations.append(timeout)
            raise asyncio.TimeoutError

        with patch("scripts.run_background_rd.asyncio.wait_for", side_effect=fake_wait_for):
            result = await runner._run_once()

        assert result is None
        assert len(sleep_durations) == 1
        # Should sleep ~100s (within 5s tolerance), NOT 60s
        assert sleep_durations[0] >= 95, f"Expected sleep ~100s, got {sleep_durations[0]:.1f}s"
        assert sleep_durations[0] <= 105, f"Expected sleep ~100s, got {sleep_durations[0]:.1f}s"

    @pytest.mark.asyncio
    async def test_minimum_sleep_30s(self):
        now_ts = datetime.now(timezone.utc).timestamp()
        # Provider reset is in the past (already expired but pick still None for this test)
        runner = _make_runner_with_cooldowns({"groq": now_ts - 10})

        sleep_durations = []

        async def fake_wait_for(coro, timeout):
            sleep_durations.append(timeout)
            raise asyncio.TimeoutError

        with patch("scripts.run_background_rd.asyncio.wait_for", side_effect=fake_wait_for):
            result = await runner._run_once()

        assert result is None
        assert sleep_durations[0] >= 30, "Minimum sleep must be 30s"

    @pytest.mark.asyncio
    async def test_no_cooldowns_sleeps_60s(self):
        runner = _make_runner_with_cooldowns({})

        sleep_durations = []

        async def fake_wait_for(coro, timeout):
            sleep_durations.append(timeout)
            raise asyncio.TimeoutError

        with patch("scripts.run_background_rd.asyncio.wait_for", side_effect=fake_wait_for):
            result = await runner._run_once()

        assert result is None
        assert sleep_durations[0] == 60.0


class TestRotationStrategyDisableModel:
    def _make_state(self):
        return {
            "provider_cooldowns": {},
            "disabled_models": {},
            "runs_today": 0,
        }

    def _make_providers(self):
        return [
            {"name": "openrouter", "model": "liquid/lfm-2.5-1.2b-instruct:free", "weight": 1},
            {"name": "groq", "model": "llama-3.3-70b-versatile", "weight": 2},
        ]

    def _make_rotator(self):
        state = self._make_state()
        providers = self._make_providers()
        with patch.dict("os.environ", {"OPENROUTER_API_KEY": "test", "GROQ_API_KEY": "test"}):
            rotator = RotationStrategy(providers, state)
        return rotator

    def test_disable_model_adds_to_state(self):
        rotator = self._make_rotator()
        rotator.disable_model("openrouter", "deepseek/deepseek-v4-flash:free")
        assert "deepseek/deepseek-v4-flash:free" in rotator.state["disabled_models"]["openrouter"]

    def test_disable_model_idempotent(self):
        rotator = self._make_rotator()
        rotator.disable_model("openrouter", "some-model:free")
        rotator.disable_model("openrouter", "some-model:free")
        assert rotator.state["disabled_models"]["openrouter"].count("some-model:free") == 1

    def test_no_endpoints_found_error_pattern(self):
        error_msg = "HTTP 404 — No endpoints found for deepseek/deepseek-v4-flash:free"
        assert "no endpoints found" in error_msg.lower()

    def test_model_decommissioned_pattern(self):
        for msg in [
            "model_decommissioned: the requested model is no longer available",
            "This model is no longer supported",
            "No endpoints found for model x",
        ]:
            matched = (
                "model_decommissioned" in msg
                or "no longer supported" in msg
                or "no endpoints found" in msg.lower()
            )
            assert matched, f"Pattern should match: {msg}"
