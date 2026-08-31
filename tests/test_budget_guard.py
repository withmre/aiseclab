from unittest.mock import AsyncMock

import pytest

from scripts.run_background_rd import BackgroundRunner


@pytest.mark.asyncio
async def test_runner_stops_and_alerts_when_budget_is_reached(monkeypatch):
    monkeypatch.setattr("scripts.run_background_rd.signal.signal", lambda *_args, **_kwargs: None)
    monkeypatch.setattr("scripts.run_background_rd.expire_stale_experiments", lambda *_args, **_kwargs: 0)
    monkeypatch.setattr("scripts.run_background_rd._wait_for_target", AsyncMock(return_value=True))
    monkeypatch.setattr("scripts.run_background_rd._save_state", lambda *_args, **_kwargs: None)
    monkeypatch.setattr("scripts.run_background_rd._maybe_calibrate", lambda *_args, **_kwargs: None)
    monkeypatch.setattr("scripts.run_background_rd.create_experiment", lambda **_kwargs: "exp-test")
    monkeypatch.setattr("scripts.run_background_rd.start_experiment", lambda *_args, **_kwargs: None)
    monkeypatch.setattr("scripts.run_background_rd.attach_session", lambda *_args, **_kwargs: None)
    monkeypatch.setattr("scripts.run_background_rd.complete_experiment", lambda *_args, **_kwargs: None)
    monkeypatch.setattr("scripts.run_background_rd.fail_experiment", lambda *_args, **_kwargs: None)
    monkeypatch.setattr("scripts.run_background_rd.get_session_by_filename", lambda *_args, **_kwargs: None)
    monkeypatch.setenv("DEEPSEEK_API_KEY", "test-key")
    monkeypatch.setenv("GROQ_API_KEY", "test-key")

    alerts: list[dict] = []
    monkeypatch.setattr(
        "scripts.run_background_rd.push_alert_to_db",
        lambda **kwargs: alerts.append(kwargs),
    )

    results = iter(
        [
            {
                "provider": "deepseek",
                "model": "deepseek-chat",
                "usage_prompt_tokens": 400,
                "usage_completion_tokens": 0,
                "session_file": None,
                "pcap_file": None,
                "error": None,
                "total_iterations": 1,
            },
            {
                "provider": "groq",
                "model": "llama-3.3-70b-versatile",
                "usage_prompt_tokens": 700,
                "usage_completion_tokens": 0,
                "session_file": None,
                "pcap_file": None,
                "error": None,
                "total_iterations": 1,
            },
        ]
    )

    async def fake_run_agent_session(**_kwargs):
        return next(results)

    monkeypatch.setattr("scripts.run_background_rd.run_agent_session", fake_run_agent_session)

    config = {
        "providers": [
            {
                "name": "deepseek",
                "model": "deepseek-chat",
                "weight": 1,
                "cost_per_1k_input": 1.0,
                "cost_per_1k_output": 0.0,
            },
            {
                "name": "groq",
                "model": "llama-3.3-70b-versatile",
                "weight": 1,
                "cost_per_1k_input": 1.0,
                "cost_per_1k_output": 0.0,
            },
        ],
        "target": "honeypot-wordpress:8080",
        "max_iter_per_run": 1,
        "dry_run": False,
        "mission": "budget guard test",
        "target_probe_attempts": 1,
        "target_probe_sleep_seconds": 0,
        "orphan_experiment_ttl_hours": 12.0,
        "daily_run_limit": 10,
        "auto_extract_ioc": False,
        "auto_ingest_and_correlate": False,
        "auto_calibrate_after_runs": 0,
        "cooldown_seconds": 0,
        "max_budget_usd": 1.0,
    }
    state = {
        "total_runs": 0,
        "runs_today": 0,
        "estimated_cost_usd": 0.0,
        "provider_stats": {},
        "provider_cooldowns": {},
        "disabled_models": {},
        "runs_since_calibration": 0,
        "last_run_at": None,
    }
    runner = BackgroundRunner(config, state)

    picks = iter(
        [
            (config["providers"][0], "deepseek-chat"),
            (config["providers"][1], "llama-3.3-70b-versatile"),
        ]
    )
    monkeypatch.setattr(runner.rotator, "pick", lambda: next(picks))

    await runner.run()

    assert state["total_runs"] == 2
    assert state["estimated_cost_usd"] == pytest.approx(1.1)
    assert runner._shutdown.is_set() is True
    assert len(alerts) == 1
    assert alerts[0]["alert_type"] == "BUDGET_EXCEEDED"
    assert alerts[0]["severity"] == "CRITICAL"
    assert "spent=$1.100000" in alerts[0]["raw_log"]
