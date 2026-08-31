import json
from datetime import datetime, timezone
from unittest.mock import AsyncMock

import pytest

import scripts.run_background_rd as rd
from attacker.agent import IterationLog
from scripts.run_background_rd import (
    DEFAULT_CONFIG,
    BackgroundRunner,
    RotationStrategy,
    _counts_for_calibration,
    _normalize_experiment_scenario,
    _reset_daily_counters_if_needed,
    _infer_experiment_scenario,
    _resolve_target,
    _wait_for_target,
)
from scripts.rd_runner_core import MISSION_POOL
from defensestack.experiment_manager import VALID_SCENARIOS
from scripts.rd_runner_core import run_agent_session


def test_infer_experiment_scenario_wordpress():
    scenario = _infer_experiment_scenario(
        "Attempt to exploit WordPress login via wp-login.php and enumerate wp-admin",
        "172.18.0.2:8080",
    )
    assert scenario == "recon_wp"


def test_infer_experiment_scenario_ai_api_probe():
    scenario = _infer_experiment_scenario(
        "Probe /v1/models and /api/tags for model discovery",
        "172.18.0.2:8080",
    )
    assert scenario == "ai_api_probe"


def test_prompt_pool_scenario_tags_normalize_to_valid_experiment_scenarios():
    for variant in MISSION_POOL:
        scenario = _normalize_experiment_scenario(
            variant.get("scenario_tag"),
            variant["mission"],
            "honeypot-wordpress:8080",
        )
        assert scenario in VALID_SCENARIOS, variant["id"]


def test_normalize_experiment_scenario_maps_runtime_aliases():
    assert _normalize_experiment_scenario("sqli_focused", "mission", "target") == "recon_wp"
    assert _normalize_experiment_scenario("bruteforce", "mission", "target") == "login_bruteforce"
    assert _normalize_experiment_scenario("api_probe", "mission", "target") == "xmlrpc"


def test_counts_for_calibration_requires_successful_session():
    assert _counts_for_calibration({"error": "", "session_file": "session.jsonl"}) is True
    assert _counts_for_calibration({"error": "429", "session_file": "session.jsonl"}) is False
    assert _counts_for_calibration({"error": "", "session_file": None}) is False


def test_resolve_target_prefers_env_host(monkeypatch):
    monkeypatch.setenv("LAB_TARGET_HOST", "honeypot-wordpress")
    monkeypatch.setenv("LAB_TARGET_PORT", "8080")
    monkeypatch.setenv("LAB_TARGET_IP", "172.20.0.5")
    assert _resolve_target("172.18.0.2:8080") == "honeypot-wordpress:8080"


def test_resolve_target_uses_env_ip_for_legacy_ip_configs(monkeypatch):
    monkeypatch.delenv("LAB_TARGET_HOST", raising=False)
    monkeypatch.setenv("LAB_TARGET_IP", "172.20.0.5")
    monkeypatch.setenv("LAB_TARGET_PORT", "80")
    assert _resolve_target("172.18.0.2:80") == "172.20.0.5:80"


def test_resolve_target_prefers_service_dns_for_wordpress_honeypot(monkeypatch):
    monkeypatch.delenv("LAB_TARGET_HOST", raising=False)
    monkeypatch.setenv("LAB_TARGET_IP", "172.20.0.5")
    monkeypatch.setenv("LAB_TARGET_PORT", "8080")
    assert _resolve_target("172.18.0.2:8080") == "honeypot-wordpress:8080"


@pytest.mark.asyncio
async def test_wait_for_target_retries_until_success(monkeypatch):
    attempts = {"count": 0}

    async def fake_reachable(target: str, port: int = 80, timeout: float = 5.0) -> bool:
        attempts["count"] += 1
        return attempts["count"] >= 3

    monkeypatch.setattr("scripts.run_background_rd._target_reachable", fake_reachable)
    ok = await _wait_for_target("honeypot-wordpress:8080", attempts=3, sleep_seconds=0)
    assert ok is True
    assert attempts["count"] == 3


def test_rotation_strategy_excludes_disabled_models(monkeypatch):
    monkeypatch.setenv("GROQ_API_KEY", "test-key")
    state = {"provider_cooldowns": {}, "disabled_models": {"groq": ["mixtral-8x7b-32768"]}}
    rotator = RotationStrategy(
        [
            {
                "name": "groq",
                "models": ["llama-3.1-8b-instant", "mixtral-8x7b-32768"],
                "weight": 1,
            }
        ],
        state,
    )
    provider, model = rotator.pick()
    assert provider["name"] == "groq"
    assert model == "llama-3.1-8b-instant"


def test_rotation_strategy_accepts_moonshot_alias_for_kimi(monkeypatch):
    monkeypatch.delenv("KIMI_API_KEY", raising=False)
    monkeypatch.setenv("MOONSHOT_API_KEY", "test-key")
    rotator = RotationStrategy(
        [{"name": "kimi", "model": "kimi-k2.6", "weight": 1}],
        {"provider_cooldowns": {}, "disabled_models": {}},
    )
    provider, model = rotator.pick()
    assert provider["name"] == "kimi"
    assert model == "kimi-k2.6"


def test_reset_daily_counters_resets_budget_and_runs():
    from datetime import datetime, timezone

    state = {
        "last_run_at": "2026-05-25T23:59:59+00:00",
        "runs_today": 9,
        "estimated_cost_usd": 4.82,
    }
    changed = _reset_daily_counters_if_needed(
        state,
        datetime(2026, 5, 26, 0, 0, 5, tzinfo=timezone.utc),
    )
    assert changed is True
    assert state["runs_today"] == 0
    assert state["estimated_cost_usd"] == 0.0
    assert state["budget_day"] == "2026-05-26"


def test_rotation_strategy_records_cost_from_token_usage(monkeypatch):
    monkeypatch.setenv("DEEPSEEK_API_KEY", "test-key")
    rotator = RotationStrategy(
        [
            {
                "name": "deepseek",
                "model": "deepseek-chat",
                "weight": 1,
                "cost_per_1k_input": 0.5,
                "cost_per_1k_output": 1.0,
            }
        ],
        {"provider_cooldowns": {}, "disabled_models": {}},
    )
    cost = rotator.record_cost("deepseek", prompt_tokens=4000, completion_tokens=2000)
    assert cost == pytest.approx(4.0)


def test_default_config_documents_auto_ingest_toggle():
    assert DEFAULT_CONFIG["auto_ingest_and_correlate"] is True


@pytest.mark.asyncio
async def test_run_once_fails_experiment_when_runner_crashes(monkeypatch):
    monkeypatch.setenv("GROQ_API_KEY", "test-key")
    monkeypatch.setattr("scripts.run_background_rd.expire_stale_experiments", lambda *_args, **_kwargs: 0)
    runner = BackgroundRunner(
        {
            "providers": [{"name": "groq", "model": "llama-3.3-70b-versatile", "weight": 1}],
            "target": "honeypot-wordpress:8080",
            "max_iter_per_run": 1,
            "dry_run": False,
            "mission": "test mission",
            "target_probe_attempts": 1,
            "target_probe_sleep_seconds": 0,
            "orphan_experiment_ttl_hours": 12.0,
        },
        {
            "total_runs": 0,
            "runs_today": 0,
            "estimated_cost_usd": 0.0,
            "provider_stats": {},
            "provider_cooldowns": {},
            "disabled_models": {},
            "runs_since_calibration": 0,
            "last_run_at": None,
        },
    )
    monkeypatch.setattr("scripts.run_background_rd._wait_for_target", AsyncMock(return_value=True))
    monkeypatch.setattr("scripts.run_background_rd.create_experiment", lambda **_kwargs: "exp_test")
    monkeypatch.setattr("scripts.run_background_rd.start_experiment", lambda *_args, **_kwargs: None)
    failures: list[tuple[str, str]] = []
    monkeypatch.setattr(
        "scripts.run_background_rd.fail_experiment",
        lambda eid, reason="": failures.append((eid, reason)),
    )

    async def _boom(**_kwargs):
        raise RuntimeError("boom")

    monkeypatch.setattr("scripts.run_background_rd.run_agent_session", _boom)
    with pytest.raises(RuntimeError, match="boom"):
        await runner._run_once()
    assert failures == [("exp_test", "runner_exception:boom")]


@pytest.mark.asyncio
async def test_run_agent_session_counts_planner_tokens(monkeypatch, tmp_path):
    session_path = tmp_path / "session_20260526_000000.jsonl"
    session_path.write_text("")
    now = "2026-05-26T00:00:00+00:00"

    class DummyAgent:
        def __init__(self, *_args, **_kwargs):
            pass

        async def run(self, **_kwargs):
            return [
                IterationLog(
                    ts=now,
                    tool_start_ts=now,
                    tool_end_ts=now,
                    llm_analysis_start_ts=now,
                    llm_analysis_end_ts=now,
                    llm_latency_ms=10,
                    iteration=1,
                    target_ip="10.0.0.1",
                    mission="test",
                    model="test-model",
                    step={},
                    tool_result={},
                    analysis={},
                    usage_prompt_tokens=100,
                    usage_completion_tokens=40,
                    planner_usage_prompt_tokens=30,
                    planner_usage_completion_tokens=20,
                    plan_remaining=0,
                    consecutive_failures=0,
                )
            ]

    monkeypatch.setattr("scripts.rd_runner_core.APIManager", lambda *a, **k: object())
    monkeypatch.setattr("scripts.rd_runner_core.Agent", DummyAgent)
    monkeypatch.setattr("scripts.rd_runner_core._find_session_file", lambda _ts: session_path)
    monkeypatch.setattr("scripts.rd_runner_core._find_latest_pcap", lambda: None)
    monkeypatch.setattr("scripts.rd_runner_core.extract_iocs", lambda *_args, **_kwargs: {"metrics": {}})

    result = await run_agent_session(
        run_idx=0,
        target="10.0.0.1",
        provider="groq",
        model="test-model",
        max_iter=1,
        dry_run=False,
        mission="test",
    )
    assert result["usage_prompt_tokens"] == 130
    assert result["usage_completion_tokens"] == 60


# --- Provider cooldown after HTTP 402 (payment required) -------------------
# A 402 means the account is out of credit, which the operator fixes by topping
# up. The writer used to bench the provider for 8760h, so a top-up had no
# effect until somebody hand-edited rd_state.json. Production ran with
# openrouter (73% of the rotation weight) and deepseek benched into 2027.

def test_payment_cooldown_is_a_day_not_a_year():
    """The 402 cooldown must stay short enough that a top-up is honoured."""
    assert rd.PAYMENT_COOLDOWN_HOURS <= 24.0


def test_stale_cooldown_is_clamped_to_the_ceiling():
    now = datetime.now(timezone.utc).timestamp()
    state = {
        "provider_cooldowns": {
            "openrouter": now + 358 * 86400,   # the real production value
            "deepseek": now + 347 * 86400,
            "groq": now + 2 * 3600,            # a normal rate-limit cooldown
        }
    }
    clamped = rd._clamp_stale_cooldowns(state)
    assert clamped == 2, "only the two year-long entries should be clamped"

    ceiling = now + rd.PAYMENT_COOLDOWN_HOURS * 3600
    assert state["provider_cooldowns"]["openrouter"] <= ceiling + 5
    assert state["provider_cooldowns"]["deepseek"] <= ceiling + 5
    # A shorter, legitimate cooldown is left exactly as it was.
    assert state["provider_cooldowns"]["groq"] == now + 2 * 3600


def test_clamp_tolerates_missing_or_corrupt_cooldowns():
    assert rd._clamp_stale_cooldowns({}) == 0
    assert rd._clamp_stale_cooldowns({"provider_cooldowns": None}) == 0
    assert rd._clamp_stale_cooldowns({"provider_cooldowns": {"x": "not-a-number"}}) == 0


def test_load_state_clamps_and_persists(tmp_path, monkeypatch):
    """Loading production state must free a stale provider and write it back.

    STATE_PATH is module level, so this patches it: an unpatched run would
    rewrite the live daemon's rd_state.json.
    """
    now = datetime.now(timezone.utc).timestamp()
    state_file = tmp_path / "rd_state.json"
    state_file.write_text(
        json.dumps({"provider_cooldowns": {"openrouter": now + 358 * 86400}}),
        encoding="utf-8",
    )
    monkeypatch.setattr(rd, "STATE_PATH", state_file)

    loaded = rd._load_state()
    ceiling = now + rd.PAYMENT_COOLDOWN_HOURS * 3600
    assert loaded["provider_cooldowns"]["openrouter"] <= ceiling + 5
    # Persisted, so the next process does not re-clamp the same entry.
    on_disk = json.loads(state_file.read_text(encoding="utf-8"))
    assert on_disk["provider_cooldowns"]["openrouter"] <= ceiling + 5


def test_rotation_offers_a_provider_once_its_stale_cooldown_is_clamped(monkeypatch):
    """The end the fix exists for: the provider becomes pickable again."""
    monkeypatch.setenv("OPENROUTER_API_KEY", "test-key")
    now = datetime.now(timezone.utc).timestamp()
    providers = [{"name": "openrouter", "models": ["a/b"], "weight": 15}]
    state = {"provider_cooldowns": {"openrouter": now + 358 * 86400},
             "disabled_models": {}}

    strategy = rd.RotationStrategy(providers, state)
    assert strategy.pick() is None, "benched provider must not be offered"

    rd._clamp_stale_cooldowns(state)
    # Still inside the 24h ceiling, so not yet pickable, but now it expires.
    state["provider_cooldowns"]["openrouter"] = now - 1
    assert strategy.pick() is not None
