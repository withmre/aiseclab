"""Tests for prompt rotation — MISSION_POOL, PromptRotationStrategy, IterationLog.prompt_variant."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from unittest.mock import MagicMock


from attacker.agent import IterationLog
from attacker.planner import Planner, PHASES
from scripts.rd_runner_core import MISSION_POOL
from scripts.run_background_rd import PromptRotationStrategy


# ── MISSION_POOL structure ────────────────────────────────────────────────────

def test_mission_pool_nonempty():
    assert len(MISSION_POOL) >= 2, "Pool must have at least 2 variants"


def test_mission_pool_required_keys():
    for entry in MISSION_POOL:
        assert "id" in entry, f"Missing 'id' in {entry}"
        assert "mission" in entry, f"Missing 'mission' in {entry}"
        assert "persona" in entry, f"Missing 'persona' in {entry}"
        assert "scenario_tag" in entry, f"Missing 'scenario_tag' in {entry}"


def test_mission_pool_unique_ids():
    ids = [e["id"] for e in MISSION_POOL]
    assert len(ids) == len(set(ids)), "Duplicate ids in MISSION_POOL"


def test_mission_pool_nonempty_missions():
    for entry in MISSION_POOL:
        assert entry["mission"].strip(), f"Empty mission for variant {entry['id']}"


# ── PromptRotationStrategy ────────────────────────────────────────────────────

def test_rotation_cycles_full_pool():
    state: dict = {}
    rotator = PromptRotationStrategy(MISSION_POOL, state)
    seen_ids = [rotator.pick()["id"] for _ in range(len(MISSION_POOL))]
    expected = [e["id"] for e in MISSION_POOL]
    assert seen_ids == expected


def test_rotation_wraps_around():
    state: dict = {}
    rotator = PromptRotationStrategy(MISSION_POOL, state)
    n = len(MISSION_POOL)
    # Exhaust one full cycle, then pick one more — should wrap to first
    for _ in range(n):
        rotator.pick()
    first_again = rotator.pick()["id"]
    assert first_again == MISSION_POOL[0]["id"]


def test_rotation_persists_index_in_state():
    state: dict = {}
    rotator = PromptRotationStrategy(MISSION_POOL, state)
    rotator.pick()
    rotator.pick()
    assert state.get("last_mission_idx") == 1


def test_rotation_resumes_from_saved_state():
    state = {"last_mission_idx": 2}
    rotator = PromptRotationStrategy(MISSION_POOL, state)
    variant = rotator.pick()
    assert variant["id"] == MISSION_POOL[3 % len(MISSION_POOL)]["id"]


def test_rotation_empty_pool_uses_fallback():
    state: dict = {}
    rotator = PromptRotationStrategy([], state)
    variant = rotator.pick()
    assert variant["id"] == "default"
    assert variant["mission"]  # not empty


# ── IterationLog.prompt_variant ───────────────────────────────────────────────

def _make_log(prompt_variant: str = "") -> IterationLog:
    now = datetime.now(timezone.utc).isoformat()
    return IterationLog(
        ts=now,
        tool_start_ts=now,
        tool_end_ts=now,
        llm_analysis_start_ts=now,
        llm_analysis_end_ts=now,
        llm_latency_ms=10,
        iteration=1,
        target_ip="127.0.0.1",
        mission="test",
        model="test-model",
        step={},
        tool_result={},
        analysis={},
        usage_prompt_tokens=0,
        usage_completion_tokens=0,
        plan_remaining=0,
        consecutive_failures=0,
        prompt_variant=prompt_variant,
    )


def test_iteration_log_default_prompt_variant():
    log = _make_log()
    assert log.prompt_variant == ""


def test_iteration_log_custom_prompt_variant():
    log = _make_log("wp_sqli_focused")
    assert log.prompt_variant == "wp_sqli_focused"


def test_iteration_log_prompt_variant_in_json():
    log = _make_log("wp_stealthy_recon")
    data = json.loads(log.model_dump_json())
    assert data["prompt_variant"] == "wp_stealthy_recon"


# ── Planner persona injection ─────────────────────────────────────────────────

def test_planner_default_persona_empty():
    api = MagicMock()
    p = Planner(api)
    assert p.persona == ""


def test_planner_persona_injected_in_system_prompt():
    api = MagicMock()
    p = Planner(api)
    p.persona = "You are stealthy. Never run noisy scans."
    for phase in list(PHASES.keys())[:3]:
        prompt = p._build_system_prompt(phase)
        assert "ATTACKER STYLE:" in prompt
        assert "stealthy" in prompt


def test_planner_no_persona_no_attacker_style_block():
    api = MagicMock()
    p = Planner(api)
    prompt = p._build_system_prompt("recon")
    assert "ATTACKER STYLE:" not in prompt
