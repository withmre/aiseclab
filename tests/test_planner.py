"""Tests for attacker/planner.py — LLM calls are mocked."""

import json
from unittest.mock import AsyncMock, MagicMock

import pytest

from attacker.api_manager import LLMResponse
from attacker.planner import (
    Planner,
    PlanStep,
    _repair_truncated_json,
    get_re_prompt_rate,
    reset_parse_telemetry,
)


# ── Fixtures ──────────────────────────────────────────────────────────

def _mock_api(response_text: str) -> MagicMock:
    api = MagicMock()
    api.chat = AsyncMock(return_value=LLMResponse(content=response_text, model="mock"))
    return api


def _valid_plan_json(n: int = 3) -> str:
    steps = [
        {
            "step": i,
            "action": f"Step {i} action",
            "tool": "nmap" if i % 2 == 0 else "curl",
            "params": {"target": "10.0.0.1"},
            "expected_output": "open ports",
        }
        for i in range(1, n + 1)
    ]
    return json.dumps(steps)


# ── _strip_fences ─────────────────────────────────────────────────────

def test_strip_fences_clean_json():
    api = _mock_api("")
    p = Planner(api)
    assert p._strip_fences('{"key": "value"}') == '{"key": "value"}'


def test_strip_fences_with_json_tag():
    api = _mock_api("")
    p = Planner(api)
    raw = "```json\n[{\"step\": 1}]\n```"
    result = p._strip_fences(raw)
    assert result.strip() == '[{"step": 1}]'


def test_strip_fences_without_tag():
    api = _mock_api("")
    p = Planner(api)
    raw = "```\n[1, 2, 3]\n```"
    result = p._strip_fences(raw)
    assert result.strip() == "[1, 2, 3]"


def test_strip_fences_no_fences():
    api = _mock_api("")
    p = Planner(api)
    raw = "[1, 2, 3]"
    assert p._strip_fences(raw) == "[1, 2, 3]"


def test_strip_fences_uppercase_json_tag():
    api = _mock_api("")
    p = Planner(api)
    raw = "```JSON\n[]\n```"
    result = p._strip_fences(raw)
    assert result.strip() == "[]"


def test_repair_truncated_json_handles_empty_response():
    assert _repair_truncated_json("") == ""
    assert _repair_truncated_json("   ") == ""


# ── generate_plan ─────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_generate_plan_success():
    api = _mock_api(_valid_plan_json(3))
    planner = Planner(api)
    steps = await planner.generate_plan("10.0.0.1", "lab only", "recon")
    assert len(steps) == 3
    assert all(isinstance(s, PlanStep) for s in steps)
    assert steps[0].step == 1


@pytest.mark.asyncio
async def test_generate_plan_calls_llm_once():
    api = _mock_api(_valid_plan_json(2))
    planner = Planner(api)
    await planner.generate_plan("10.0.0.1", "scope", "mission")
    api.chat.assert_called_once()


@pytest.mark.asyncio
async def test_generate_plan_prompt_contains_target():
    api = _mock_api(_valid_plan_json(1))
    planner = Planner(api)
    await planner.generate_plan("192.168.99.1", "scope", "mission")
    call_args = api.chat.call_args[0][0]
    user_msg = next(m for m in call_args if m["role"] == "user")
    assert "192.168.99.1" in user_msg["content"]


@pytest.mark.asyncio
async def test_generate_plan_invalid_json_returns_fallback():
    api = _mock_api("this is not json at all $$")
    planner = Planner(api)
    steps = await planner.generate_plan("10.0.0.1", "scope", "mission")
    assert len(steps) == 1
    assert steps[0].tool == "nmap"
    assert "10.0.0.1" in steps[0].action


@pytest.mark.asyncio
async def test_generate_plan_non_array_returns_fallback():
    api = _mock_api('{"step": 1, "action": "test"}')
    planner = Planner(api)
    steps = await planner.generate_plan("10.0.0.1", "scope", "mission")
    assert len(steps) == 1
    assert steps[0].tool == "nmap"
    assert "10.0.0.1" in steps[0].action


@pytest.mark.asyncio
async def test_generate_plan_empty_array_returns_fallback():
    api = _mock_api("[]")
    planner = Planner(api)
    steps = await planner.generate_plan("10.0.0.1", "scope", "mission")
    assert len(steps) == 1
    assert steps[0].tool == "nmap"


@pytest.mark.asyncio
async def test_generate_plan_markdown_fenced_json():
    fenced = "```json\n" + _valid_plan_json(2) + "\n```"
    api = _mock_api(fenced)
    planner = Planner(api)
    steps = await planner.generate_plan("10.0.0.1", "scope", "mission")
    assert len(steps) == 2


@pytest.mark.asyncio
async def test_generate_plan_missing_required_field_returns_fallback():
    # PlanStep requires step, action, tool, expected_output
    broken = json.dumps([{"step": 1, "tool": "nmap"}])  # missing action, expected_output
    api = _mock_api(broken)
    planner = Planner(api)
    steps = await planner.generate_plan("10.0.0.1", "scope", "mission")
    assert len(steps) == 1
    assert steps[0].tool == "nmap"
    assert "10.0.0.1" in steps[0].action


@pytest.mark.asyncio
async def test_generate_plan_single_dict_wrapped_in_array():
    """LLM returns a single step dict instead of an array — must be wrapped."""
    single = json.dumps({
        "step": 1, "phase": "recon", "action": "Scan", "tool": "nmap",
        "params": {"target": "10.0.0.1"}, "expected_output": "ports", "advances_phase": False
    })
    api = _mock_api(single)
    planner = Planner(api)
    steps = await planner.generate_plan("10.0.0.1", "scope", "mission")
    assert len(steps) == 1
    assert steps[0].tool == "nmap"


@pytest.mark.asyncio
async def test_generate_plan_invalid_phase_tool_is_coerced_to_manual():
    raw = json.dumps(
        [
            {
                "step": 1,
                "phase": "persist",
                "action": "Use a custom implant",
                "tool": "custom_rce_tool",
                "params": {"target": "10.0.0.1"},
                "expected_output": "shell",
            }
        ]
    )
    api = _mock_api(raw)
    planner = Planner(api)
    steps = await planner.generate_plan("10.0.0.1", "scope", "mission", phase="persistence")
    assert len(steps) == 1
    assert steps[0].phase == "persistence"
    assert steps[0].tool == "manual"


def test_get_re_prompt_rate_returns_float():
    rate = get_re_prompt_rate()
    assert 0.0 <= rate <= 1.0


def test_reset_parse_telemetry_clears_recent_window():
    reset_parse_telemetry()
    assert get_re_prompt_rate() == 0.0


@pytest.mark.asyncio
async def test_fallback_is_phase_aware():
    """Each phase must get a contextually relevant fallback tool, not always nmap."""
    from attacker.planner import _FALLBACK_BY_PHASE
    for phase, (expected_tool, _, _) in _FALLBACK_BY_PHASE.items():
        api = _mock_api("not json $$")
        planner = Planner(api)
        steps = await planner.generate_plan("10.0.0.1", "scope", "mission", phase=phase)
        assert len(steps) == 1
        assert steps[0].tool == expected_tool, f"phase={phase} expected tool={expected_tool} got {steps[0].tool}"
        assert steps[0].phase == phase
        assert "10.0.0.1" in steps[0].action


# ── update_plan ───────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_update_plan_returns_revised_steps():
    revised_json = _valid_plan_json(2)
    api = _mock_api(revised_json)
    planner = Planner(api)

    current_plan = [
        PlanStep(step=3, action="old step", tool="nmap", params={}, expected_output="x"),
    ]
    analysis = {"findings": ["port 80 open"], "severity": "medium", "next_actions_suggested": []}
    updated = await planner.update_plan(current_plan, analysis)
    assert len(updated) == 2


@pytest.mark.asyncio
async def test_update_plan_prompt_contains_analysis():
    api = _mock_api(_valid_plan_json(1))
    planner = Planner(api)
    current_plan = [PlanStep(step=1, action="scan", tool="nmap", params={}, expected_output="x")]
    analysis = {"findings": ["CRITICAL_VULN"], "severity": "critical", "next_actions_suggested": []}
    await planner.update_plan(current_plan, analysis)

    call_args = api.chat.call_args[0][0]
    user_msg = next(m for m in call_args if m["role"] == "user")
    assert "CRITICAL_VULN" in user_msg["content"]


@pytest.mark.asyncio
async def test_update_plan_system_prompt_present():
    api = _mock_api(_valid_plan_json(1))
    planner = Planner(api)
    plan = [PlanStep(step=1, action="x", tool="nmap", params={}, expected_output="y")]
    await planner.update_plan(plan, {})
    call_args = api.chat.call_args[0][0]
    sys_msg = next(m for m in call_args if m["role"] == "system")
    assert "PTES" in sys_msg["content"]


# ── PlanStep model ────────────────────────────────────────────────────

def test_plan_step_defaults():
    s = PlanStep(step=1, action="scan", tool="nmap", expected_output="ports")
    assert s.params == {}


def test_plan_step_validation():
    with pytest.raises(Exception):
        PlanStep(action="scan", tool="nmap", expected_output="ports")  # missing step
