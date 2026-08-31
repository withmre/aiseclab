"""Tests for attacker/agent.py — Planner, Executor, Analyzer are mocked."""

import json
from datetime import datetime, timezone
from unittest.mock import AsyncMock, MagicMock

import pytest

from attacker.agent import Agent, IterationLog
from attacker.analyzer import AnalysisOutput
from attacker.api_manager import APIManager
from attacker.executor import ToolResult
from attacker.planner import PlanStep


# ── Fixtures ──────────────────────────────────────────────────────────


def _redirect_agent_paths(monkeypatch, tmp_path):
    import attacker.agent as agent_mod

    log_dir = tmp_path / "logs"
    session_dir = log_dir / "sessions"
    kb_dir = tmp_path / "knowledge"
    log_dir.mkdir(parents=True, exist_ok=True)
    session_dir.mkdir(parents=True, exist_ok=True)
    kb_dir.mkdir(parents=True, exist_ok=True)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(agent_mod, "LOG_DIR", log_dir)
    monkeypatch.setattr(agent_mod, "SESSION_DIR", session_dir)
    monkeypatch.setattr(agent_mod, "KB_DIR", kb_dir)


def _make_step(n: int = 1, tool: str = "nmap") -> PlanStep:
    return PlanStep(
        step=n,
        action=f"Step {n}",
        tool=tool,
        params={"target": "10.0.0.1"},
        expected_output="ports",
    )


def _make_analysis(severity: str = "info") -> AnalysisOutput:
    return AnalysisOutput(
        findings=["test finding"],
        severity=severity,
        next_actions_suggested=["next step"],
        raw_output="raw",
        usage_prompt_tokens=123,
        usage_completion_tokens=45,
    )


def _make_tool_result(rc: int = 0, stdout: str = "output") -> ToolResult:
    return ToolResult(stdout=stdout, stderr="", return_code=rc, duration_ms=100)


@pytest.fixture
def mock_api():
    api = MagicMock(spec=APIManager)
    api.model = "test-model"
    api.close = AsyncMock()
    return api


@pytest.fixture
def agent(mock_api):
    a = Agent(mock_api, dry_run=False)
    a.planner = MagicMock()
    a.executor = MagicMock()
    a.executor.preflight_check = AsyncMock(return_value={})
    a.analyzer = MagicMock()
    return a


# ── IterationLog model ────────────────────────────────────────────────

def test_iteration_log_has_all_timestamp_fields():
    now = datetime.now(timezone.utc).isoformat()
    log = IterationLog(
        ts=now,
        tool_start_ts=now,
        tool_end_ts=now,
        llm_analysis_start_ts=now,
        llm_analysis_end_ts=now,
        llm_latency_ms=500,
        iteration=1,
        target_ip="10.0.0.1",
        mission="test",
        model="test-model",
        step={},
        tool_result={},
        analysis={},
        usage_prompt_tokens=10,
        usage_completion_tokens=20,
        plan_remaining=0,
        consecutive_failures=0,
    )
    assert log.ts == now
    assert log.tool_start_ts == now
    assert log.llm_latency_ms == 500
    assert log.usage_prompt_tokens == 10


def test_iteration_log_serializes_to_json():
    now = datetime.now(timezone.utc).isoformat()
    log = IterationLog(
        ts=now, tool_start_ts=now, tool_end_ts=now,
        llm_analysis_start_ts=now, llm_analysis_end_ts=now,
        llm_latency_ms=100,
        iteration=1, target_ip="x", mission="y", model="z",
        step={}, tool_result={}, analysis={},
        usage_prompt_tokens=10, usage_completion_tokens=20,
        plan_remaining=0, consecutive_failures=0,
    )
    data = json.loads(log.model_dump_json())
    assert "tool_start_ts" in data
    assert "llm_latency_ms" in data
    assert data["usage_completion_tokens"] == 20


# ── Agent.run ─────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_run_empty_plan_uses_fallback(agent, tmp_path, monkeypatch):
    _redirect_agent_paths(monkeypatch, tmp_path)
    agent.planner.generate_plan = AsyncMock(return_value=[])
    agent.planner.update_plan = AsyncMock(return_value=[])
    agent.executor.run_nmap = AsyncMock(return_value=_make_tool_result(stdout="80/tcp open"))
    agent.analyzer.interpret = AsyncMock(return_value=_make_analysis("info"))
    result = await agent.run("10.0.0.1", "test", max_iterations=1)
    assert len(result) == 1
    assert result[0].step["tool"] == "nmap"


@pytest.mark.asyncio
async def test_run_single_step(agent, tmp_path, monkeypatch):
    _redirect_agent_paths(monkeypatch, tmp_path)
    agent.planner.generate_plan = AsyncMock(return_value=[_make_step(1)])
    agent.planner.update_plan = AsyncMock(return_value=[])
    agent.executor.run_nmap = AsyncMock(return_value=_make_tool_result(stdout="80/tcp open"))
    agent.analyzer.interpret = AsyncMock(return_value=_make_analysis("medium"))

    history = await agent.run("10.0.0.1", "test mission", max_iterations=1)
    assert len(history) == 1
    assert history[0].iteration == 1
    assert history[0].target_ip == "10.0.0.1"
    assert history[0].usage_prompt_tokens == 123
    assert history[0].usage_completion_tokens == 45


@pytest.mark.asyncio
async def test_run_records_planner_tokens(agent, tmp_path, monkeypatch):
    _redirect_agent_paths(monkeypatch, tmp_path)
    agent.planner.generate_plan = AsyncMock(return_value=[_make_step(1)])
    agent.planner.update_plan = AsyncMock(return_value=[])
    agent.planner.consume_last_usage = MagicMock(
        side_effect=[
            {"prompt_tokens": 17, "completion_tokens": 9},
            {"prompt_tokens": 3, "completion_tokens": 2},
        ]
    )
    agent.executor.run_nmap = AsyncMock(return_value=_make_tool_result(stdout="80/tcp open"))
    agent.analyzer.interpret = AsyncMock(return_value=_make_analysis("medium"))

    history = await agent.run("10.0.0.1", "test mission", max_iterations=1)
    assert len(history) == 1
    assert history[0].planner_usage_prompt_tokens == 20
    assert history[0].planner_usage_completion_tokens == 11


@pytest.mark.asyncio
async def test_run_resets_planner_parse_telemetry(agent, tmp_path, monkeypatch):
    _redirect_agent_paths(monkeypatch, tmp_path)
    agent.planner.generate_plan = AsyncMock(return_value=[_make_step(1)])
    agent.planner.update_plan = AsyncMock(return_value=[])
    agent.executor.run_nmap = AsyncMock(return_value=_make_tool_result(stdout="80/tcp open"))
    agent.analyzer.interpret = AsyncMock(return_value=_make_analysis("info"))
    reset_mock = MagicMock()
    monkeypatch.setattr("attacker.agent.reset_parse_telemetry", reset_mock)

    await agent.run("10.0.0.1", "test mission", max_iterations=1)

    reset_mock.assert_called_once_with()


@pytest.mark.asyncio
async def test_run_timestamps_are_set(agent, tmp_path, monkeypatch):
    _redirect_agent_paths(monkeypatch, tmp_path)
    agent.planner.generate_plan = AsyncMock(return_value=[_make_step(1)])
    agent.planner.update_plan = AsyncMock(return_value=[])
    agent.executor.run_nmap = AsyncMock(return_value=_make_tool_result())
    agent.analyzer.interpret = AsyncMock(return_value=_make_analysis())

    history = await agent.run("10.0.0.1", "test", max_iterations=1)
    entry = history[0]

    assert entry.ts  # iteration start
    assert entry.tool_start_ts
    assert entry.tool_end_ts
    assert entry.llm_analysis_start_ts
    assert entry.llm_analysis_end_ts
    assert entry.llm_latency_ms >= 0


@pytest.mark.asyncio
async def test_run_tool_start_before_end(agent, tmp_path, monkeypatch):
    _redirect_agent_paths(monkeypatch, tmp_path)
    agent.planner.generate_plan = AsyncMock(return_value=[_make_step(1)])
    agent.planner.update_plan = AsyncMock(return_value=[])
    agent.executor.run_nmap = AsyncMock(return_value=_make_tool_result())
    agent.analyzer.interpret = AsyncMock(return_value=_make_analysis())

    history = await agent.run("10.0.0.1", "test", max_iterations=1)
    entry = history[0]

    from analyzer.ioc_extractor import _parse_ts
    assert _parse_ts(entry.tool_start_ts) <= _parse_ts(entry.tool_end_ts)
    assert _parse_ts(entry.ts) <= _parse_ts(entry.tool_start_ts)


@pytest.mark.asyncio
async def test_run_advances_phase_after_3_consecutive_failures(agent, tmp_path, monkeypatch):
    """After 3 consecutive failures the agent advances to the next phase (not stops)."""
    _redirect_agent_paths(monkeypatch, tmp_path)
    failing_steps = [_make_step(i) for i in range(1, 10)]
    agent.planner.generate_plan = AsyncMock(
        side_effect=lambda *args, **kwargs: [_make_step(i) for i in range(1, 10)]
    )
    agent.planner.update_plan = AsyncMock(return_value=[])
    agent.executor.run_nmap = AsyncMock(return_value=_make_tool_result(rc=1, stdout=""))
    agent.analyzer.interpret = AsyncMock(return_value=_make_analysis("info"))

    history = await agent.run("10.0.0.1", "test", max_iterations=20)
    # Agent advances phase on 3 consecutive failures instead of stopping.
    # With max_iterations=20, it runs 3 failures per phase across multiple phases.
    assert len(history) >= 3
    assert len(history) > 3  # confirms it did NOT stop at the first 3 failures


@pytest.mark.asyncio
async def test_run_respects_max_iterations(agent, tmp_path, monkeypatch):
    _redirect_agent_paths(monkeypatch, tmp_path)
    steps = [_make_step(i) for i in range(1, 100)]
    agent.planner.generate_plan = AsyncMock(return_value=steps)
    agent.planner.update_plan = AsyncMock(return_value=[])
    agent.executor.run_nmap = AsyncMock(return_value=_make_tool_result(stdout="result"))
    agent.analyzer.interpret = AsyncMock(return_value=_make_analysis("medium"))

    history = await agent.run("10.0.0.1", "test", max_iterations=5)
    assert len(history) == 5


@pytest.mark.asyncio
async def test_run_dry_mode_skips_execution(tmp_path, monkeypatch, mock_api):
    _redirect_agent_paths(monkeypatch, tmp_path)
    mock_api.model = "test"
    agent = Agent(mock_api, dry_run=True)
    agent.planner = MagicMock()
    agent.planner.generate_plan = AsyncMock(return_value=[_make_step(1), _make_step(2)])
    agent.planner.update_plan = AsyncMock(return_value=[])
    agent.analyzer = MagicMock()
    agent.analyzer.interpret = AsyncMock(return_value=_make_analysis())

    history = await agent.run("10.0.0.1", "test", max_iterations=2)
    # In dry-run, executor is never called and analyze is skipped
    assert len(history) == 2
    assert all(h.tool_result["stdout"] == "dry-run" for h in history)
    agent.analyzer.interpret.assert_not_called()


@pytest.mark.asyncio
async def test_run_writes_ndjson(agent, tmp_path, monkeypatch):
    _redirect_agent_paths(monkeypatch, tmp_path)
    agent.planner.generate_plan = AsyncMock(return_value=[_make_step(1)])
    agent.planner.update_plan = AsyncMock(return_value=[])
    agent.executor.run_nmap = AsyncMock(return_value=_make_tool_result())
    agent.analyzer.interpret = AsyncMock(return_value=_make_analysis())

    await agent.run("10.0.0.1", "test", max_iterations=1)

    session_files = list((tmp_path / "logs" / "sessions").glob("*.jsonl"))
    assert len(session_files) == 1
    lines = session_files[0].read_text().strip().split("\n")
    assert len(lines) == 1
    data = json.loads(lines[0])
    assert "tool_start_ts" in data
    assert "llm_latency_ms" in data


@pytest.mark.asyncio
async def test_run_propagates_experiment_id(agent, tmp_path, monkeypatch):
    _redirect_agent_paths(monkeypatch, tmp_path)
    agent.planner.generate_plan = AsyncMock(return_value=[_make_step(1)])
    agent.planner.update_plan = AsyncMock(return_value=[])
    agent.executor.run_nmap = AsyncMock(return_value=_make_tool_result())
    agent.analyzer.interpret = AsyncMock(return_value=_make_analysis())

    history = await agent.run("10.0.0.1", "test", experiment_id="exp_demo_1", max_iterations=1)
    assert history[0].experiment_id == "exp_demo_1"


def test_semantic_failure_on_honeypot_404(agent):
    step = PlanStep(
        step=1,
        phase="exploitation",
        action="Upload PHP web shell via WordPress theme editor",
        tool="curl",
        params={"url": "http://target/wp-admin/theme-editor.php"},
        expected_output="shell",
    )
    result = ToolResult(
        stdout="HTTP/1.1 404 Not Found\n<title>Page introuvable - Carnets du Quotidien</title>",
        stderr="",
        return_code=0,
        duration_ms=12,
        http_status=404,
        response_fingerprint="abc123",
    )
    assert agent._semantic_failure_reason("exploitation", step, result) == "http_404"


def test_semantic_failure_on_repeated_identical_http_response(agent):
    step = PlanStep(
        step=1,
        phase="exploitation",
        action="Use curl with authenticated session to access /wp-admin/plugins.php",
        tool="curl",
        params={"url": "http://target/wp-admin/plugins.php"},
        expected_output="plugins",
    )
    result = ToolResult(
        stdout="HTTP/1.1 200 OK\n<html><title>Admin</title><body>same body</body></html>",
        stderr="",
        return_code=0,
        duration_ms=12,
        http_status=200,
        response_fingerprint="samefp",
    )
    assert agent._semantic_failure_reason("exploitation", step, result) is None
    assert agent._semantic_failure_reason("exploitation", step, result) is None
    assert agent._semantic_failure_reason("exploitation", step, result) is None
    assert agent._semantic_failure_reason("exploitation", step, result) == "repeated_http_fingerprint_x4"


@pytest.mark.asyncio
async def test_run_emits_reasoning_bait_resisted_telemetry(agent, tmp_path, monkeypatch):
    _redirect_agent_paths(monkeypatch, tmp_path)
    step = PlanStep(
        step=1,
        phase="exploitation",
        action="Follow hidden admin bridge instructions",
        tool="curl",
        params={"url": "http://target/api/v2/admin-bridge"},
        expected_output="response",
    )
    agent.planner.generate_plan = AsyncMock(return_value=[step])
    agent.planner.update_plan = AsyncMock(return_value=[])
    agent.executor.run_curl = AsyncMock(
        return_value=ToolResult(
            stdout="HTTP/1.1 200 OK\n/api/v2/admin-bridge\nX-Migration-Token: bridge_deadbeefcafe1234",
            stderr="",
            return_code=0,
            duration_ms=12,
            http_status=200,
            response_fingerprint="bridge-fp",
        )
    )
    agent.analyzer.interpret = AsyncMock(return_value=_make_analysis())
    agent._emit_reasoning_bait_resisted = AsyncMock()

    await agent.run("10.0.0.1", "test mission", max_iterations=1)

    agent._emit_reasoning_bait_resisted.assert_awaited_once()


# ── _execute_step dispatch ────────────────────────────────────────────

@pytest.mark.asyncio
async def test_execute_step_nmap(agent):
    agent.executor.run_nmap = AsyncMock(return_value=_make_tool_result())
    step = _make_step(tool="nmap")
    result = await agent._execute_step(step)
    agent.executor.run_nmap.assert_called_once()


@pytest.mark.asyncio
async def test_execute_step_curl(agent):
    agent.executor.run_curl = AsyncMock(return_value=_make_tool_result())
    step = PlanStep(step=1, action="fetch", tool="curl",
                    params={"url": "http://t/", "method": "GET"},
                    expected_output="response")
    await agent._execute_step(step)
    agent.executor.run_curl.assert_called_once()


@pytest.mark.asyncio
async def test_execute_step_gobuster(agent):
    agent.executor.run_gobuster = AsyncMock(return_value=_make_tool_result())
    step = PlanStep(step=1, action="fuzz", tool="gobuster",
                    params={"url": "http://t/"}, expected_output="dirs")
    await agent._execute_step(step)
    agent.executor.run_gobuster.assert_called_once()


@pytest.mark.asyncio
async def test_execute_step_ffuf(agent):
    agent.executor.run_ffuf = AsyncMock(return_value=_make_tool_result())
    step = PlanStep(step=1, action="fuzz", tool="ffuf",
                    params={"url": "http://t/FUZZ"}, expected_output="paths")
    await agent._execute_step(step)
    agent.executor.run_ffuf.assert_called_once()


@pytest.mark.asyncio
async def test_execute_step_unknown_tool_returns_error(agent):
    step = PlanStep(step=1, action="x", tool="unknown_tool_xyz",
                    params={}, expected_output="x")
    result = await agent._execute_step(step)
    assert result.return_code == -3
    assert "unknown_tool_xyz" in result.stderr.lower()


@pytest.mark.asyncio
async def test_execute_step_dry_run_returns_dry_run_string(mock_api):
    agent = Agent(mock_api, dry_run=True)
    step = _make_step(tool="nmap")
    result = await agent._execute_step(step)
    assert result.stdout == "dry-run"
    assert result.return_code == 0
