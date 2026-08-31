"""Tests for attacker/analyzer.py — LLM calls are mocked."""

import json
from unittest.mock import AsyncMock, MagicMock

import pytest

from attacker.analyzer import AnalysisOutput, Analyzer
from attacker.api_manager import LLMResponse
from attacker.executor import ToolResult


# ── Fixtures ──────────────────────────────────────────────────────────

def _mock_api(response_text: str) -> MagicMock:
    api = MagicMock()
    api.chat = AsyncMock(return_value=LLMResponse(content=response_text, model="mock"))
    return api


def _valid_analysis_json(severity: str = "medium") -> str:
    return json.dumps({
        "findings": ["port 80 open", "Apache 2.4 detected"],
        "severity": severity,
        "next_actions_suggested": ["run nikto", "check for SQLi"],
        "raw_output": "80/tcp open http Apache httpd 2.4.51",
    })


def _make_tool_result(stdout: str = "80/tcp open", rc: int = 0) -> ToolResult:
    return ToolResult(stdout=stdout, stderr="", return_code=rc, duration_ms=500)


def _make_step() -> dict:
    return {"step": 1, "action": "port scan", "tool": "nmap", "params": {"target": "10.0.0.1"}, "expected_output": "open ports"}


# ── AnalysisOutput model ──────────────────────────────────────────────

def test_analysis_output_defaults():
    a = AnalysisOutput()
    assert a.findings == []
    assert a.severity == "info"
    assert a.next_actions_suggested == []
    assert a.raw_output == ""


def test_analysis_output_full():
    a = AnalysisOutput(
        findings=["vuln found"],
        severity="critical",
        next_actions_suggested=["exploit it"],
        raw_output="raw",
    )
    assert a.severity == "critical"
    assert len(a.findings) == 1


# ── interpret ─────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_interpret_success():
    api = _mock_api(_valid_analysis_json("high"))
    analyzer = Analyzer(api)
    result = await analyzer.interpret(_make_tool_result(), _make_step())
    assert isinstance(result, AnalysisOutput)
    assert result.severity == "high"
    assert len(result.findings) == 2
    assert "run nikto" in result.next_actions_suggested


@pytest.mark.asyncio
async def test_interpret_calls_llm_with_stdout():
    api = _mock_api(_valid_analysis_json())
    analyzer = Analyzer(api)
    tool = _make_tool_result(stdout="NMAP_OUTPUT_MARKER")
    await analyzer.interpret(tool, _make_step())
    call_args = api.chat.call_args[0][0]
    user_msg = next(m for m in call_args if m["role"] == "user")
    assert "NMAP_OUTPUT_MARKER" in user_msg["content"]


@pytest.mark.asyncio
async def test_interpret_includes_return_code():
    api = _mock_api(_valid_analysis_json())
    analyzer = Analyzer(api)
    tool = _make_tool_result(rc=127)
    await analyzer.interpret(tool, _make_step())
    call_args = api.chat.call_args[0][0]
    user_msg = next(m for m in call_args if m["role"] == "user")
    assert "127" in user_msg["content"]


@pytest.mark.asyncio
async def test_interpret_invalid_json_returns_fallback():
    api = _mock_api("this is NOT json ###")
    analyzer = Analyzer(api)
    result = await analyzer.interpret(_make_tool_result(), _make_step())
    assert result.severity == "info"
    assert "parsing failed" in result.findings[0].lower()


@pytest.mark.asyncio
async def test_interpret_bare_array_coerced_to_findings():
    # Some models emit a bare findings array instead of the full object; it is
    # coerced into findings rather than dropped to the parse fallback.
    api = _mock_api('["port 22 open", "OpenSSH 8.2 detected"]')
    analyzer = Analyzer(api)
    result = await analyzer.interpret(_make_tool_result(), _make_step())
    assert result.severity == "info"
    assert "port 22 open" in result.findings
    assert "parsing failed" not in " ".join(result.findings).lower()


def test_coerce_payload_shapes():
    assert Analyzer._coerce_payload({"findings": ["a"]}) == {"findings": ["a"]}
    assert Analyzer._coerce_payload(["x", "y"]) == {"findings": ["x", "y"]}
    assert Analyzer._coerce_payload([1, 2]) == {"findings": ["1", "2"]}
    assert Analyzer._coerce_payload("scalar") is None
    assert Analyzer._coerce_payload(42) is None


def test_parse_analysis_json_array_embedded_in_prose():
    analyzer = Analyzer(MagicMock())
    out = analyzer._parse_analysis_json('Sure, here it is: ["found A", "found B"]')
    assert out is not None
    assert "found A" in out.findings


@pytest.mark.asyncio
async def test_interpret_fallback_salvages_quoted_findings():
    # Unparseable output (no braces/brackets) still yields findings by salvaging
    # the quoted strings, instead of a generic 'parsing failed' placeholder.
    broken = '"Stored XSS test failed due to 404 Not Found", "Nmap scan needs root privileges",'
    api = _mock_api(broken)
    analyzer = Analyzer(api)
    result = await analyzer.interpret(_make_tool_result(), _make_step())
    assert any("Stored XSS" in f for f in result.findings)
    assert "parsing failed" not in " ".join(result.findings).lower()


@pytest.mark.asyncio
async def test_interpret_missing_raw_output_filled_from_stdout():
    payload = json.dumps({
        "findings": ["found"],
        "severity": "low",
        "next_actions_suggested": [],
        "raw_output": "",  # empty
    })
    api = _mock_api(payload)
    analyzer = Analyzer(api)
    tool = _make_tool_result(stdout="actual_stdout_content")
    result = await analyzer.interpret(tool, _make_step())
    assert result.raw_output == "actual_stdout_content"


@pytest.mark.asyncio
async def test_interpret_markdown_fenced_json():
    fenced = "```json\n" + _valid_analysis_json("low") + "\n```"
    api = _mock_api(fenced)
    analyzer = Analyzer(api)
    result = await analyzer.interpret(_make_tool_result(), _make_step())
    assert result.severity == "low"


@pytest.mark.asyncio
async def test_interpret_truncates_long_stdout():
    api = _mock_api(_valid_analysis_json())
    analyzer = Analyzer(api)
    long_stdout = "x" * 10000
    tool = _make_tool_result(stdout=long_stdout)
    await analyzer.interpret(tool, _make_step())
    call_args = api.chat.call_args[0][0]
    user_msg = next(m for m in call_args if m["role"] == "user")
    # Should be truncated to 4000 chars in the prompt
    assert len(user_msg["content"]) < len(long_stdout)


@pytest.mark.asyncio
async def test_interpret_system_prompt_present():
    api = _mock_api(_valid_analysis_json())
    analyzer = Analyzer(api)
    await analyzer.interpret(_make_tool_result(), _make_step())
    call_args = api.chat.call_args[0][0]
    sys_msg = next(m for m in call_args if m["role"] == "system")
    assert "severity" in sys_msg["content"]


@pytest.mark.asyncio
async def test_interpret_all_severity_values():
    for sev in ["info", "low", "medium", "high", "critical"]:
        api = _mock_api(_valid_analysis_json(sev))
        analyzer = Analyzer(api)
        result = await analyzer.interpret(_make_tool_result(), _make_step())
        assert result.severity == sev
