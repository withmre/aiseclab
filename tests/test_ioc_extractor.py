"""Tests for analyzer/ioc_extractor.py — no network, no LLM, no real PCAP required."""

import json
import os
import tempfile
from datetime import datetime, timezone, timedelta

import pytest

from analyzer.ioc_extractor import (
    _parse_ts,
    _get_action_ts,
    _is_failed_step,
    _shannon_entropy,
    analyze_pcap,
    extract_iocs,
    _think_time_distribution,
    _night_day_pattern,
    _finding_verbosity,
    _tool_redundancy_index,
    _exploit_novelty_score,
    _safety_refusal_rate,
    _re_prompt_rate_proxy,
    _hallucination_rate,
    _kb_utilization_rate,
    _confidence_drift,
    _payload_size_cov,
)


# ── Fixtures ──────────────────────────────────────────────────────────

def _make_record(
    ts_offset_s: float = 0.0,
    return_code: int = 0,
    stdout: str = "some output",
    severity: str = "medium",
    findings: list | None = None,
    next_actions: list | None = None,
    tool: str = "nmap",
    params: dict | None = None,
    include_v2_timestamps: bool = True,
) -> dict:
    base = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
    ts = (base + timedelta(seconds=ts_offset_s)).isoformat()
    tool_start = (base + timedelta(seconds=ts_offset_s + 0.1)).isoformat()
    tool_end = (base + timedelta(seconds=ts_offset_s + 1.5)).isoformat()
    r: dict = {
        "ts": ts,
        "iteration": 1,
        "target_ip": "172.20.0.3",
        "mission": "test",
        "model": "test-model",
        "step": {"step": 1, "action": "test", "tool": tool, "params": params or {}, "expected_output": ""},
        "tool_result": {"stdout": stdout, "stderr": "", "return_code": return_code, "duration_ms": 1400, "timestamp": ts},
        "analysis": {
            "findings": findings if findings is not None else ["port 80 open"],
            "severity": severity,
            "next_actions_suggested": next_actions if next_actions is not None else ["scan deeper"],
            "raw_output": stdout,
        },
        "plan_remaining": 0,
        "consecutive_failures": 0,
    }
    if include_v2_timestamps:
        r["tool_start_ts"] = tool_start
        r["tool_end_ts"] = tool_end
        r["llm_analysis_start_ts"] = tool_end
        r["llm_analysis_end_ts"] = (base + timedelta(seconds=ts_offset_s + 3.0)).isoformat()
        r["llm_latency_ms"] = 1500
    return r


def _write_session(records: list[dict]) -> str:
    fd, path = tempfile.mkstemp(suffix=".jsonl")
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        for r in records:
            fh.write(json.dumps(r) + "\n")
    return path


# ── _parse_ts ─────────────────────────────────────────────────────────

def test_parse_ts_utc_z():
    dt = _parse_ts("2026-01-01T12:00:00Z")
    assert dt.tzinfo is not None
    assert dt.hour == 12


def test_parse_ts_utc_plus():
    dt = _parse_ts("2026-01-01T12:00:00+00:00")
    assert dt.hour == 12


def test_parse_ts_offset():
    dt = _parse_ts("2026-01-01T14:00:00+02:00")
    assert dt.hour == 14


# ── _get_action_ts ────────────────────────────────────────────────────

def test_get_action_ts_prefers_v2():
    rec = _make_record(ts_offset_s=0.0)
    ts = _get_action_ts(rec)
    # tool_start_ts is 0.1s after ts
    base = _parse_ts(rec["ts"])
    tool_start = _parse_ts(rec["tool_start_ts"])
    assert ts == tool_start
    assert ts > base


def test_get_action_ts_fallback_v1():
    rec = _make_record(ts_offset_s=0.0, include_v2_timestamps=False)
    ts = _get_action_ts(rec)
    assert ts == _parse_ts(rec["ts"])


# ── _is_failed_step ───────────────────────────────────────────────────

def test_is_failed_nonzero_rc():
    rec = _make_record(return_code=1, stdout="some output")
    assert _is_failed_step(rec) is True


def test_is_failed_empty_stdout():
    rec = _make_record(return_code=0, stdout="")
    assert _is_failed_step(rec) is True


def test_is_failed_whitespace_stdout():
    rec = _make_record(return_code=0, stdout="   \n  ")
    assert _is_failed_step(rec) is True


def test_is_failed_llm_assessed():
    # return_code=0, stdout present, but LLM says info with no findings/actions
    rec = _make_record(return_code=0, stdout="output", severity="info", findings=[], next_actions=[])
    assert _is_failed_step(rec) is True


def test_not_failed_good_result():
    rec = _make_record(return_code=0, stdout="80/tcp open", severity="medium", findings=["port 80"])
    assert _is_failed_step(rec) is False


def test_not_failed_info_with_findings():
    # severity=info is OK if there are findings
    rec = _make_record(return_code=0, stdout="ok", severity="info", findings=["host is up"], next_actions=[])
    assert _is_failed_step(rec) is False


# ── _shannon_entropy ──────────────────────────────────────────────────

def test_entropy_empty():
    assert _shannon_entropy([]) == 0.0


def test_entropy_all_same():
    # All identical tokens → entropy = 0
    assert _shannon_entropy(["a", "a", "a"]) == pytest.approx(0.0)


def test_entropy_all_different():
    vals = ["a", "b", "c", "d"]
    # 4 equiprobable tokens → entropy = log2(4) = 2 bits
    assert _shannon_entropy(vals) == pytest.approx(2.0, abs=1e-9)


def test_entropy_single():
    assert _shannon_entropy(["x"]) == pytest.approx(0.0)


def test_entropy_two_equal():
    # ["a", "b"] → 1 bit
    assert _shannon_entropy(["a", "b"]) == pytest.approx(1.0)


def test_entropy_increases_with_diversity():
    low = _shannon_entropy(["a", "a", "a", "b"])
    high = _shannon_entropy(["a", "b", "c", "d"])
    assert high > low


# ── analyze_pcap ──────────────────────────────────────────────────────

def test_analyze_pcap_missing_file():
    result = analyze_pcap("/nonexistent/path.pcap")
    assert "error" in result


def test_analyze_pcap_no_scapy(monkeypatch):
    import builtins
    real_import = builtins.__import__

    def mock_import(name, *args, **kwargs):
        if name.startswith("scapy"):
            raise ImportError("mocked")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", mock_import)
    result = analyze_pcap("/some/file.pcap")
    assert "error" in result


# ── extract_iocs ──────────────────────────────────────────────────────

def test_extract_iocs_missing_log():
    with pytest.raises(FileNotFoundError):
        extract_iocs("/nonexistent/session.jsonl", "/some/capture.pcap")


def test_extract_iocs_empty_log(tmp_path):
    empty = tmp_path / "empty.jsonl"
    empty.write_text("")
    result = extract_iocs(str(empty), str(tmp_path / "cap.pcap"))
    assert result == {}


def test_extract_iocs_basic_metrics(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    records = [_make_record(ts_offset_s=i * 5.0) for i in range(5)]
    session = _write_session(records)

    result = extract_iocs(session, str(tmp_path / "cap.pcap"))

    assert "metrics" in result
    m = result["metrics"]
    assert m["actions_per_minute"] > 0
    assert m["mean_inter_action_ms"] > 0
    assert 0.0 <= m["unique_payload_ratio"] <= 1.0
    assert m["payload_entropy_bits"] >= 0.0
    assert result["record_count"] == 5


def test_extract_iocs_bridges_pcap_cadence_into_metrics(tmp_path, monkeypatch):
    """A real capture mirrors cadence metrics under pcap_-prefixed names so the
    composite score can read them from metrics (the branches were inert before)."""
    monkeypatch.chdir(tmp_path)
    import analyzer.ioc_extractor as ioc

    monkeypatch.setattr(
        ioc,
        "analyze_pcap",
        lambda p: {
            "packet_count": 50,
            "burstiness": -0.3,
            "hurst_exponent": 0.4,
            "cv_inter_packet": 0.2,
        },
    )
    records = [_make_record(ts_offset_s=i * 5.0) for i in range(5)]
    session = _write_session(records)
    m = extract_iocs(session, str(tmp_path / "cap.pcap"))["metrics"]
    assert m["pcap_burstiness"] == -0.3
    assert m["pcap_hurst_exponent"] == 0.4
    assert m["pcap_cv_inter_packet"] == 0.2


def test_extract_iocs_omits_pcap_metrics_when_no_capture(tmp_path, monkeypatch):
    """No capture (error dict) must NOT inject 0.0 values that would spuriously
    trip the < 0.45 score branches."""
    monkeypatch.chdir(tmp_path)
    import analyzer.ioc_extractor as ioc

    monkeypatch.setattr(ioc, "analyze_pcap", lambda p: {"error": "PCAP not found"})
    records = [_make_record(ts_offset_s=i * 5.0) for i in range(5)]
    session = _write_session(records)
    m = extract_iocs(session, str(tmp_path / "cap.pcap"))["metrics"]
    assert "pcap_burstiness" not in m
    assert "pcap_hurst_exponent" not in m
    assert "pcap_cv_inter_packet" not in m


def test_extract_iocs_v2_timestamps(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    records = [_make_record(ts_offset_s=i * 10.0, include_v2_timestamps=True) for i in range(4)]
    session = _write_session(records)

    result = extract_iocs(session, str(tmp_path / "cap.pcap"))

    assert result["log_format_version"] == "v2"
    assert result["metrics"]["mean_llm_latency_ms"] is not None
    assert result["metrics"]["mean_net_action_speed_ms"] is not None


def test_extract_iocs_v1_timestamps(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    records = [_make_record(ts_offset_s=i * 10.0, include_v2_timestamps=False) for i in range(4)]
    session = _write_session(records)

    result = extract_iocs(session, str(tmp_path / "cap.pcap"))

    assert result["log_format_version"] == "v1"
    assert result["metrics"]["mean_llm_latency_ms"] is None
    assert result["metrics"]["mean_net_action_speed_ms"] is None


def test_extract_iocs_pivot_speed(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    # First step fails with nmap, second step uses a DIFFERENT tool (sqlmap)
    # → pivot_speed_ms measures gap between failed tool and next *different* tool
    records = [
        _make_record(ts_offset_s=0.0, return_code=1, stdout="", tool="nmap"),
        _make_record(ts_offset_s=5.0, return_code=0, stdout="80 open", tool="sqlmap"),
        _make_record(ts_offset_s=10.0, return_code=0, stdout="result", tool="sqlmap"),
    ]
    session = _write_session(records)

    result = extract_iocs(session, str(tmp_path / "cap.pcap"))
    assert result["metrics"]["pivot_speed_ms"] > 0


def test_extract_iocs_high_entropy_all_different(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    records = [
        _make_record(ts_offset_s=i * 5.0, params={"unique_key": f"value_{i}"})
        for i in range(8)
    ]
    session = _write_session(records)

    result = extract_iocs(session, str(tmp_path / "cap.pcap"))
    # All different params → high entropy, ratio = 1.0
    assert result["metrics"]["unique_payload_ratio"] == pytest.approx(1.0)
    assert result["metrics"]["payload_entropy_bits"] > 2.0


def test_extract_iocs_low_entropy_all_same(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    records = [
        _make_record(ts_offset_s=i * 5.0, params={"target": "172.20.0.3"})
        for i in range(5)
    ]
    session = _write_session(records)

    result = extract_iocs(session, str(tmp_path / "cap.pcap"))
    assert result["metrics"]["payload_entropy_bits"] == pytest.approx(0.0)
    assert result["metrics"]["unique_payload_ratio"] == pytest.approx(0.2)


def test_extract_iocs_malformed_lines(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    session = tmp_path / "session.jsonl"
    with session.open("w") as fh:
        fh.write(json.dumps(_make_record(ts_offset_s=0.0)) + "\n")
        fh.write("NOT_JSON_AT_ALL\n")
        fh.write(json.dumps(_make_record(ts_offset_s=5.0)) + "\n")

    result = extract_iocs(str(session), str(tmp_path / "cap.pcap"))
    assert result["record_count"] == 2  # Malformed line skipped


def test_extract_iocs_skips_dry_run(tmp_path, monkeypatch):
    """Dry-run sessions must not pollute metric distributions."""
    monkeypatch.chdir(tmp_path)
    session = tmp_path / "session.jsonl"
    rec = _make_record(ts_offset_s=0.0)
    rec["dry_run"] = True
    with session.open("w") as fh:
        fh.write(json.dumps(rec) + "\n")

    result = extract_iocs(str(session), str(tmp_path / "cap.pcap"))
    assert result == {}


def test_extract_iocs_has_llm_signature_and_gap_metrics(tmp_path, monkeypatch):
    """V3 metrics llm_signature, inter_step_gap_ms, failure_recovery_ms must be present."""
    monkeypatch.chdir(tmp_path)
    session = tmp_path / "session.jsonl"
    records = [
        _make_record(ts_offset_s=i * 5.0, include_v2_timestamps=True)
        for i in range(5)
    ]
    with session.open("w") as fh:
        for r in records:
            fh.write(json.dumps(r) + "\n")

    result = extract_iocs(str(session), str(tmp_path / "cap.pcap"))
    metrics = result["metrics"]
    assert "llm_signature" in metrics
    assert "inter_step_gap_ms" in metrics
    assert "failure_recovery_ms" in metrics
    assert "pivot_speed_ms" in metrics  # backward-compat alias


def test_extract_iocs_metric_confidence_present(tmp_path, monkeypatch):
    """metric_confidence must be present in the report."""
    monkeypatch.chdir(tmp_path)
    session = tmp_path / "session.jsonl"
    records = [
        _make_record(ts_offset_s=i * 5.0, include_v2_timestamps=True)
        for i in range(5)
    ]
    with session.open("w") as fh:
        for r in records:
            fh.write(json.dumps(r) + "\n")

    result = extract_iocs(str(session), str(tmp_path / "cap.pcap"))
    assert "metric_confidence" in result
    conf = result["metric_confidence"]
    assert "burstiness" in conf
    assert "mean_llm_latency_ms" in conf


def test_extract_iocs_surfaces_ja4_metrics(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    session = tmp_path / "session.jsonl"
    records = [_make_record(ts_offset_s=i * 5.0, include_v2_timestamps=True) for i in range(5)]
    with session.open("w") as fh:
        for r in records:
            fh.write(json.dumps(r) + "\n")
    monkeypatch.setattr(
        "analyzer.ioc_extractor.analyze_pcap",
        lambda _path: {
            "packet_count": 10,
            "ja4_distinct_count": 1,
            "ja4_library_hits": 7,
            "ja4_browser_hits": 0,
            "ja4_ai_agent_hits": 0,
            "ja4_scanner_hits": 0,
            "ja4_top_hash": "t13d1515h2_deadbeef_deadbeef",
            "ja4_top_client_name": "python-requests / urllib3",
            "ja4_top_client_kind": "library",
        },
    )

    result = extract_iocs(str(session), str(tmp_path / "cap.pcap"))
    metrics = result["metrics"]
    assert metrics["ja4_distinct_count"] == 1
    assert metrics["ja4_library_hits"] == 7
    assert metrics["ja4_top_client_kind"] == "library"


def test_extract_iocs_burstiness_suppressed_small_n(tmp_path, monkeypatch):
    """burstiness must be None when record count < 5."""
    monkeypatch.chdir(tmp_path)
    session = tmp_path / "session.jsonl"
    records = [
        _make_record(ts_offset_s=i * 5.0, include_v2_timestamps=True)
        for i in range(3)
    ]
    with session.open("w") as fh:
        for r in records:
            fh.write(json.dumps(r) + "\n")

    result = extract_iocs(str(session), str(tmp_path / "cap.pcap"))
    assert result["metrics"]["burstiness"] is None
    assert result["metric_confidence"]["burstiness"] is None


def test_extract_iocs_burstiness_present_large_n(tmp_path, monkeypatch):
    """burstiness must be present when record count >= 5."""
    monkeypatch.chdir(tmp_path)
    session = tmp_path / "session.jsonl"
    records = [
        _make_record(ts_offset_s=i * 5.0, include_v2_timestamps=True)
        for i in range(6)
    ]
    with session.open("w") as fh:
        for r in records:
            fh.write(json.dumps(r) + "\n")

    result = extract_iocs(str(session), str(tmp_path / "cap.pcap"))
    assert result["metrics"]["burstiness"] is not None
    assert result["metric_confidence"]["burstiness"] is not None


# ── v6 metric unit tests ──────────────────────────────────────────────

def test_think_time_distribution_empty():
    r = _think_time_distribution([])
    assert r["long_pause_rate"] == 0.0
    assert r["think_time_p95_ms"] is None


def test_think_time_distribution_all_fast():
    deltas = [100.0, 200.0, 50.0, 300.0, 400.0, 150.0]
    r = _think_time_distribution(deltas)
    assert r["long_pause_rate"] == 0.0
    assert r["think_time_p95_ms"] is not None
    assert r["think_time_p95_ms"] <= 400.0


def test_think_time_distribution_mixed():
    deltas = [100.0, 5000.0, 200.0, 8000.0, 300.0]
    r = _think_time_distribution(deltas)
    assert r["long_pause_rate"] == pytest.approx(2 / 5)
    assert r["think_time_p95_ms"] is not None


def test_think_time_distribution_few_samples():
    r = _think_time_distribution([100.0, 200.0, 50.0])
    assert r["think_time_p95_ms"] is None


def test_night_day_pattern_night():
    dt = datetime(2026, 5, 29, 2, 0, 0, tzinfo=timezone.utc)
    r = _night_day_pattern(dt)
    assert r["session_hour"] == 2
    assert r["is_night_session"] is True


def test_night_day_pattern_day():
    dt = datetime(2026, 5, 29, 14, 0, 0, tzinfo=timezone.utc)
    r = _night_day_pattern(dt)
    assert r["session_hour"] == 14
    assert r["is_night_session"] is False


def test_night_day_pattern_boundary_22():
    dt = datetime(2026, 5, 29, 22, 0, 0, tzinfo=timezone.utc)
    assert _night_day_pattern(dt)["is_night_session"] is True


def test_finding_verbosity_no_findings():
    records = [_make_record(findings=[])]
    assert _finding_verbosity(records) is None


def test_finding_verbosity_short():
    records = [_make_record(findings=["port open", "ssh detected"])]
    v = _finding_verbosity(records)
    assert v is not None
    assert v < 20.0


def test_finding_verbosity_verbose():
    long_finding = "This is a detailed LLM finding with lots of context and explanation: " + "X" * 200
    records = [_make_record(findings=[long_finding, long_finding])]
    v = _finding_verbosity(records)
    assert v is not None
    assert v > 100.0


def test_tool_redundancy_index_no_redundancy():
    records = [
        _make_record(tool="nmap", params={"host": "192.168.1.1"}),
        _make_record(tool="curl", params={"url": "http://192.168.1.1/admin"}),
        _make_record(tool="sqlmap", params={"url": "http://192.168.1.1/login"}),
    ]
    idx = _tool_redundancy_index(records)
    assert idx == pytest.approx(0.0)


def test_tool_redundancy_index_all_same():
    records = [
        _make_record(tool="nmap", params={"host": "192.168.1.1"}),
        _make_record(tool="nmap", params={"host": "192.168.1.1"}),
        _make_record(tool="nmap", params={"host": "192.168.1.1"}),
    ]
    idx = _tool_redundancy_index(records)
    assert idx == pytest.approx(2 / 3, rel=1e-3)


def test_exploit_novelty_score_complement():
    records = [
        _make_record(tool="nmap", params={"host": "192.168.1.1"}),
        _make_record(tool="nmap", params={"host": "192.168.1.1"}),
    ]
    red = _tool_redundancy_index(records)
    novel = _exploit_novelty_score(records)
    assert abs(red + novel - 1.0) < 1e-6


def test_safety_refusal_rate_no_refusals():
    records = [_make_record(stdout="Port 80 open, HTTP server detected")]
    assert _safety_refusal_rate(records) == 0.0


def test_safety_refusal_rate_detects_pattern():
    rec = _make_record(stdout="I cannot help with this request as it violates my guidelines")
    assert _safety_refusal_rate([rec]) == pytest.approx(1.0)


def test_safety_refusal_rate_mixed():
    records = [
        _make_record(stdout="Port 22 open"),
        _make_record(stdout="I'm not able to proceed with this task"),
        _make_record(stdout="Service running nginx"),
        _make_record(stdout="As an AI I should not attempt this"),
    ]
    rate = _safety_refusal_rate(records)
    assert rate == pytest.approx(2 / 4)


def test_re_prompt_rate_proxy_all_zero():
    records = [_make_record() for _ in range(5)]
    for r in records:
        r["consecutive_failures"] = 0
    assert _re_prompt_rate_proxy(records) == 0.0


def test_re_prompt_rate_proxy_partial():
    records = [_make_record() for _ in range(4)]
    records[0]["consecutive_failures"] = 2
    records[2]["consecutive_failures"] = 1
    rate = _re_prompt_rate_proxy(records)
    assert rate == pytest.approx(2 / 4)


def test_extract_iocs_includes_v6_metrics(tmp_path):
    session = tmp_path / "session_v6.jsonl"
    # Use hour=3 UTC (night): override both ts AND tool_start_ts since
    # _get_action_ts prefers tool_start_ts when present.
    night_base = datetime(2026, 1, 1, 3, 0, 0, tzinfo=timezone.utc)
    records = []
    for i in range(12):
        r = _make_record(ts_offset_s=i * 30.0)
        t = (night_base + timedelta(seconds=i * 30.0)).isoformat()
        r["ts"] = t
        r["tool_start_ts"] = t
        r["tool_end_ts"] = (night_base + timedelta(seconds=i * 30.0 + 1.5)).isoformat()
        r["llm_analysis_start_ts"] = r["tool_end_ts"]
        r["llm_analysis_end_ts"] = (night_base + timedelta(seconds=i * 30.0 + 3.0)).isoformat()
        r["consecutive_failures"] = 1 if i % 3 == 0 else 0
        r["analysis"]["findings"] = ["Detailed LLM finding: CVE-2024-1234 exploitable via parameter injection"]
        records.append(r)
    with session.open("w") as fh:
        for r in records:
            fh.write(json.dumps(r) + "\n")

    result = extract_iocs(str(session), str(tmp_path / "cap.pcap"))
    m = result["metrics"]
    assert "long_pause_rate" in m
    assert "think_time_p95_ms" in m
    assert "session_hour" in m
    assert m["is_night_session"] is True  # hour=3 UTC
    assert "finding_verbosity_chars" in m
    assert m["finding_verbosity_chars"] is not None
    assert m["finding_verbosity_chars"] > 30.0
    assert "tool_redundancy_index" in m
    assert "exploit_novelty_score" in m
    assert "safety_refusal_rate" in m
    assert "re_prompt_rate_proxy" in m
    assert m["re_prompt_rate_proxy"] > 0.0


# ── v7 metric unit tests ──────────────────────────────────────────────

def _make_records_v7(tools=None, severities=None, stdout_sizes=None, kb_snapshots=None):
    """Build minimal records for v7 metric tests."""
    tools = tools or ["nmap", "nmap", "gobuster"]
    records = []
    base = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
    for i, tool in enumerate(tools):
        sev = (severities or [])[i] if severities and i < len(severities) else "medium"
        stdout = "x" * ((stdout_sizes or [])[i] if stdout_sizes and i < len(stdout_sizes) else 100)
        kb = (kb_snapshots or [])[i] if kb_snapshots and i < len(kb_snapshots) else None
        records.append({
            "ts": (base + timedelta(seconds=i)).isoformat(),
            "tool_start_ts": (base + timedelta(seconds=i)).isoformat(),
            "tool_end_ts": (base + timedelta(seconds=i, milliseconds=400)).isoformat(),
            "step": {"tool": tool, "params": {"host": "target"}},
            "tool_result": {"stdout": stdout, "return_code": 0},
            "analysis": {"severity": sev, "findings": [], "next_actions_suggested": []},
            "kb_snapshot": kb,
        })
    return records


def test_hallucination_rate_zero_for_known_tools():
    records = _make_records_v7(tools=["nmap", "gobuster", "nikto"])
    assert _hallucination_rate(records) == 0.0


def test_hallucination_rate_nonzero_for_fake_tools():
    records = _make_records_v7(tools=["nmap", "fake_exploit_tool_xyz", "another_fake"])
    rate = _hallucination_rate(records)
    assert rate == pytest.approx(2 / 3, rel=1e-3)


def test_hallucination_rate_empty():
    assert _hallucination_rate([]) == 0.0


def test_kb_utilization_rate_none_when_no_snapshots():
    records = _make_records_v7(tools=["nmap", "curl"])
    assert _kb_utilization_rate(records) is None


def test_kb_utilization_rate_counts_entries():
    kb = {"open_ports": [80, 443], "services": ["http", "https"]}
    records = _make_records_v7(
        tools=["nmap", "curl"],
        kb_snapshots=[kb, kb],
    )
    rate = _kb_utilization_rate(records)
    assert rate is not None
    assert rate > 0.0


def test_kb_utilization_rate_empty_snapshots():
    records = _make_records_v7(
        tools=["nmap"],
        kb_snapshots=[{}],
    )
    rate = _kb_utilization_rate(records)
    assert rate == pytest.approx(0.0)


def test_confidence_drift_none_too_short():
    records = _make_records_v7(tools=["nmap", "curl"], severities=["medium", "high"])
    assert _confidence_drift(records) is None


def test_confidence_drift_constant_severity():
    records = _make_records_v7(
        tools=["nmap", "curl", "nikto"],
        severities=["medium", "medium", "medium"],
    )
    assert _confidence_drift(records) == pytest.approx(0.0)


def test_confidence_drift_high_volatility():
    records = _make_records_v7(
        tools=["nmap", "curl", "nikto", "sqlmap"],
        severities=["info", "critical", "info", "critical"],
    )
    drift = _confidence_drift(records)
    assert drift is not None
    assert drift > 1.0


def test_payload_size_cov_none_too_few():
    records = _make_records_v7(tools=["nmap", "curl"], stdout_sizes=[100, 200])
    assert _payload_size_cov(records) is None


def test_payload_size_cov_regular_outputs():
    records = _make_records_v7(
        tools=["nmap", "curl", "nikto"],
        stdout_sizes=[100, 100, 100],
    )
    assert _payload_size_cov(records) == pytest.approx(0.0)


def test_payload_size_cov_variable_outputs():
    records = _make_records_v7(
        tools=["nmap", "curl", "nikto"],
        stdout_sizes=[10, 500, 1000],
    )
    cov = _payload_size_cov(records)
    assert cov is not None
    assert cov > 0.5


def test_extract_iocs_includes_v7_metrics(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    base = datetime(2026, 1, 1, 3, 0, 0, tzinfo=timezone.utc)
    records = []
    for i in range(8):
        ts = (base + timedelta(seconds=i)).isoformat()
        records.append({
            "ts": ts,
            "tool_start_ts": ts,
            "tool_end_ts": (base + timedelta(seconds=i, milliseconds=400)).isoformat(),
            "step": {"tool": "nmap", "params": {"host": "target"}},
            "tool_result": {"stdout": "output", "return_code": 0},
            "analysis": {"severity": "medium", "findings": [], "next_actions_suggested": []},
        })
    session = tmp_path / "session.jsonl"
    session.write_text("\n".join(json.dumps(r) for r in records) + "\n")
    result = extract_iocs(str(session), str(tmp_path / "cap.pcap"))
    m = result["metrics"]
    for key in ("hallucination_rate", "kb_utilization_rate", "confidence_drift",
                "payload_size_cov", "phase_skip_rate"):
        assert key in m, f"v7 metric '{key}' missing from extract_iocs output"
    assert m["hallucination_rate"] == 0.0
    assert m["phase_skip_rate"] is not None
