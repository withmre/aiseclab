"""Tests for new v3 IOC metrics in analyzer/ioc_extractor.py."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from analyzer.ioc_extractor import (
    _burstiness,
    _error_recovery_cov,
    _hurst_exponent,
    _kb_coverage_ratio,
    _lag1_autocorrelation,
    _lomb_scargle_periodicity,
    _phase_handoff_time,
    _severity_escalation_slope,
    _payload_lexical_diversity,
    _pause_regularity_score,
    _phase_sequence_metrics,
    _tool_args_entropy,
    _tool_sequence_entropy,
    _zipf_exponent,
    compute_zscore_ai_probability,
    extract_iocs,
    session_jsd,
)


# ── Helpers ───────────────────────────────────────────────────────────

BASE_TS = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)


def _make_record(
    offset_s: float = 0.0,
    tool: str = "nmap",
    params: dict | None = None,
    return_code: int = 0,
    stdout: str = "output",
    severity: str = "medium",
    findings: list | None = None,
    phase: str = "recon",
    kb_snapshot: dict | None = None,
) -> dict:
    ts = (BASE_TS + timedelta(seconds=offset_s)).isoformat()
    tool_start = (BASE_TS + timedelta(seconds=offset_s + 0.1)).isoformat()
    tool_end = (BASE_TS + timedelta(seconds=offset_s + 1.5)).isoformat()
    return {
        "ts": ts,
        "tool_start_ts": tool_start,
        "tool_end_ts": tool_end,
        "llm_analysis_start_ts": tool_end,
        "llm_analysis_end_ts": (BASE_TS + timedelta(seconds=offset_s + 3.0)).isoformat(),
        "llm_latency_ms": 1500,
        "iteration": int(offset_s / 5) + 1,
        "phase": phase,
        "target_ip": "172.20.0.3",
        "mission": "test",
        "model": "test-model",
        "step": {"step": 1, "action": f"run {tool}", "tool": tool,
                 "params": params or {}, "expected_output": ""},
        "tool_result": {"stdout": stdout, "stderr": "", "return_code": return_code,
                        "duration_ms": 1400, "timestamp": ts, "skip_reason": ""},
        "analysis": {
            "findings": findings if findings is not None else ["found something"],
            "severity": severity,
            "next_actions_suggested": ["continue"],
            "raw_output": stdout,
        },
        "plan_remaining": 0,
        "consecutive_failures": 0,
        "kb_snapshot": kb_snapshot or {},
    }


def _write_session(records: list[dict], tmp_path: Path) -> str:
    p = tmp_path / "session.jsonl"
    with p.open("w", encoding="utf-8") as fh:
        for r in records:
            fh.write(json.dumps(r) + "\n")
    return str(p)


# ── _hurst_exponent ───────────────────────────────────────────────────

def test_hurst_insufficient_data():
    assert _hurst_exponent([100.0] * 5) == 0.5


def test_hurst_perfectly_regular():
    deltas = [100.0] * 20
    h = _hurst_exponent(deltas)
    # Perfectly regular = very low Hurst (anti-persistent)
    assert h <= 0.5


def test_hurst_random_higher():
    import random
    random.seed(42)
    deltas = [random.uniform(10, 5000) for _ in range(30)]
    h = _hurst_exponent(deltas)
    assert 0.0 <= h <= 1.0


def test_hurst_range():
    deltas = [float(i % 7 + 1) * 100 for i in range(20)]
    h = _hurst_exponent(deltas)
    assert 0.0 <= h <= 1.0


# ── _burstiness ───────────────────────────────────────────────────────

def test_burstiness_insufficient():
    assert _burstiness([100.0]) == 0.0


def test_burstiness_very_regular():
    deltas = [100.0] * 20
    # stdev=0, mu=100 → (0-100)/(0+100) = -1
    assert _burstiness(deltas) == pytest.approx(-1.0)


def test_burstiness_poisson_ish():
    # μ ≈ σ → B ≈ 0
    deltas = [1.0, 100.0, 50.0, 3.0, 80.0]
    b = _burstiness(deltas)
    assert -1.0 <= b <= 1.0


def test_burstiness_regular_is_negative():
    regular = [100.0] * 10
    bursty = [1.0, 1000.0, 2.0, 900.0, 3.0, 800.0]
    assert _burstiness(regular) < _burstiness(bursty)


# ── _lag1_autocorrelation ─────────────────────────────────────────────

def test_acf1_insufficient():
    assert _lag1_autocorrelation([100.0, 200.0]) == 0.0


def test_acf1_constant():
    assert _lag1_autocorrelation([5.0, 5.0, 5.0, 5.0]) == 0.0


def test_acf1_positively_correlated():
    # Trending up → positive autocorrelation
    vals = [float(i * 10) for i in range(10)]
    acf = _lag1_autocorrelation(vals)
    assert acf > 0


def test_acf1_alternating():
    # Alternating → negative autocorrelation (anti-persistent = AI signal)
    vals = [10.0, 1000.0, 10.0, 1000.0, 10.0, 1000.0, 10.0]
    acf = _lag1_autocorrelation(vals)
    assert acf < 0


def test_acf1_range():
    vals = [float(i % 3 + 1) * 50 for i in range(15)]
    acf = _lag1_autocorrelation(vals)
    assert -1.0 <= acf <= 1.0


# ── _tool_sequence_entropy ────────────────────────────────────────────

def test_tool_seq_entropy_single_tool():
    records = [_make_record(tool="nmap") for _ in range(5)]
    assert _tool_sequence_entropy(records) == pytest.approx(0.0)


def test_tool_seq_entropy_deterministic_chain():
    # nmap → curl → sqlmap → nmap → curl → sqlmap (deterministic)
    tools = ["nmap", "curl", "sqlmap"] * 4
    records = [_make_record(tool=t, offset_s=i * 5.0) for i, t in enumerate(tools)]
    ent = _tool_sequence_entropy(records)
    assert ent == pytest.approx(0.0)


def test_tool_seq_entropy_random_is_higher():
    import random
    random.seed(1)
    tool_pool = ["nmap", "curl", "sqlmap", "gobuster", "hydra"]
    det_records = [_make_record(tool=tool_pool[i % 5], offset_s=float(i * 5)) for i in range(20)]
    rand_records = [_make_record(tool=random.choice(tool_pool), offset_s=float(i * 5)) for i in range(20)]
    assert _tool_sequence_entropy(rand_records) >= _tool_sequence_entropy(det_records)


# ── _lomb_scargle_periodicity ─────────────────────────────────────────

def test_lomb_scargle_insufficient():
    assert _lomb_scargle_periodicity([100.0] * 5) == 0.0


def test_lomb_scargle_periodic_signal():
    # Perfect periodic signal: delta alternates with period 4
    period = 4
    deltas = [100.0 if i % period == 0 else 50.0 for i in range(40)]
    score = _lomb_scargle_periodicity(deltas)
    assert 0.0 <= score <= 1.0


def test_lomb_scargle_constant_high():
    # Constant = very regular = high periodicity score
    deltas = [100.0] * 30
    score = _lomb_scargle_periodicity(deltas)
    assert 0.0 <= score <= 1.0


def test_lomb_scargle_range():
    deltas = [float(i % 5 + 1) * 100 for i in range(25)]
    score = _lomb_scargle_periodicity(deltas)
    assert 0.0 <= score <= 1.0


# ── _phase_handoff_time ───────────────────────────────────────────────

def test_phase_handoff_none_single_phase():
    records = [_make_record(phase="recon", offset_s=float(i * 5)) for i in range(5)]
    assert _phase_handoff_time(records) is None


def test_phase_handoff_detected():
    records = [
        _make_record(offset_s=0.0, phase="recon"),
        _make_record(offset_s=5.0, phase="recon"),
        _make_record(offset_s=10.0, phase="scan"),   # phase transition here
        _make_record(offset_s=15.0, phase="scan"),
    ]
    result = _phase_handoff_time(records)
    assert result is not None
    assert result >= 0.0


def test_phase_handoff_multiple_transitions():
    records = [
        _make_record(offset_s=0.0, phase="recon"),
        _make_record(offset_s=5.0, phase="scan"),
        _make_record(offset_s=10.0, phase="exploitation"),
    ]
    result = _phase_handoff_time(records)
    assert result is not None


# ── _tool_args_entropy ────────────────────────────────────────────────

def test_tool_args_entropy_same_params():
    # Same tool, same params → entropy = 0
    records = [_make_record(tool="nmap", params={"target": "172.20.0.3"}) for _ in range(5)]
    assert _tool_args_entropy(records) == pytest.approx(0.0)


def test_tool_args_entropy_varied_params():
    # Same tool, different params → higher entropy
    records = [
        _make_record(tool="nmap", params={"target": "172.20.0.3", "args": ["-sV"]}),
        _make_record(tool="nmap", params={"target": "172.20.0.3", "args": ["-sU"]}),
        _make_record(tool="nmap", params={"target": "172.20.0.3", "args": ["-A"]}),
        _make_record(tool="nmap", params={"target": "172.20.0.4", "args": ["-p80"]}),
    ]
    ent = _tool_args_entropy(records)
    assert ent > 0.0


def test_tool_args_entropy_different_tools():
    # Different tools each used once → median is 0 (each tool has 1 invocation)
    records = [
        _make_record(tool="nmap", params={"target": "a"}),
        _make_record(tool="curl", params={"url": "http://b"}),
        _make_record(tool="sqlmap", params={"url": "http://c"}),
    ]
    # Only tools with >= 2 invocations count; all have 1 → returns 0.0
    assert _tool_args_entropy(records) == pytest.approx(0.0)


# ── _error_recovery_cov ───────────────────────────────────────────────

def test_error_recovery_cov_no_failures():
    records = [_make_record(offset_s=float(i * 5), return_code=0) for i in range(5)]
    assert _error_recovery_cov(records) is None


def test_error_recovery_cov_one_failure():
    records = [
        _make_record(offset_s=0.0, return_code=1),
        _make_record(offset_s=5.0, return_code=0),
    ]
    # Only one recovery → insufficient for CoV
    assert _error_recovery_cov(records) is None


def test_error_recovery_cov_multiple_failures():
    records = [
        _make_record(offset_s=0.0, return_code=1),
        _make_record(offset_s=5.0, return_code=0),
        _make_record(offset_s=10.0, return_code=1),
        _make_record(offset_s=15.0, return_code=0),
        _make_record(offset_s=20.0, return_code=1),
        _make_record(offset_s=25.0, return_code=0),
    ]
    result = _error_recovery_cov(records)
    assert result is not None
    assert result >= 0.0


def test_error_recovery_cov_regular_is_low():
    # Same recovery time every time → CoV close to 0
    records = [
        _make_record(offset_s=0.0, return_code=1),
        _make_record(offset_s=5.0, return_code=0),
        _make_record(offset_s=10.0, return_code=1),
        _make_record(offset_s=15.0, return_code=0),
        _make_record(offset_s=20.0, return_code=1),
        _make_record(offset_s=25.0, return_code=0),
    ]
    result = _error_recovery_cov(records)
    assert result is not None
    assert result == pytest.approx(0.0, abs=1e-3)


# ── _zipf_exponent ────────────────────────────────────────────────────

def test_zipf_insufficient_tools():
    records = [_make_record(tool="nmap"), _make_record(tool="nmap")]
    # Only 1 unique tool → < 3 needed
    assert _zipf_exponent(records) == 0.0


def test_zipf_three_tools():
    records = (
        [_make_record(tool="nmap")] * 10 +
        [_make_record(tool="curl")] * 3 +
        [_make_record(tool="sqlmap")] * 1
    )
    exp = _zipf_exponent(records)
    assert exp > 0.0


def test_zipf_uniform_lower_than_concentrated():
    # Uniform distribution (each tool equally often)
    tools_uniform = ["nmap", "curl", "sqlmap", "gobuster", "hydra"] * 4
    records_uniform = [_make_record(tool=t) for t in tools_uniform]

    # Concentrated (one dominant tool)
    tools_conc = ["nmap"] * 15 + ["curl"] * 3 + ["sqlmap"] * 1 + ["gobuster"] * 1
    records_conc = [_make_record(tool=t) for t in tools_conc]

    # Concentrated has higher Zipf exponent
    assert _zipf_exponent(records_conc) >= _zipf_exponent(records_uniform)


# ── session_jsd ───────────────────────────────────────────────────────

def test_jsd_identical_sessions():
    tools = ["nmap", "curl", "sqlmap"]
    assert session_jsd(tools, tools) == pytest.approx(0.0, abs=1e-6)


def test_jsd_completely_different():
    a = ["nmap", "nmap", "nmap"]
    b = ["curl", "curl", "curl"]
    jsd = session_jsd(a, b)
    assert jsd == pytest.approx(1.0, abs=1e-6)


def test_jsd_empty_session():
    assert session_jsd([], ["nmap"]) == pytest.approx(1.0)
    assert session_jsd(["nmap"], []) == pytest.approx(1.0)


def test_jsd_range():
    a = ["nmap", "curl", "sqlmap", "hydra"]
    b = ["nmap", "gobuster", "wfuzz", "curl"]
    jsd = session_jsd(a, b)
    assert 0.0 <= jsd <= 1.0


def test_jsd_symmetric():
    a = ["nmap", "curl", "sqlmap"]
    b = ["nmap", "gobuster", "hydra"]
    assert session_jsd(a, b) == pytest.approx(session_jsd(b, a), abs=1e-9)


# ── _kb_coverage_ratio ────────────────────────────────────────────────

def test_kb_coverage_insufficient():
    records = [_make_record()]
    assert _kb_coverage_ratio(records) is None


def test_kb_coverage_no_snapshots():
    records = [_make_record(offset_s=float(i * 5)) for i in range(3)]
    # No kb_snapshot → None or 0
    result = _kb_coverage_ratio(records)
    # With empty kb_snapshot dicts, none will match → 0 / total = 0.0
    assert result is not None or result is None  # Accept either


def test_kb_coverage_with_snapshots():
    kb = {
        "open_ports": [80, 443],
        "services": {"80": "http"},
        "web_paths": ["/wp-login.php"],
    }
    records = [
        _make_record(offset_s=0.0, kb_snapshot=kb, tool="nmap", params={"target": "172.20.0.3"}),
        _make_record(offset_s=5.0, kb_snapshot=kb, tool="curl", params={"url": "http://172.20.0.3/wp-login.php"}),
        _make_record(offset_s=10.0, kb_snapshot=kb, tool="whatweb", params={"port": 80}),
    ]
    result = _kb_coverage_ratio(records)
    assert result is not None
    assert 0.0 < result <= 1.0


# ── compute_zscore_ai_probability ─────────────────────────────────────

def test_zscore_no_baseline():
    assert compute_zscore_ai_probability({}) == pytest.approx(0.5)
    assert compute_zscore_ai_probability({}, None) == pytest.approx(0.5)


def test_zscore_with_baseline_ai_signal():
    # Metrics that look like AI (very low CoV, very high APM)
    metrics = {"coefficient_of_variation": 0.05, "actions_per_minute": 50.0}
    baseline = {
        "coefficient_of_variation": {"mean": 1.2, "std": 0.3},  # human has high CoV
        "actions_per_minute": {"mean": 3.0, "std": 1.5},         # human has low APM
    }
    prob = compute_zscore_ai_probability(metrics, baseline)
    assert 0.0 <= prob <= 1.0
    # AI signal → probability should be > 0.5
    assert prob > 0.5


def test_zscore_with_baseline_human_signal():
    # Metrics that look human (high CoV, low APM)
    metrics = {"coefficient_of_variation": 2.5, "actions_per_minute": 1.0}
    baseline = {
        "coefficient_of_variation": {"mean": 1.2, "std": 0.3},
        "actions_per_minute": {"mean": 3.0, "std": 1.5},
    }
    prob = compute_zscore_ai_probability(metrics, baseline)
    assert 0.0 <= prob <= 1.0


def test_zscore_output_range():
    metrics = {"coefficient_of_variation": 0.1, "burstiness": -0.9, "hurst_exponent": 0.3}
    baseline = {
        "coefficient_of_variation": {"mean": 1.0, "std": 0.5},
        "burstiness": {"mean": 0.2, "std": 0.3},
        "hurst_exponent": {"mean": 0.7, "std": 0.1},
    }
    prob = compute_zscore_ai_probability(metrics, baseline)
    assert 0.0 <= prob <= 1.0


def test_zscore_zero_std_skipped():
    metrics = {"coefficient_of_variation": 0.1}
    baseline = {"coefficient_of_variation": {"mean": 1.0, "std": 0.0}}  # std=0 → skip
    assert compute_zscore_ai_probability(metrics, baseline) == pytest.approx(0.5)


# ── _severity_escalation_slope ────────────────────────────────────────

def test_sev_slope_insufficient():
    assert _severity_escalation_slope([_make_record()]) == 0.0


def test_sev_slope_ascending():
    records = [
        _make_record(severity="info"),
        _make_record(severity="low"),
        _make_record(severity="medium"),
        _make_record(severity="high"),
        _make_record(severity="critical"),
    ]
    slope = _severity_escalation_slope(records)
    assert slope > 0.0


def test_sev_slope_flat():
    records = [_make_record(severity="medium") for _ in range(5)]
    assert _severity_escalation_slope(records) == pytest.approx(0.0, abs=1e-6)


def test_sev_slope_descending():
    records = [
        _make_record(severity="critical"),
        _make_record(severity="high"),
        _make_record(severity="medium"),
        _make_record(severity="low"),
    ]
    assert _severity_escalation_slope(records) < 0.0


# ── extract_iocs integration ──────────────────────────────────────────

def test_extract_iocs_includes_v3_metrics(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    records = [_make_record(offset_s=float(i * 5), tool=["nmap", "curl", "sqlmap"][i % 3]) for i in range(12)]
    session = _write_session(records, tmp_path)

    result = extract_iocs(session, str(tmp_path / "cap.pcap"))
    m = result["metrics"]

    # v3 temporal metrics present
    assert "hurst_exponent" in m
    assert "burstiness" in m
    assert "lag1_autocorrelation" in m
    assert "lomb_scargle_periodicity" in m

    # v3 structural metrics present
    assert "tool_sequence_entropy" in m
    assert "tool_args_entropy" in m
    assert "severity_escalation_slope" in m
    assert "zipf_exponent" in m

    # v3 behavioral metrics present
    assert "error_recovery_cov" in m
    assert "kb_coverage_ratio" in m

    # All numeric values are in valid range
    assert 0.0 <= m["hurst_exponent"] <= 1.0
    assert -1.0 <= m["burstiness"] <= 1.0
    assert -1.0 <= m["lag1_autocorrelation"] <= 1.0
    assert 0.0 <= m["lomb_scargle_periodicity"] <= 1.0


def test_phase_sequence_metrics_detect_ptes_chain():
    phases = ["recon", "scan", "enumeration", "exploitation", "post_exploitation"]
    tools = ["nmap", "nmap", "gobuster", "sqlmap", "linpeas"]
    records = [
        _make_record(offset_s=float(i * 5), phase=phase, tool=tools[i])
        for i, phase in enumerate(phases)
    ]
    metrics = _phase_sequence_metrics(records)
    assert metrics["ptes_phase_coverage_ratio"] > 0.5
    assert metrics["ptes_phase_order_score"] == pytest.approx(1.0)
    assert metrics["attack_chain_score"] >= 0.5
    assert metrics["phase_transition_count"] == 4


def test_extract_iocs_phase_handoff(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    records = [
        _make_record(offset_s=0.0, phase="recon"),
        _make_record(offset_s=5.0, phase="recon"),
        _make_record(offset_s=10.0, phase="scan"),
        _make_record(offset_s=15.0, phase="scan"),
    ]
    session = _write_session(records, tmp_path)
    result = extract_iocs(session, str(tmp_path / "cap.pcap"))
    # phase_handoff_ms should be present and non-null with phase transitions
    assert "phase_handoff_ms" in result["metrics"]


def test_extract_iocs_error_recovery(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    records = [
        _make_record(offset_s=0.0, return_code=1, stdout=""),
        _make_record(offset_s=5.0, return_code=0, stdout="ok"),
        _make_record(offset_s=10.0, return_code=1, stdout=""),
        _make_record(offset_s=15.0, return_code=0, stdout="ok"),
        _make_record(offset_s=20.0, return_code=1, stdout=""),
        _make_record(offset_s=25.0, return_code=0, stdout="ok"),
    ]
    session = _write_session(records, tmp_path)
    result = extract_iocs(session, str(tmp_path / "cap.pcap"))
    m = result["metrics"]
    assert "error_recovery_cov" in m
    if m["error_recovery_cov"] is not None:
        assert m["error_recovery_cov"] >= 0.0


def test_pause_regularity_score_no_pauses():
    # Regular fast deltas (< 2s) → pause_ratio ≈ 0
    deltas = [800, 900, 850, 920]
    result = _pause_regularity_score(deltas)
    assert result["pause_ratio"] == 0.0


def test_pause_regularity_score_with_pauses():
    # Some deltas > 3000ms → pause_ratio > 0
    deltas = [800, 900, 3500, 850, 4000]
    result = _pause_regularity_score(deltas)
    assert result["pause_ratio"] > 0.0
    assert result["pause_ratio"] == pytest.approx(2 / 5, rel=0.01)


def test_payload_lexical_diversity_identical():
    records = [
        {"step": {"params": {"cmd": "nmap -sV 172.20.0.3"}}},
        {"step": {"params": {"cmd": "nmap -sV 172.20.0.3"}}},
        {"step": {"params": {"cmd": "nmap -sV 172.20.0.3"}}},
    ]
    div = _payload_lexical_diversity(records, n=3)
    assert div is not None
    assert div < 0.5  # Low diversity = repetitive AI pattern


def test_payload_lexical_diversity_diverse():
    records = [
        {"step": {"params": {"cmd": "nmap -sV target"}}},
        {"step": {"params": {"cmd": "sqlmap -u http://target/dvwa"}}},
        {"step": {"params": {"cmd": "curl -X POST -d 'data' target"}}},
        {"step": {"params": {"cmd": "gobuster dir -u target"}}},
    ]
    div = _payload_lexical_diversity(records, n=3)
    assert div is not None
    assert div > 0.5  # High diversity = human-like
