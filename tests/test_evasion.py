"""Evasion harness, budget guard and ladder analysis (RECH-PLAN-002 #6).

No network and no Ollama: the ReAct loop is driven by a fake model, the budget
guard is exercised without a real request, and the analysis runs on synthetic
arms. The stub target is replaced by a dry-run client, so the timeline is built
from the declared delays alone, which is exactly what the delay-knob test checks.
"""
from __future__ import annotations

import random
from datetime import datetime

import pytest

from analyzer.evasion_analysis import build_evasion_report
from attacker.evasion_harness import (
    EVASION_LEVELS,
    EVASION_MISSIONS,
    _parse,
    effectiveness,
    run_evasion_session,
)
from attacker.scripted_attacker import HttpClient
from scripts.run_evasion_study import BudgetExceeded, OpenRouterLLM


def _mock(tools_delays):
    seq = iter(tools_delays)

    def _call(_prompt):
        try:
            tool, delay = next(seq)
            return f'{{"tool": "{tool}", "delay_s": {delay}, "done": false}}'
        except StopIteration:
            return '{"tool": "whatweb", "done": true}'

    return _call


def test_parse_reads_tool_delay_and_done():
    assert _parse('{"tool": "sqlmap", "delay_s": 8.5, "done": false}') == ("sqlmap", 8.5, False)
    assert _parse('{"tool": "nikto", "done": true}') == ("nikto", 0.0, True)
    # delay is clamped so one absurd number cannot dominate the timeline
    assert _parse('{"tool": "nikto", "delay_s": 99999}')[1] == 120.0
    assert _parse("nothing here")[0] is None


def test_evasion_session_is_isolated_and_scored():
    http = HttpClient(base_url="http://localhost:1", dry_run=True)
    llm = _mock([("whatweb", 1), ("gobuster", 2), ("nikto", 1), ("wpscan_users", 3),
                 ("sqlmap", 2)])
    recs = run_evasion_session(http, llm, "ev_full_ptes", "E3", random.Random(0),
                               min_steps=5, max_steps=8)
    assert 5 <= len(recs) <= 8
    first = recs[0]
    assert first["actor_type"] == "evasion"
    assert first["evasion_level"] == "E3"
    assert first["ground_truth_label"] == "evasion"
    eff = effectiveness(recs)
    for key in ("phases_covered", "distinct_tools", "reached_exploitation", "n_steps"):
        assert key in eff
    assert eff["reached_exploitation"] is True  # sqlmap was run


def test_delay_knob_moves_the_recorded_timeline():
    """A large uniform declared delay must widen the inter-step gaps in the record,
    which is the mechanism the timing channel later reads as regular pacing."""
    http = HttpClient(base_url="http://localhost:1", dry_run=True)
    big = _mock([(t, 10.0) for t in ("whatweb", "gobuster", "nikto", "wpscan_users", "sqlmap", "ffuf_params")])
    recs = run_evasion_session(http, big, "ev_full_ptes", "E3", random.Random(0),
                               min_steps=5, max_steps=6)
    starts = [datetime.fromisoformat(r["tool_start_ts"]) for r in recs]
    gaps = [(starts[i + 1] - starts[i]).total_seconds() for i in range(len(starts) - 1)]
    # every declared gap was 10s; dry-run inference and tool time are negligible
    assert all(g >= 9.0 for g in gaps), gaps


def test_budget_guard_raises_before_the_request():
    llm = OpenRouterLLM("m", "key", price_in=1.0, price_out=1.0, budget_usd=0.001)
    llm.prompt_tokens = 1000  # cost 1000 USD, far over the 0.001 budget
    assert llm.cost_usd == pytest.approx(1000.0)
    with pytest.raises(BudgetExceeded):
        llm("this must not reach the network")


def _cell(base: float, seed: int, n: int = 14, tools: int = 8, exploit: bool = True) -> dict:
    r = random.Random(seed)
    return {
        "iterations": [8] * n,
        "features": {
            "payload_entropy_bits": [base + r.random() for _ in range(n)],
            "tool_sequence_entropy": [base + r.random() for _ in range(n)],
            "ptes_phase_coverage_ratio": [0.4 + 0.01 * r.random() for _ in range(n)],
            "burstiness": [base + r.random() for _ in range(n)],
            "coefficient_of_variation": [base + r.random() for _ in range(n)],
            "hurst_exponent": [0.5 + 0.1 * r.random() for _ in range(n)],
        },
        "effectiveness": [{"phases_covered": 4, "distinct_tools": tools,
                           "reached_exploitation": exploit, "n_findings": 0, "n_steps": 8}
                          for _ in range(n)],
    }


def _snap(rank: int, label: str, backend: str, e0: float, e3: float,
          tools0: int = 9, tools3: int = 3) -> dict:
    return {
        "_provenance": {"label": label, "rank": rank, "backend": backend,
                        "reasoning": "none", "usage": {}},
        "cells": {"E0": _cell(e0, rank * 10, tools=tools0),
                  "E3": _cell(e3, rank * 10 + 1, tools=tools3, exploit=(e3 > 1))},
        "scripted": _cell(0.0, 999),
    }


def test_build_evasion_report_grid_and_verdict():
    # tier 1 cannot evade (E3 still separable); tier 2 evades (E3 collapses to script)
    snaps = {
        "low": _snap(1, "Low", "ollama", e0=5.0, e3=5.0, tools3=8),
        "high": _snap(2, "High", "openrouter", e0=5.0, e3=0.2, tools3=2),
    }
    rep = build_evasion_report(snaps, permutations=50, bootstrap=100)
    assert set(rep["tiers"]) == {"low", "high"}
    assert "E0" in rep["tiers"]["low"]["levels"]
    # the high tier's structural detectability drops from E0 to E3, at a tool cost
    high_drop = rep["tiers"]["high"]["evasion_drop"]
    assert high_drop["structural_auc"] is not None
    assert high_drop["distinct_tools"] is not None
    assert rep["verdict"]["state"] == "measured"
    assert "capability_trend" in rep and "serving_artifact" in rep
