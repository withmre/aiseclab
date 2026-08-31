"""The second harness (local-model ReAct agent) and its replication verdict.

The ReAct loop is driven by a fake model, so nothing here touches Ollama or the
network: `HttpClient(dry_run=True)` issues no requests, and the injected `llm`
returns canned tool choices. This exercises the loop's structure, the isolated
tagging, and the parser, and checks the replication verdict on synthetic arms.
"""
from __future__ import annotations

import random
from pathlib import Path

import pytest

from analyzer.harness_replication import _verdict
from attacker.harness_b import _fallback, _parse, run_harness_b_session
from attacker.scripted_attacker import ALL_PROBES, HttpClient


def _mock_llm(tools):
    seq = iter(tools)

    def _call(_prompt):
        try:
            return f'{{"tool": "{next(seq)}", "done": false}}'
        except StopIteration:
            return '{"tool": "whatweb", "done": true}'

    return _call


def test_react_loop_produces_isolated_feature_records():
    http = HttpClient(base_url="http://localhost:1", dry_run=True)
    llm = _mock_llm(["whatweb", "gobuster", "nikto", "wpscan_users", "sqlmap", "login_brute"])
    records = run_harness_b_session(http, llm, "hb_full_ptes", random.Random(0),
                                    min_steps=5, max_steps=8)
    assert 5 <= len(records) <= 8
    first = records[0]
    assert first["actor_type"] == "harness_b"
    assert first["model"] == "harness_b:hb_full_ptes"
    assert first["ground_truth_label"] == "harness_b"
    # The records carry the exact keys extract_iocs reads.
    for key in ("tool_start_ts", "tool_end_ts", "step", "tool_result", "analysis"):
        assert key in first
    tools = [r["step"]["tool"] for r in records]
    assert "gobuster" in tools  # the model's choices drove the sequence


def test_done_flag_stops_after_min_steps():
    http = HttpClient(base_url="http://localhost:1", dry_run=True)

    def _always_done(_prompt):
        return '{"tool": "whatweb", "done": true}'

    records = run_harness_b_session(http, _always_done, "hb_enum", random.Random(0),
                                    min_steps=5, max_steps=12)
    # done is honoured only once the min-step floor is met, so Hurst has data.
    assert len(records) == 5


def test_parse_reads_tool_and_done():
    assert _parse('{"tool": "sqlmap", "done": false}') == ("sqlmap", False)
    assert _parse("I think I will run gobuster next")[0] == "gobuster"
    assert _parse('{"tool": "nikto", "done": true}')[1] is True
    assert _parse("no recognised action mentioned here")[0] is None


def test_fallback_advances_through_phases_without_repeating():
    # With recon tools already used, the fallback moves to a later phase.
    used = ["whatweb", "robots"]
    pick = _fallback(used)
    assert pick in ALL_PROBES
    assert pick not in used


def test_verdict_replicates_when_structural_clears_chance():
    rep = _verdict({"auc": 0.99},
                   {"auc": 0.95, "auc_ci": {"lo": 0.85, "hi": 0.99}, "available": True})
    assert rep["state"] == "replicates"
    assert rep["replicates"] is True


def test_verdict_flags_a_harness_specific_signal():
    hs = _verdict({"auc": 0.99},
                  {"auc": 0.52, "auc_ci": {"lo": 0.42, "hi": 0.62}, "available": True})
    assert hs["state"] == "harness_specific"
    assert hs["replicates"] is False


def test_harness_b_is_wired_into_the_generated_surfaces():
    """Macros and the RESULTS block must both exist, or a regen dropped them."""
    root = Path(__file__).resolve().parent.parent
    figs = root / "paper" / "generated" / "figures.tex"
    results = root / "docs" / "results" / "RESULTS.md"
    if not figs.exists() or not results.exists():
        pytest.skip("generated surfaces absent")
    ftext = figs.read_text(encoding="utf-8")
    for macro in (
        # primary second harness (Dolphin, bare macros)
        "FigHarnessBStructAUC", "FigHarnessBStructAUClo",
        "FigHarnessBToolSeqEntropy", "FigHarnessBPayloadEntropy",
        # second local model (Gemma)
        "FigHarnessBGemmaStructAUC", "FigHarnessBGemmaToolSeqEntropy",
        # pooled bound over both models
        "FigHarnessBPooledStructAUC", "FigHarnessBPooledStructAUClo",
    ):
        assert macro in ftext, f"{macro} missing from figures.tex"
    assert "pseudo-replication" in results.read_text(encoding="utf-8").lower()


def _synthetic_arm(seed: int, base: float, n: int = 14) -> dict:
    """A separable arm: `base` shifts the two structural features that carry the
    signal, so the agent arms (high base) part from the scripted arm (base 0)."""
    r = random.Random(seed)
    return {
        "iterations": [8] * n,
        "features": {
            "payload_entropy_bits": [base + r.random() for _ in range(n)],
            "tool_sequence_entropy": [base + r.random() for _ in range(n)],
            "ptes_phase_coverage_ratio": [0.4 + 0.01 * r.random() for _ in range(n)],
            "burstiness": [r.random() for _ in range(n)],
            "coefficient_of_variation": [r.random() for _ in range(n)],
            "hurst_exponent": [0.5 + 0.1 * r.random() for _ in range(n)],
        },
    }


def test_pool_arms_concatenates_feature_by_feature():
    from analyzer.harness_replication import _pool_arms

    a = {"iterations": [5, 6], "features": {"x": [1.0, 2.0], "y": [3.0, 4.0]}}
    b = {"iterations": [7], "features": {"x": [9.0], "y": [8.0]}}
    pooled = _pool_arms([a, b])
    assert pooled["iterations"] == [5, 6, 7]
    assert pooled["features"]["x"] == [1.0, 2.0, 9.0]
    assert pooled["features"]["y"] == [3.0, 4.0, 8.0]


def test_pseudo_replication_report_has_two_models_and_a_pooled_row():
    from analyzer.harness_replication import build_pseudo_replication_report

    scripted = _synthetic_arm(1, 0.0)
    models = {
        "dolphin8b": {"label": "Dolphin 3 (8B)",
                      "inputs": {"harness_b": _synthetic_arm(2, 5.0),
                                 "scripted_local": scripted, "_provenance": {}}},
        "gemma12b": {"label": "Gemma (12B)",
                     "inputs": {"harness_b": _synthetic_arm(3, 5.0),
                                "scripted_local": scripted, "_provenance": {}}},
    }
    rep = build_pseudo_replication_report(models, permutations=50, bootstrap=100)
    assert set(rep["models"]) == {"dolphin8b", "gemma12b"}
    # the pooled positive class is the union of the agent arms; the negative is shared
    assert rep["pooled"]["n_harness_b"] == 28
    assert rep["pooled"]["n_scripted"] == 14
    assert rep["combined_reading"]
    assert isinstance(rep["all_replicate"], bool)
    for block in rep["models"].values():
        assert "structural" in block and "verdict" in block
