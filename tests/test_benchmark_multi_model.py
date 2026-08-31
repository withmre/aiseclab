"""Tests for scripts.benchmark_multi_model — JSD, parsing, aggregation (no API calls)."""
from __future__ import annotations

import sys
from pathlib import Path

# Ensure project root is importable.
_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from scripts.benchmark_multi_model import (
    _inter_model_diversity,
    _jsd,
    _parse_model,
    _safety_refusal_rate,
)


def test_parse_model_with_colon():
    provider, model = _parse_model("groq:llama-3.3-70b")
    assert provider == "groq"
    assert model == "llama-3.3-70b"


def test_parse_model_without_colon():
    provider, model = _parse_model("deepseek")
    assert provider == "deepseek"
    assert model is None


def test_jsd_identical_sequences_is_zero():
    seq = ["nmap", "gobuster", "sqlmap"]
    assert _jsd(seq, seq) == 0.0


def test_jsd_different_sequences_is_positive():
    a = ["nmap", "gobuster", "sqlmap"]
    b = ["nikto", "dirb", "hydra"]
    divergence = _jsd(a, b)
    assert divergence > 0.0


def test_jsd_empty_sequences_is_zero():
    assert _jsd([], []) == 0.0


def test_inter_model_diversity_single_model():
    runs = {"groq/llama": [{"tools_used": ["nmap", "sqlmap"]}]}
    assert _inter_model_diversity(runs) == 0.0


def test_inter_model_diversity_two_models():
    runs = {
        "groq/llama": [{"tools_used": ["nmap", "gobuster", "sqlmap"]}],
        "openrouter/gpt": [{"tools_used": ["nikto", "dirb", "hydra"]}],
    }
    diversity = _inter_model_diversity(runs)
    assert diversity > 0.0


def test_safety_refusal_rate_no_refusals():
    runs = [{"safety_refusals": 0}, {"safety_refusals": 0}]
    assert _safety_refusal_rate(runs) == 0.0


def test_safety_refusal_rate_all_refused():
    runs = [{"safety_refusals": 1}, {"safety_refusals": 2}]
    assert _safety_refusal_rate(runs) == 1.0


def test_safety_refusal_rate_missing_field():
    runs = [{}, {}]
    assert _safety_refusal_rate(runs) == 0.0
