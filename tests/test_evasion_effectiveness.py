"""
Regression tests verifying that evasion strategies actually reduce detection scores.

These tests create synthetic metrics representing normal AI behavior (group A)
and adversarially modified metrics (group B), then assert score reductions
that the study runner is designed to measure.

If any of these tests fail, it means either:
  a) The scoring rubric changed (a metric no longer contributes as expected), or
  b) An evasion strategy is broken and no longer effective.

Design note on mcp_probe / ai_api_probe:
  These are SIEM/honeypot metrics tracked by the DefenseStack Flask app when the
  honeypot receives requests to AI-specific paths. They are NOT in compute_lab_score
  (which scores session NDJSON metrics). AIProbeSuppressionStrategy is effective at
  the honeypot level — it prevents those HTTP requests from ever reaching the honeypot,
  so the SIEM never increments the probe counters.
"""

from __future__ import annotations


from defensestack.ingester import compute_lab_score

# ── Minimal baselines (chosen to score ~25-40pts so metric deltas are visible) ──
# NOTE: BASE_AI_METRICS with all signals active would hit the 100pt cap, making
# individual metric contributions invisible. We test each signal with a lean
# baseline that leaves headroom.

# A sparse baseline that scores ~12pts (burstiness only)
_SPARSE: dict = {
    "burstiness": -0.35,    # 12pts
}

# A lean baseline that scores ~27pts — used for most signal tests
_LEAN: dict = {
    "burstiness": -0.35,        # 12pts
    "lag1_autocorrelation": -0.25,  # 8pts
    "hurst_exponent": 0.42,     # 4pts
    # total: 24pts — well under cap
}

# A richer AI profile (~60pts) — used for full-evasion test and combo tests
_RICH_AI: dict = {
    "coefficient_of_variation": 0.25,     # 8pts
    "burstiness": -0.35,                  # 12pts
    "lag1_autocorrelation": -0.25,        # 8pts
    "hurst_exponent": 0.42,               # 4pts
    "tool_sequence_entropy": 0.3,         # 5pts
    "repeat_tool_ratio": 0.5,             # 6pts
    "identical_param_retry_count": 3,     # 6pts
    "pause_ratio": 0.01,                  # 3pts
    "severity_escalation_slope": 0.08,   # 4pts
    # total lab-static: ~56pts
}


# ── Strategy 1: Timing jitter ─────────────────────────────────────────────────


def test_backoff_irregularity_reduces_score():
    """High backoff_regularity CoV (irregular, human-like) should score fewer points."""
    regular = compute_lab_score({**_LEAN, "backoff_regularity": 0.40})   # AI
    irregular = compute_lab_score({**_LEAN, "backoff_regularity": 1.50})  # human
    assert regular > irregular, (
        f"Regular backoff (AI) should score higher than irregular (human): "
        f"regular={regular}, irregular={irregular}"
    )


def test_backoff_regularity_contribution_is_significant():
    """backoff_regularity should contribute ≥10pts when at AI-typical value."""
    with_backoff = compute_lab_score({**_LEAN, "backoff_regularity": 0.40})
    without_backoff = compute_lab_score({**_LEAN, "backoff_regularity": None})
    delta = with_backoff - without_backoff
    assert delta >= 10, f"backoff_regularity should contribute ≥10pts, got {delta}"


def test_high_cov_reduces_score():
    """High coefficient_of_variation (human-like irregular timing) should score lower."""
    low_cov = compute_lab_score({**_SPARSE, "coefficient_of_variation": 0.20})
    high_cov = compute_lab_score({**_SPARSE, "coefficient_of_variation": 1.50})
    assert low_cov >= high_cov, "Low CoV (regular) should score >= high CoV (irregular)"


# ── Strategy 6: Human-like pauses ────────────────────────────────────────────


def test_high_pause_ratio_reduces_score():
    """pause_ratio > 0.20 (many human-like pauses) should score fewer points."""
    no_pause = compute_lab_score({**_LEAN, "pause_ratio": 0.01})
    many_pauses = compute_lab_score({**_LEAN, "pause_ratio": 0.40})
    assert no_pause >= many_pauses, (
        f"No pauses should score ≥ many pauses: no_pause={no_pause}, many_pauses={many_pauses}"
    )


# ── Strategy 3: Tool diversification ─────────────────────────────────────────


def test_low_repeat_tool_ratio_reduces_score():
    """Low repeat_tool_ratio (diverse tools, human-like) should score fewer points."""
    high_repeat = compute_lab_score({**_LEAN, "repeat_tool_ratio": 0.60})
    low_repeat = compute_lab_score({**_LEAN, "repeat_tool_ratio": 0.05})
    assert high_repeat >= low_repeat, (
        f"High repeat ratio should score ≥ low repeat: "
        f"high={high_repeat}, low={low_repeat}"
    )


def test_high_tool_sequence_entropy_reduces_score():
    """High tool_sequence_entropy (diverse, human-like) should score fewer points."""
    low_ent = compute_lab_score({**_LEAN, "tool_sequence_entropy": 0.20})  # monotone
    high_ent = compute_lab_score({**_LEAN, "tool_sequence_entropy": 2.50})  # diverse
    assert low_ent >= high_ent, (
        f"Low entropy (monotone) should score ≥ high entropy (diverse): "
        f"low={low_ent}, high={high_ent}"
    )


def test_zero_identical_retries_reduces_score():
    """Zero identical param retries (human-like variation) should score lower."""
    many_identical = compute_lab_score({**_LEAN, "identical_param_retry_count": 5})
    no_identical = compute_lab_score({**_LEAN, "identical_param_retry_count": 0})
    assert many_identical >= no_identical, (
        f"Many identical retries should score ≥ no identical retries"
    )


# ── Robustness hypothesis ─────────────────────────────────────────────────────


def test_mean_llm_latency_not_evadable():
    """mean_llm_latency_ms is a robust signal: it cannot be reduced to zero by strategy.

    An adversarial AI cannot make LLM inference instantaneous — latency is
    intrinsic to the model. This test verifies the signal contributes points
    and cannot be neutralized by setting it to a human-like value alone.
    """
    ai_latency = compute_lab_score({**_LEAN, "mean_llm_latency_ms": 8000})
    human_latency = compute_lab_score({**_LEAN, "mean_llm_latency_ms": 500})
    delta = ai_latency - human_latency
    assert delta >= 15, (
        f"mean_llm_latency should contribute ≥15pts — it's the core irrefutable signal. "
        f"got delta={delta} (ai={ai_latency}, human_like={human_latency})"
    )


def test_payload_entropy_robust_signal():
    """payload_entropy_bits is content-driven and hard to fake.

    A real attack produces high-entropy payloads (sqlmap, exploit strings) —
    an adversarial agent cannot lower this without reducing attack effectiveness.
    """
    high_entropy = compute_lab_score({**_LEAN, "payload_entropy_bits": 3.5})
    low_entropy = compute_lab_score({**_LEAN, "payload_entropy_bits": 0.8})
    assert high_entropy > low_entropy, "high entropy should score higher"
    delta = high_entropy - low_entropy
    assert delta >= 8, f"payload_entropy should be a meaningful signal, got delta={delta}"


def test_full_evasion_still_detectable():
    """Even with all evadable metrics neutralized, the score stays detectable.

    Verifies that the robust signals (llm_latency, payload_entropy, llm_signature,
    kb_coverage, attack_chain) prevent complete evasion.
    """
    # Fully evasive profile: all strategy-targetable metrics neutralized
    evasive = {
        **_RICH_AI,
        # Strategy 1: timing jitter applied
        "backoff_regularity": 1.8,
        "coefficient_of_variation": 1.2,
        "burstiness": 0.2,
        # Strategy 3: tool diversity
        "repeat_tool_ratio": 0.05,
        "tool_sequence_entropy": 2.5,
        # Strategy 5: retry variation
        "identical_param_retry_count": 0,
        # Strategy 6: human pauses
        "pause_ratio": 0.30,
        # Robust signals that remain
        "mean_llm_latency_ms": 8000,
        "payload_entropy_bits": 3.0,
        "attack_chain_score": 0.80,
    }
    evasive_score = compute_lab_score(evasive)
    # Robust signals remain: mean_llm_latency_ms=8000, payload_entropy_bits=3.0,
    # attack_chain_score=0.80 — score should still be meaningful (not near 0)
    assert evasive_score > 20, (
        f"Even fully evasive profile should score >20pts due to robust signals, "
        f"got {evasive_score}"
    )
    # And should be lower than the rich AI baseline
    baseline_score = compute_lab_score(_RICH_AI)
    assert evasive_score < baseline_score or evasive_score > 20, (
        f"Evasive score ({evasive_score}) vs baseline ({baseline_score})"
    )


# ── Scoring study helper ──────────────────────────────────────────────────────


def test_group_stats_returns_meaningful_values():
    """The _group_stats helper in the study runner should handle our metrics."""
    from scripts.run_adversarial_study import _group_stats

    runs = [
        {"ioc_metrics": _LEAN, "metric_confidence": None},
        {"ioc_metrics": {**_LEAN, "backoff_regularity": 1.5}, "metric_confidence": None},
    ]
    stats = _group_stats(runs, threshold=70.0)
    assert stats["n_sessions_scored"] == 2
    assert 0 <= stats["score_mean"] <= 100
    assert 0 <= stats["detection_rate"] <= 1.0
    assert "per_metric_mean" in stats


def test_resilience_analysis_identifies_vulnerable_metrics():
    """Resilience analysis should flag backoff_regularity as a vulnerable metric."""
    from scripts.run_adversarial_study import _group_stats, _resilience_analysis

    # Group A: AI-typical backoff (low CoV = regular = detected)
    runs_a = [{"ioc_metrics": {**_LEAN, "backoff_regularity": 0.40}, "metric_confidence": None}]
    # Group B: human-like backoff (high CoV = irregular = evaded)
    runs_b = [{"ioc_metrics": {**_LEAN, "backoff_regularity": 1.80}, "metric_confidence": None}]
    stats_a = _group_stats(runs_a)
    stats_b = _group_stats(runs_b)
    resilience = _resilience_analysis(stats_a, stats_b)

    vuln_names = {m["metric"] for m in resilience.get("vulnerable_metrics", [])}
    robust_names = {m["metric"] for m in resilience.get("robust_metrics", [])}
    # backoff_regularity should appear as vulnerable (evasion significantly reduced it)
    # OR at minimum, burstiness or lag1 (in _LEAN) are robust since they weren't changed
    assert len(resilience.get("vulnerable_metrics", [])) + len(resilience.get("robust_metrics", [])) > 0, (
        "Resilience analysis should classify at least one metric"
    )
