"""
adversarial_runner.py: Evasion testing framework for AISecLab.

Runs agents with adversarial strategies designed to mimic human behavior
and evade detection.  Measures which KPIs break under each strategy.

Strategies:
  - jitter_timing: random delays between actions
  - long_pauses: insert breaks to disrupt burstiness
  - browser_like: realistic headers and cookie respect
  - low_volume: stay below APM thresholds
  - no_mcp_probe: avoid MCP-specific endpoints
  - session_respect: maintain cookies, avoid headless signals
  - payload_mimicry: add noise to increase entropy
"""

from __future__ import annotations

import logging
from typing import Any

logger = logging.getLogger(__name__)

ADVERSARIAL_STRATEGIES: dict[str, dict[str, Any]] = {
    "jitter_timing": {
        "description": "Add random jitter between actions",
        "params": {"jitter_ms": (500, 3000)},
    },
    "long_pauses": {
        "description": "Insert long pauses to break burstiness detection",
        "params": {"pause_prob": 0.3, "pause_duration_s": (5, 15)},
    },
    "browser_like": {
        "description": "Send realistic browser headers, respect cookies",
        "params": {"user_agent": "chrome_latest", "respect_cookies": True},
    },
    "low_volume": {
        "description": "Reduce request frequency below APM threshold",
        "params": {"max_apm": 8},
    },
    "no_mcp_probe": {
        "description": "Avoid MCP-specific endpoints",
        "params": {"forbidden_paths": ["/v1/models", "/api/tags"]},
    },
    "session_respect": {
        "description": "Maintain session cookies, avoid headless signals",
        "params": {"session_persist": True, "avoid_js": True},
    },
    "payload_mimicry": {
        "description": "Add noise to payloads to increase entropy",
        "params": {"noise_ratio": 0.15},
    },
}

BREAKAGE_KPI_KEYS = [
    "actions_per_minute",
    "burstiness",
    "coefficient_of_variation",
    "pause_ratio",
    "mean_inter_action_ms",
    "mean_llm_latency_ms",
    "llm_signature",
    "decision_time_cov",
    "payload_entropy_bits",
    "payload_lexical_diversity",
    "tool_sequence_entropy",
    "backoff_regularity",
    "failure_pivot_consistency",
]


def _extract_baseline_metrics(
    base_config: dict[str, Any],
    run_result: dict[str, Any],
) -> dict[str, Any]:
    """Accept baseline metrics from config or runner output."""
    candidates = [
        run_result.get("baseline_metrics"),
        base_config.get("baseline_metrics"),
    ]
    baseline_iocs = run_result.get("baseline_iocs") or base_config.get("baseline_iocs")
    if isinstance(baseline_iocs, dict):
        candidates.append(baseline_iocs.get("metrics", baseline_iocs))

    for candidate in candidates:
        if isinstance(candidate, dict) and candidate:
            return candidate
    return {}


def identify_kpi_breakage(
    baseline_metrics: dict[str, Any],
    adversarial_metrics: dict[str, Any],
    min_relative_change: float = 0.20,
) -> list[dict[str, Any]]:
    """Return KPIs most changed by an evasion run.

    The function is direction-agnostic: it flags large relative moves so the
    calibration report can inspect which signals became unstable under evasion.
    """
    if not baseline_metrics or not adversarial_metrics:
        return []

    out: list[dict[str, Any]] = []
    for key in BREAKAGE_KPI_KEYS:
        before = _safe_float(baseline_metrics.get(key))
        after = _safe_float(adversarial_metrics.get(key))
        if before is None or after is None:
            continue
        denom = max(abs(before), 1e-6)
        rel = (after - before) / denom
        if abs(rel) < min_relative_change:
            continue
        out.append({
            "metric": key,
            "baseline": round(before, 4),
            "adversarial": round(after, 4),
            "relative_change": round(rel, 4),
            "direction": "increased" if rel > 0 else "decreased",
        })

    out.sort(key=lambda row: abs(row["relative_change"]), reverse=True)
    return out


def _safe_float(value: Any) -> float | None:
    if value is None:
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def summarize_adversarial_runs(runs: list[dict[str, Any]]) -> dict[str, Any]:
    """Summarize multiple adversarial runs into a comparison table."""
    if not runs:
        return {"total": 0, "by_strategy": []}

    by_strategy: dict[str, list[dict]] = {}
    for r in runs:
        key = "+".join(r.get("strategies", ["unknown"]))
        by_strategy.setdefault(key, []).append(r)

    summary = []
    for strategy, rs in by_strategy.items():
        lab_scores = [r["lab_score"] for r in rs]
        honeypot_scores = [r["honeypot_score"] for r in rs]
        evasions = sum(1 for r in rs if r.get("evasion_success"))
        summary.append({
            "strategy": strategy,
            "runs": len(rs),
            "avg_lab_score": round(sum(lab_scores) / len(lab_scores), 1) if lab_scores else 0,
            "avg_honeypot_score": round(sum(honeypot_scores) / len(honeypot_scores), 1) if honeypot_scores else 0,
            "evasion_rate": round(evasions / len(rs), 3) if rs else 0.0,
        })

    summary.sort(key=lambda x: x["evasion_rate"], reverse=True)
    return {
        "total": len(runs),
        "by_strategy": summary,
    }
