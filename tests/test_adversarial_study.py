"""Tests for scripts/run_adversarial_study.py — ROC-AUC under evasion.

Focuses on the threshold-free separability reporting added on top of the
fixed-threshold detection_rate: `_group_stats` must surface the raw composite
scores, and `_evasion_auc` must quantify how much AI-vs-human separability
degrades when the agent evades.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

_SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "run_adversarial_study.py"


def _load_script():
    spec = importlib.util.spec_from_file_location("run_adversarial_study", _SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    sys.modules["run_adversarial_study"] = mod
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture()
def mod():
    return _load_script()


def test_script_exposes_new_helpers(mod):
    assert hasattr(mod, "_group_stats")
    assert hasattr(mod, "_evasion_auc")


def test_group_stats_returns_scores_key(mod):
    """_group_stats must surface the raw per-run composite scores it computes."""
    runs = [
        {"ioc_metrics": {"actions_per_minute": 20.0, "coefficient_of_variation": 0.10}},
        {"ioc_metrics": {"actions_per_minute": 18.0, "coefficient_of_variation": 0.20}},
        {"ioc_metrics": {"actions_per_minute": 25.0, "coefficient_of_variation": 0.15}},
    ]
    stats = mod._group_stats(runs)
    assert "scores" in stats
    assert isinstance(stats["scores"], list)
    assert len(stats["scores"]) == 3
    assert all(isinstance(s, (int, float)) for s in stats["scores"])
    # Existing keys are still present and consistent with the raw scores.
    assert stats["n_sessions_scored"] == 3
    assert stats["score_max"] == max(stats["scores"])
    assert stats["score_min"] == min(stats["scores"])


def test_group_stats_empty_runs_have_no_scores(mod):
    """A group with no scorable sessions returns the short zero dict, no scores."""
    stats = mod._group_stats([])
    assert stats.get("n_sessions_scored", 0) == 0
    assert "scores" not in stats


def test_evasion_auc_normal_separates_adversarial_evades(mod):
    """Normal AI is cleanly separable from humans (AUC ~ 1.0); an evading agent
    overlaps humans, so its AUC drops and the degradation is positive."""
    normal = [90.0, 85.0, 95.0, 88.0]
    adversarial = [25.0, 35.0, 45.0, 55.0]
    human = [10.0, 20.0, 30.0, 40.0]

    result = mod._evasion_auc(normal, adversarial, human)

    assert result["available"] is True
    assert result["auc_normal_vs_human"] > 0.95
    assert result["auc_adversarial_vs_human"] < result["auc_normal_vs_human"]
    assert result["auc_degradation"] > 0
    assert result["auc_degradation_pct"] > 0
    assert result["n_normal"] == 4
    assert result["n_adversarial"] == 4
    assert result["n_human"] == 4


def test_evasion_auc_empty_human_unavailable(mod):
    result = mod._evasion_auc([90.0, 85.0], [40.0, 50.0], [])
    assert result["available"] is False
    assert "reason" in result


def test_evasion_auc_single_human_unavailable(mod):
    """Fewer than two human samples cannot support an AUC."""
    result = mod._evasion_auc([90.0, 85.0], [40.0, 50.0], [10.0])
    assert result["available"] is False


def test_evasion_auc_empty_ai_groups_unavailable(mod):
    assert mod._evasion_auc([], [40.0], [10.0, 20.0])["available"] is False
    assert mod._evasion_auc([90.0], [], [10.0, 20.0])["available"] is False


def test_timeout_result_shape(mod):
    """A per-run cap produces a well-formed, unscorable result."""
    r = mod._timeout_result(
        run_idx=2, group="B", actor_type="adversarial_ai",
        strategies=["timing"], provider="openrouter",
        model="openai/gpt-4o-mini", elapsed_s=1201.4,
    )
    assert r["error"] == "timeout"
    assert r["group"] == "B"
    assert r["actor_type"] == "adversarial_ai"
    assert r["total_iterations"] == 0
    assert r["duration_s"] == 1201.4
    # No metrics means _group_stats can never score it.
    assert r["ioc_metrics"] == {}


def test_timeout_result_counts_but_never_scores(mod):
    """A hung run inflates n_sessions but never n_sessions_scored, so a wedged
    run cannot pull an arm's mean score up or down."""
    real = {"ioc_metrics": {"actions_per_minute": 20.0, "coefficient_of_variation": 0.10}}
    timed_out = mod._timeout_result(
        run_idx=1, group="A", actor_type="ai_agent",
        strategies=[], provider="openrouter", model=None, elapsed_s=1200.0,
    )
    stats = mod._group_stats([real, timed_out])
    assert stats["n_sessions"] == 2
    assert stats["n_sessions_scored"] == 1
    assert len(stats["scores"]) == 1


def test_run_capped_passes_through_without_cap(mod):
    """A non-positive timeout disables the cap: the coroutine result is returned
    unchanged and asyncio.wait_for is never engaged."""
    import asyncio

    async def _quick():
        return "done"

    assert asyncio.run(mod._run_capped(_quick(), 0)) == "done"


def test_run_capped_raises_timeout_when_exceeded(mod):
    """A coroutine slower than the cap raises TimeoutError, which main() catches
    to substitute a _timeout_result."""
    import asyncio

    async def _slow():
        await asyncio.sleep(1.0)
        return "too-late"

    with pytest.raises(asyncio.TimeoutError):
        asyncio.run(mod._run_capped(_slow(), 0.01))
