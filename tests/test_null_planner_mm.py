"""The multi-model null-planner runner (R11c) cycles models and builds an arm.

The run itself makes real API calls; these tests mock the API so they exercise the
round-robin model selection, the arm assembly and the confound verdict with no
network and no cost.
"""
from __future__ import annotations

import asyncio
from types import SimpleNamespace

from scripts.pbq1_null_planner_mm_report import confound_check


class _MockAPI:
    """Stands in for APIManager: records nothing, returns a usage-bearing response."""

    def __init__(self, provider="openrouter", model=None, **kw):
        self.provider = provider
        self.model = model
        self.fallback_models = ["dummy"]  # the runner sets this to [] itself
        self.client = None

    async def chat(self, messages, temperature=0.7, max_tokens=256):
        r = SimpleNamespace(usage_prompt_tokens=300, usage_completion_tokens=40,
                            model=self.model, content="ok")
        return r


def test_runner_cycles_models_and_builds_an_arm(monkeypatch):
    import attacker.api_manager as am
    monkeypatch.setattr(am, "APIManager", _MockAPI)
    from scripts import run_null_planner_mm as mm

    args = SimpleNamespace(
        sessions=6, min_steps=15, max_steps=45, match_lengths=True,
        models="fam/a,fam/b,fam/c", max_tokens=64, budget_usd=100.0,
        price_per_mtok=0.6, seed=1234, out=None,
    )
    snap = asyncio.run(mm._run(args))
    arm = snap["null_planner_mm"]
    prov = snap["_provenance"]

    assert prov["models"] == ["fam/a", "fam/b", "fam/c"]
    # 6 sessions round-robin over 3 models: two attempts each.
    assert prov["sessions_attempted_by_model"] == {"fam/a": 2, "fam/b": 2, "fam/c": 2}
    assert prov["sessions_kept"] == len(arm["iterations"]) > 0
    assert prov["api_calls"] > 0
    # Arm carries the classifier feature keys, one list per feature.
    assert arm["features"] and all(isinstance(v, list) for v in arm["features"].values())


def test_confound_check_reads_the_length_matched_ci():
    survives = confound_check({"auc": 0.77, "auc_ci": {"lo": 0.71, "hi": 0.83}}, {"auc": 0.7694})
    assert survives["state"] == "residual_survives_multi_model"
    collapses = confound_check({"auc": 0.52, "auc_ci": {"lo": 0.45, "hi": 0.59}}, {"auc": 0.7694})
    assert collapses["state"] == "residual_was_single_model"
    weakens = confound_check({"auc": 0.58, "auc_ci": {"lo": 0.55, "hi": 0.64}}, {"auc": 0.7694})
    assert weakens["state"] == "residual_weakens"
    assert confound_check({}, {})["state"] == "unavailable"
