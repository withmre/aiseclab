"""Leave-one-model-out generalisation harness (reviewer 4.2, model half).

Synthetic arms drive the two readings the module must tell apart: a separation
that transfers to a held-out model, and one that was fit to a particular model
and collapses when that model is the test set. Deterministic via a seeded
numpy generator, so the classifier's own determinism is what is under test.
"""
from __future__ import annotations

from pathlib import Path

import numpy as np
import pytest

from analyzer.leave_one_model_out import MIN_HELD_OUT, leave_one_model_out
from analyzer.pbq1_agency_classifier import TIMING_VARIANCE

FEATS = list(TIMING_VARIANCE)


def _arm(rng, n, center, spread=0.05, iters=20):
    feats = {f: [float(center + rng.normal(0, spread)) for _ in range(n)] for f in FEATS}
    return {"iterations": [iters] * n, "features": feats}


def test_separation_generalises_to_a_held_out_model():
    rng = np.random.default_rng(1)
    scripted = _arm(rng, 60, center=0.2)
    ai = {m: _arm(rng, 40, center=0.8) for m in ("alpha", "beta", "gamma")}
    r = leave_one_model_out(ai, scripted, FEATS, bootstrap=200)
    assert r["available"]
    tested = [row for row in r["per_model"] if row["tested"]]
    assert len(tested) == 3
    assert all(row["held_out_auc"] > 0.9 for row in tested)
    assert r["verdict"]["state"] == "generalises"
    assert r["verdict"]["generalises"] is True
    # The held-out model's rows are excluded from the training count.
    for row in tested:
        assert row["n_train_ai"] == 80
        assert row["n_held_out"] == 40
        assert row["n_scripted"] == 60


def test_a_model_specific_signal_is_caught():
    rng = np.random.default_rng(2)
    scripted = _arm(rng, 60, center=0.2)
    ai = {
        "alpha": _arm(rng, 40, center=0.8),
        "beta": _arm(rng, 40, center=0.8),
        "gamma": _arm(rng, 40, center=0.2),  # overlaps the scripted arm
    }
    r = leave_one_model_out(ai, scripted, FEATS, bootstrap=200)
    assert r["available"]
    by = {row["model"]: row for row in r["per_model"]}
    assert by["gamma"]["held_out_auc"] < 0.65   # not separable when held out
    assert by["alpha"]["held_out_auc"] > 0.85
    assert r["verdict"]["generalises"] is not True
    assert r["summary"]["worst_model"] == "gamma"


def test_too_few_models_is_unavailable():
    rng = np.random.default_rng(3)
    scripted = _arm(rng, 60, center=0.2)
    ai = {"solo": _arm(rng, 40, center=0.8)}
    r = leave_one_model_out(ai, scripted, FEATS, bootstrap=100)
    assert not r["available"]


def test_a_low_n_model_is_skipped_but_still_trains():
    rng = np.random.default_rng(4)
    scripted = _arm(rng, 60, center=0.2)
    ai = {
        "big1": _arm(rng, 40, center=0.8),
        "big2": _arm(rng, 40, center=0.8),
        "tiny": _arm(rng, MIN_HELD_OUT - 1, center=0.8),
    }
    r = leave_one_model_out(ai, scripted, FEATS, bootstrap=100)
    by = {row["model"]: row for row in r["per_model"]}
    assert by["tiny"]["tested"] is False
    assert by["tiny"]["held_out_auc"] is None
    assert by["big1"]["tested"] is True
    # tiny is below the held-out floor but still joins the training pool.
    assert by["big1"]["n_train_ai"] == 40 + (MIN_HELD_OUT - 1)


def test_lomo_is_wired_into_the_generated_surfaces():
    """The macros and the RESULTS block must both exist, or a regen dropped them.

    The S2 cycle found a block that was defined but never rendered; this guards
    the leave-one-model-out result against the same silent unwiring.
    """
    root = Path(__file__).resolve().parent.parent
    figs = root / "paper" / "generated" / "figures.tex"
    results = root / "docs" / "results" / "RESULTS.md"
    if not figs.exists() or not results.exists():
        pytest.skip("generated surfaces absent")
    ftext = figs.read_text(encoding="utf-8")
    for macro in ("FigLomoTimingModels", "FigLomoTimingMeanAUC", "FigLomoTimingMinLo",
                  "FigLomoStructModels", "FigLomoStructMeanAUC", "FigLomoStructMinLo"):
        assert macro in ftext, f"{macro} missing from figures.tex"
    assert "leave-one-model-out" in results.read_text(encoding="utf-8").lower()
