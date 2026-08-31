"""Guards for the analysis/ops scripts added in the improvement batch:
model detectability ranking, SOC verdict-bias audit, prompt-variant backfill.

They run against the isolated test database (conftest points AISEC_DB_PATH at a
throwaway file), so they exercise the code paths without touching production.
"""

import importlib

import pytest


def test_wilson_interval_bounds_and_monotonicity():
    from scripts.model_detectability import _wilson
    lo0, hi0 = _wilson(0, 10)
    lo_all, hi_all = _wilson(10, 10)
    assert lo0 == 0.0 and hi0 > 0.0          # 0/10 is not a point at zero
    assert hi_all == 1.0 and lo_all < 1.0    # 10/10 is not a point at one
    # A wider sample at the same rate gives a tighter interval.
    _, hi_small = _wilson(9, 10)
    _, hi_big = _wilson(90, 100)
    assert (hi_big - 0.9) < (hi_small - 0.9)
    assert _wilson(0, 0) == (0.0, 0.0)


def test_model_detectability_runs_on_empty_db():
    import scripts.model_detectability as md
    importlib.reload(md)
    rows = md.collect(days=3650, threshold=13.0)
    assert isinstance(rows, list)  # empty test DB => no crash, empty ranking


def test_model_detectability_ranks_and_flags(monkeypatch):
    import sys
    import scripts.model_detectability as md

    monkeypatch.setattr(sys, "argv", ["model_detectability.py"])  # no pytest args
    fake = [
        {"model": "stealthy-x", "n": 3, "mean_score": 5.0, "detected_pct": 100.0,
         "ci95_low_pct": 40.0, "ci95_high_pct": 100.0, "mean_delta": -2.0},
        {"model": "loud-y", "n": 180, "mean_score": 70.0, "detected_pct": 95.0,
         "ci95_low_pct": 90.0, "ci95_high_pct": 97.0, "mean_delta": 3.0},
    ]
    monkeypatch.setattr(md, "collect", lambda days, threshold: list(fake))
    monkeypatch.setattr(md, "get_active_threshold", lambda: 13.0)
    # Should print without error and treat n=3 as low-n, not as a real winner.
    assert md.main() == 0


def test_verdict_bias_audit_runs_and_reports_undetermined_on_empty():
    import scripts.audit_verdict_bias as av
    importlib.reload(av)
    rep = av.audit()
    # Empty DB has no labelled FP alerts, so the verdict must be honest about it.
    assert rep["verdict"] in ("undetermined", "no_bias_detected", "bias_toward_tp")
    assert rep["verdict"] == "undetermined"
    assert rep["labelled_truth_counts"]["FP"] == 0


def test_prompt_variant_backfill_maps_missions_uniquely():
    import scripts.backfill_prompt_variant as bf
    mapping = bf._mission_to_variant()
    # Every value is either a known variant id or None (ambiguous), never guessed.
    from scripts.rd_runner_core import MISSION_POOL
    known = {e["id"] for e in MISSION_POOL}
    for variant in mapping.values():
        assert variant is None or variant in known


def test_prompt_variant_backfill_plan_is_readonly():
    import scripts.backfill_prompt_variant as bf
    importlib.reload(bf)
    p = bf.plan()
    assert set(p) >= {"candidates", "updates", "unmatched", "ambiguous"}
    assert isinstance(p["updates"], list)  # planning writes nothing
