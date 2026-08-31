"""The timing-completeness module reports the length selection, not a random one."""
from __future__ import annotations

import json
from pathlib import Path

from analyzer.timing_missingness import (
    TIMING_FEATURES,
    arm_completeness,
    build_report,
    selection_reading,
)

DATA = Path(__file__).resolve().parent.parent / "data"


def _arm(iterations, hurst):
    """A tiny arm: burstiness and CoV always present, Hurst present only where
    given, so completeness is driven by Hurst exactly as in production."""
    n = len(iterations)
    return {
        "iterations": iterations,
        "features": {
            "burstiness": [0.1] * n,
            "coefficient_of_variation": [1.0] * n,
            "hurst_exponent": hurst,
        },
    }


def test_completeness_counts_only_all_three_finite():
    arm = _arm([10, 6, 6], [0.5, None, float("nan")])
    out = arm_completeness(arm)
    assert out["n"] == 3
    assert out["complete"] == 1
    assert out["per_feature_finite"]["hurst_exponent"] == 1
    assert out["per_feature_finite"]["coefficient_of_variation"] == 3


def test_complete_sessions_are_the_longer_ones():
    # Long sessions carry Hurst, short ones do not: the split must show it.
    arm = _arm([10, 10, 6, 5, 6], [0.5, 0.6, None, None, None])
    out = arm_completeness(arm)
    assert out["length_of_complete"]["min"] == 10
    assert out["length_of_incomplete"]["max"] <= 6


def test_build_report_records_the_step_floor():
    snap = {
        "ai": _arm([50, 49, 2], [0.5, 0.6, None]),
        "scripted": _arm([10, 6, 6, 6], [0.5, None, None, None]),
    }
    report = build_report(snap, ("ai", "scripted"))
    # The smallest complete-session length across arms is the estimator floor.
    assert report["hurst_step_floor"] == 10
    assert report["arms"]["scripted"]["complete"] == 1
    reading = selection_reading(report, "ai", "scripted")
    assert "length-selected" in reading


def test_matches_the_published_snapshot_if_present():
    """On the real snapshot the scripted arm loses most sessions to the floor,
    reproducing the 12/72 the paper reports as its timing n_scripted."""
    path = DATA / "pbq1_h2_inputs.json"
    if not path.exists():
        return  # snapshot not present in this checkout; skip silently
    snap = json.loads(path.read_text(encoding="utf-8"))
    out = arm_completeness(snap["scripted"], TIMING_FEATURES)
    assert out["n"] == 72
    # The published timing arm is n_scripted = 12; it is the complete-case count.
    assert out["complete"] == 12
    # And those 12 are the longest scripted sessions, not a random draw.
    assert out["length_of_complete"]["min"] >= out["length_of_incomplete"]["max"]
