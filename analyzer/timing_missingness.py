"""The length selection behind the timing arm's 12/72 negative class.

The timing-variance classifier reads three features, ``burstiness``,
``coefficient_of_variation`` and ``hurst_exponent``, and the classifier drops any
session missing any of them. ``hurst_exponent`` is undefined below a minimum
number of inter-action gaps: the estimator needs a long enough series. The
agent's sessions are long (median around fifty steps), so most yield a Hurst
value; the scripted arm's sessions are five to ten steps, so only its longest
variant clears the floor. The published timing AUC is therefore reported at
``n_ai`` / ``n_scripted`` of 1229 / 12, and that 12 is not a random twelve of the
seventy-two scripted sessions: it is the length-selected minority long enough for
the estimator to return.

The external review of 2026-08-19 named this as the load-bearing objection to
reading the timing separation as agency. This module measures the selection
directly, from the same committed snapshots the classifier consumes, so it can be
reported as a limit rather than hidden behind a complete-case filter. It changes
no published number; it quantifies the population the published number rests on.

Two readings the report keeps apart, because they are different claims:

  * The **selection**: which sessions enter the timing comparison, and how their
    length differs between the arms. This is measured here.
  * The **residual signal**: whether, once a script is made long enough to enter
    the comparison, the timing features still separate it from the agent. That is
    the converse control (a length-matched, serving-matched non-LLM arm) and is
    not answered here; this module only shows that the published arm never asked
    the question, because its scripted side is the length-selected minority.
"""
from __future__ import annotations

import math
from statistics import median
from typing import Any, Sequence

# The three features the timing-variance classifier reads. Kept as a literal here
# rather than imported so this module has no dependency on the classifier, which
# lets the test run it on a tiny hand-built snapshot.
TIMING_FEATURES: tuple[str, ...] = (
    "burstiness",
    "coefficient_of_variation",
    "hurst_exponent",
)


def _finite(value: Any) -> bool:
    """True only for a real, finite number. None and NaN both mean 'not measured'."""
    if value is None:
        return False
    try:
        return math.isfinite(float(value))
    except (TypeError, ValueError):
        return False


def _length_summary(values: Sequence[float]) -> dict[str, float] | None:
    """min / median / max of a length series, or None when empty."""
    nums = [float(v) for v in values if _finite(v)]
    if not nums:
        return None
    return {
        "min": round(min(nums), 3),
        "median": round(float(median(nums)), 3),
        "max": round(max(nums), 3),
        "n": len(nums),
    }


def arm_completeness(
    arm: dict[str, Any],
    features: Sequence[str] = TIMING_FEATURES,
) -> dict[str, Any]:
    """Completeness of the timing feature set on one arm, with the length split.

    Returns per-feature finite counts, the complete-case count (every feature
    finite, which is exactly what the classifier keeps), and, crucially, the
    session-length distribution of the complete and incomplete sessions. When the
    complete sessions are systematically longer than the incomplete ones, the
    complete-case filter is a length filter, and the timing AUC is evaluated on a
    length-selected subpopulation.
    """
    feats = arm.get("features") or {}
    iters = arm.get("iterations") or []
    n = len(iters) if iters else (len(feats[features[0]]) if features and features[0] in feats else 0)

    per_feature = {
        name: sum(1 for v in (feats.get(name) or []) if _finite(v))
        for name in features
    }

    complete_lengths: list[float] = []
    incomplete_lengths: list[float] = []
    complete = 0
    for i in range(n):
        row_complete = all(
            i < len(feats.get(name) or []) and _finite((feats.get(name) or [])[i])
            for name in features
        )
        length = iters[i] if i < len(iters) and _finite(iters[i]) else None
        if row_complete:
            complete += 1
            if length is not None:
                complete_lengths.append(length)
        elif length is not None:
            incomplete_lengths.append(length)

    return {
        "n": n,
        "per_feature_finite": per_feature,
        "complete": complete,
        "complete_rate": round(complete / n, 4) if n else None,
        "length_of_complete": _length_summary(complete_lengths),
        "length_of_incomplete": _length_summary(incomplete_lengths),
    }


def build_report(
    snapshot: dict[str, Any],
    arm_keys: Sequence[str],
    features: Sequence[str] = TIMING_FEATURES,
) -> dict[str, Any]:
    """Assemble the completeness report over the named arms of a snapshot.

    ``arm_keys`` names the arms to read (e.g. ``("ai", "scripted")`` for the H2
    snapshot). The report records the step floor observed for the timing set: the
    smallest session length that still yields a complete row across all arms,
    which is the minimum series length the estimators need.
    """
    arms: dict[str, Any] = {}
    complete_min_lengths: list[float] = []
    for key in arm_keys:
        arm = snapshot.get(key)
        if not isinstance(arm, dict):
            continue
        summary = arm_completeness(arm, features)
        arms[key] = summary
        loc = summary.get("length_of_complete")
        if loc:
            complete_min_lengths.append(loc["min"])

    step_floor = min(complete_min_lengths) if complete_min_lengths else None

    return {
        "_about": (
            "Completeness of the timing-variance feature set (burstiness, CoV, "
            "hurst_exponent) per arm. The classifier drops any session missing a "
            "feature; hurst_exponent needs a long enough gap series, so the "
            "complete-case filter is a length filter. Reports the length "
            "distribution of the complete and incomplete sessions per arm and the "
            "observed step floor, so the timing arm's negative n is read as a "
            "length-selected minority rather than a random sample."
        ),
        "timing_features": list(features),
        "hurst_step_floor": step_floor,
        "arms": arms,
    }


def selection_reading(report: dict[str, Any], ai_key: str, scripted_key: str) -> str:
    """One honest paragraph on the selection between one agent and one script arm."""
    arms = report.get("arms", {})
    ai = arms.get(ai_key, {})
    sc = arms.get(scripted_key, {})
    floor = report.get("hurst_step_floor")
    ai_c, ai_n = ai.get("complete"), ai.get("n")
    sc_c, sc_n = sc.get("complete"), sc.get("n")
    sc_loc = sc.get("length_of_complete") or {}
    sc_loi = sc.get("length_of_incomplete") or {}
    return (
        f"The timing-variance classifier keeps only sessions with all three features "
        f"finite. On this snapshot that is {ai_c} of {ai_n} agent sessions and "
        f"{sc_c} of {sc_n} scripted sessions. The scripted survivors are the longest "
        f"ones: their step count runs {sc_loc.get('min')} to {sc_loc.get('max')} "
        f"(median {sc_loc.get('median')}) against {sc_loi.get('min')} to "
        f"{sc_loi.get('max')} (median {sc_loi.get('median')}) for the dropped ones, "
        f"and the estimator's floor across arms is {floor} steps. So the timing arm's "
        f"negative class is not scripted automation in general but the length-selected "
        f"minority long enough for the Hurst estimator to return; the separation it "
        f"reports is confounded with session length and cannot, on its own, be read as "
        f"agency."
    )
