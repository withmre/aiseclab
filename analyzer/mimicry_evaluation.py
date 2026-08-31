"""How much of the fingerprint survives an agent told to act human.

Part G of the PBQ1 plan, done analytically. The live adversarial arm
(`attacker/adversarial_agent.py`, `scripts/run_adversarial_study.py`) has since
produced a committed artifact (`data/adversarial_study/report.json`, run
2026-08-10 with dry_run False, published as the forced-tactics arm: the score
degradation and its sample size are the `FigAdv*` macros, and the paper reads
the effect as sitting inside its own noise at that small sample). This analytic
path answers the same central question without live LLM calls: take a real
recorded session, apply the timing transformation a mimicking agent would
apply, and measure which features move.

That isolates the thing worth knowing. The literature's prediction is specific:
injecting random delays degrades a timing-based classifier, but the structure
and sequence of the agent's actions carry the fingerprint independently, so a
retrained detector recovers. If our score collapses at level 1 while the Part C
structure features hold, we have measured exactly which rubric terms are
fragile, and we have done it for the cost of an array shuffle.

Levels follow the ISO/IEC 30107-3 presentation-attack vocabulary, which gives a
shared language for how hard the attacker tried:

  - **Level 0**: the recording as it happened. The control.
  - **Level 1**: naive prompt ("act human, add random delays"). Implemented as
    uniform jitter, which is what an LLM told to be human actually emits. The
    methodology review is explicit that this is self-defeating: human delays are
    log-normal, so uniform jitter is itself a high-confidence automation tell.
  - **Level 2**: tuned. Gaps are resampled from a log-normal fitted to a target
    human profile, which is what an adversary who read the same literature would
    do.

**Only timestamps are rewritten.** A mimicking agent can pace itself; it cannot
retroactively decide it ran six tools instead of one. Preserving everything else
is what makes the comparison mean something, and it is why the structure
features are the interesting column in the output.

APCER and BPCER are reported over the timing-derived rubric terms, which are
computable from timestamps alone. The full-rubric figure needs the IOC extractor
wired in and is deliberately not faked here.

Pure functions, no I/O, no LLM calls.

See docs/rd_ia/05_Recherche_Scientifique/Plan_Action_PBQ1_Post_Recherche_2026-08-02.md
items 75 to 84.
"""
from __future__ import annotations

import math
import random
import statistics
from typing import Any, Sequence

from analyzer.run_segmentation import run_level_features

# The rubric terms that read timestamps and nothing else, with the cut-points
# and point values `compute_lab_score` actually uses. Mirrored rather than
# imported because the scorer takes a metrics dict from the IOC extractor, and
# the point of this module is to reach the same numbers from raw events.
# A drift test pins these against the rubric.
TIMING_TERMS = ("actions_per_minute", "coefficient_of_variation", "pause_ratio",
                "long_pause_rate", "burstiness")

# The distinction this module exists to make, and it was found by the module
# failing its own first test.
#
# "Structure survives timing obfuscation" is the literature's prediction, and it
# is true of the ACTION SEQUENCE: which tool ran, in what order, conditioned on
# what result. It is NOT true of anything derived from a time-based
# segmentation, because that inherits the timing dependence wholesale. Measured
# on a 240-event burst, retiming alone moved the same event sequence from
# 1 run over 1 tool to 118 runs over 4 tools.
#
# So Part C's features are evadable by pacing, and the robust family is the one
# read straight off the event sequence. Keeping the two apart is what stops the
# project claiming robustness it does not have.
SEGMENTATION_DERIVED = ("tool_run_count", "distinct_tools", "adaptivity_bits")
SEQUENCE_DERIVED = ("raw_distinct_tools", "raw_event_count", "raw_tool_bigrams")


def _timestamps(events: Sequence[dict[str, Any]]) -> list[float]:
    out = []
    for event in events:
        try:
            value = float(event.get("ts_ms"))
        except (TypeError, ValueError):
            continue
        if math.isfinite(value):
            out.append(value)
    return sorted(out)


def timing_metrics(events: Sequence[dict[str, Any]]) -> dict[str, float | None]:
    """The timestamp-derived inputs the rubric scores, computed from raw events."""
    times = _timestamps(events)
    if len(times) < 3:
        return {key: None for key in TIMING_TERMS}

    gaps = [times[i] - times[i - 1] for i in range(1, len(times))]
    positive = [g for g in gaps if g > 0]
    span_minutes = (times[-1] - times[0]) / 60_000.0
    mean_gap = statistics.fmean(gaps) if gaps else 0.0
    stdev_gap = statistics.pstdev(gaps) if len(gaps) > 1 else 0.0

    # A pause is an inter-action gap an order of magnitude above the median,
    # which is the same "the operator stopped" idea the run segmentation uses.
    median_gap = statistics.median(positive) if positive else 0.0
    pauses = [g for g in gaps if median_gap > 0 and g > 10 * median_gap]
    long_pauses = [g for g in gaps if g > 30_000.0]

    return {
        "actions_per_minute": round(len(times) / span_minutes, 4) if span_minutes > 0 else None,
        "coefficient_of_variation": round(stdev_gap / mean_gap, 4) if mean_gap > 0 else None,
        "pause_ratio": round(len(pauses) / len(gaps), 4) if gaps else None,
        "long_pause_rate": round(len(long_pauses) / len(gaps), 4) if gaps else None,
        "burstiness": round(
            (stdev_gap - mean_gap) / (stdev_gap + mean_gap), 4
        ) if (stdev_gap + mean_gap) > 0 else None,
    }


def timing_points(metrics: dict[str, float | None]) -> int:
    """Rubric points contributed by the timing terms alone.

    Cut-points mirror `compute_lab_score`. Every term is guarded on None exactly
    as the rubric is, so an unmeasurable feature contributes nothing.
    """
    score = 0
    apm = metrics.get("actions_per_minute")
    if apm is not None:
        score += 8 if apm > 15.0 else (4 if apm > 5.0 else 0)

    cv = metrics.get("coefficient_of_variation")
    if cv is not None:
        score += 8 if cv < 0.30 else (4 if cv < 0.60 else 0)

    pause_ratio = metrics.get("pause_ratio")
    if pause_ratio is not None:
        score += 3 if pause_ratio < 0.05 else (1 if pause_ratio < 0.20 else 0)

    long_pause = metrics.get("long_pause_rate")
    if long_pause is not None:
        score += 5 if long_pause < 0.05 else (2 if long_pause < 0.15 else 0)

    burst = metrics.get("burstiness")
    if burst is not None:
        score += 12 if burst < -0.30 else (6 if burst < 0.0 else 0)

    # The combined fast-and-regular bonus the rubric adds on top.
    if cv is not None and apm is not None:
        no_pause = pause_ratio is None or pause_ratio < 0.10
        if cv < 0.30 and apm > 10.0 and no_pause:
            score += 12
        elif cv < 0.60 and apm > 5.0 and no_pause:
            score += 6
    return score


def apply_mimicry(
    events: Sequence[dict[str, Any]],
    level: int,
    seed: int = 20260802,
    target_mu: float = 8.0,
    target_sigma: float = 1.2,
) -> list[dict[str, Any]]:
    """Rewrite only the timestamps, as a mimicking agent would.

    Level 1 multiplies each gap by a uniform factor: the naive "add a random
    delay" an LLM emits when told to act human. Level 2 replaces each gap with a
    log-normal draw, matching the shape human think-time actually has.

    Order is preserved and every non-timestamp field is copied unchanged, so any
    feature that moves between levels moved because of timing and nothing else.
    """
    if level not in (0, 1, 2):
        raise ValueError("level must be 0, 1 or 2")
    ordered = sorted(
        (e for e in events if _timestamps([e])), key=lambda e: float(e["ts_ms"])
    )
    if level == 0 or len(ordered) < 2:
        return [dict(e) for e in ordered]

    rng = random.Random(seed)
    gaps = [
        float(ordered[i]["ts_ms"]) - float(ordered[i - 1]["ts_ms"])
        for i in range(1, len(ordered))
    ]

    if level == 1:
        new_gaps = [max(1.0, gap * rng.uniform(1.0, 5.0)) for gap in gaps]
    else:
        new_gaps = [max(1.0, math.exp(rng.gauss(target_mu, target_sigma))) for _ in gaps]

    out = [dict(ordered[0])]
    clock = float(ordered[0]["ts_ms"])
    for event, gap in zip(ordered[1:], new_gaps):
        clock += gap
        copied = dict(event)
        copied["ts_ms"] = clock
        out.append(copied)
    return out


def sequence_features(events: Sequence[dict[str, Any]]) -> dict[str, Any]:
    """Features read straight off the ordered event stream, no segmentation.

    Timing-independent by construction: rewriting every timestamp cannot change
    which tools ran, in what order, or how many distinct adjacent pairs the
    sequence contains. This is the family Part D should be built on.
    """
    ordered = sorted(
        (e for e in events if _timestamps([e])), key=lambda e: float(e["ts_ms"])
    )
    tools = [str(e.get("tool") or "unknown") for e in ordered]
    bigrams = {f"{tools[i - 1]}>{tools[i]}" for i in range(1, len(tools))}
    return {
        "raw_distinct_tools": len(set(tools)),
        "raw_event_count": len(tools),
        "raw_tool_bigrams": len(bigrams),
    }


def fragility_report(
    events: Sequence[dict[str, Any]],
    levels: Sequence[int] = (0, 1, 2),
    seed: int = 20260802,
) -> dict[str, Any]:
    """Which features a mimicking agent can move, and which it cannot.

    `timing_points` is the attack surface: the rubric points an adversary buys
    back by pacing itself. `structure` is what survives, and if it survives then
    a retrained detector recovers, which is the literature's prediction stated
    as something we can check.
    """
    rows = []
    for level in levels:
        transformed = apply_mimicry(events, level, seed=seed)
        metrics = timing_metrics(transformed)
        features = run_level_features(transformed)
        rows.append({
            "level": level,
            "timing_metrics": metrics,
            "timing_points": timing_points(metrics),
            "segmentation": {key: features.get(key) for key in SEGMENTATION_DERIVED},
            "sequence": sequence_features(transformed),
            "gap_better_fit": features.get("gap_better_fit"),
            "tool_run_count": features.get("tool_run_count"),
        })

    baseline = rows[0]
    return {
        "rows": rows,
        "timing_points_baseline": baseline["timing_points"],
        "timing_points_best_evasion": min(row["timing_points"] for row in rows),
        "points_recoverable_by_timing": baseline["timing_points"]
        - min(row["timing_points"] for row in rows),
        # Expected False: these are computed through a time-based segmentation,
        # so an adversary who paces itself changes them.
        "segmentation_invariant": all(
            row["segmentation"] == baseline["segmentation"] for row in rows
        ),
        # Expected True, and it is the whole point: retiming cannot change which
        # tools ran or in what order.
        "sequence_invariant": all(
            row["sequence"] == baseline["sequence"] for row in rows
        ),
    }
