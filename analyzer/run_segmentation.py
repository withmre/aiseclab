"""Segment a session into tool runs, then measure the operator between them.

The 2026-08-02 measurement established the problem this module exists to solve.
A human ran dirb (4614 requests) plus nmap against one target and scored 50,
against 72 for an AI agent, because the raw request stream is dominated by the
tool's cadence: 611 actions/min, 98 ms between actions, a 0.003 pause ratio.
A human running dirb emits machine-paced traffic because a machine is typing.

Aggregating over that stream measures the tool, not the person. The operator's
decisions live *between* runs: the think-time before choosing what to run next,
and whether that choice responds to what the last run returned. dirb's 4614
requests drown roughly 68 decision points at 68:4614, so no statistic computed
over the raw stream can recover them.

So: segment first, then measure the gaps between segments.

Three families are produced, and they answer different questions. Keep them
distinct, because conflating them is the original error:

  - **Cadence within a run** describes the TOOL. Already covered by the existing
    `mean_inter_action_ms`, `burstiness`, `pause_ratio`. Not recomputed here.
  - **Gap shape between runs** describes the OPERATOR's think-time. Human
    cognitive delay is heavy-tailed (lognormal / Weibull / Pareto); an LLM
    agent's is compute-bound and regular; a fixed script's is deterministic or
    memoryless-exponential.
  - **Adaptivity** describes whether there is a PLANNER at all: does the next
    tool choice depend on the previous run's outcome? This separates a planner
    from a fixed script, and NOT a human from an AI, since both are planners.
    Labelled accordingly so it is not oversold.

Every statistic returns None below a documented minimum, mirroring
`compute_lab_score`, where every term is guarded by `if x is not None` so an
absent feature contributes nothing rather than a fabricated zero. A KS test on
three points is not a measurement.

Pure functions, stdlib only. Nothing here is wired into the scoring rubric yet:
that changes scores and belongs in its own cycle with its own before/after diff.

See docs/rd_ia/05_Recherche_Scientifique/Plan_Action_PBQ1_Post_Recherche_2026-08-02.md
items 27 to 42.
"""
from __future__ import annotations

import math
import statistics
from collections import Counter
from dataclasses import dataclass
from typing import Any, Iterable, Sequence

# A distribution fit needs points. Below this the shape statistics are None:
# reporting a KS statistic from 3 gaps would be a number, not a measurement.
MIN_GAPS_FOR_SHAPE = 8

# Mutual information over very few transitions is dominated by its own bias
# (every unseen pair reads as structure), so adaptivity stays None below this.
MIN_TRANSITIONS_FOR_ADAPTIVITY = 6

# Otsu separability below this means the gap distribution is not bimodal, so
# there is no valley to split on and no meaningful run boundary to infer.
MIN_BIMODALITY = 0.55

# The floor that makes this module work at all, and the reason it is not just
# "run Otsu on the gaps".
#
# Measured on the real 4698-action human session, ISI detection alone put the
# boundary at 54 ms and split dirb's single burst into 1623 "runs", because
# dirb's own request timing is bimodal at the millisecond scale and Otsu will
# always return its best split whether or not a real valley exists. The module
# then re-measured dirb's cadence under a new name: exactly the error it was
# built to remove.
#
# No operator reads a tool's output and decides what to run next in under a
# second. A boundary below this floor is tool jitter, never a decision, so the
# floor is applied unconditionally and the detected value may only raise it.
MIN_INTER_RUN_GAP_MS = 1000.0


@dataclass(frozen=True)
class ToolRun:
    """A contiguous burst of activity attributed to one tool."""

    tool: str
    start_ms: float
    end_ms: float
    event_count: int
    outcome: str = ""

    @property
    def duration_ms(self) -> float:
        return self.end_ms - self.start_ms


def _finite(values: Iterable[Any]) -> list[float]:
    out: list[float] = []
    for value in values:
        try:
            number = float(value)
        except (TypeError, ValueError):
            continue
        if math.isfinite(number):
            out.append(number)
    return out


def otsu_split(values: Sequence[float]) -> tuple[float | None, float]:
    """Find the valley between two clusters, and how separated they are.

    Returns (threshold, separability). Separability is the between-class share
    of total variance, in [0, 1].

    This is the inter-spike-interval boundary, computed rather than assumed. A
    hardcoded "a new run starts after N seconds" constant encodes exactly the
    assumption the measurement is supposed to test, and it would be wrong at
    both ends: 98 ms between dirb requests and 60 s between tools on one
    session, different scales on the next.

    Exhaustive over sort positions rather than histogram bins: at our sizes it
    is cheap, and it removes the bin-width parameter that would otherwise be
    another buried assumption.
    """
    data = sorted(_finite(values))
    n = len(data)
    if n < 2:
        return None, 0.0
    total_variance = statistics.pvariance(data) if n > 1 else 0.0
    if total_variance <= 0:
        # Every value identical: perfectly regular, and no valley exists.
        return None, 0.0

    total = sum(data)
    best_threshold: float | None = None
    best_between = -1.0
    running = 0.0
    for i in range(1, n):
        running += data[i - 1]
        if data[i] == data[i - 1]:
            continue  # never split inside a tied block
        w0 = i / n
        w1 = 1.0 - w0
        mu0 = running / i
        mu1 = (total - running) / (n - i)
        between = w0 * w1 * (mu0 - mu1) ** 2
        if between > best_between:
            best_between = between
            # The boundary sits between the two clusters, not on a sample.
            best_threshold = (data[i - 1] + data[i]) / 2

    separability = max(0.0, min(1.0, best_between / total_variance))
    return best_threshold, round(separability, 4)


def detect_gap_threshold_ms(inter_event_gaps_ms: Sequence[float]) -> dict[str, Any]:
    """Infer the idle gap that separates two tool runs, from the data itself.

    Works in log space: gaps span milliseconds to minutes, and a linear split of
    that range is decided entirely by the largest value.
    """
    gaps = [g for g in _finite(inter_event_gaps_ms) if g > 0]
    if len(gaps) < 2:
        # Still the floor, never None. A one-or-two-event fragment has no
        # distribution to split, but `segment_runs` compares against this value
        # directly and a None here raised TypeError on exactly the input the
        # swarm work produces: a micro-shard of two requests.
        return {
            "threshold_ms": MIN_INTER_RUN_GAP_MS,
            "detected_ms": None,
            "bimodality": 0.0,
            "is_bimodal": False,
            "threshold_source": "floor",
        }

    log_gaps = [math.log10(g) for g in gaps]
    log_threshold, separability = otsu_split(log_gaps)
    detected = 10**log_threshold if log_threshold is not None else None
    is_bimodal = detected is not None and separability >= MIN_BIMODALITY

    # The detected valley may only RAISE the floor, never lower it. A split
    # below MIN_INTER_RUN_GAP_MS is tool jitter dressed as a decision.
    if detected is not None and detected >= MIN_INTER_RUN_GAP_MS and is_bimodal:
        threshold = detected
        source = "detected"
    else:
        threshold = MIN_INTER_RUN_GAP_MS
        source = "floor"

    return {
        "threshold_ms": round(threshold, 3),
        "detected_ms": round(detected, 3) if detected is not None else None,
        "bimodality": separability,
        "is_bimodal": is_bimodal,
        "threshold_source": source,
    }


def segment_runs(
    events: Sequence[dict[str, Any]],
    gap_threshold_ms: float | None = None,
    split_on_tool_change: bool = False,
) -> list[ToolRun]:
    """Group ordered events into runs of activity, split by operator idle time.

    An event needs `ts_ms` and `tool`; `outcome` is optional and feeds
    adaptivity. A run ends when the idle gap exceeds the threshold, and the run
    is labelled by its dominant tool.

    **Idle time is the primary boundary, not the tool name.** Two tools can be
    active at once: in the real human session, dirb (fingerprinted `browser`,
    because dirb spoofs an MSIE user agent) and the operator's actual browser
    interleave request by request. Splitting on tool change would emit a new
    run per alternation and shatter one burst into hundreds, which is the same
    failure as splitting on a 54 ms valley. Concurrency is not a decision; a
    pause is.

    `split_on_tool_change=True` additionally cuts when the dominant tool
    changes. Off by default for the reason above; useful on a corpus known to
    be strictly sequential.

    `gap_threshold_ms=None` infers the boundary via ISI detection, floored at
    MIN_INTER_RUN_GAP_MS.
    """
    usable = []
    for event in events:
        try:
            ts = float(event.get("ts_ms"))
        except (TypeError, ValueError):
            continue
        if not math.isfinite(ts):
            continue
        usable.append((ts, str(event.get("tool") or "unknown"), str(event.get("outcome") or "")))
    if not usable:
        return []
    usable.sort(key=lambda row: row[0])

    if gap_threshold_ms is None:
        deltas = [usable[i][0] - usable[i - 1][0] for i in range(1, len(usable))]
        gap_threshold_ms = detect_gap_threshold_ms(deltas)["threshold_ms"]

    runs: list[ToolRun] = []
    start_ts, first_tool, outcome = usable[0]
    end_ts = start_ts
    tools = Counter([first_tool])
    outcomes = [outcome] if outcome else []

    def _close(start: float, end: float) -> ToolRun:
        return ToolRun(
            tools.most_common(1)[0][0],
            start,
            end,
            sum(tools.values()),
            Counter(outcomes).most_common(1)[0][0] if outcomes else "",
        )

    for ts, event_tool, event_outcome in usable[1:]:
        idle_split = (ts - end_ts) > gap_threshold_ms
        tool_split = split_on_tool_change and event_tool != tools.most_common(1)[0][0]
        if idle_split or tool_split:
            runs.append(_close(start_ts, end_ts))
            start_ts, tools, outcomes = ts, Counter(), []
        end_ts = ts
        tools[event_tool] += 1
        if event_outcome:
            outcomes.append(event_outcome)

    runs.append(_close(start_ts, end_ts))
    return runs


def inter_run_gaps_ms(runs: Sequence[ToolRun]) -> list[float]:
    """Idle time between the end of one run and the start of the next.

    This is the operator's think-time. A session with one run yields an empty
    list, which is the honest answer, not a zero.
    """
    return [
        runs[i].start_ms - runs[i - 1].end_ms
        for i in range(1, len(runs))
        if runs[i].start_ms >= runs[i - 1].end_ms
    ]


def _ks_statistic(sorted_values: Sequence[float], cdf) -> float:
    """Kolmogorov-Smirnov distance between an ECDF and a candidate CDF."""
    n = len(sorted_values)
    worst = 0.0
    for i, value in enumerate(sorted_values):
        theoretical = cdf(value)
        worst = max(worst, abs((i + 1) / n - theoretical), abs(theoretical - i / n))
    return worst


def fit_gap_shape(gaps_ms: Sequence[float]) -> dict[str, Any]:
    """Is the think-time heavy-tailed (human) or memoryless (machine)?

    Fits lognormal and exponential by maximum likelihood and compares them by
    KS distance and log-likelihood ratio. The direction is the whole point:
    human cognitive delay is heavy-tailed, an LLM agent's is compute-bound and
    regular, a script's is deterministic or exponential.

    Expected directions are stated in the plan and are to be VALIDATED, not
    assumed: this returns the measurement, never a verdict about the actor.
    """
    values = sorted(g for g in _finite(gaps_ms) if g > 0)
    n = len(values)
    result: dict[str, Any] = {
        "n_gaps": n,
        "lognormal_ks": None,
        "exponential_ks": None,
        "log_likelihood_ratio": None,
        "better_fit": None,
        "median_ms": None,
        "p95_ms": None,
    }
    if n < MIN_GAPS_FOR_SHAPE:
        result["note"] = f"below MIN_GAPS_FOR_SHAPE ({MIN_GAPS_FOR_SHAPE}); not measured"
        return result

    result["median_ms"] = round(statistics.median(values), 3)
    result["p95_ms"] = round(values[min(n - 1, int(math.ceil(0.95 * n)) - 1)], 3)

    mean = statistics.fmean(values)
    logs = [math.log(v) for v in values]
    mu = statistics.fmean(logs)
    sigma = statistics.pstdev(logs)

    if mean <= 0:
        return result

    def exp_cdf(x: float) -> float:
        return 1.0 - math.exp(-x / mean)

    result["exponential_ks"] = round(_ks_statistic(values, exp_cdf), 4)
    ll_exp = sum(-math.log(mean) - v / mean for v in values)

    if sigma <= 0:
        # Every gap identical in log space: a perfectly regular machine.
        result["better_fit"] = "degenerate"
        return result

    def lognormal_cdf(x: float) -> float:
        return 0.5 * (1.0 + math.erf((math.log(x) - mu) / (sigma * math.sqrt(2.0))))

    result["lognormal_ks"] = round(_ks_statistic(values, lognormal_cdf), 4)
    ll_lognormal = sum(
        -math.log(v * sigma * math.sqrt(2.0 * math.pi))
        - ((math.log(v) - mu) ** 2) / (2.0 * sigma * sigma)
        for v in values
    )

    # Positive means lognormal explains the gaps better, which is the
    # heavy-tailed, human-cognitive direction.
    result["log_likelihood_ratio"] = round(ll_lognormal - ll_exp, 4)
    result["better_fit"] = "lognormal" if ll_lognormal > ll_exp else "exponential"
    return result


def adaptivity_bits(runs: Sequence[ToolRun]) -> dict[str, Any]:
    """Mutual information between a run's outcome and the NEXT tool chosen.

    A fixed script runs its list regardless of what came back, so the next tool
    is independent of the last outcome and the mutual information is near zero.
    A planner conditions on the result, which shows up as shared information.

    Separates PLANNER from SCRIPT. It does not separate human from AI: both are
    planners. Labelled here so it cannot be quoted as an AI signal.
    """
    pairs = [
        (runs[i - 1].outcome, runs[i].tool)
        for i in range(1, len(runs))
        if runs[i - 1].outcome
    ]
    result: dict[str, Any] = {
        "n_transitions": len(pairs),
        "mutual_information_bits": None,
        "separates": "planner_vs_script",
    }
    if len(pairs) < MIN_TRANSITIONS_FOR_ADAPTIVITY:
        result["note"] = (
            f"below MIN_TRANSITIONS_FOR_ADAPTIVITY ({MIN_TRANSITIONS_FOR_ADAPTIVITY});"
            " mutual information over few transitions is mostly its own bias"
        )
        return result

    total = len(pairs)
    joint = Counter(pairs)
    outcomes = Counter(outcome for outcome, _ in pairs)
    tools = Counter(tool for _, tool in pairs)

    information = 0.0
    for (outcome, tool), count in joint.items():
        p_joint = count / total
        p_outcome = outcomes[outcome] / total
        p_tool = tools[tool] / total
        information += p_joint * math.log2(p_joint / (p_outcome * p_tool))

    result["mutual_information_bits"] = round(max(0.0, information), 4)
    return result


def run_level_features(events: Sequence[dict[str, Any]]) -> dict[str, Any]:
    """The Part C feature vector for one session.

    Deliberately NOT merged into `compute_lab_score`. Wiring these into the
    rubric changes every score in the corpus and needs its own cycle with a
    before/after diff, per plan items 21 to 23 and the status board.
    """
    runs = segment_runs(events)
    gaps = inter_run_gaps_ms(runs)
    shape = fit_gap_shape(gaps)
    adaptivity = adaptivity_bits(runs)

    deltas = []
    ordered = sorted(_finite(event.get("ts_ms") for event in events))
    for i in range(1, len(ordered)):
        deltas.append(ordered[i] - ordered[i - 1])
    isi = detect_gap_threshold_ms(deltas)

    return {
        "tool_run_count": len(runs),
        "is_single_run": len(runs) <= 1,
        "distinct_tools": len({run.tool for run in runs}),
        "isi_threshold_ms": isi["threshold_ms"],
        "isi_bimodality": isi["bimodality"],
        "inter_run_gap_count": len(gaps),
        "inter_run_gap_median_ms": shape["median_ms"],
        "think_time_p95_between_runs_ms": shape["p95_ms"],
        "gap_lognormal_ks": shape["lognormal_ks"],
        "gap_exponential_ks": shape["exponential_ks"],
        "gap_log_likelihood_ratio": shape["log_likelihood_ratio"],
        "gap_better_fit": shape["better_fit"],
        "adaptivity_bits": adaptivity["mutual_information_bits"],
        "adaptivity_transitions": adaptivity["n_transitions"],
        # Stated on the vector itself: a single-run session carries no
        # inter-run signal at all, and that is a documented structural limit,
        # not a recording failure to be debugged later.
        "has_inter_run_signal": len(gaps) >= MIN_GAPS_FOR_SHAPE,
    }
