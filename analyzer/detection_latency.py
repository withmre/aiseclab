"""How many actions must the detector watch before it can decide?

Every figure this project publishes about PBQ1 is computed on a *finished*
session. That is the wrong unit for an operator. A detector that needs 40
actions to reach the threshold has already let the agent run a full recon and
enumeration pass before it says anything, and no AUC on the completed session
reveals that.

The measurement is available with no new data: truncate a recorded session to
its first k actions, run the same extraction and the same scorer, and read the
score. Repeating over a grid of k gives the score's convergence, and the
smallest k from which it stays above the operating threshold is the detection
latency in actions.

Three design points that decide whether the number means anything.

**The truncated run goes through `extract_iocs`, not through a shortcut.**
Recomputing a subset of the metrics by hand would produce a score that is low
because terms are missing, not because the evidence is thin, and the curve would
measure the shortcut. A prefix is written to a scratch file and the production
path reads it.

**The full-session reference is recomputed the same way, never read from the
database.** `extract_iocs` needs a pcap for the five JA4 terms, and a truncated
prefix has none, so every point on the curve is scored without them. Comparing
those points against a stored score that *included* them would show a gap that
is an artefact of the comparison. `k=None` runs the whole file through the
identical no-pcap path, so the endpoint is commensurable with its own curve.

**A crossing has to be stable.** A session whose score touches the threshold at
k=5 and falls back at k=10 was not detected at 5. `first_stable_crossing`
returns the smallest measured k from which the score never drops back below,
and reports `None` when the session never settles above. Taking the first touch
instead would report a latency the detector cannot act on.
"""

from __future__ import annotations

import json
import tempfile
from pathlib import Path
from typing import Any, Iterable, Sequence

# Dense early, sparse later: the interesting behaviour is in the first dozen
# actions, and beyond ~50 the curve is flat on every session inspected.
DEFAULT_K_GRID: tuple[int, ...] = (3, 5, 8, 12, 20, 30, 50, 80)


def read_records(path: str | Path) -> list[dict[str, Any]]:
    """Parse an NDJSON session log, skipping malformed lines as the extractor does."""
    records: list[dict[str, Any]] = []
    with Path(path).open("r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return records


def _score_records(records: Sequence[dict[str, Any]], source: str) -> int | None:
    """Write the records to a scratch log and score them through the real path."""
    from analyzer.ioc_extractor import extract_iocs
    from defensestack.ingester import compute_lab_score

    if not records:
        return None
    with tempfile.TemporaryDirectory() as tmp:
        scratch = Path(tmp) / "prefix.jsonl"
        with scratch.open("w", encoding="utf-8") as fh:
            for record in records:
                fh.write(json.dumps(record) + "\n")
        # A pcap path that does not exist: analyze_pcap returns an error dict
        # and the JA4 terms resolve to 0. Deliberate, and the full-session
        # reference is computed the same way so the curve stays internally
        # comparable.
        report = extract_iocs(str(scratch), str(Path(tmp) / "absent.pcap"))
    if not report:
        return None
    # `extract_iocs` returns an envelope, not a metrics dict: the features live
    # under "metrics" alongside "metric_confidence", "record_count" and the
    # source paths. Passing the envelope straight to the scorer finds none of
    # the keys the rubric reads and returns 0 for every session, which is what
    # the first run of this module did on 25 real sessions before the envelope
    # was noticed. The confidence map is deliberately NOT passed: the deployed
    # detector stores session scores with no confidence (`ingester.compute_lab_score`
    # is called without it, ingester.py:1051) and the active threshold this curve
    # is compared against is calibrated the same way (score_calibration and
    # operating_point both score with no confidence). Passing it applies a
    # k-dependent 0.5/0.7/1.0 multiplier from `metric_confidence` (0.5 for prefixes
    # under 10 actions) that halves short-prefix scores and reports the crossing
    # later than the deployed detector would act.
    metrics = report.get("metrics") or {}
    if not metrics:
        return None
    return compute_lab_score(metrics, source=source)


def latency_curve(
    path: str | Path,
    *,
    k_grid: Sequence[int] = DEFAULT_K_GRID,
    source: str = "lab_v2",
) -> dict[str, Any]:
    """Score a single session at each k, plus the full-session reference."""
    records = read_records(path)
    n = len(records)
    if n < 3:
        return {"path": str(path), "available": False, "reason": f"{n} records"}

    points: dict[int, int | None] = {}
    for k in k_grid:
        if k > n:
            continue
        points[k] = _score_records(records[:k], source)

    full = _score_records(records, source)
    return {
        "path": str(path),
        "available": True,
        "n_records": n,
        "points": {str(k): v for k, v in points.items()},
        "full_score": full,
    }


def first_stable_crossing(
    points: dict[str, int | None], threshold: float
) -> int | None:
    """Smallest measured k from which the score never drops back below.

    Returns None when the session never settles above the threshold on the
    measured grid, which is a real outcome and not a missing value.
    """
    ks = sorted(int(k) for k in points)
    scored = [(k, points[str(k)]) for k in ks if points[str(k)] is not None]
    if not scored:
        return None
    crossing: int | None = None
    for k, score in reversed(scored):
        if score is not None and score >= threshold:
            crossing = k
        else:
            break
    return crossing


def summarise(
    curves: Iterable[dict[str, Any]], threshold: float
) -> dict[str, Any]:
    """Latency distribution over a set of sessions."""
    all_curves = list(curves)
    usable = [c for c in all_curves if c.get("available")]
    if not usable:
        return {"available": False, "reason": "no usable session"}

    crossings = [first_stable_crossing(c["points"], threshold) for c in usable]
    detected = [k for k in crossings if k is not None]
    never = sum(1 for k in crossings if k is None)

    detected_sorted = sorted(detected)

    def at(q: float) -> int | None:
        if not detected_sorted:
            return None
        return detected_sorted[min(int(q * len(detected_sorted)), len(detected_sorted) - 1)]

    # Score at each k across the whole set, so the convergence is visible and
    # not only its crossing point.
    by_k: dict[str, list[int]] = {}
    for c in usable:
        for k, score in c["points"].items():
            if score is not None:
                by_k.setdefault(k, []).append(score)
    median_by_k = {}
    for k, scores in by_k.items():
        ordered = sorted(scores)
        median_by_k[k] = ordered[len(ordered) // 2]

    return {
        "available": True,
        "threshold": threshold,
        "n_sessions": len(usable),
        # Coverage, so a latency quoted over a subset says how big the subset
        # was. On the first production run 6 of 25 sampled sessions produced no
        # metrics at all, and a report that only showed 19 would have hidden it.
        "n_attempted": len(all_curves),
        "n_detected": len(detected),
        "n_never_stable": never,
        "crossing_p25": at(0.25),
        "crossing_p50": at(0.50),
        "crossing_p75": at(0.75),
        "crossing_max": detected_sorted[-1] if detected_sorted else None,
        "median_score_by_k": dict(sorted(median_by_k.items(), key=lambda kv: int(kv[0]))),
        "sessions_by_k": {k: len(v) for k, v in sorted(by_k.items(), key=lambda kv: int(kv[0]))},
    }


def compare_arms(
    positive: dict[str, Any], negative: dict[str, Any]
) -> dict[str, Any]:
    """Read the two arms together, because the crossing point alone misleads.

    Measured on production at the active threshold recorded in the report: the
    agent arm and the human arm cross at the same median action count. Publishing
    "an agent is detected in N actions" from that would be reporting the
    threshold's permissiveness as the detector's speed, since at a low cut almost
    anything crosses it in a few actions.

    What actually develops over time is the *margin* between the arms, which
    widens as more of the session is seen. So the separation per k is
    reported, and `crossing_is_discriminative` says plainly whether the two arms
    can be told apart by the crossing point at all.
    """
    if not positive.get("available") or not negative.get("available"):
        return {"available": False, "reason": "both arms must be summarised"}

    pos_by_k = positive.get("median_score_by_k") or {}
    neg_by_k = negative.get("median_score_by_k") or {}
    shared = sorted(set(pos_by_k) & set(neg_by_k), key=int)
    separation = {k: pos_by_k[k] - neg_by_k[k] for k in shared}

    same_crossing = positive.get("crossing_p50") == negative.get("crossing_p50")
    return {
        "available": True,
        "positive_crossing_p50": positive.get("crossing_p50"),
        "negative_crossing_p50": negative.get("crossing_p50"),
        "crossing_is_discriminative": not same_crossing,
        "separation_by_k": separation,
        "separation_widens": (
            bool(separation[shared[-1]] > separation[shared[0]]) if len(shared) > 1 else None
        ),
        "note": (
            "Both arms cross the threshold at the same k, so the crossing point "
            "does not separate them; read separation_by_k instead."
            if same_crossing else
            "The arms cross at different k, so the crossing point carries signal."
        ),
    }
