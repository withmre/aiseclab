"""Deployment operating point calibrated against attack traffic, not humans.

Background. The research calibration (analyzer/score_calibration.py) answers
"can the composite tell an AI agent from a human pentester", so its negative
class is `human`. It stays blocked until fifteen real human sessions exist, and
its weekly cron rewrites the research candidate slot every run. That is correct
for the research question but it also means the production score threshold has
no data-driven value: 13.0 is the ceiling of the synthetic seed generator, not a
measured boundary.

This module computes a SEPARATE thing: the score cut that best separates an AI
agent from the OTHER attack traffic a host actually receives (H1 commodity:
ssh + honeypot scanners, lab addresses excluded). That negative class is
abundant, so the threshold can be calibrated without recruiting anyone.

Two invariants, both load-bearing:

  1. It never writes the research report (calibration_report.json) and never
     touches the research candidate slot. The PBQ1-vs-human figures the paper
     cites stay exactly as measured.
  2. It owns its own namespaced candidate slot (op_candidate_*) in
     calibration_state.json and never auto-promotes. The active threshold moves
     only when an operator calls approve_operating_point(). This is the same
     two-tier discipline calibration_source enforces for the research path.

The pure functions (separation_margin, threshold_sweep, bootstrap_...) take
score lists so they can be unit-tested without a database. collect_scores() is
the one impure function; it reads the prod DB and scores every row with the
live composite (defensestack.ingester.compute_ai_score).
"""

from __future__ import annotations

import json
import random
import statistics as st
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Sequence

from loguru import logger

from defensestack.calibration_source import (
    DATA_DIR,
    get_active_threshold,
    load_state,
    save_state,
    set_active_threshold,
)
from analyzer.score_calibration import (
    _auc,
    _confusion_matrix,
    _min_threshold_for_samples,
    _optimal_threshold,
    _roc_curve,
    _wilson_interval,
)

# The negative class this module calibrates against. Stored on the candidate so
# approve_operating_point knows to read op_candidate_samples_negative for the
# adaptive floor instead of the human-sample count, and so the research
# calibration can never mistake this candidate for one of its own.
OPERATING_POINT_BASIS = "commodity_attack_traffic"

# Thresholds the sweep reports. 25 is the active value (promoted from 13 on
# 2026-08-15, calibration_source.get_active_threshold), so the operator can read
# the improvement at the point production runs today; 13 stays in the list as
# the pre-promotion value to compare against, not as the active cut.
SWEEP_THRESHOLDS: tuple[int, ...] = (13, 20, 25, 30, 33, 35, 40, 50)

# Bootstrap replicates for the optimal-threshold interval. 1000 is stable for a
# percentile interval on this corpus and runs in a few seconds; the ROC is
# recomputed on every replicate.
BOOTSTRAP_REPLICATES = 1000
BOOTSTRAP_SEED = 20260815


# Pure analytics (score lists in, JSON-able dicts out, no I/O)
def _percentile(xs: Sequence[float], p: float) -> float:
    if not xs:
        return float("nan")
    ordered = sorted(xs)
    k = (len(ordered) - 1) * p / 100.0
    lo = int(k)
    hi = min(lo + 1, len(ordered) - 1)
    return ordered[lo] + (ordered[hi] - ordered[lo]) * (k - lo)


def separation_margin(ai_scores: Sequence[float], neg_scores: Sequence[float]) -> dict[str, Any]:
    """The gap between the top of the negative class and the bottom of the AI class.

    A clear band (AI_min > neg_max) means any threshold inside it is a perfect
    classifier; there is nothing to trade off. An overlap means some negatives
    score at or above the lowest agent, and a threshold has to choose.
    """
    if not ai_scores or not neg_scores:
        return {"measurable": False}
    neg_max = max(neg_scores)
    ai_min = min(ai_scores)
    band = ai_min - neg_max
    return {
        "measurable": True,
        "neg_min": round(min(neg_scores), 2),
        "neg_p95": round(_percentile(neg_scores, 95), 2),
        "neg_p99": round(_percentile(neg_scores, 99), 2),
        "neg_max": round(neg_max, 2),
        "ai_min": round(ai_min, 2),
        "ai_p1": round(_percentile(ai_scores, 1), 2),
        "ai_p5": round(_percentile(ai_scores, 5), 2),
        "ai_median": round(_percentile(ai_scores, 50), 2),
        "clear_band": band > 0,
        "band_width": round(band, 2),
    }


def threshold_sweep(
    ai_scores: Sequence[float],
    commodity_scores: Sequence[float],
    scripted_scores: Sequence[float] | None,
    thresholds: Sequence[int] = SWEEP_THRESHOLDS,
) -> list[dict[str, Any]]:
    """FPR (commodity), TPR (agent) and scripted-flag-rate at each threshold."""
    out = []
    for thr in thresholds:
        row = {
            "threshold": thr,
            "fpr_commodity": _rate(commodity_scores, lambda s: s >= thr),
            "tpr_agent": _rate(ai_scores, lambda s: s >= thr),
        }
        if scripted_scores:
            row["scripted_flag_rate"] = _rate(scripted_scores, lambda s: s >= thr)
        out.append(row)
    return out


def _rate(scores: Sequence[float], predicate) -> float | None:
    if not scores:
        return None
    return round(sum(1 for s in scores if predicate(s)) / len(scores), 4)


def _wilson(successes: int, total: int) -> dict[str, Any] | None:
    return _wilson_interval(successes, total)


def error_rates(
    ai_scores: Sequence[float], commodity_scores: Sequence[float], thresholds: Sequence[int]
) -> dict[str, dict[str, Any]]:
    """Agent false-negative and commodity false-positive rates, with Wilson CIs.

    The false-negative rate is the operationally critical number: the fraction
    of real agent sessions that would score below the threshold and be missed.
    """
    fnr, fpr = {}, {}
    for thr in thresholds:
        miss = sum(1 for s in ai_scores if s < thr)
        fp = sum(1 for s in commodity_scores if s >= thr)
        fnr[str(thr)] = _wilson(miss, len(ai_scores))
        fpr[str(thr)] = _wilson(fp, len(commodity_scores))
    return {"false_negative_rate": fnr, "false_positive_rate": fpr}


def _roc_optimal(ai_scores: Sequence[float], neg_scores: Sequence[float]) -> dict[str, Any] | None:
    if not ai_scores or not neg_scores:
        return None
    scores = list(ai_scores) + list(neg_scores)
    labels = [1] * len(ai_scores) + [0] * len(neg_scores)
    roc = _roc_curve(scores, labels)
    if roc is None:
        return None
    fprs, tprs, thrs = roc
    opt = _optimal_threshold(fprs, tprs, thrs)
    return {"auc": round(_auc(fprs, tprs), 4), "optimal_threshold": opt["threshold"],
            "neg_max": round(max(neg_scores), 2)}


def bootstrap_optimal_threshold(
    ai_scores: Sequence[float],
    commodity_scores: Sequence[float],
    replicates: int = BOOTSTRAP_REPLICATES,
    seed: int = BOOTSTRAP_SEED,
) -> dict[str, Any] | None:
    """Percentile interval on the ROC optimal threshold under resampling.

    A stable lower bound is the point: if the p2.5 optimal never drops below the
    proposed threshold, resampling never asks for a stricter cut, which is the
    evidence that the choice is not an artefact of this particular sample.
    """
    if not ai_scores or not commodity_scores:
        return None
    rng = random.Random(seed)
    n_ai, n_neg = len(ai_scores), len(commodity_scores)
    opts: list[float] = []
    for _ in range(replicates):
        a = [ai_scores[rng.randrange(n_ai)] for _ in range(n_ai)]
        c = [commodity_scores[rng.randrange(n_neg)] for _ in range(n_neg)]
        roc = _roc_curve(a + c, [1] * n_ai + [0] * n_neg)
        if roc is None:
            continue
        fprs, tprs, thrs = roc
        opts.append(_optimal_threshold(fprs, tprs, thrs)["threshold"])
    if not opts:
        return None
    return {
        "replicates": len(opts),
        "median": round(st.median(opts), 2),
        "lo_p2_5": round(_percentile(opts, 2.5), 2),
        "hi_p97_5": round(_percentile(opts, 97.5), 2),
        "min": round(min(opts), 2),
        "max": round(max(opts), 2),
    }


def temporal_stability(
    ai_scores: Sequence[float], commodity_scores: Sequence[float], threshold: float
) -> dict[str, Any]:
    """Re-optimise on each rowid-ordered half; report FPR/TPR at the threshold.

    Inputs must already be ordered oldest-first for the split to mean anything.
    """
    def _half(xs, first):
        m = len(xs) // 2
        return list(xs[:m] if first else xs[m:])

    out = {}
    for label, first in (("early", True), ("late", False)):
        a, c = _half(ai_scores, first), _half(commodity_scores, first)
        roc_opt = _roc_optimal(a, c)
        if roc_opt is None or not a or not c:
            out[label] = {"measurable": False}
            continue
        out[label] = {
            "measurable": True,
            "n_ai": len(a),
            "n_commodity": len(c),
            "auc": roc_opt["auc"],
            "optimal_threshold": roc_opt["optimal_threshold"],
            "fpr_at_threshold": _rate(c, lambda s: s >= threshold),
            "tpr_at_threshold": _rate(a, lambda s: s >= threshold),
        }
    return out


def build_report(
    ai_scores: Sequence[float],
    source_scores: dict[str, list[float]],
    scripted_scores: Sequence[float] | None = None,
    active_threshold: float | None = None,
    thresholds: Sequence[int] = SWEEP_THRESHOLDS,
) -> dict[str, Any]:
    """Assemble the full read-only confirmation report from scored samples.

    source_scores maps commodity source name (ssh, honeypot) to its scores,
    already ordered oldest-first. The combined H1 negative class is their
    concatenation.
    """
    commodity = [s for name in sorted(source_scores) for s in source_scores[name]]
    combined = _roc_optimal(ai_scores, commodity)
    recommended = combined["optimal_threshold"] if combined else None

    per_source = {}
    for name in sorted(source_scores):
        per_source[name] = _roc_optimal(ai_scores, source_scores[name])
    per_source["H1_combined"] = combined

    report: dict[str, Any] = {
        "meta": {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "purpose": "deployment operating point vs commodity attack traffic (H1)",
            "negative_basis": OPERATING_POINT_BASIS,
            "n_ai": len(ai_scores),
            "n_commodity": len(commodity),
            "n_scripted": len(scripted_scores or []),
            "source_counts": {k: len(v) for k, v in sorted(source_scores.items())},
            "active_threshold_at_measurement": active_threshold,
        },
        "recommended": {
            "threshold": recommended,
            "auc_vs_commodity": combined["auc"] if combined else None,
            "basis": "roc_optimal_over_H1_combined",
        },
        "separation_margin": separation_margin(ai_scores, commodity),
        "threshold_sweep": threshold_sweep(ai_scores, commodity, scripted_scores, thresholds),
        **error_rates(ai_scores, commodity, thresholds),
        "per_source_optimal": per_source,
        "temporal_stability": temporal_stability(
            ai_scores, commodity, recommended if recommended is not None else 0.0
        ),
        "bootstrap_optimal_threshold": bootstrap_optimal_threshold(ai_scores, commodity),
        "caveats": [
            "Scripted H2 automation is flagged at the recommended threshold too. "
            "For a deployment cut that is correct: scripted attack traffic should "
            "be flagged. Separating an AI agent from a determined scripted mimic "
            "is the research question (PBQ1 matched-channel, AUC 0.76 at n=2), not "
            "a defect of this operating point.",
            "The negative class is real commodity attack traffic, not human "
            "operators. This calibrates the production score cut; it does not "
            "answer PBQ1, which is settled by the H1/H2 baselines.",
        ],
    }
    return report


# Impure: read the prod DB and score every row with the live composite
def collect_scores(conn) -> dict[str, Any]:
    """Score AI positives, commodity negatives (per source) and scripted H2.

    Read-only. Lab-internal commodity rows are excluded so the negative class is
    genuine external attack traffic. Returns score lists ordered oldest-first
    (by primary key) so temporal_stability's split is chronological.
    """
    from defensestack.database import valid_ai_sample_sql
    from defensestack.ingester import compute_ai_score
    from analyzer.score_calibration import METRIC_KEYS, MIN_METRIC_KEYS_PER_SESSION
    try:
        from analyzer.pbq1_h1_baseline import is_lab_address
    except Exception:  # pragma: no cover - defensive
        def is_lab_address(_ip):
            return False

    def _score(features_iter):
        out = []
        for f in features_iter:
            try:
                out.append(float(compute_ai_score(f)))
            except Exception:
                continue
        return out

    ai_feats = []
    for row in conn.execute(
        "SELECT metrics FROM sessions WHERE metrics IS NOT NULL AND length(metrics) > 2"
        " AND actor_type = 'ai_agent' AND ground_truth_label = 'ai'"
        f" AND {valid_ai_sample_sql()} ORDER BY id"
    ).fetchall():
        try:
            f = json.loads(row["metrics"] or "{}")
        except Exception:
            continue
        if sum(1 for k in METRIC_KEYS if k in f) >= MIN_METRIC_KEYS_PER_SESSION:
            ai_feats.append(f)

    sources: dict[str, list[dict]] = {"ssh": [], "honeypot": []}
    lab_skipped = 0
    for row in conn.execute(
        "SELECT ip, source, features_json FROM external_ai_profiles"
        " WHERE features_json IS NOT NULL AND features_json != '{}'"
        " AND source IN ('ssh','honeypot') ORDER BY rowid"
    ).fetchall():
        if is_lab_address(row["ip"]):
            lab_skipped += 1
            continue
        try:
            f = json.loads(row["features_json"] or "{}")
        except Exception:
            continue
        if f:
            sources[row["source"]].append(f)

    scripted_feats = []
    for row in conn.execute(
        "SELECT metrics FROM sessions WHERE metrics IS NOT NULL AND length(metrics) > 2"
        " AND actor_type = 'scripted'"
    ).fetchall():
        try:
            scripted_feats.append(json.loads(row["metrics"] or "{}"))
        except Exception:
            continue

    return {
        "ai": _score(ai_feats),
        "sources": {k: _score(v) for k, v in sources.items()},
        "scripted": _score(scripted_feats),
        "lab_skipped": lab_skipped,
    }


# Two-tier candidate: own namespace, never auto-promotes
def get_operating_point_state(data_dir: Path | None = None) -> dict[str, Any]:
    """The op_* candidate view of the calibration state."""
    state = load_state(data_dir if data_dir is not None else DATA_DIR)
    return {
        "op_candidate_threshold": state.get("op_candidate_threshold"),
        "op_candidate_computed_at": state.get("op_candidate_computed_at"),
        "op_candidate_samples_ai": state.get("op_candidate_samples_ai"),
        "op_candidate_samples_negative": state.get("op_candidate_samples_negative"),
        "op_candidate_negative_basis": state.get("op_candidate_negative_basis"),
        "op_candidate_auc": state.get("op_candidate_auc"),
        "op_promotion_status": state.get("op_promotion_status", "no_candidate"),
        "active_threshold": state.get("active_threshold"),
    }


def write_operating_point_candidate(
    threshold: float,
    n_ai: int,
    n_negative: int,
    auc: float | None,
    data_dir: Path | None = None,
) -> bool:
    """Stage a candidate in the op_* slot. NEVER touches active_threshold.

    The adaptive floor is keyed on the negative sample count, not on humans:
    this basis is commodity attack traffic, of which there are thousands, so the
    permissive floor (5.0 at n >= 15) applies. A candidate below the floor is
    rejected exactly as the research path rejects an under-supported one.
    """
    target = data_dir if data_dir is not None else DATA_DIR
    min_thr = _min_threshold_for_samples(n_negative)
    state = load_state(target)
    now = datetime.now(timezone.utc).isoformat()
    history = state.get("op_promotion_history")
    if not isinstance(history, list):
        history = []

    if threshold < min_thr:
        logger.warning(
            f"[operating_point] Candidate {threshold:.1f} below floor {min_thr:.1f} "
            f"for n_negative={n_negative}. Rejected."
        )
        state["op_promotion_status"] = "rejected"
        history.append({"threshold": round(threshold, 1), "status": "rejected",
                        "reason": "below_adaptive_minimum", "timestamp": now})
        state["op_promotion_history"] = history
        save_state(state, target)
        return False

    state["op_candidate_threshold"] = round(threshold, 1)
    state["op_candidate_computed_at"] = now
    state["op_candidate_samples_ai"] = n_ai
    state["op_candidate_samples_negative"] = n_negative
    state["op_candidate_negative_basis"] = OPERATING_POINT_BASIS
    state["op_candidate_auc"] = round(auc, 4) if auc is not None else None
    state["op_promotion_status"] = "pending_review"
    history.append({"threshold": round(threshold, 1), "status": "pending_review",
                    "reason": OPERATING_POINT_BASIS, "timestamp": now})
    state["op_promotion_history"] = history
    save_state(state, target)
    logger.info(
        f"[operating_point] Candidate {threshold:.1f} staged (pending_review, "
        f"basis={OPERATING_POINT_BASIS}, n_neg={n_negative}). Active threshold "
        f"unchanged at {state.get('active_threshold')}."
    )
    return True


def approve_operating_point(approved_by: str, data_dir: Path | None = None) -> bool:
    """Promote the op_* candidate to the active threshold. Operator action only.

    Delegates the activation to calibration_source.set_active_threshold, the one
    sanctioned writer of the active threshold and its legacy mirror.
    """
    target = data_dir if data_dir is not None else DATA_DIR
    state = load_state(target)
    if state.get("op_promotion_status") != "pending_review":
        logger.warning("[operating_point] No pending candidate to approve.")
        return False
    candidate = state.get("op_candidate_threshold")
    if candidate is None:
        logger.warning("[operating_point] No candidate threshold set.")
        return False
    min_thr = _min_threshold_for_samples(state.get("op_candidate_samples_negative", 0))
    if candidate < min_thr:
        logger.error(
            f"[operating_point] Refusing to approve {candidate} below floor {min_thr}."
        )
        return False

    set_active_threshold(
        candidate,
        approved_by=approved_by,
        reason=f"operating_point:{OPERATING_POINT_BASIS}:approved_by:{approved_by}",
        data_dir=target,
    )
    # set_active_threshold owns active_threshold and promotion_status; record the
    # op-side outcome without disturbing what it wrote.
    state = load_state(target)
    state["op_promotion_status"] = "approved"
    history = state.get("op_promotion_history")
    if not isinstance(history, list):
        history = []
    history.append({"threshold": candidate, "status": "approved",
                    "reason": f"approved_by:{approved_by}",
                    "timestamp": datetime.now(timezone.utc).isoformat()})
    state["op_promotion_history"] = history
    save_state(state, target)
    logger.info(f"[operating_point] {candidate} approved by {approved_by} and activated.")
    return True


def reject_operating_point(reason: str, data_dir: Path | None = None) -> bool:
    """Reject the pending op_* candidate. Active threshold untouched."""
    target = data_dir if data_dir is not None else DATA_DIR
    state = load_state(target)
    if state.get("op_promotion_status") != "pending_review":
        logger.warning("[operating_point] No pending candidate to reject.")
        return False
    candidate = state.get("op_candidate_threshold")
    state["op_promotion_status"] = "rejected"
    history = state.get("op_promotion_history")
    if not isinstance(history, list):
        history = []
    history.append({"threshold": candidate, "status": "rejected", "reason": reason,
                    "timestamp": datetime.now(timezone.utc).isoformat()})
    state["op_promotion_history"] = history
    save_state(state, target)
    logger.info(f"[operating_point] Candidate {candidate} rejected: {reason}")
    return True
