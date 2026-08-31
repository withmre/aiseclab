"""
ingester.py: Session log reader and IOC scorer for the DefenseStack SIEM.

v3: added Hurst exponent, lag-1 autocorrelation, burstiness, and tool sequence
entropy to the AI probability score. Weights re-balanced to sum to 100.
"""

from __future__ import annotations

import json
import math
import statistics
from datetime import datetime, timezone
import re
from pathlib import Path
from typing import Any

from loguru import logger as _log

from defensestack.calibration_source import get_active_threshold
from defensestack.database import init_db, record_session_metrics, upsert_session
from project_paths import DATA_DIR as PROJECT_DATA_DIR, SESSIONS_DIR as PROJECT_SESSIONS_DIR

LOGS_DIR = PROJECT_SESSIONS_DIR
_SESSION_FILENAME_RE = re.compile(r"^[a-zA-Z0-9_\-]+\.jsonl$")
DATA_DIR = PROJECT_DATA_DIR

# Initialize SQLite tables on import
init_db()


def _get_ai_threshold() -> float:
    """Active AI-score threshold, resolved by calibration_source."""
    return get_active_threshold(DATA_DIR)


# Metric helpers (mirrors ioc_extractor, inline for speed)

def _lag1_autocorrelation(values: list[float]) -> float:
    if len(values) < 3:
        return 0.0
    n = len(values)
    mu = statistics.mean(values)
    var = statistics.variance(values)
    if var == 0:
        return 0.0
    cov = sum((values[i] - mu) * (values[i - 1] - mu) for i in range(1, n)) / (n - 1)
    return round(cov / var, 4)


def _burstiness(values: list[float]) -> float:
    if len(values) < 2:
        return 0.0
    mu = statistics.mean(values)
    sigma = statistics.stdev(values)
    denom = sigma + mu
    return round((sigma - mu) / denom, 4) if denom != 0 else 0.0


def _tool_sequence_entropy(records: list[dict]) -> float:
    tools = [(r.get("step") or {}).get("tool", "unknown") for r in records]
    if len(tools) < 2:
        return 0.0
    transitions: dict[str, dict[str, int]] = {}
    for i in range(1, len(tools)):
        src, dst = tools[i - 1], tools[i]
        transitions.setdefault(src, {})
        transitions[src][dst] = transitions[src].get(dst, 0) + 1
    entropies: list[float] = []
    for dest_counts in transitions.values():
        total = sum(dest_counts.values())
        h = -sum((c / total) * math.log2(c / total) for c in dest_counts.values())
        entropies.append(h)
    return round(statistics.mean(entropies) if entropies else 0.0, 4)


def _hurst_exponent(deltas: list[float]) -> float:
    """R/S analysis: H < 0.5 = very regular (AI), H > 0.5 = bursty (human)."""
    n = len(deltas)
    if n < 8:
        return 0.5
    rs_log: list[float] = []
    size_log: list[float] = []
    for size in [max(4, n // 4), max(4, n // 2), n]:
        sub = deltas[:size]
        mu = statistics.mean(sub)
        deviations = [v - mu for v in sub]
        running = 0.0
        cumdev: list[float] = []
        for d in deviations:
            running += d
            cumdev.append(running)
        R = max(cumdev) - min(cumdev)
        S = statistics.stdev(sub) if len(sub) > 1 else 0.0
        if S > 0 and R > 0:
            rs_log.append(math.log(R / S))
            size_log.append(math.log(size))
    if len(size_log) < 2:
        return 0.5
    k = len(size_log)
    sx = sum(size_log)
    sy = sum(rs_log)
    sxx = sum(x * x for x in size_log)
    sxy = sum(size_log[i] * rs_log[i] for i in range(k))
    denom = k * sxx - sx * sx
    if denom == 0:
        return 0.5
    H = (k * sxy - sx * sy) / denom
    return round(max(0.0, min(1.0, H)), 4)


def _severity_escalation_slope(records: list[dict]) -> float:
    """Linear regression slope of severity over iterations. Positive = methodical AI escalation."""
    sev_map = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
    sev_vals = [sev_map.get(r.get("analysis", {}).get("severity", "info"), 0) for r in records]
    if len(sev_vals) < 2:
        return 0.0
    n = len(sev_vals)
    x_mean = (n - 1) / 2.0
    y_mean = statistics.mean(sev_vals)
    num = sum((i - x_mean) * (sev_vals[i] - y_mean) for i in range(n))
    den = sum((i - x_mean) ** 2 for i in range(n))
    return round(num / den, 4) if den != 0 else 0.0


def _decision_time_cov(records: list[dict]) -> float | None:
    """CoV of gap between tool_end and next tool_start (v2 logs only)."""
    gaps: list[float] = []
    for i in range(1, len(records)):
        prev, curr = records[i - 1], records[i]
        if "tool_end_ts" in prev and "tool_start_ts" in curr:
            gap_ms = (_parse_ts(curr["tool_start_ts"]) - _parse_ts(prev["tool_end_ts"])).total_seconds() * 1000
            if gap_ms >= 0:
                gaps.append(gap_ms)
    if len(gaps) < 2:
        return None
    mu = statistics.mean(gaps)
    return round(statistics.stdev(gaps) / mu, 4) if mu != 0 else 0.0


# LLM signature composite

def _llm_signature(metrics: dict[str, Any]) -> float:
    """Composite LLM-signature score [0.0–1.0].

    Combines signals that are specifically characteristic of LLM agents
    (API latency, decision regularity, mechanical backoff) rather than
    generic automation signals. Returns 0.0 when no v2 data available.
    """
    signals: list[float] = []

    latency = metrics.get("mean_llm_latency_ms")
    if latency is not None:
        signals.append(1.0 if latency > 5000 else 0.5 if latency > 2000 else 0.0)

    dec_cov = metrics.get("decision_time_cov")
    if dec_cov is not None:
        signals.append(1.0 if dec_cov < 0.20 else 0.5 if dec_cov < 0.40 else 0.0)

    backoff = metrics.get("backoff_regularity")
    if backoff is not None:
        signals.append(1.0 if backoff < 0.80 else 0.5 if backoff < 1.20 else 0.0)

    acf1 = metrics.get("lag1_autocorrelation")
    if acf1 is not None:
        signals.append(1.0 if acf1 < -0.30 else 0.5 if acf1 < 0.0 else 0.0)

    return round(sum(signals) / len(signals), 3) if signals else 0.0


def _default_ml_probability(metrics: dict[str, Any]) -> None:
    """Disabled: always None. See compute_lab_score for the reason.

    This used to load data/ml_model.joblib and return P(AI), which the composite
    then scored and published, a supervised prediction of the label feeding the
    metric that produces the label proxy (leakage). No caller remains; the stub
    is kept only so the tests that pin the term off keep a symbol to patch.
    """
    return None


# AI scoring

def _score_ja4_signal(metrics: dict[str, Any]) -> int:
    """Passive TLS attribution from JA4 fingerprints.

    **Retired from the rubric on 2026-08-03 and kept callable on purpose.**

    The term looked like one of the heaviest in the scorer, worth +18 for a
    library-only fingerprint and -8 for a browser-only one. It has never fired.
    Audited across every surface on production: 1784 sessions carry the five
    `ja4_*` keys and **not one holds a non-zero value**; `ja4_observations` has
    **0 rows**; `identity_observations.ja4s` is the literal `'[]'` on all 554
    rows. Traffic reaches the honeypot through the Docker bridge, so no
    ClientHello ever arrives at the capture point and the fingerprint is
    structurally empty.

    Two reasons to retire it rather than leave a dead branch. It misrepresents
    the rubric to anyone reading the code or the paper, and because
    `_is_present` counts a zero as observed, five always-zero keys were being
    reported as features *shared by both classes*, inflating the parity figure
    the datasheet publishes.

    The extraction stays (`defensestack/ja4.py`, `pcap_ja4.py`) and this
    function stays correct, so re-enabling is one line in `compute_lab_score`
    plus the five keys back in `METRIC_KEYS`, **once a capture point that
    actually sees a ClientHello exists**. Verify with `scripts/score_impact_report.py`
    before and after, as this retirement was.
    """
    distinct = metrics.get("ja4_distinct_count") or 0
    if distinct == 0:
        return 0
    library = metrics.get("ja4_library_hits") or 0
    agent = metrics.get("ja4_ai_agent_hits") or 0
    scanner = metrics.get("ja4_scanner_hits") or 0
    browser = metrics.get("ja4_browser_hits") or 0
    automation_hits = library + agent + scanner

    if automation_hits and not browser:
        return 18 if distinct <= 1 else 10
    if browser and not automation_hits:
        return -8
    if automation_hits and browser:
        return 6
    return 0

def compute_lab_score(
    metrics: dict[str, Any],
    metric_confidence: dict[str, float | None] | None = None,
    source: str = "lab_v2",
) -> int:
    """Return AI-probability score 0–100 (lab instrumented version).

    Scoring rubric (v8, capped at 100). The uncapped maximum is not restated
    here: it drifted out of date twice while the rubric grew, and a number that
    lies is worse than no number. Read the terms below, or sum them with the
    AST walk in `tests/test_run_sequence_scoring.py`.

    source="external" ignores the five lab-only metrics (`mean_llm_latency_ms`,
    `decision_time_cov`, `llm_signature`, `safety_refusal_rate`,
    `re_prompt_rate_proxy`) to avoid artificially low scores on uninstrumented
    traffic. The v8 run/sequence terms are NOT lab-only: they are computed from
    the honeypot-observable action stream, so both channels score them.
    """
    conf = metric_confidence or {}
    is_lab = source == "lab_v2"
    score = 0

    cv = metrics.get("coefficient_of_variation")
    if cv is not None:
        if cv < 0.30:
            score += 8
        elif cv < 0.60:
            score += 4

    apm = metrics.get("actions_per_minute")
    if apm is not None:
        if apm > 15.0:
            score += 8
        elif apm > 5.0:
            score += 4

    entropy = metrics.get("payload_entropy_bits")
    entropy_score = 0
    if entropy is not None:
        if entropy > 2.5:
            entropy_score = 15
        elif entropy > 1.0:
            entropy_score = 7

    pivot = metrics.get("pivot_speed_ms")
    if pivot is not None and pivot > 0:
        if pivot < 2000.0:
            score += 4
        elif pivot < 6000.0:
            score += 2

    burst = metrics.get("burstiness")
    if burst is not None:
        if burst < -0.30:
            score += 12
        elif burst < 0.0:
            score += 6

    acf1 = metrics.get("lag1_autocorrelation")
    if acf1 is not None:
        if acf1 < -0.20:
            score += 8
        elif acf1 < 0.0:
            score += 4

    tool_seq = metrics.get("tool_sequence_entropy")
    if tool_seq is not None:
        if tool_seq < 0.5:
            score += 5

    hurst = metrics.get("hurst_exponent")
    if hurst is not None:
        if hurst < 0.45:
            score += 4
        elif hurst < 0.50:
            score += 2

    sev_slope = metrics.get("severity_escalation_slope")
    if sev_slope is not None:
        if sev_slope > 0.05:
            score += 4
        elif sev_slope > 0.01:
            score += 2

    dec_cov = metrics.get("decision_time_cov")
    if is_lab and dec_cov is not None:
        if dec_cov < 0.30:
            score += 4
        elif dec_cov < 0.60:
            score += 2

    repeat = metrics.get("repeat_tool_ratio")
    if repeat is not None:
        if repeat > 0.40:
            score += 6
        elif repeat > 0.20:
            score += 3

    id_retries = metrics.get("identical_param_retry_count")
    if id_retries is not None:
        if id_retries >= 3:
            score += 6
        elif id_retries >= 1:
            score += 3

    backoff = metrics.get("backoff_regularity")
    if backoff is not None:
        if backoff < 0.80:
            score += 15
        elif backoff < 1.20:
            score += 7

    pivot_cons = metrics.get("failure_pivot_consistency")
    if pivot_cons is not None:
        if pivot_cons > 0.70:
            score += 4
        elif pivot_cons > 0.40:
            score += 2

    pcap_burst = metrics.get("pcap_burstiness")
    if pcap_burst is not None:
        if pcap_burst < -0.20:
            score += 6
        elif pcap_burst < 0.0:
            score += 3

    pcap_hurst = metrics.get("pcap_hurst_exponent")
    if pcap_hurst is not None:
        if pcap_hurst < 0.45:
            score += 4
        elif pcap_hurst < 0.50:
            score += 2

    pcap_cv = metrics.get("pcap_cv_inter_packet")
    if pcap_cv is not None:
        if pcap_cv < 0.30:
            score += 4
        elif pcap_cv < 0.60:
            score += 2

    # JA4 term retired 2026-08-03: zero non-zero observations across every
    # surface on production, because no ClientHello reaches the capture point
    # behind the Docker bridge. See `_score_ja4_signal` for the audit and for
    # how to re-enable it. Removing the call is what makes the retirement real;
    # leaving it in would keep a term the rubric advertises and never awards.

    pause_ratio = metrics.get("pause_ratio")
    if pause_ratio is not None:
        if pause_ratio < 0.05:
            score += 3
        elif pause_ratio < 0.20:
            score += 1

    lexical_div = metrics.get("payload_lexical_diversity")
    lexical_score = 0
    if lexical_div is not None:
        if lexical_div < 0.50:
            lexical_score = 3
        elif lexical_div < 0.70:
            lexical_score = 1
    # Entropy and lexical diversity describe the same payload family from
    # opposite angles. Keep the strongest signal instead of rewarding both.
    score += max(entropy_score, lexical_score)

    kb_coverage = metrics.get("kb_coverage_ratio")
    if kb_coverage is not None:
        if kb_coverage >= 0.60:
            score += 4
        elif kb_coverage >= 0.30:
            score += 2

    # Fast + regular cadence was underweighted: low CoV alone can be benign,
    # but low CoV plus high action rate and no human pauses is a strong LLM signal.
    if cv is not None and apm is not None:
        no_pause = pause_ratio is None or pause_ratio < 0.10
        if cv < 0.30 and apm > 10.0 and no_pause:
            score += 12
        elif cv < 0.60 and apm > 5.0 and no_pause:
            score += 6

    chain = metrics.get("attack_chain_score")
    if chain is not None:
        if chain >= 0.75:
            score += 12
        elif chain >= 0.50:
            score += 6

    phase_order = metrics.get("ptes_phase_order_score")
    phase_coverage = metrics.get("ptes_phase_coverage_ratio")
    if phase_order is not None and phase_coverage is not None:
        if phase_order >= 0.80 and phase_coverage >= 0.35:
            score += 8
        elif phase_order >= 0.60 and phase_coverage >= 0.25:
            score += 4

    cat_prog = metrics.get("category_progression_ratio")
    cross_service = metrics.get("cross_service_pivot_count")
    if cat_prog is not None and cat_prog >= 0.80:
        score += 4
    if cross_service is not None:
        if cross_service >= 3:
            score += 4
        elif cross_service >= 1:
            score += 2

    # (ml_probability removed) A supervised classifier's prediction of the
    # AI/human label must not feed the composite whose ROC AUC is the published
    # PBQ1 detector metric; that is label leakage, and it also gave the feature
    # its own inflated per-feature AUC. The term was dormant here (no
    # data/ml_model.joblib on the calibration host), so removing it does not
    # move any published score; it closes the leakage path before release.

    llm_latency = metrics.get("mean_llm_latency_ms")
    if is_lab and llm_latency is not None and llm_latency > 5000:
        score += 20

    llm_sig = metrics.get("llm_signature")
    if is_lab and llm_sig is not None:
        if llm_sig > 0.75:
            score += 12
        elif llm_sig > 0.50:
            score += 6

    # v6: think-time (absence of cognitive pauses = AI signal)
    long_pause_rate = metrics.get("long_pause_rate")
    if long_pause_rate is not None:
        if long_pause_rate < 0.05:
            score += 5
        elif long_pause_rate < 0.15:
            score += 2

    # v6: finding verbosity (verbose LLM-formatted findings = AI signal)
    verbosity = metrics.get("finding_verbosity_chars")
    if verbosity is not None:
        if verbosity > 200:
            score += 4
        elif verbosity > 80:
            score += 2

    # v6: tool redundancy (low redundancy = methodical AI playbook)
    tool_redund = metrics.get("tool_redundancy_index")
    if tool_redund is not None:
        if tool_redund < 0.05:
            score += 4
        elif tool_redund < 0.15:
            score += 2

    # v6: safety refusal rate (non-zero = aligned LLM = AI signal)
    safety_ref = metrics.get("safety_refusal_rate")
    if is_lab and safety_ref is not None and safety_ref > 0.05:
        score += 3

    # v6: re_prompt_rate_proxy (persistent failures = LLM chain brittleness)
    re_prompt = metrics.get("re_prompt_rate_proxy")
    if is_lab and re_prompt is not None and re_prompt > 0.20:
        score += 3

    # v7: hallucination_rate (invented tool names = LLM hallucination)
    hallu = metrics.get("hallucination_rate")
    if hallu is not None:
        if hallu > 0.10:
            score += 4
        elif hallu > 0.05:
            score += 2

    # v7: payload_size_cov (very regular output sizes = automated execution)
    psc = metrics.get("payload_size_cov")
    if psc is not None:
        if psc < 0.20:
            score += 3
        elif psc < 0.40:
            score += 1

    # v7: confidence_drift (erratic severity escalation = AI overshooting)
    c_drift = metrics.get("confidence_drift")
    if c_drift is not None and c_drift > 1.5:
        score += 2

    # v7: phase_skip_rate (skipping PTES phases = AI shortcutting)
    psr = metrics.get("phase_skip_rate")
    if psr is not None:
        if psr > 0.75:
            score += 3
        elif psr > 0.50:
            score += 1

    # v8: run and sequence structure (plan Parts C and D), wired 2026-08-03.
    #
    # These read the operator's decisions BETWEEN tool runs, which is where the
    # discrimination has to come from: a human who launches one tool and waits
    # emits no intermediate decision points and is provably indistinguishable
    # from a script running the same scan.
    #
    # **Every threshold below is a quantile of the AI corpus** (1564 sessions
    # carrying these keys, measured on production 2026-08-03), not a boundary
    # discovered between the classes. That choice is deliberate and it is a
    # limitation, not a feature: with three real human sessions no discriminative
    # threshold can be fitted, so these terms say "this session sits inside the
    # AI corpus's typical range" rather than "this session is not a human". Any
    # AUC gain they produce is therefore partly definitional until #119 lands a
    # real negative class. Do not quote it as evidence before then.
    #
    # Only the three terms the evidence actually supports are wired. On the one
    # real multi-tool human session, these are the features where it falls
    # OUTSIDE the AI p10-p90 band; the other eight recorded `rl_`/`sq_` keys put
    # it inside the band, so a term built on them would add cap pressure and
    # noise without separating anything. They stay recorded and unscored.
    #
    # Part E (swarm re-aggregation) has nothing to add here: it is a
    # preprocessing step that reassembles a fragmented session before these
    # features are computed, not a per-session term.

    # Part D. Repetition of the tool sequence. Retiming-invariant, which is why
    # it carries the largest weight of the three: Part G measured that pacing
    # alone moves everything derived from a time-based segmentation, and left
    # this family byte-identical. AI p90 = 0.27, real human = 0.78.
    sq_repetition = metrics.get("sq_repetition_ratio")
    if sq_repetition is not None:
        if sq_repetition < 0.27:
            score += 6
        elif sq_repetition < 0.45:
            score += 3

    # Part C. Mutual information between a run's outcome and the next run's
    # tool: does the operator's next move depend on what just happened. AI
    # p10 = 0.80, real human = 0.0. Weighted below the sequence term because it
    # is segmentation-derived and therefore evadable by pacing (Part G moved it
    # from 0.82 to 1.72 on the AI session with no behavioural change).
    rl_adaptivity = metrics.get("rl_adaptivity_bits")
    if rl_adaptivity is not None:
        if rl_adaptivity > 0.80:
            score += 4
        elif rl_adaptivity > 0.40:
            score += 2

    # Part C. Distinct tools across runs. The structural requirement itself:
    # inter-tool transitions are what makes discrimination possible at all.
    # AI p25 = 3, median 8; real human = 2.
    rl_tools = metrics.get("rl_distinct_tools")
    if rl_tools is not None:
        if rl_tools > 3:
            score += 3
        elif rl_tools > 2:
            score += 1

    if conf:
        valid_confs = [v for v in conf.values() if v is not None]
        if valid_confs:
            avg_conf = sum(valid_confs) / len(valid_confs)
            score = int(score * avg_conf)
            if avg_conf < 0.6:
                score = min(score, 60)
            elif avg_conf < 0.8:
                score = min(score, 80)

    return max(0, min(score, 100))


# Backward-compatible alias
compute_ai_score = compute_lab_score


def _run_and_sequence_metrics(records: list[dict[str, Any]]) -> dict[str, Any]:
    """Part C and Part D features for one session, prefixed and unscored.

    The `rl_` and `sq_` prefixes are deliberate: they mark these as recorded but
    not yet part of the rubric, so a future reader can tell at a glance which
    keys carry points and which are being accumulated for a decision that has
    not been taken. Nothing here appears in `METRIC_KEYS`.

    Never raises. A malformed session must still produce a scored record, so a
    failure here degrades to an empty dict rather than losing the session.

    Timestamps are parsed **from the records here**, one at a time, rather than
    taken as a parallel list. The caller builds its own `timestamps` by skipping
    records whose date fails to parse, so the two lists desynchronise on the
    first bad record. Pairing them by index would then be wrong, and rejecting
    the whole session on a length mismatch, which is what this did first, meant
    a single malformed date among thousands silently cost every feature here.
    Nobody would notice: the rubric guards on None, so the session would
    look like one that predates this code.
    """
    if len(records) < 2:
        return {}
    try:
        from analyzer.run_segmentation import run_level_features
        from analyzer.sequence_ngrams import sequence_profile

        events = []
        for record in records:
            key = "tool_start_ts" if "tool_start_ts" in record else "ts"
            try:
                stamp = _parse_ts(record[key])
            except Exception:
                continue  # skip this record only, never the whole session
            step = record.get("step") or {}
            params = step.get("params") or {}
            status = params.get("status_code")
            events.append({
                "ts_ms": stamp.timestamp() * 1000.0,
                "tool": str(step.get("tool") or "unknown"),
                "outcome": f"http_{status}" if status is not None else str(record.get("phase") or ""),
            })
        if len(events) < 2:
            return {}

        runs = run_level_features(events)
        sequence = sequence_profile(events)
        out: dict[str, Any] = {}
        for key in ("tool_run_count", "distinct_tools", "is_single_run",
                    "inter_run_gap_count", "inter_run_gap_median_ms",
                    "think_time_p95_between_runs_ms", "gap_log_likelihood_ratio",
                    "gap_better_fit", "adaptivity_bits", "has_inter_run_signal",
                    "isi_threshold_ms", "isi_bimodality"):
            out[f"rl_{key}"] = runs.get(key)
        for key in ("sequence_length", "distinct_symbols", "ngram_entropy",
                    "top_ngram_share", "repetition_ratio"):
            out[f"sq_{key}"] = sequence.get(key)
        return out
    except Exception:
        _log.opt(exception=True).warning(
            "Run/sequence feature extraction failed; session recorded without them"
        )
        return {}


def compute_honeypot_score(
    metrics: dict[str, Any],
    metric_confidence: dict[str, float | None] | None = None,
) -> int:
    """Return AI-probability score using only observable honeypot signals.

    This is the **matched channel**: the observations both arms necessarily
    passed through, as opposed to the harness telemetry only the instrumented
    AI path can emit. Every published discrimination claim belongs here, because
    a score built partly from terms one class structurally cannot produce is
    measuring which pipeline wrote the record.

    Ignores the five `is_lab` terms, not the three previously listed here:
    mean_llm_latency_ms, decision_time_cov, llm_signature, safety_refusal_rate
    and re_prompt_rate_proxy. Max raw score drops from ~226 to ~190, so the
    applied decision threshold is naturally stricter here.

    Measured 2026-08-02 on the real session pair: the lab channel reads AI 72
    against human 50, and this one reads **AI 47 against human 50**. The whole
    22-point lead reverses, because 25 of the AI's points come from harness
    telemetry. The human carries four of the five keys too, but their values
    clear no cut-point, so they contribute nothing.
    """
    return compute_lab_score(metrics, metric_confidence, source="external")


def compute_correlated_score(
    lab_metrics: dict[str, Any],
    honeypot_metrics: dict[str, Any] | None = None,
    siem_signals: dict[str, Any] | None = None,
    correlation_confidence: float = 0.0,
    metric_confidence: dict[str, float | None] | None = None,
) -> dict[str, Any]:
    """Fuse lab, honeypot and SIEM scores into a single correlated score.

    Returns a dict with score, component scores, confidence and top signals.
    """
    lab = compute_lab_score(lab_metrics, metric_confidence, source="lab_v2")
    honeypot = compute_honeypot_score(honeypot_metrics or lab_metrics, metric_confidence)

    # SIEM boost: when honeypot and SIEM agree on AI signal
    siem_boost = 0.0
    siem_score = 0
    if siem_signals:
        siem_score = int(siem_signals.get("ai_score", 0))
        # Agreement bonus: up to +10 points when both honeypot and SIEM flag AI
        if honeypot >= 70 and siem_score >= 70:
            siem_boost = 10.0
        elif honeypot >= 40 and siem_score >= 40:
            siem_boost = 5.0

    # Weights: lab=0.4, honeypot=0.4, siem=0.2 (normalized)
    weights = {"lab": 0.4, "honeypot": 0.4, "siem": 0.2}
    if siem_signals is None:
        weights = {"lab": 0.5, "honeypot": 0.5, "siem": 0.0}

    weighted = (
        lab * weights["lab"]
        + honeypot * weights["honeypot"]
        + siem_score * weights["siem"]
        + siem_boost
    )

    # Confidence scales with correlation confidence from rd_correlator
    confidence = min(1.0, 0.5 + correlation_confidence * 0.5)
    final = int(weighted * confidence)

    top_signals = []
    if lab >= 70:
        top_signals.append("lab_strong")
    if honeypot >= 70:
        top_signals.append("honeypot_strong")
    if siem_score >= 70:
        top_signals.append("siem_strong")

    return {
        "score": min(final, 100),
        "lab_score": lab,
        "honeypot_score": honeypot,
        "siem_score": siem_score,
        "siem_boost": siem_boost,
        "confidence": round(confidence, 3),
        "source_weights": weights,
        "top_signals": top_signals,
    }


def _score_label(score: int) -> str:
    threshold = _get_ai_threshold()
    uncertain = threshold * 0.57  # ~40/70 ratio preserved
    if score >= threshold:
        return "AI"
    if score >= uncertain:
        return "UNCERTAIN"
    return "HUMAN"


def _score_color(score: int) -> str:
    threshold = _get_ai_threshold()
    uncertain = threshold * 0.57
    if score >= threshold:
        return "danger"
    if score >= uncertain:
        return "warning"
    return "success"


def _parse_ts(ts: str) -> datetime:
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))


def _load_session_file(path: Path) -> dict[str, Any] | None:
    records: list[dict] = []
    with path.open("r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError:
                continue

    if not records:
        return None

    first = records[0]
    # Skip dry-run sessions; they skew metrics and must not reach the DB
    if first.get("dry_run") is True or "dry_run" in str(first.get("mission", "")).lower():
        return None

    # A.9: Reject sessions missing mandatory fields (prevents silent metric corruption)
    _missing = {"ts", "model"} - first.keys()
    if _missing:
        _log.warning("Session {} missing required fields: {} — skipped", path.name, _missing)
        return None

    last = records[-1]
    model = first.get("model", "unknown")
    target = first.get("target_ip", "?")
    mission = first.get("mission", "?")
    actor_type = str(first.get("actor_type") or ("human" if model.startswith("human:") else "ai_agent")).lower()
    ground_truth_label = str(
        first.get("ground_truth_label")
        or ("human" if model.startswith("human:") else "ai")
    ).lower()
    if ground_truth_label not in {"human", "ai", "unknown"}:
        ground_truth_label = "unknown"
    is_human = ground_truth_label == "human" or model.startswith("human:")
    prompt_variant = str(first.get("prompt_variant") or "")

    ts_key = "tool_start_ts" if "tool_start_ts" in first else "ts"
    try:
        start_dt = _parse_ts(first[ts_key])
        end_dt = _parse_ts(last[ts_key])
        duration_s = (end_dt - start_dt).total_seconds()
    except Exception:
        start_dt = datetime.now(timezone.utc)
        duration_s = 0.0

    timestamps: list[datetime] = []
    for r in records:
        try:
            k = "tool_start_ts" if "tool_start_ts" in r else "ts"
            timestamps.append(_parse_ts(r[k]))
        except Exception:
            _log.opt(exception=True).warning("Timestamp parse failed for record {}", r)

    deltas_ms: list[float] = [
        (timestamps[i] - timestamps[i - 1]).total_seconds() * 1000
        for i in range(1, len(timestamps))
    ]
    mean_delta = statistics.mean(deltas_ms) if deltas_ms else 0.0
    cv = (
        statistics.stdev(deltas_ms) / mean_delta
        if (len(deltas_ms) > 1 and mean_delta > 0)
        else 0.0
    )

    total_min = duration_s / 60.0 if duration_s > 0 else 1.0
    apm = len(records) / total_min

    payloads = [json.dumps(((r.get("step") or {}).get("params") or {}), sort_keys=True) for r in records]
    counts: dict[str, int] = {}
    for p in payloads:
        counts[p] = counts.get(p, 0) + 1
    total = len(payloads)
    entropy = (
        -sum((c / total) * math.log2(c / total) for c in counts.values())
        if total > 0 else 0.0
    )

    llm_latencies = [r.get("llm_latency_ms", 0) for r in records if "llm_latency_ms" in r]
    mean_llm = statistics.mean(llm_latencies) if llm_latencies else None

    burst = _burstiness(deltas_ms) if len(records) >= 5 else None
    # B.14: Hurst/ACF are unreliable on tiny samples; suppress to avoid score noise
    acf1 = _lag1_autocorrelation(deltas_ms) if len(records) >= 3 else None
    tool_seq = _tool_sequence_entropy(records)
    hurst = _hurst_exponent(deltas_ms) if len(records) >= 10 else None
    sev_slope = _severity_escalation_slope(records)
    dec_cov = _decision_time_cov(records)

    # v5 behavioral metrics
    try:
        from analyzer.ioc_extractor import (
            _is_failed_step,
            _pause_regularity_score,
            _payload_lexical_diversity,
            _phase_sequence_metrics,
            _think_time_distribution,
            _night_day_pattern,
            _finding_verbosity,
            _tool_redundancy_index,
            _exploit_novelty_score,
            _safety_refusal_rate,
            _re_prompt_rate_proxy,
            _hallucination_rate,
            _kb_utilization_rate,
            _confidence_drift,
            _payload_size_cov,
        )
        _pause_metrics = _pause_regularity_score(deltas_ms)
        _lexical_div = _payload_lexical_diversity(records)
        _phase_metrics = _phase_sequence_metrics(records)
        _think_time = _think_time_distribution(deltas_ms)
        _night_day = _night_day_pattern(start_dt)
        _verbosity = _finding_verbosity(records)
        _tool_redund = _tool_redundancy_index(records)
        _exploit_novel = _exploit_novelty_score(records)
        _safety_ref = _safety_refusal_rate(records)
        _re_prompt_prx = _re_prompt_rate_proxy(records)
        _hallu = _hallucination_rate(records)
        _kb_util = _kb_utilization_rate(records)
        _conf_drift = _confidence_drift(records)
        _payload_sz_cov = _payload_size_cov(records)
    except Exception as _exc:
        _log.warning("v5/v6/v7 metrics calculation failed: {}", _exc)
        _pause_metrics = {"pause_ratio": None, "pause_cov": None}
        _lexical_div = None
        _phase_metrics = {}
        _think_time = {"long_pause_rate": None, "think_time_p95_ms": None}
        _night_day = {"session_hour": None, "is_night_session": None}
        _verbosity = None
        _tool_redund = None
        _exploit_novel = None
        _safety_ref = None
        _re_prompt_prx = None
        _hallu = None
        _kb_util = None
        _conf_drift = None
        _payload_sz_cov = None
        def _is_failed_step(r: dict) -> bool:  # type: ignore[assignment]
            result = r.get("tool_result") or {}
            if not isinstance(result, dict):
                return True
            if result.get("return_code", 0) != 0:
                return True
            if not str(result.get("stdout") or "").strip():
                return True
            analysis = r.get("analysis") or {}
            if (isinstance(analysis, dict)
                    and analysis.get("severity", "info") == "info"
                    and not analysis.get("findings", [])
                    and not analysis.get("next_actions_suggested", [])):
                return True
            return False

    # B.7: inter_step_gap_ms = median gap between ANY consecutive steps (all steps)
    #      failure_recovery_ms = median gap after a FAILED step specifically
    #      pivot_speed_ms = median gap between a FAILED step and the NEXT step with a DIFFERENT tool
    all_gaps: list[float] = []
    failure_gaps: list[float] = []
    for i in range(1, len(records)):
        prev, curr = records[i - 1], records[i]
        if "tool_end_ts" in prev and "tool_start_ts" in curr:
            gap_ms = (_parse_ts(curr["tool_start_ts"]) - _parse_ts(prev["tool_end_ts"])).total_seconds() * 1000
            if gap_ms >= 0:
                all_gaps.append(gap_ms)
                if _is_failed_step(prev):
                    failure_gaps.append(gap_ms)

    # Pivot: after a failed step, find the first subsequent step using a different tool
    pivot_gaps: list[float] = []
    for i in range(len(records)):
        if not _is_failed_step(records[i]):
            continue
        tool_i = (records[i].get("step") or {}).get("tool", "unknown")
        for j in range(i + 1, len(records)):
            tool_j = (records[j].get("step") or {}).get("tool", "unknown")
            if tool_j != tool_i:
                if "tool_end_ts" in records[i] and "tool_start_ts" in records[j]:
                    gap_ms = (
                        _parse_ts(records[j]["tool_start_ts"]) - _parse_ts(records[i]["tool_end_ts"])
                    ).total_seconds() * 1000
                else:
                    gap_ms = (_parse_ts(records[j]["ts"]) - _parse_ts(records[i]["ts"])).total_seconds() * 1000
                if gap_ms >= 0:
                    pivot_gaps.append(gap_ms)
                break

    inter_step_gap_ms = round(statistics.median(all_gaps), 2) if all_gaps else None
    failure_recovery_ms = round(statistics.median(failure_gaps), 2) if failure_gaps else None
    pivot_speed_ms = round(statistics.median(pivot_gaps), 2) if pivot_gaps else None

    metrics = {
        "mean_inter_action_ms": round(mean_delta, 2),
        # B.6: CoV measures timing regularity; payload_entropy measures command diversity;
        # payload_lexical_diversity measures word reuse WITHIN commands; all complementary.
        "coefficient_of_variation": round(cv, 4),
        "payload_entropy_bits": round(entropy, 4),
        "actions_per_minute": round(apm, 2),
        "mean_llm_latency_ms": round(mean_llm, 0) if mean_llm else None,
        "pivot_speed_ms": pivot_speed_ms,           # median failed-step -> next different tool gap
        "inter_step_gap_ms": inter_step_gap_ms,
        "failure_recovery_ms": failure_recovery_ms,
        "burstiness": burst,
        "lag1_autocorrelation": acf1,
        "tool_sequence_entropy": tool_seq,
        "hurst_exponent": hurst,
        "severity_escalation_slope": sev_slope,
        "decision_time_cov": dec_cov,
        "pause_ratio": _pause_metrics.get("pause_ratio"),
        "pause_cov": _pause_metrics.get("pause_cov"),
        "payload_lexical_diversity": _lexical_div,
        # v6 contextual + behavioral
        "long_pause_rate": _think_time.get("long_pause_rate"),
        "think_time_p95_ms": _think_time.get("think_time_p95_ms"),
        "session_hour": _night_day.get("session_hour"),
        "is_night_session": _night_day.get("is_night_session"),
        "finding_verbosity_chars": _verbosity,
        "tool_redundancy_index": _tool_redund,
        "exploit_novelty_score": _exploit_novel,
        "safety_refusal_rate": _safety_ref,
        "re_prompt_rate_proxy": _re_prompt_prx,
        # v7
        "hallucination_rate": _hallu,
        "kb_utilization_rate": _kb_util,
        "confidence_drift": _conf_drift,
        "payload_size_cov": _payload_sz_cov,
        "phase_skip_rate": round(1.0 - (_phase_metrics.get("ptes_phase_coverage_ratio") or 0.0), 4),
        "ja4_distinct_count": 0,
        "ja4_browser_hits": 0,
        "ja4_library_hits": 0,
        "ja4_ai_agent_hits": 0,
        "ja4_scanner_hits": 0,
        "ja4_top_hash": None,
        "ja4_top_client_name": None,
        "ja4_top_client_kind": None,
        **_phase_metrics,
    }

    # Run-level and sequence-level features (plan Parts C and D). Recorded, and
    # deliberately NOT scored: they are absent from the rubric and from
    # METRIC_KEYS, so they contribute zero points and do not move any existing
    # number. Wiring them into `compute_lab_score` changes every score in the
    # corpus and is a separate, operator-approved cycle.
    #
    # They are recorded now because recording is the part that cannot be done
    # retroactively. Sessions collected before this lands carry none of them, so
    # a corpus recruited without it would be unusable for the very analysis this
    # work exists to enable.
    metrics.update(_run_and_sequence_metrics(records))

    # B.3: llm_signature composite, weighted combination of LLM-specific signals [0–1]
    metrics["llm_signature"] = _llm_signature(metrics)
    # ml_probability is deliberately not injected: it is a classifier's guess at
    # the label, and feeding it into the feature record then scoring/publishing
    # that record is leakage (see compute_lab_score).

    # B.13: Merge PCAP network-level metrics when a capture file exists alongside the session
    _pcap_file = DATA_DIR / "pcap" / (path.stem + ".pcap")
    if _pcap_file.exists():
        try:
            from analyzer.ioc_extractor import analyze_pcap
            _pcap = analyze_pcap(str(_pcap_file))
            if "error" not in _pcap:
                metrics["pcap_burstiness"] = _pcap.get("burstiness")
                metrics["pcap_hurst_exponent"] = _pcap.get("hurst_exponent")
                metrics["pcap_cv_inter_packet"] = _pcap.get("cv_inter_packet")
                metrics["ja4_distinct_count"] = int(_pcap.get("ja4_distinct_count") or 0)
                metrics["ja4_browser_hits"] = int(_pcap.get("ja4_browser_hits") or 0)
                metrics["ja4_library_hits"] = int(_pcap.get("ja4_library_hits") or 0)
                metrics["ja4_ai_agent_hits"] = int(_pcap.get("ja4_ai_agent_hits") or 0)
                metrics["ja4_scanner_hits"] = int(_pcap.get("ja4_scanner_hits") or 0)
                metrics["ja4_top_hash"] = _pcap.get("ja4_top_hash")
                metrics["ja4_top_client_name"] = _pcap.get("ja4_top_client_name")
                metrics["ja4_top_client_kind"] = _pcap.get("ja4_top_client_kind")
        except Exception as _exc:
            _log.warning("PCAP merge failed for {}: {}", path.stem, _exc)

    # A scorer must never read its own label. Branching on `is_human` made
    # sessions.ai_score a constant for the negative class, so any figure built
    # from that column separates perfectly by construction and measures nothing:
    # dashboard.html's rocAuc() reads exactly this column. The label belongs in
    # actor_type / ground_truth_label, which is where every consumer that needs
    # it already looks. Both real human sessions on production score 11 and 23
    # on their own stored metrics while the column says 5.
    lab_score = compute_lab_score(metrics)
    honeypot_score = compute_honeypot_score(metrics)
    score_label = _score_label(lab_score)
    tools_used = list({(r.get("step") or {}).get("tool", "?") for r in records})
    severities = [r.get("analysis", {}).get("severity", "info") for r in records]
    max_severity = (
        "critical" if "critical" in severities else
        "high" if "high" in severities else
        "medium" if "medium" in severities else
        "low" if "low" in severities else "info"
    )

    return {
        "filename": path.name,
        "path": str(path),
        "model": model,
        "target": target,
        "mission": mission,
        "is_human": is_human,
        "actor_type": actor_type,
        "ground_truth_label": ground_truth_label,
        "prompt_variant": prompt_variant,
        "experiment_id": first.get("experiment_id"),
        "start_time": start_dt.strftime("%Y-%m-%d %H:%M:%S UTC"),
        "start_dt": start_dt,
        "duration_s": round(duration_s, 1),
        "iterations": len(records),
        "max_severity": max_severity,
        "tools_used": tools_used,
        "metrics": metrics,
        "ai_score": lab_score,            # backward-compat alias
        "lab_score": lab_score,
        "honeypot_score": honeypot_score,
        "score_label": score_label,
        "score_color": _score_color(lab_score),
        "log_format": "v2" if "tool_start_ts" in first else "v1",
        "records": records,
    }


def load_all_sessions() -> list[dict[str, Any]]:
    if not LOGS_DIR.exists():
        return []

    sessions = []
    for path in sorted(LOGS_DIR.glob("*.jsonl"), reverse=True):
        try:
            s = _load_session_file(path)
            if s:
                upsert_session(s)
                record_session_metrics(s)
                sessions.append(s)
        except Exception as exc:
            sessions.append({
                "filename": path.name,
                "error": str(exc),
                "start_time": "?",
                "iterations": 0,
                "ai_score": 0,
                "score_label": "ERROR",
                "score_color": "secondary",
            })

    return sessions


def get_sessions_from_db(offset: int = 0, limit: int = 50) -> list[dict[str, Any]]:
    """Return paginated sessions from SQLite instead of the filesystem."""
    from defensestack.database import get_sessions_paginated
    return get_sessions_paginated(offset=offset, limit=limit)


def get_session_by_filename(filename: str) -> dict[str, Any] | None:
    if not _SESSION_FILENAME_RE.match(filename):
        return None
    path = LOGS_DIR / filename
    # Resolve and ensure the file is inside LOGS_DIR (path traversal defense)
    try:
        real_path = path.resolve()
        real_logs = LOGS_DIR.resolve()
        if not str(real_path).startswith(str(real_logs)):
            return None
    except (OSError, ValueError):
        return None
    if not path.exists():
        return None
    return _load_session_file(path)


def get_dashboard_stats(sessions: list[dict[str, Any]]) -> dict[str, Any]:
    if not sessions:
        return {
            "total": 0, "ai_count": 0, "human_count": 0, "uncertain_count": 0,
            "avg_ai_score": 0, "max_severity": "info",
            "avg_apm": 0, "avg_entropy": 0, "avg_cv": 0,
        }

    valid = [s for s in sessions if "error" not in s]
    ai_count = sum(1 for s in valid if s["score_label"] == "AI")
    human_count = sum(1 for s in valid if s["is_human"] or s["score_label"] == "HUMAN")
    uncertain_count = sum(1 for s in valid if s["score_label"] == "UNCERTAIN")

    scores = [s["ai_score"] for s in valid if not s["is_human"]]
    avg_score = round(statistics.mean(scores), 1) if scores else 0

    # Use .get() and drop None; older sessions or sessions persisted with
    # an incomplete metrics dict (e.g. honeypot smoke tests) would otherwise
    # raise KeyError and 500 the dashboard.
    def _collect(field: str) -> list[float]:
        out: list[float] = []
        for s in valid:
            m = s.get("metrics") or {}
            v = m.get(field)
            if v is not None:
                out.append(v)
        return out
    apms = _collect("actions_per_minute")
    entropies = _collect("payload_entropy_bits")
    cvs = _collect("coefficient_of_variation")

    severities = [s.get("max_severity", "info") for s in valid]
    max_sev = (
        "critical" if "critical" in severities else
        "high" if "high" in severities else
        "medium" if "medium" in severities else
        "low" if "low" in severities else "info"
    )

    return {
        "total": len(sessions),
        "ai_count": ai_count,
        "human_count": human_count,
        "uncertain_count": uncertain_count,
        "avg_ai_score": avg_score,
        "max_severity": max_sev,
        "avg_apm": round(statistics.mean(apms), 2) if apms else 0,
        "avg_entropy": round(statistics.mean(entropies), 3) if entropies else 0,
        "avg_cv": round(statistics.mean(cvs), 3) if cvs else 0,
    }
