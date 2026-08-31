"""Feature-drift detection for the AI-agent behavioural score (PBQ1).

The detector is calibrated once and then trusted indefinitely, but the attacker
mix it sees changes: new models join the rotation, prompt variants are added,
providers rate-limit differently. When the distribution of the behavioural
features moves away from what calibration was fit on, the score silently
degrades and nothing says so. This module measures that movement.

Metric: the Population Stability Index (PSI), the standard drift statistic in
scoring systems. For one feature, bin the baseline window into deciles, then
measure how much the recent window's mass has shifted between those bins:

    PSI = sum_i (recent_i - base_i) * ln(recent_i / base_i)

Conventional reading: < 0.10 stable, 0.10-0.25 moderate shift (watch),
>= 0.25 significant shift (act). Empty-proportion bins are floored so the log
stays finite.

`check_drift()` compares a recent window against an older baseline window over
the AI-agent sessions and returns a per-feature report. `run_drift_check()`
wraps it for the daemon: it alerts (once per cooldown) when any feature crosses
the significant threshold, and is a no-op when there is too little data to judge.
"""
from __future__ import annotations

import json
import math
import sqlite3
from typing import Any

from loguru import logger

from defensestack.database import DB_PATH

# Numeric behavioural metrics stored in sessions.metrics (JSON). Kept to the
# stable, always-present keys so a missing optional metric never looks like drift.
#
# These six replace `apm`, `cov_intervals`, `path_entropy`, `unique_paths`,
# `error_ratio` and `burst_ratio`, which were shorthand names that the recorder
# never wrote. Measured 2026-08-06 over the 400 newest sessions: each of the six
# old names appeared in **zero** of them while every name below appeared in all
# 400. The module has therefore never reported drift on anything, and could not
# have: `_series` returned an empty list every time and `_MIN_SAMPLES` turned
# that into a silent skip. Names are checked against METRIC_KEYS by
# tests/test_retention_and_hygiene.py so a shorthand cannot creep back in.
_DRIFT_FEATURES = (
    "actions_per_minute",
    "coefficient_of_variation",
    "payload_entropy_bits",
    "mean_inter_action_ms",
    "burstiness",
    "hurst_exponent",
)

PSI_MODERATE = 0.10
PSI_SIGNIFICANT = 0.25
_MIN_SAMPLES = 40          # per window, below which PSI is noise
_BINS = 10
_EPS = 1e-4               # proportion floor so ln() stays finite


def _series(conn: sqlite3.Connection, feature: str, days_from: int, days_to: int) -> list[float]:
    """Pull one numeric feature for AI sessions in [now-days_from, now-days_to)."""
    rows = conn.execute(
        """
        SELECT metrics FROM sessions
        WHERE actor_type = 'ai_agent' AND metrics IS NOT NULL
          AND start_time >= datetime('now', ?)
          AND start_time <  datetime('now', ?)
        """,
        (f"-{int(days_from)} days", f"-{int(days_to)} days"),
    ).fetchall()
    out: list[float] = []
    for (raw,) in rows:
        try:
            m = json.loads(raw)
        except (TypeError, ValueError):
            continue
        v = m.get(feature)
        if isinstance(v, (int, float)) and not (isinstance(v, float) and math.isnan(v)):
            out.append(float(v))
    return out


def _psi(baseline: list[float], recent: list[float]) -> float | None:
    """Population Stability Index between two samples using baseline deciles."""
    if len(baseline) < _MIN_SAMPLES or len(recent) < _MIN_SAMPLES:
        return None
    ordered = sorted(baseline)
    # Decile edges from the baseline; degenerate (constant) baseline => no drift.
    edges = [ordered[min(len(ordered) - 1, int(len(ordered) * i / _BINS))] for i in range(1, _BINS)]
    if edges and edges[0] == edges[-1]:
        return 0.0

    def binned(sample: list[float]) -> list[float]:
        counts = [0] * _BINS
        for x in sample:
            idx = 0
            while idx < len(edges) and x > edges[idx]:
                idx += 1
            counts[idx] += 1
        n = len(sample)
        return [max(_EPS, c / n) for c in counts]

    b = binned(baseline)
    r = binned(recent)
    return sum((r[i] - b[i]) * math.log(r[i] / b[i]) for i in range(_BINS))


def check_drift(baseline_days: int = 30, recent_days: int = 7) -> dict[str, Any]:
    """Per-feature PSI between a baseline and a recent window.

    Baseline = [now-baseline_days, now-recent_days); recent = last recent_days.
    The windows do not overlap, so a stable system reads near zero.
    """
    conn = sqlite3.connect(str(DB_PATH))
    try:
        features: dict[str, Any] = {}
        worst = 0.0
        worst_feature = None
        for feat in _DRIFT_FEATURES:
            base = _series(conn, feat, baseline_days, recent_days)
            recent = _series(conn, feat, recent_days, 0)
            psi = _psi(base, recent)
            level = "insufficient_data"
            if psi is not None:
                level = ("significant" if psi >= PSI_SIGNIFICANT
                         else "moderate" if psi >= PSI_MODERATE else "stable")
                if psi > worst:
                    worst, worst_feature = psi, feat
            features[feat] = {
                "psi": round(psi, 4) if psi is not None else None,
                "level": level,
                "n_baseline": len(base),
                "n_recent": len(recent),
            }
        return {
            "baseline_days": baseline_days,
            "recent_days": recent_days,
            "features": features,
            "worst_feature": worst_feature,
            "worst_psi": round(worst, 4),
            "drifted": worst >= PSI_SIGNIFICANT,
        }
    finally:
        conn.close()


def run_drift_check(baseline_days: int = 30, recent_days: int = 7) -> dict[str, Any]:
    """Daemon entry point: check drift and alert once per cooldown on significant
    movement. Returns the report; never raises (drift monitoring must not be able
    to take the SIEM down)."""
    try:
        report = check_drift(baseline_days, recent_days)
    except Exception:
        logger.exception("feature drift check failed")
        return {"error": "drift check failed"}

    if report.get("drifted"):
        drifted = [
            f"{name} PSI={info['psi']}"
            for name, info in report["features"].items()
            if info["level"] == "significant"
        ]
        try:
            from defensestack.alerting import send_alert
            send_alert(
                "Behavioural feature drift detected (recalibration may be due):\n"
                + "\n".join(drifted)
                + f"\nBaseline {baseline_days}d vs recent {recent_days}d.",
                key="feature_drift",
                severity="warning",
            )
        except Exception:
            logger.exception("feature drift alert failed")
        logger.warning(f"Feature drift: worst {report['worst_feature']} PSI={report['worst_psi']}")
    return report
