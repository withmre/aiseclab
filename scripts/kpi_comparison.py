#!/usr/bin/env python3
"""
KPI comparison: human vs AI sessions, per feature and per prompt_variant.

Loads:
  - Human profiles: external_ai_profiles WHERE source IN ('human_seed', 'human_real')
  - AI profiles: external_ai_profiles WHERE source NOT IN ('human_seed', 'human_real')
  - AI sessions: sessions table (grouped by prompt_variant when available)
  - Raw NDJSON: logs/sessions/*.jsonl (fallback if DB sessions table is empty)

Outputs:
  - Console ASCII table sorted by AUC (weakest discriminators first)
  - data/kpi_comparison.json (machine-readable full report)

Usage:
    python scripts/kpi_comparison.py [--out data/kpi_comparison.json]
"""
from __future__ import annotations

import argparse
import json
import math
import statistics
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).parent.parent))

from project_paths import load_env

load_env()

from loguru import logger
from project_paths import DATA_DIR, SESSIONS_DIR

HUMAN_SOURCES = {"human_seed", "human_real"}

# Features to compare (shared between seeds and session metrics)
COMPARE_FEATURES = [
    "coefficient_of_variation",
    "actions_per_minute",
    "burstiness",
    "lag1_autocorrelation",
    "hurst_exponent",
    "tool_sequence_entropy",
    "severity_escalation_slope",
    "pause_ratio",
    "long_pause_rate",
    "inter_step_gap_ms",
    "tool_redundancy_index",
    "payload_entropy_bits",
    "payload_lexical_diversity",
    "finding_verbosity_chars",
]

# Alias map: some DB profiles use abbreviated keys
_KEY_ALIASES: dict[str, list[str]] = {
    "coefficient_of_variation": ["cov", "coefficient_of_variation"],
    "actions_per_minute": ["apm", "actions_per_minute"],
    "hurst_exponent": ["hurst", "hurst_exponent"],
}


def _get_val(features: dict, key: str) -> float | None:
    candidates = _KEY_ALIASES.get(key, [key])
    for k in candidates:
        v = features.get(k)
        if v is not None:
            try:
                return float(v)
            except (TypeError, ValueError):
                pass
    return None


# A feature needs observations on BOTH sides before its AUC means anything.
# Returning 0.5 for a feature no human record carries reads as "measured and
# useless" when the truth is "never measured", and flag_weak_features then
# published those names as poor discriminators.
MIN_CLASS_OBSERVATIONS = 5


def _roc_auc(scores: list[float], labels: list[int]) -> float | None:
    """Binary AUC via trapezoidal rule. Labels: 1=positive (AI), 0=negative (human).

    Returns None when either class is too thin to support an estimate, so an
    unmeasurable feature is reported as unmeasured rather than as 0.5.
    """
    if not scores or len(set(labels)) < 2:
        return None
    paired = sorted(zip(scores, labels), key=lambda t: -t[0])
    total_pos = sum(labels)
    total_neg = len(labels) - total_pos
    if total_pos < MIN_CLASS_OBSERVATIONS or total_neg < MIN_CLASS_OBSERVATIONS:
        return None
    tp = fp = 0
    fprs, tprs = [0.0], [0.0]
    for score, label in paired:
        if label == 1:
            tp += 1
        else:
            fp += 1
        fprs.append(fp / total_neg)
        tprs.append(tp / total_pos)
    area = sum(
        abs(fprs[i] - fprs[i - 1]) * (tprs[i] + tprs[i - 1]) / 2
        for i in range(1, len(fprs))
    )
    return round(area, 4)


def _stats(values: list[float]) -> dict:
    if not values:
        return {"n": 0, "mean": None, "std": None}
    mean = statistics.mean(values)
    std = statistics.stdev(values) if len(values) > 1 else 0.0
    return {"n": len(values), "mean": round(mean, 4), "std": round(std, 4)}


def _welch_t(a: list[float], b: list[float]) -> float | None:
    """Welch's t-statistic (not p-value, avoids scipy dependency)."""
    if len(a) < 2 or len(b) < 2:
        return None
    ma, mb = statistics.mean(a), statistics.mean(b)
    va, vb = statistics.variance(a), statistics.variance(b)
    denom = math.sqrt(va / len(a) + vb / len(b))
    return round((ma - mb) / denom, 4) if denom > 0 else None


def load_profiles_from_db() -> tuple[list[dict], list[dict], dict[str, list[dict]]]:
    """Return (human_profiles, ai_profiles, ai_by_variant) from DB."""
    human: list[dict] = []
    ai_all: list[dict] = []
    ai_by_variant: dict[str, list[dict]] = {}

    try:
        from defensestack.database import _get_connection
        conn = _get_connection()
        try:
            # external_ai_profiles for human seeds and AI network profiles
            rows = conn.execute(
                "SELECT source, features_json FROM external_ai_profiles"
                " WHERE features_json IS NOT NULL AND features_json != '{}'"
            ).fetchall()
            for row in rows:
                try:
                    feats = json.loads(row["features_json"] or "{}")
                except (json.JSONDecodeError, TypeError):
                    continue
                if not feats:
                    continue
                if row["source"] in HUMAN_SOURCES:
                    human.append(feats)
                else:
                    ai_all.append(feats)

            # sessions table for AI sessions with prompt_variant
            try:
                session_rows = conn.execute(
                    "SELECT metrics, prompt_variant, ground_truth_label"
                    " FROM sessions WHERE ground_truth_label = 'ai'"
                    "  AND metrics IS NOT NULL AND metrics != '{}'"
                ).fetchall()
                for row in session_rows:
                    try:
                        metrics = json.loads(row["metrics"] or "{}")
                    except (json.JSONDecodeError, TypeError):
                        continue
                    if not metrics:
                        continue
                    variant = str(row["prompt_variant"] or "")
                    ai_all.append(metrics)
                    if variant:
                        ai_by_variant.setdefault(variant, []).append(metrics)
            except Exception as exc:
                logger.debug(f"[kpi] sessions table query failed: {exc}")
        finally:
            conn.close()
    except Exception as exc:
        logger.warning(f"[kpi] DB not available: {exc}")

    return human, ai_all, ai_by_variant


def load_sessions_from_ndjson(sessions_dir: Path) -> tuple[list[dict], list[dict], dict[str, list[dict]]]:
    """Fallback: load session metrics from raw NDJSON files."""
    from defensestack.ingester import _load_session_file

    human: list[dict] = []
    ai_all: list[dict] = []
    ai_by_variant: dict[str, list[dict]] = {}

    for path in sorted(sessions_dir.glob("*.jsonl")):
        result = _load_session_file(path)
        if result is None:
            continue
        metrics = result.get("metrics", {})
        if not metrics:
            continue
        label = result.get("ground_truth_label", "unknown")
        variant = result.get("prompt_variant", "")
        if label == "human":
            human.append(metrics)
        elif label == "ai":
            ai_all.append(metrics)
            if variant:
                ai_by_variant.setdefault(variant, []).append(metrics)

    return human, ai_all, ai_by_variant


def compute_feature_comparison(
    human_profiles: list[dict],
    ai_profiles: list[dict],
    ai_by_variant: dict[str, list[dict]],
    features: list[str],
) -> dict[str, Any]:
    """Compute per-feature AUC, t-stat, mean±std for human vs AI."""
    results: dict[str, Any] = {}

    for feat in features:
        h_vals = [v for p in human_profiles if (v := _get_val(p, feat)) is not None]
        a_vals = [v for p in ai_profiles if (v := _get_val(p, feat)) is not None]

        if not h_vals and not a_vals:
            results[feat] = {"auc": None, "human": _stats([]), "ai": _stats([]), "note": "no data"}
            continue

        # Combine for AUC computation
        all_scores = h_vals + a_vals
        all_labels = [0] * len(h_vals) + [1] * len(a_vals)

        # Flip if AI mean < human mean (so high score = AI)
        if h_vals and a_vals:
            if statistics.mean(a_vals) < statistics.mean(h_vals):
                all_scores = [-s for s in all_scores]

        auc = _roc_auc(all_scores, all_labels)
        t_stat = _welch_t(a_vals, h_vals)

        # Per-variant AUC (AI variant vs all humans)
        variant_aucs: dict[str, float] = {}
        for variant, v_profiles in ai_by_variant.items():
            v_vals = [v for p in v_profiles if (v := _get_val(p, feat)) is not None]
            if v_vals and h_vals:
                va_scores = h_vals + v_vals
                va_labels = [0] * len(h_vals) + [1] * len(v_vals)
                if statistics.mean(v_vals) < statistics.mean(h_vals):
                    va_scores = [-s for s in va_scores]
                variant_auc = _roc_auc(va_scores, va_labels)
                if variant_auc is not None:
                    variant_aucs[variant] = variant_auc

        weakest_variant = min(variant_aucs, key=variant_aucs.get) if variant_aucs else None

        results[feat] = {
            "auc": auc,
            "t_stat": t_stat,
            "human": _stats(h_vals),
            "ai": _stats(a_vals),
            "variant_aucs": variant_aucs,
            "weakest_variant": weakest_variant,
        }

    return results


def flag_weak_features(comparison: dict[str, Any], auc_cutoff: float = 0.65) -> list[str]:
    """Return feature names whose AUC is below cutoff (poor discriminators)."""
    weak = []
    for feat, info in comparison.items():
        auc = info.get("auc")
        if auc is not None and auc < auc_cutoff:
            weak.append(feat)
    return sorted(weak, key=lambda f: comparison[f].get("auc") or 0.0)


def print_comparison_table(comparison: dict[str, Any], weak_features: list[str]) -> None:
    ranked = sorted(
        [(f, info) for f, info in comparison.items() if info.get("auc") is not None],
        key=lambda t: t[1].get("auc") or 0.0,
    )

    print(f"\n{'Feature':<35} {'Human mean+/-std':<20} {'AI mean+/-std':<20} {'AUC':>6}  {'t-stat':>7}  Weakest variant")
    print("-" * 105)
    for feat, info in ranked:
        h = info["human"]
        a = info["ai"]
        hstr = f"{h['mean']:.3f}±{h['std']:.3f}" if h["mean"] is not None else f"n={h['n']}"
        astr = f"{a['mean']:.3f}±{a['std']:.3f}" if a["mean"] is not None else f"n={a['n']}"
        auc = info["auc"]
        t = info.get("t_stat")
        tstr = f"{t:+.2f}" if t is not None else "  n/a"
        wv = info.get("weakest_variant") or ""
        weak_marker = " [WEAK]" if feat in weak_features else ""
        print(f"{feat:<35} {hstr:<20} {astr:<20} {auc:>6.4f}  {tstr:>7}  {wv}{weak_marker}")

    if weak_features:
        print(f"\n[!] Weak features (AUC < 0.65): {', '.join(weak_features)}")


def run_comparison(sessions_dir: Path, out_path: Path) -> dict[str, Any]:
    from defensestack.database import init_db
    init_db()

    h_db, a_db, v_db = load_profiles_from_db()
    h_ndjson, a_ndjson, v_ndjson = load_sessions_from_ndjson(sessions_dir)

    # Merge sources (deduplicate by value not possible; union is fine)
    human_all = h_db + h_ndjson
    ai_all = a_db + a_ndjson
    ai_by_variant: dict[str, list[dict]] = {}
    for v, items in {**v_ndjson, **v_db}.items():
        ai_by_variant.setdefault(v, []).extend(items)

    logger.info(
        f"[kpi] Loaded: {len(human_all)} human profiles "
        f"({len(h_db)} DB + {len(h_ndjson)} NDJSON), "
        f"{len(ai_all)} AI profiles "
        f"({len(a_db)} DB + {len(a_ndjson)} NDJSON), "
        f"{len(ai_by_variant)} variants"
    )

    if not human_all:
        logger.warning("[kpi] No human profiles found. Run extract_human_features.py first.")
    if not ai_all:
        logger.warning("[kpi] No AI profiles found. Run some R&D sessions first.")

    comparison = compute_feature_comparison(human_all, ai_all, ai_by_variant, COMPARE_FEATURES)
    weak = flag_weak_features(comparison)

    print_comparison_table(comparison, weak)

    # Human source breakdown
    h_sources: dict[str, int] = {}
    try:
        from defensestack.database import _get_connection
        conn = _get_connection()
        rows = conn.execute(
            "SELECT source, COUNT(*) as n FROM external_ai_profiles"
            " WHERE source IN ('human_seed', 'human_real') GROUP BY source"
        ).fetchall()
        conn.close()
        for row in rows:
            h_sources[row["source"]] = row["n"]
    except Exception:
        pass

    report = {
        "meta": {
            "human_profiles": len(human_all),
            "ai_profiles": len(ai_all),
            "ai_variants": list(ai_by_variant.keys()),
            "human_source_counts": h_sources,
            "weak_features": weak,
        },
        "features": comparison,
        "variant_summary": {
            variant: {
                "n": len(items),
                "feature_aucs": {
                    feat: comparison.get(feat, {}).get("variant_aucs", {}).get(variant)
                    for feat in COMPARE_FEATURES
                },
            }
            for variant, items in ai_by_variant.items()
        },
    }

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    logger.success(f"[kpi] Report written to {out_path}")
    return report


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--sessions-dir", default=str(SESSIONS_DIR))
    ap.add_argument("--out", default=str(DATA_DIR / "kpi_comparison.json"))
    args = ap.parse_args()
    run_comparison(Path(args.sessions_dir), Path(args.out))
