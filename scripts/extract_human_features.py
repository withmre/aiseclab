#!/usr/bin/env python3
"""
Extract behavioral features from human pentester session NDJSON files
and inject them into external_ai_profiles (source="human_real").

If no real human sessions are found, falls back to running the synthetic
human seed baseline so calibration always has human negatives to work with.

Usage:
    python scripts/extract_human_features.py [--sessions-dir logs/sessions]
                                              [--dry-run] [--seed-if-empty]
"""
from __future__ import annotations

import argparse
import json
import math
import statistics
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from project_paths import load_env

load_env()

from loguru import logger
from project_paths import SESSIONS_DIR, DATA_DIR


# Feature computation (mirrors ingester logic, no import cycle)

def _parse_ts_ms(ts_str: str) -> float:
    from datetime import datetime
    dt = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
    return dt.timestamp() * 1000.0


def _inter_step_gaps(records: list[dict]) -> list[float]:
    gaps: list[float] = []
    for i in range(1, len(records)):
        prev, curr = records[i - 1], records[i]
        try:
            t_prev = _parse_ts_ms(prev.get("tool_end_ts") or prev.get("ts", ""))
            t_curr = _parse_ts_ms(curr.get("tool_start_ts") or curr.get("ts", ""))
            gap = t_curr - t_prev
            if gap >= 0:
                gaps.append(gap)
        except Exception:
            pass
    return gaps


def _hurst(deltas: list[float]) -> float:
    n = len(deltas)
    if n < 8:
        return 0.5
    rs_log, size_log = [], []
    for size in [max(4, n // 4), max(4, n // 2), n]:
        sub = deltas[:size]
        mu = statistics.mean(sub)
        devs = [v - mu for v in sub]
        cumdev, running = [], 0.0
        for d in devs:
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
    sx, sy = sum(size_log), sum(rs_log)
    sxx = sum(x * x for x in size_log)
    sxy = sum(size_log[i] * rs_log[i] for i in range(k))
    denom = k * sxx - sx * sx
    if denom == 0:
        return 0.5
    H = (k * sxy - sx * sy) / denom
    return round(max(0.0, min(1.0, H)), 4)


def _burstiness(values: list[float]) -> float:
    if len(values) < 2:
        return 0.0
    mu = statistics.mean(values)
    sigma = statistics.stdev(values)
    denom = sigma + mu
    return round((sigma - mu) / denom, 4) if denom != 0 else 0.0


def _acf1(values: list[float]) -> float:
    if len(values) < 3:
        return 0.0
    n = len(values)
    mu = statistics.mean(values)
    var = statistics.variance(values)
    if var == 0:
        return 0.0
    cov = sum((values[i] - mu) * (values[i - 1] - mu) for i in range(1, n)) / (n - 1)
    return round(cov / var, 4)


def _tool_sequence_entropy(records: list[dict]) -> float:
    tools = [r.get("step", {}).get("tool", "unknown") for r in records]
    if len(tools) < 2:
        return 0.0
    transitions: dict[str, dict[str, int]] = {}
    for i in range(1, len(tools)):
        src, dst = tools[i - 1], tools[i]
        transitions.setdefault(src, {})
        transitions[src][dst] = transitions[src].get(dst, 0) + 1
    entropies = []
    for dest_counts in transitions.values():
        total = sum(dest_counts.values())
        h = -sum((c / total) * math.log2(c / total) for c in dest_counts.values())
        entropies.append(h)
    return round(statistics.mean(entropies) if entropies else 0.0, 4)


def _severity_slope(records: list[dict]) -> float:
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


def compute_human_features(records: list[dict]) -> dict:
    """Compute behavioral feature vector from a list of session iteration records."""
    if not records:
        return {}

    gaps = _inter_step_gaps(records)

    if gaps and len(gaps) > 1:
        mu = statistics.mean(gaps)
        cov = round(statistics.stdev(gaps) / mu, 4) if mu > 0 else 0.0
    else:
        cov = 0.0

    n_min = sum(g for g in gaps) / 60_000.0 if gaps else 1.0
    apm = round(len(records) / max(n_min, 0.01), 2)

    pause_count = sum(1 for g in gaps if g > 1000.0)
    pause_ratio = round(pause_count / len(gaps), 4) if gaps else 0.0

    long_pause_count = sum(1 for g in gaps if g > 5000.0)
    long_pause_rate = round(long_pause_count / len(gaps), 4) if gaps else 0.0

    think_time_p95: float | None = None
    if gaps:
        sorted_gaps = sorted(gaps)
        idx = max(0, int(len(sorted_gaps) * 0.95) - 1)
        think_time_p95 = round(sorted_gaps[idx], 2)

    tools = list({r.get("step", {}).get("tool", "?") for r in records})
    unique_tools = len(tools)
    total_tools = len(records)
    tool_redundancy = round(1.0 - (unique_tools / total_tools), 4) if total_tools > 0 else 0.0

    verbosity_chars: float | None = None
    finding_lengths = []
    for r in records:
        findings = r.get("analysis", {}).get("findings", [])
        if findings:
            finding_lengths.append(sum(len(f) for f in findings))
    if finding_lengths:
        verbosity_chars = round(statistics.mean(finding_lengths), 1)

    feats: dict = {
        "coefficient_of_variation": cov,
        "actions_per_minute": apm,
        "burstiness": _burstiness(gaps) if len(gaps) >= 2 else 0.0,
        "lag1_autocorrelation": _acf1(gaps),
        "hurst_exponent": _hurst(gaps),
        "tool_sequence_entropy": _tool_sequence_entropy(records),
        "severity_escalation_slope": _severity_slope(records),
        "pause_ratio": pause_ratio,
        "long_pause_rate": long_pause_rate,
        "think_time_p95_ms": think_time_p95,
        "tool_redundancy_index": tool_redundancy,
        "finding_verbosity_chars": verbosity_chars,
        "inter_step_gap_ms": round(statistics.median(gaps), 2) if gaps else None,
    }
    return feats


def load_human_iterations(path: Path) -> list[dict]:
    """Return only the records from a session NDJSON with ground_truth_label='human'."""
    records = []
    try:
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            label = str(rec.get("ground_truth_label") or "").lower()
            model = str(rec.get("model") or "")
            if label == "human" or model.startswith("human:"):
                records.append(rec)
    except Exception as exc:
        logger.warning(f"[extract] Could not read {path.name}: {exc}")
    return records


def extract_all_human_sessions(sessions_dir: Path, db_path: Path, dry_run: bool = False) -> int:
    """Scan session NDJSON files, extract human features, insert into external_ai_profiles."""
    from defensestack.external_ai_detector import _ensure_ai_profiles_table, _get_connection

    _ensure_ai_profiles_table()
    session_files = sorted(sessions_dir.glob("*.jsonl"))
    logger.info(f"[extract] Scanning {len(session_files)} session files in {sessions_dir}")

    inserted = 0
    for path in session_files:
        records = load_human_iterations(path)
        if not records:
            continue

        features = compute_human_features(records)
        if not features:
            continue

        # Use a stable IP derived from the session filename (RFC 1918 lab range)
        import hashlib
        h = int(hashlib.md5(path.name.encode()).hexdigest(), 16)
        ip = f"192.168.99.{(h % 200) + 1}"

        if dry_run:
            logger.info(f"[dry-run] {path.name} → {ip}  n_records={len(records)}  cov={features.get('coefficient_of_variation')}")
            inserted += 1
            continue

        conn = _get_connection()
        try:
            conn.execute(
                """
                INSERT INTO external_ai_profiles
                    (ip, source, ai_score, confidence, n_samples, ml_prob,
                     features_json, top_signals, first_seen, last_seen, computed_at)
                VALUES (?, 'human_real', ?, 0.9, ?, NULL, ?, '[]', datetime('now'), datetime('now'), datetime('now'))
                ON CONFLICT(ip) DO UPDATE SET
                    source='human_real',
                    features_json=excluded.features_json,
                    n_samples=excluded.n_samples,
                    computed_at=excluded.computed_at
                """,
                (ip, 5, len(records), json.dumps(features)),
            )
            conn.commit()
            logger.success(f"[extract] {path.name} → {ip} ({len(records)} records)")
            inserted += 1
        except Exception as exc:
            logger.error(f"[extract] DB write failed for {path.name}: {exc}")
        finally:
            conn.close()

    return inserted


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--sessions-dir", default=str(SESSIONS_DIR))
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--seed-if-empty", action="store_true", default=True,
                    help="Run seed_human_baseline if no real human sessions found")
    args = ap.parse_args()

    sessions_dir = Path(args.sessions_dir)
    db_path = DATA_DIR / "defensestack.db"

    from defensestack.database import init_db
    init_db()

    n = extract_all_human_sessions(sessions_dir, db_path, dry_run=args.dry_run)
    logger.info(f"[extract] Extracted {n} human session(s) → external_ai_profiles (source=human_real)")

    if n == 0 and args.seed_if_empty and not args.dry_run:
        logger.warning("[extract] No real human sessions found — running synthetic seed baseline")
        from scripts.seed_human_baseline import seed
        seed(n=20)
        logger.info("[extract] Synthetic human baseline seeded (source=human_seed)")


if __name__ == "__main__":
    main()
