#!/usr/bin/env python3
"""
Inject synthetic human baseline profiles into external_ai_profiles.

Addresses AUC=0.5 caused by 0 human samples in calibration:
  _recompute_calibration uses whitelisted IPs as ground-truth negatives,
  but the whitelist is empty in production. score_calibration.py also loads
  from external_ai_profiles for profiles labelled source="human_seed".

Distributions use gaussian sampling (clipped) to avoid the artificial
step-function boundary that uniform sampling would create between human
and AI ranges, reducing RF overfitting risk.

Usage:
    python scripts/seed_human_baseline.py [--dry-run] [--count N] [--purge]

The 192.0.2.x range (RFC 5737 documentation range) is used for seed IPs;
these will never appear in real traffic.
"""
from __future__ import annotations

import argparse
import json
import os
import random
import sys
from datetime import datetime, timezone, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from project_paths import load_env

load_env()

from defensestack.external_ai_detector import _ensure_ai_profiles_table, _get_connection


_SEED = 0xC0DE
_DOC_IP_PREFIX = "192.0.2"
_N_DEFAULT = 20


def _assert_not_root() -> None:
    if hasattr(os, "getuid") and os.getuid() == 0:
        print(
            "ERROR: Do not run seed_human_baseline.py as root.\n"
            "Root execution would whitelist synthetic IPs with elevated file permissions.\n"
            "Use a non-privileged user.",
            file=sys.stderr,
        )
        raise SystemExit(1)


def _clamp(value: float, lo: float, hi: float) -> float:
    return max(lo, min(hi, value))


def _rand_human_features(rng: random.Random) -> dict:
    """
    Gaussian-sampled features matching real human pentester distributions.

    Means and spreads estimated from empirical benchmarks. Ranges overlap
    intentionally with the lower tail of AI distributions to avoid RF overfit.
    """
    return {
        # Humans have high CoV (pauses, re-reading output), mean 1.2, std 0.4
        "coefficient_of_variation": round(_clamp(rng.gauss(1.20, 0.40), 0.50, 2.50), 4),
        # Human APM: typically 0.5–4.0, occasionally up to 6 when in flow
        "actions_per_minute": round(_clamp(rng.gauss(1.50, 0.90), 0.3, 6.0), 2),
        # Burstiness: humans are irregular (positive B), mean 0.25
        "burstiness": round(_clamp(rng.gauss(0.25, 0.30), -0.10, 0.95), 4),
        # Lag-1 autocorrelation: humans have positive persistence (reading → thinking)
        "lag1_autocorrelation": round(_clamp(rng.gauss(0.20, 0.15), -0.05, 0.55), 4),
        # Hurst: humans > 0.5 (persistent / bursty)
        "hurst_exponent": round(_clamp(rng.gauss(0.65, 0.12), 0.50, 0.90), 4),
        # Backoff regularity: humans are irregular (high value = irregular = human)
        "backoff_regularity": round(_clamp(rng.gauss(2.10, 0.50), 1.10, 3.50), 4),
        # Payload entropy: humans use varied commands
        "payload_entropy_bits": round(_clamp(rng.gauss(1.20, 0.50), 0.40, 2.50), 4),
        # Lexical diversity: humans rephrase more than bots
        "payload_lexical_diversity": round(_clamp(rng.gauss(0.80, 0.12), 0.55, 1.00), 4),
        # Pause ratio: humans pause frequently (> 20%)
        "pause_ratio": round(_clamp(rng.gauss(0.38, 0.12), 0.15, 0.70), 4),
        # Tool sequence entropy: humans explore non-linearly
        "tool_sequence_entropy": round(_clamp(rng.gauss(1.50, 0.40), 0.80, 2.50), 4),
        # Pivot speed: humans deliberate (10s–90s; tail extends to 3min)
        "pivot_speed_ms": round(_clamp(rng.gauss(35000, 18000), 5000, 120000), 2),
        # Inter-step gap: time between steps (5s–60s for humans)
        "inter_step_gap_ms": round(_clamp(rng.gauss(20000, 10000), 3000, 60000), 2),
    }


def _upsert_seed_whitelist(conn, ip: str) -> None:
    """Whitelist synthetic baseline IPs using the caller's SQLite transaction.

    `add_ip_to_whitelist()` opens a second SQLite connection. During deploy, the
    seed script already holds an uncommitted write transaction on
    `external_ai_profiles`, so that second connection collides with the first
    one and produces `database is locked`. Keeping both writes on the same
    connection avoids the self-deadlock.
    """
    conn.execute(
        """
        INSERT INTO ai_ip_whitelist (ip, reason, added_by)
        VALUES (?, ?, ?)
        ON CONFLICT(ip) DO UPDATE SET
            reason=excluded.reason,
            added_by=excluded.added_by,
            added_at=CURRENT_TIMESTAMP
        """,
        (ip, "synthetic human baseline seed", "seed_human_baseline.py"),
    )


def seed(n: int = _N_DEFAULT, dry_run: bool = False) -> None:
    rng = random.Random(_SEED)
    _ensure_ai_profiles_table()
    conn = _get_connection()
    now = datetime.now(timezone.utc)

    inserted = 0
    skipped = 0
    for i in range(n):
        ip = f"{_DOC_IP_PREFIX}.{i + 1}"
        features = _rand_human_features(rng)
        ai_score = rng.randint(5, 35)
        # Spread computed_at over last 6 days so calibration window (7d) covers all
        computed_at = (now - timedelta(hours=rng.uniform(0, 144))).isoformat()

        if dry_run:
            print(f"[dry-run] {ip}  score={ai_score}  cv={features['coefficient_of_variation']}")
            inserted += 1
            continue

        try:
            conn.execute(
                """
                INSERT INTO external_ai_profiles
                    (ip, source, ai_score, confidence, n_samples, ml_prob,
                     features_json, top_signals, first_seen, last_seen, computed_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(ip) DO UPDATE SET
                    source=excluded.source,
                    ai_score=excluded.ai_score,
                    confidence=excluded.confidence,
                    n_samples=excluded.n_samples,
                    features_json=excluded.features_json,
                    computed_at=excluded.computed_at
                """,
                (
                    ip,
                    "human_seed",
                    ai_score,
                    1.0,
                    rng.randint(5, 30),
                    None,
                    json.dumps(features),
                    "[]",
                    computed_at,
                    computed_at,
                    computed_at,
                ),
            )
            _upsert_seed_whitelist(conn, ip)
            inserted += 1
        except Exception as exc:
            print(f"  skip {ip}: {exc}", file=sys.stderr)
            skipped += 1

    if not dry_run:
        conn.commit()
    conn.close()
    print(f"Done: {inserted} inserted, {skipped} skipped (dry_run={dry_run})")
    print("Next _recompute_calibration (within 6h) and score_calibration will pick up human negatives.")


def purge() -> None:
    """Remove all synthetic seed profiles from external_ai_profiles and ai_ip_whitelist."""
    conn = _get_connection()
    try:
        deleted_profiles = conn.execute(
            "DELETE FROM external_ai_profiles WHERE source = 'human_seed'"
        ).rowcount
        deleted_whitelist = conn.execute(
            "DELETE FROM ai_ip_whitelist WHERE added_by = 'seed_human_baseline.py'"
        ).rowcount
        conn.commit()
        print(f"Purged: {deleted_profiles} profiles, {deleted_whitelist} whitelist entries removed.")
    finally:
        conn.close()


if __name__ == "__main__":
    _assert_not_root()
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--count", type=int, default=_N_DEFAULT)
    ap.add_argument("--purge", action="store_true", help="Remove all synthetic seed profiles")
    args = ap.parse_args()

    if args.purge:
        purge()
    else:
        seed(n=args.count, dry_run=args.dry_run)
