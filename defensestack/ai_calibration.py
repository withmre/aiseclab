"""
ai_calibration.py: Auto-calibration, ASN suppression, and IP whitelisting
for external AI-driven attacker detection (Phase 3).

Uses historical low-score traffic to adapt thresholds, and maintains
ASN/hosting suppressions + manual IP overrides.
"""

from __future__ import annotations

import json
import logging
import os
import threading
import time
from datetime import datetime, timezone, timedelta
from typing import Any

from defensestack.database import _get_connection, query_with_retry

logger = logging.getLogger(__name__)

# Memory cache
_CALIBRATION_CACHE: dict[str, float] = {}
_CALIBRATION_LOCK = threading.Lock()
_CALIBRATION_TTL_SECONDS = 6 * 3600  # 6 hours
_CALIBRATION_LAST_REFRESH = 0.0

_ASN_PENALTY_CACHE: dict[str, int] = {}
_ASN_PENALTY_LOCK = threading.Lock()
_ASN_PENALTY_TTL = 3600

# Default label thresholds (overwritten by adaptive calibration)
_DEFAULT_HIGH_THRESHOLD = 70
_DEFAULT_MEDIUM_THRESHOLD = 40

# Known hosting/cloud ASNs to seed
_KNOWN_HOSTING_ASNS: list[dict[str, Any]] = [
    {"asn": "13335", "org": "Cloudflare", "category": "cdn", "trust_level": 3},
    {"asn": "16509", "org": "Amazon AWS", "category": "cloud", "trust_level": 3},
    {"asn": "14618", "org": "Amazon AWS", "category": "cloud", "trust_level": 3},
    {"asn": "15169", "org": "Google Cloud", "category": "cloud", "trust_level": 3},
    {"asn": "8075", "org": "Microsoft Azure", "category": "cloud", "trust_level": 3},
    {"asn": "16276", "org": "OVH", "category": "hosting", "trust_level": 2},
    {"asn": "14061", "org": "DigitalOcean", "category": "cloud", "trust_level": 2},
    {"asn": "63949", "org": "Linode", "category": "cloud", "trust_level": 2},
    {"asn": "24940", "org": "Hetzner", "category": "hosting", "trust_level": 2},
    {"asn": "20473", "org": "Vultr", "category": "cloud", "trust_level": 2},
    {"asn": "8100", "org": "QuadraNet", "category": "hosting", "trust_level": 2},
    {"asn": "46664", "org": "VolumeDrive", "category": "hosting", "trust_level": 2},
    {"asn": "12876", "org": "Online.net", "category": "hosting", "trust_level": 2},
    {"asn": "60068", "org": "CDN77", "category": "cdn", "trust_level": 3},
    {"asn": "54113", "org": "Fastly", "category": "cdn", "trust_level": 3},
]


# ASN Whitelist


def seed_asn_whitelist() -> None:
    """Insert known hosting/cloud ASNs if the table is empty."""
    try:
        conn = _get_connection()
        count = conn.execute("SELECT COUNT(*) FROM asn_whitelist").fetchone()[0]
        if count == 0:
            conn.executemany(
                """
                INSERT INTO asn_whitelist (asn, org, category, trust_level)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(asn) DO NOTHING
                """,
                [(a["asn"], a["org"], a["category"], a["trust_level"]) for a in _KNOWN_HOSTING_ASNS],
            )
            conn.commit()
            logger.info(f"Seeded {len(_KNOWN_HOSTING_ASNS)} ASNs into asn_whitelist")
    except Exception as e:
        logger.warning(f"ASN whitelist seed failed: {e}")
    finally:
        conn.close()


def _get_asn_penalty(ip: str) -> int:
    """Return score penalty (0-20) if IP belongs to a known hosting/cloud ASN."""
    cache_key = ip
    with _ASN_PENALTY_LOCK:
        cached = _ASN_PENALTY_CACHE.get(cache_key)
        if cached is not None and (time.time() - cached.get("_ts", 0)) < _ASN_PENALTY_TTL:
            return cached["penalty"]

    penalty = 0
    try:
        conn = _get_connection()
        row = conn.execute(
            "SELECT asn FROM ip_enrichment WHERE ip = ?",
            (ip,),
        ).fetchone()
        conn.close()
        if row and row["asn"]:
            asn = str(row["asn"]).split()[0]  # e.g. "AS15169 Google LLC" → "15169"
            conn = _get_connection()
            whitelist_row = conn.execute(
                "SELECT trust_level FROM asn_whitelist WHERE asn = ?",
                (asn,),
            ).fetchone()
            conn.close()
            if whitelist_row:
                tl = whitelist_row["trust_level"]
                if tl >= 3:
                    penalty = 15
                elif tl >= 2:
                    penalty = 10
                elif tl >= 1:
                    penalty = 5
    except Exception as e:
        logger.warning(f"ASN penalty lookup failed for {ip}: {e}")

    with _ASN_PENALTY_LOCK:
        _ASN_PENALTY_CACHE[cache_key] = {"penalty": penalty, "_ts": time.time()}
    return penalty


# IP Whitelist


# IPs a successful read has already shown to be whitelisted. Only positive
# answers are remembered, so this is bounded by the whitelist itself (23 rows
# today) rather than by the number of IPs ever checked.
_KNOWN_WHITELISTED: set[str] = set()


def is_ip_whitelisted(ip: str) -> bool:
    """Check if an IP is in the manual whitelist.

    A read failure must not answer "not whitelisted". This is the
    highest-priority override in `get_or_compute_ai_profile`, so returning
    False on a transient error silently strips the protection: the IP falls
    through to a full profile computation and a DB write. On 2026-08-12 a
    six-second `disk I/O error` storm produced 151 such failures, past the
    three retries `query_with_retry` already spends.

    So a failure returns the last answer a successful read gave for this IP.
    Removal from the whitelist still takes effect on the next successful read;
    only the failure path holds the protective answer.
    """
    try:
        row = query_with_retry("SELECT 1 FROM ai_ip_whitelist WHERE ip = ?", (ip,))
        if row is not None:
            _KNOWN_WHITELISTED.add(ip)
            return True
        _KNOWN_WHITELISTED.discard(ip)
        return False
    except Exception as e:
        if ip in _KNOWN_WHITELISTED:
            logger.warning(f"IP whitelist check failed for {ip}: {e} — keeping known whitelisted")
            return True
        logger.warning(f"IP whitelist check failed for {ip}: {e}")
        return False


def add_ip_to_whitelist(ip: str, reason: str = "", added_by: str = "admin") -> None:
    """Add an IP to the manual whitelist."""
    try:
        conn = _get_connection()
        conn.execute(
            """
            INSERT INTO ai_ip_whitelist (ip, reason, added_by)
            VALUES (?, ?, ?)
            ON CONFLICT(ip) DO UPDATE SET
                reason=excluded.reason,
                added_by=excluded.added_by,
                added_at=CURRENT_TIMESTAMP
            """,
            (ip, reason, added_by),
        )
        conn.commit()
        conn.close()
        logger.info(f"Whitelisted IP {ip}: {reason}")
    except Exception as e:
        logger.warning(f"IP whitelist insert failed for {ip}: {e}")


def remove_ip_from_whitelist(ip: str) -> None:
    """Remove an IP from the manual whitelist."""
    try:
        conn = _get_connection()
        conn.execute("DELETE FROM ai_ip_whitelist WHERE ip = ?", (ip,))
        conn.commit()
        conn.close()
        # Drop the remembered positive here too, so an unwhitelist takes effect
        # in this process even if the very next check hits a read failure.
        _KNOWN_WHITELISTED.discard(ip)
    except Exception as e:
        logger.warning(f"IP whitelist delete failed for {ip}: {e}")


# Adaptive Threshold Calibration


def _recompute_calibration() -> None:
    """Compute percentiles from human-likely profiles (last 7d) and store in ai_calibration.

    Anti-poisoning: earlier this function trained on `ai_score < 40` only. If
    AI bots scored below 40 (false negatives) they pulled the "low" thresholds
    toward AI-like behaviour, making detection less sensitive over time.
    Training set now restricts to:
      - whitelisted IPs (ground-truth human) regardless of score, OR
      - low-score (<40) AND high-confidence (>=0.7) profiles where we trust
        the call.
    """
    try:
        conn = _get_connection()
        cutoff = (datetime.now(timezone.utc) - timedelta(days=7)).isoformat()
        rows = conn.execute(
            """
            SELECT eap.features_json, eap.ai_score, eap.source, eap.confidence,
                   CASE WHEN w.ip IS NOT NULL THEN 1 ELSE 0 END AS is_whitelisted
            FROM external_ai_profiles eap
            LEFT JOIN ai_ip_whitelist w ON w.ip = eap.ip
            WHERE eap.computed_at >= ?
              AND (
                w.ip IS NOT NULL
                OR (eap.ai_score < 40 AND eap.confidence >= 0.7)
              )
            """,
            (cutoff,),
        ).fetchall()
        conn.close()

        if len(rows) < 5:
            logger.info(
                f"Calibration skipped: only {len(rows)} ground-truth-human profiles in last 7d (< 5)"
            )
            return

        # Aggregate feature values per source
        feature_values: dict[str, list[float]] = {}
        scores: list[int] = []
        for row in rows:
            features = json.loads(row["features_json"]) if row["features_json"] else {}
            scores.append(row["ai_score"])
            for key, val in features.items():
                if isinstance(val, (int, float)) and val is not None:
                    feature_values.setdefault(key, []).append(float(val))

        calibrated: dict[str, float] = {}

        # Per-feature percentiles (p10 / p50 / p90)
        for feature, values in feature_values.items():
            if len(values) < 5:
                continue
            values_sorted = sorted(values)
            p10 = _percentile(values_sorted, 10)
            p50 = _percentile(values_sorted, 50)
            p90 = _percentile(values_sorted, 90)
            # Store p10 as "low" threshold and p90 as "high" threshold
            calibrated[f"{feature}_low"] = round(p10, 4)
            calibrated[f"{feature}_mid"] = round(p50, 4)
            calibrated[f"{feature}_high"] = round(p90, 4)

        # Adaptive label thresholds from score distribution
        if len(scores) >= 10:
            scores_sorted = sorted(scores)
            calibrated["label_high"] = round(_percentile(scores_sorted, 90), 1)
            calibrated["label_medium"] = round(_percentile(scores_sorted, 70), 1)

        # Persist
        conn = _get_connection()
        now = datetime.now(timezone.utc).isoformat()
        for name, val in calibrated.items():
            parts = name.rsplit("_", 1)
            feature_name = parts[0]
            suffix = parts[1] if len(parts) > 1 else "value"
            conn.execute(
                """
                INSERT INTO ai_calibration (feature_name, source, threshold_value, n_samples, computed_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(feature_name, source) DO UPDATE SET
                    threshold_value=excluded.threshold_value,
                    n_samples=excluded.n_samples,
                    computed_at=excluded.computed_at
                """,
                (f"{feature_name}_{suffix}", "external", val, len(rows), now),
            )
        conn.commit()
        conn.close()

        with _CALIBRATION_LOCK:
            _CALIBRATION_CACHE.clear()
            _CALIBRATION_CACHE.update(calibrated)
            _CALIBRATION_CACHE["_cached_at"] = time.time()

        logger.info(f"Calibration recomputed from {len(rows)} profiles; {len(calibrated)} thresholds stored")
    except Exception as e:
        logger.warning(f"Calibration recomputation failed: {e}")


def _percentile(sorted_values: list[float], p: float) -> float:
    """Return the p-th percentile of a sorted list (linear interpolation)."""
    if not sorted_values:
        return 0.0
    n = len(sorted_values)
    if n == 1:
        return sorted_values[0]
    k = (n - 1) * (p / 100.0)
    f = int(k)
    c = f + 1 if f + 1 < n else f
    if f == c:
        return sorted_values[f]
    return sorted_values[f] + (k - f) * (sorted_values[c] - sorted_values[f])


def get_calibrated_threshold(name: str, source: str = "external", default: float | None = None) -> float | None:
    """Return a calibrated threshold from memory cache or DB."""
    # Fast memory path
    with _CALIBRATION_LOCK:
        cached = _CALIBRATION_CACHE.get(name)
        if cached is not None and (time.time() - _CALIBRATION_CACHE.get("_cached_at", 0)) < _CALIBRATION_TTL_SECONDS:
            return cached

    # DB fallback
    try:
        row = query_with_retry(
            "SELECT threshold_value FROM ai_calibration WHERE feature_name = ? AND source = ?",
            (name, source),
        )
        if row:
            val = float(row["threshold_value"])
            with _CALIBRATION_LOCK:
                _CALIBRATION_CACHE[name] = val
            return val
    except Exception as e:
        logger.warning(f"Calibration DB lookup failed for {name}: {e}")

    return default


def get_adaptive_label_thresholds() -> tuple[int, int]:
    """Return (high_threshold, medium_threshold) from calibration or defaults."""
    high = get_calibrated_threshold("label_high", default=_DEFAULT_HIGH_THRESHOLD)
    medium = get_calibrated_threshold("label_medium", default=_DEFAULT_MEDIUM_THRESHOLD)
    return int(high or _DEFAULT_HIGH_THRESHOLD), int(medium or _DEFAULT_MEDIUM_THRESHOLD)


# Background thread


def _calibration_refresh_loop() -> None:
    """Daemon thread: recompute calibration every 6 hours."""
    # Initial seed
    seed_asn_whitelist()
    _recompute_calibration()
    while True:
        time.sleep(_CALIBRATION_TTL_SECONDS)
        try:
            _recompute_calibration()
        except Exception as e:
            logger.warning(f"Calibration refresh error: {e}")


# Disabled under the test suite (AISEC_DISABLE_BG_REFRESH): the loop hits the
# shared DB on a timer and races the recovery tests that repoint DB_PATH at a
# malformed file. Production leaves the flag unset.
if os.getenv("AISEC_DISABLE_BG_REFRESH") != "1":
    threading.Thread(target=_calibration_refresh_loop, daemon=True, name="ai-calib-bg").start()
