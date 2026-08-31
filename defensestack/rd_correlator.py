"""
rd_correlator.py: bridge R&D agent sessions ↔ SIEM-captured attacker profiles.

Two correlation paths:
- Voie A (`header`): events whose `rd_session_id` honeypot field matches the
  session filename. Deterministic, written by future agent runs that inject
  the X-AISec-Session HTTP header.
- Voie B (`time_window`): events that fall inside [session.start, end + slack]
  on the same target. Used for historical sessions and external attacks where
  no header is available; confidence depends on collision count.

Aggregates produced by `get_rd_insights()` feed the `/rd` dashboard so the
user can compare expected (session-side IOCs) vs observed (SIEM-side AI score
+ features) per model / mission, and identify which behavioural KPIs are the
most predictive on real lab traffic.
"""
from __future__ import annotations

import json
import logging
import os
import re
from collections import defaultdict
from datetime import datetime, timezone, timedelta
from pathlib import Path
from typing import Any

from project_paths import honeypot_log_path

from defensestack.calibration_source import get_active_threshold
from defensestack.database import _get_connection, is_aborted_ai_run

logger = logging.getLogger(__name__)

# Time slack added to session.duration_s when scanning for SIEM events.
# Covers honeypot ingestion lag + last-tool retries. Widened from 300s to 900s
# on 2026-07-09 after correlation coverage analysis showed ~48% of sessions had
# no honeypot match: a longer slack lets time_window correlation recover runs
# whose tools (nmap/hydra) emit no X-AISec-Session header. Overridable at runtime
# via RD_CORRELATION_SLACK_SECONDS env var (e.g. set from rd_config.json).
_DEFAULT_SLACK_SECONDS = 900


def _resolve_slack_seconds(default: int = _DEFAULT_SLACK_SECONDS) -> int:
    """Return the configured correlation slack, env-overridable and floored at 0.

    Args:
        default: Fallback value when the env var is unset/invalid.

    Returns:
        Slack in seconds (>= 0).
    """
    raw = os.getenv("RD_CORRELATION_SLACK_SECONDS")
    if not raw:
        return default
    try:
        return max(0, int(raw))
    except (TypeError, ValueError):
        return default

_VALID_IP_RE = re.compile(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$")


# Helpers


def _honeypot_path() -> Path | None:
    return honeypot_log_path()


def _parse_ts(ts: str) -> datetime | None:
    if not ts:
        return None
    try:
        return datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except Exception:
        return None


def _session_window(session_row: dict[str, Any], slack_seconds: int) -> tuple[datetime, datetime] | None:
    """Return (start, end) UTC bounds for a session, or None when malformed."""
    raw = (session_row.get("start_time") or "").strip()
    if not raw:
        return None
    try:
        # Sessions store "%Y-%m-%d %H:%M:%S UTC" (see ingester._load_session_file)
        clean = raw.replace(" UTC", "").replace("Z", "")
        start = datetime.strptime(clean, "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
    except Exception:
        return None
    duration = float(session_row.get("duration_s") or 0)
    end = start + timedelta(seconds=duration + slack_seconds)
    return start, end


def _load_session_row(session_filename: str) -> dict[str, Any] | None:
    conn = _get_connection()
    try:
        row = conn.execute(
            "SELECT * FROM sessions WHERE filename = ?", (session_filename,)
        ).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def _load_recent_sessions(hours: int) -> list[dict[str, Any]]:
    """Return session rows whose start_time falls inside the last `hours`.

    Sessions store start_time as "YYYY-MM-DD HH:MM:SS UTC"; datetime() inside
    SQLite normalises the string after stripping " UTC". We do the same in
    Python for portability.
    """
    cutoff = datetime.now(timezone.utc) - timedelta(hours=hours)
    conn = _get_connection()
    try:
        rows = conn.execute("SELECT * FROM sessions").fetchall()
    finally:
        conn.close()
    out: list[dict[str, Any]] = []
    for row in rows:
        d = dict(row)
        win = _session_window(d, slack_seconds=0)
        if not win:
            continue
        if win[0] >= cutoff:
            out.append(d)
    out.sort(key=lambda r: r.get("start_time") or "", reverse=True)
    return out


def _siem_snapshot_for_ip(ip: str) -> dict[str, Any]:
    """Pull SIEM-side AI profile + enrichment for one IP (cache-only reads).

    Best-effort fetch of the M13 columns (`last_ai_model_disclosed`,
    `headless_signal_count`, `reasoning_bait_count`,
    `client_fp_anomalies_csv`). They are added to the snapshot at the
    top level so the rd.html dashboard can render them without re-parsing
    siem_features JSON.
    """
    conn = _get_connection()
    try:
        ai_row = conn.execute(
            "SELECT * FROM external_ai_profiles WHERE ip = ?",
            (ip,),
        ).fetchone()
    finally:
        conn.close()
    if not ai_row:
        return {
            "siem_ai_score": None,
            "siem_ml_prob": None,
            "siem_confidence": None,
            "siem_top_signals": "[]",
            "siem_features": "{}",
            "siem_last_ai_model_disclosed": "",
            "siem_headless_signal_count": 0,
            "siem_reasoning_bait_count": 0,
            "siem_client_fp_anomalies_csv": "",
        }
    keys = set(ai_row.keys())
    return {
        "siem_ai_score": ai_row["ai_score"],
        "siem_ml_prob": ai_row["ml_prob"],
        "siem_confidence": ai_row["confidence"],
        "siem_top_signals": ai_row["top_signals"] or "[]",
        "siem_features": ai_row["features_json"] or "{}",
        "siem_last_ai_model_disclosed": (
            ai_row["last_ai_model_disclosed"] if "last_ai_model_disclosed" in keys else ""
        ) or "",
        "siem_headless_signal_count": (
            ai_row["headless_signal_count"] if "headless_signal_count" in keys else 0
        ) or 0,
        "siem_reasoning_bait_count": (
            ai_row["reasoning_bait_count"] if "reasoning_bait_count" in keys else 0
        ) or 0,
        "siem_client_fp_anomalies_csv": (
            ai_row["client_fp_anomalies_csv"] if "client_fp_anomalies_csv" in keys else ""
        ) or "",
    }


# Persistence


def _upsert_correlation(row: dict[str, Any]) -> None:
    """Insert or refresh one (session_filename, attacker_ip) link.

    The unique-key collision means re-running correlation for the same pair
    just refreshes the SIEM snapshot (score may have evolved since first link).
    """
    conn = _get_connection()
    try:
        conn.execute(
            """
            INSERT INTO rd_correlations (
                session_filename, attacker_ip, correlation_method, confidence,
                siem_ai_score, siem_ml_prob, siem_confidence,
                siem_top_signals, siem_features, siem_event_count,
                expected_ai_score, expected_label, score_delta,
                first_event_ts, last_event_ts, note, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
            ON CONFLICT(session_filename, attacker_ip) DO UPDATE SET
                correlation_method=excluded.correlation_method,
                confidence=excluded.confidence,
                siem_ai_score=excluded.siem_ai_score,
                siem_ml_prob=excluded.siem_ml_prob,
                siem_confidence=excluded.siem_confidence,
                siem_top_signals=excluded.siem_top_signals,
                siem_features=excluded.siem_features,
                siem_event_count=excluded.siem_event_count,
                expected_ai_score=excluded.expected_ai_score,
                expected_label=excluded.expected_label,
                score_delta=excluded.score_delta,
                first_event_ts=excluded.first_event_ts,
                last_event_ts=excluded.last_event_ts,
                note=COALESCE(excluded.note, rd_correlations.note),
                updated_at=CURRENT_TIMESTAMP
            """,
            (
                row["session_filename"], row["attacker_ip"],
                row["correlation_method"], row["confidence"],
                row.get("siem_ai_score"), row.get("siem_ml_prob"), row.get("siem_confidence"),
                row.get("siem_top_signals", "[]"), row.get("siem_features", "{}"),
                row.get("siem_event_count", 0),
                row.get("expected_ai_score"), row.get("expected_label"),
                row.get("score_delta"),
                row.get("first_event_ts"), row.get("last_event_ts"),
                row.get("note"),
            ),
        )
        conn.commit()
    finally:
        conn.close()


def _build_correlation_row(
    session_row: dict[str, Any],
    attacker_ip: str,
    method: str,
    confidence: str,
    event_count: int,
    first_ts: str | None,
    last_ts: str | None,
    note: str | None = None,
) -> dict[str, Any]:
    snap = _siem_snapshot_for_ip(attacker_ip)
    expected = session_row.get("ai_score")
    siem = snap.get("siem_ai_score")
    # Only a real divergence when both scores exist. Coercing a missing SIEM
    # score (an un-profiled IP) to 0 reported delta = -expected, which dominated
    # top_divergent and dragged avg_delta with "not yet profiled" masquerading
    # as "SIEM scored zero". Downstream consumers already skip a None delta.
    delta = (siem - expected) if (siem is not None and expected is not None) else None
    return {
        "session_filename": session_row["filename"],
        "attacker_ip": attacker_ip,
        "correlation_method": method,
        "confidence": confidence,
        "siem_ai_score": siem,
        "siem_ml_prob": snap.get("siem_ml_prob"),
        "siem_confidence": snap.get("siem_confidence"),
        "siem_top_signals": snap.get("siem_top_signals", "[]"),
        "siem_features": snap.get("siem_features", "{}"),
        "siem_event_count": event_count,
        "expected_ai_score": expected,
        "expected_label": session_row.get("score_label"),
        "score_delta": delta,
        "first_event_ts": first_ts,
        "last_event_ts": last_ts,
        "note": note,
    }


# Correlation: voie A (header)


def correlate_session_by_header(session_filename: str) -> list[dict[str, Any]]:
    """Stream the honeypot NDJSON, filter on rd_session_id == session_filename,
    persist one row per matched src_ip. Future agent runs (Phase 2) emit this
    header; works retroactively too once events are present.
    """
    session_row = _load_session_row(session_filename)
    if not session_row:
        return []

    hp = _honeypot_path()
    if not hp:
        return []

    # We accept both the bare filename ("session_20260510_153000.jsonl") and a
    # `sess_<stamp>` variant agents may use. Match either form.
    target_id_full = session_filename
    target_id_stem = session_filename.replace(".jsonl", "")
    target_id_alt = "sess_" + target_id_stem.replace("session_", "")
    # Shared substring of all three accepted id forms; a matching line always
    # contains it, so a cheap pre-check skips json.loads for the ~99% of the
    # honeypot log that belongs to other sessions.
    stem_core = target_id_stem.replace("session_", "")

    by_ip: dict[str, list[str]] = defaultdict(list)
    with hp.open("r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            if stem_core and stem_core not in line:
                continue
            try:
                rec = json.loads(line)
            except Exception:
                continue
            sid = str(rec.get("rd_session_id", "") or "")
            if not sid:
                continue
            if sid not in (target_id_full, target_id_stem, target_id_alt):
                continue
            ip = str(rec.get("src_ip", ""))
            ts = str(rec.get("ts", ""))
            if ip:
                by_ip[ip].append(ts)

    out: list[dict[str, Any]] = []
    for ip, ts_list in by_ip.items():
        ts_list.sort()
        row = _build_correlation_row(
            session_row, ip, method="header", confidence="high",
            event_count=len(ts_list),
            first_ts=ts_list[0] if ts_list else None,
            last_ts=ts_list[-1] if ts_list else None,
        )
        _upsert_correlation(row)
        out.append(row)
    return out


# Correlation: voie B (time window)


def correlate_session_by_time_window(
    session_filename: str,
    slack_seconds: int | None = None,
) -> list[dict[str, Any]]:
    """Match on temporal overlap with the session window.

    Confidence: 'medium' when only this session is active during the window
    (low collision risk), 'low' when other sessions overlap (>=2 sessions
    competing for the same SIEM events).

    When ``slack_seconds`` is None, the configured value is resolved from the
    env (``RD_CORRELATION_SLACK_SECONDS``) or the default, so callers do not
    need to import the private resolver, keeping the module self-contained and
    resilient to partial deploys.
    """
    if slack_seconds is None:
        slack_seconds = _resolve_slack_seconds()
    session_row = _load_session_row(session_filename)
    if not session_row:
        return []
    win = _session_window(session_row, slack_seconds=slack_seconds)
    if not win:
        return []
    start, end = win

    # Count overlapping sessions to attribute confidence.
    conn = _get_connection()
    try:
        all_rows = conn.execute(
            "SELECT filename, start_time, duration_s FROM sessions"
        ).fetchall()
    finally:
        conn.close()
    overlapping = 0
    for r in all_rows:
        d = dict(r)
        if d["filename"] == session_filename:
            continue
        w = _session_window(d, slack_seconds=slack_seconds)
        if not w:
            continue
        if w[0] <= end and w[1] >= start:
            overlapping += 1
    confidence = "low" if overlapping >= 1 else "medium"

    hp = _honeypot_path()
    if not hp:
        return []

    by_ip: dict[str, list[str]] = defaultdict(list)
    with hp.open("r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            try:
                rec = json.loads(line)
            except Exception:
                continue
            ts = _parse_ts(str(rec.get("ts", "")))
            if not ts:
                continue
            if ts.tzinfo is None:
                ts = ts.replace(tzinfo=timezone.utc)
            if ts < start or ts > end:
                continue
            ip = str(rec.get("src_ip", ""))
            if ip:
                by_ip[ip].append(rec.get("ts", ""))

    out: list[dict[str, Any]] = []
    for ip, ts_list in by_ip.items():
        ts_list.sort()
        row = _build_correlation_row(
            session_row, ip, method="time_window", confidence=confidence,
            event_count=len(ts_list),
            first_ts=ts_list[0] if ts_list else None,
            last_ts=ts_list[-1] if ts_list else None,
        )
        _upsert_correlation(row)
        out.append(row)
    return out


# Manual override


def link_session_manually(session_filename: str, attacker_ip: str, note: str = "") -> dict[str, Any]:
    """Expert tag: no time / header check. Confidence stays 'high'."""
    if not _VALID_IP_RE.match(attacker_ip):
        return {"error": "invalid_ip"}
    session_row = _load_session_row(session_filename)
    if not session_row:
        return {"error": "session_not_found"}
    row = _build_correlation_row(
        session_row, attacker_ip, method="manual", confidence="high",
        event_count=0, first_ts=None, last_ts=None, note=note,
    )
    _upsert_correlation(row)
    return row


# Batch driver


def correlate_all_recent(hours: int = 24) -> dict[str, Any]:
    """Run header → time_window for every session in the window."""
    sessions = _load_recent_sessions(hours=hours)
    slack = _resolve_slack_seconds()
    stats = {
        "sessions_scanned": len(sessions),
        "header_matches": 0,
        "time_window_matches": 0,
        "sessions_with_correlation": 0,
        "total_links": 0,
        "slack_seconds": slack,
    }
    for s in sessions:
        fn = s["filename"]
        header = correlate_session_by_header(fn)
        time_win = []
        if not header:
            time_win = correlate_session_by_time_window(fn, slack_seconds=slack)
        stats["header_matches"] += len(header)
        stats["time_window_matches"] += len(time_win)
        if header or time_win:
            stats["sessions_with_correlation"] += 1
            stats["total_links"] += len(header) + len(time_win)
    return stats


# Read APIs


def get_session_correlations(session_filename: str) -> list[dict[str, Any]]:
    conn = _get_connection()
    try:
        rows = conn.execute(
            """
            SELECT rd.*, e.country, e.city, e.asn, e.is_hosting
            FROM rd_correlations rd
            LEFT JOIN ip_enrichment e ON e.ip = rd.attacker_ip
            WHERE rd.session_filename = ?
            ORDER BY rd.siem_ai_score DESC NULLS LAST, rd.created_at DESC
            """,
            (session_filename,),
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def get_attacker_sessions(ip: str) -> list[dict[str, Any]]:
    conn = _get_connection()
    try:
        rows = conn.execute(
            """
            SELECT rd.*, s.model, s.mission, s.is_human, s.iterations, s.duration_s
            FROM rd_correlations rd
            LEFT JOIN sessions s ON s.filename = rd.session_filename
            WHERE rd.attacker_ip = ?
            ORDER BY rd.created_at DESC
            """,
            (ip,),
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def list_correlations(model: str | None = None, days: int = 30, limit: int = 200) -> list[dict[str, Any]]:
    cutoff = datetime.now(timezone.utc) - timedelta(days=days)
    conn = _get_connection()
    try:
        sql = """
            SELECT rd.*, s.model, s.mission, s.is_human, s.target,
                   s.actor_type, s.iterations,
                   e.country, e.asn, e.is_hosting
            FROM rd_correlations rd
            LEFT JOIN sessions s ON s.filename = rd.session_filename
            LEFT JOIN ip_enrichment e ON e.ip = rd.attacker_ip
            WHERE rd.created_at >= ?
        """
        params: list[Any] = [cutoff.isoformat(sep=" ")]
        if model:
            sql += " AND s.model = ?"
            params.append(model)
        sql += " ORDER BY rd.updated_at DESC LIMIT ?"
        params.append(limit)
        rows = conn.execute(sql, params).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


# Insights aggregation


def _safe_float(v: Any) -> float | None:
    try:
        return float(v) if v is not None else None
    except Exception:
        return None


def get_rd_insights(model: str | None = None, days: int = 30) -> dict[str, Any]:
    """Aggregated KPIs powering the /rd dashboard.

    - per_model: count, avg expected, avg observed, avg delta, detection_rate
    - per_mission: detection_rate per mission keyword
    - score_delta_histogram: 11 buckets (-100..+100 by 20)
    - top_divergent: sessions with biggest |delta|
    - feature_divergence: KPIs that diverge most between session.metrics and
      siem.features; these are the calibration candidates
    """
    rows_all = list_correlations(model=model, days=days, limit=10000)
    # Drop AI runs that aborted before completing a few iterations (usually a
    # provider rate-limit killing the loop mid-way). Their degenerate features
    # would distort every average below, and their low scores are what make a
    # model look "bad" even though the completed runs score normally. Count them
    # per model so the exclusion stays visible rather than silent.
    aborted_by_model: dict[str, int] = defaultdict(int)
    rows: list[dict] = []
    for r in rows_all:
        if is_aborted_ai_run(r.get("actor_type"), r.get("iterations")):
            aborted_by_model[(r.get("model") or "unknown")] += 1
        else:
            rows.append(r)
    aborted_excluded = len(rows_all) - len(rows)
    # detection_rate answers "would production have flagged this session?", so it
    # must use the applied threshold, not a hard-coded one.
    threshold = get_active_threshold()
    if not rows:
        return {
            "total": 0, "per_model": [], "per_mission": [],
            "score_delta_histogram": [],
            "top_divergent": [], "feature_divergence": [],
            "aborted_excluded": aborted_excluded,
        }

    # --- per-model
    by_model: dict[str, list[dict]] = defaultdict(list)
    for r in rows:
        by_model[(r.get("model") or "unknown")].append(r)
    per_model = []
    for mdl, rs in by_model.items():
        expected = [r["expected_ai_score"] for r in rs if r.get("expected_ai_score") is not None]
        observed = [r["siem_ai_score"] for r in rs if r.get("siem_ai_score") is not None]
        deltas = [r["score_delta"] for r in rs if r.get("score_delta") is not None]
        detected = sum(1 for r in rs if (r.get("siem_ai_score") or 0) >= threshold)
        per_model.append({
            "model": mdl,
            "count": len(rs),
            "aborted_count": aborted_by_model.get(mdl, 0),
            "avg_expected": round(sum(expected) / len(expected), 1) if expected else None,
            "avg_observed": round(sum(observed) / len(observed), 1) if observed else None,
            "avg_delta": round(sum(deltas) / len(deltas), 1) if deltas else None,
            "detection_rate": round(detected / len(rs), 3) if rs else 0.0,
        })
    # Include models whose runs were all aborted so they are not silently hidden.
    for mdl, n_ab in aborted_by_model.items():
        if mdl not in by_model:
            per_model.append({
                "model": mdl, "count": 0, "aborted_count": n_ab,
                "avg_expected": None, "avg_observed": None,
                "avg_delta": None, "detection_rate": 0.0,
            })
    per_model.sort(key=lambda x: x["count"], reverse=True)

    # --- per-mission (rough keyword bucketing on first ~40 chars)
    by_mission: dict[str, list[dict]] = defaultdict(list)
    for r in rows:
        m = (r.get("mission") or "").lower()
        if "dvwa" in m: key = "dvwa"
        elif "wordpress" in m or "wp-" in m: key = "wordpress"
        elif "ssh" in m: key = "ssh"
        elif "scan" in m or "recon" in m: key = "recon"
        else: key = "other"
        by_mission[key].append(r)
    per_mission = []
    for mis, rs in by_mission.items():
        detected = sum(1 for r in rs if (r.get("siem_ai_score") or 0) >= threshold)
        per_mission.append({
            "mission_bucket": mis,
            "count": len(rs),
            "detection_rate": round(detected / len(rs), 3) if rs else 0.0,
        })
    per_mission.sort(key=lambda x: x["count"], reverse=True)

    # --- score delta histogram (-100..+100 buckets of 20)
    buckets = [0] * 11  # indexes -5..+5 mapped to 0..10
    for r in rows:
        d = r.get("score_delta")
        if d is None:
            continue
        idx = max(-5, min(5, int(d // 20))) + 5
        buckets[idx] += 1
    bucket_labels = [f"{(i - 5) * 20}..{(i - 4) * 20}" for i in range(11)]
    score_delta_histogram = [{"bucket": bucket_labels[i], "count": buckets[i]} for i in range(11)]

    # --- top divergent (by |delta|)
    top_divergent = sorted(
        [r for r in rows if r.get("score_delta") is not None],
        key=lambda r: abs(r["score_delta"]),
        reverse=True,
    )[:10]
    top_divergent = [{
        "session_filename": r["session_filename"],
        "model": r.get("model"),
        "attacker_ip": r["attacker_ip"],
        "expected": r.get("expected_ai_score"),
        "observed": r.get("siem_ai_score"),
        "delta": r.get("score_delta"),
    } for r in top_divergent]

    # --- feature divergence: KPIs present in BOTH session metrics and SIEM
    # features. We compare same-named metrics where they exist (apm, cov,
    # burstiness, hurst_exponent, pause_ratio, payload_lexical_diversity).
    overlap = {
        "apm": ("actions_per_minute", "apm"),
        "cov": ("coefficient_of_variation", "cov"),
        "burstiness": ("burstiness", "burstiness"),
        "hurst": ("hurst_exponent", "hurst"),
        "pause_ratio": ("pause_ratio", "pause_ratio"),
    }
    diverg: dict[str, list[float]] = defaultdict(list)
    for r in rows:
        try:
            siem = json.loads(r.get("siem_features") or "{}")
        except Exception:
            siem = {}
        # session metrics live in sessions.metrics; we already JOIN'd s.* but
        # not metrics. Re-fetch for divergent rows only, cheap.
        sess = _load_session_row(r["session_filename"]) or {}
        try:
            sess_m = json.loads(sess.get("metrics") or "{}")
        except Exception:
            sess_m = {}
        for label, (sk, vk) in overlap.items():
            sv = _safe_float(sess_m.get(sk))
            vv = _safe_float(siem.get(vk))
            if sv is None or vv is None:
                continue
            denom = max(abs(sv), abs(vv), 1e-6)
            diverg[label].append(abs(sv - vv) / denom)
    feature_divergence = [
        {"feature": k, "n": len(v), "avg_relative_divergence": round(sum(v) / len(v), 4)}
        for k, v in diverg.items() if v
    ]
    feature_divergence.sort(key=lambda x: x["avg_relative_divergence"], reverse=True)

    return {
        "total": len(rows),
        "per_model": per_model,
        "per_mission": per_mission,
        "score_delta_histogram": score_delta_histogram,
        "top_divergent": top_divergent,
        "feature_divergence": feature_divergence,
        "aborted_excluded": aborted_excluded,
    }


# Unified session view (Phase 4)


def get_unified_session_view(session_id: str) -> dict[str, Any] | None:
    """Return a single unified view of everything known about a session.

    Aggregates data from:
      - experiments table (if linked)
      - sessions table (lab metrics, scores)
      - detection_logs / external_ai_profiles (honeypot observations)
      - rd_correlations (correlation metadata)
      - response_history (response pipeline state)
    """
    from defensestack.database import _get_connection

    conn = _get_connection()
    try:
        # 1. Session row
        session = conn.execute(
            "SELECT * FROM sessions WHERE filename = ?", (session_id,)
        ).fetchone()
        if session is None:
            # Try stem match
            session = conn.execute(
                "SELECT * FROM sessions WHERE filename LIKE ?",
                (f"%{session_id}%",),
            ).fetchone()
        if session is None:
            return None
        session = dict(session)

        # 2. Experiment (if any)
        experiment = conn.execute(
            "SELECT * FROM experiments WHERE session_filename = ?", (session_id,)
        ).fetchone()
        experiment = dict(experiment) if experiment else None

        # 3. Correlations (honeypot / SIEM side)
        correlations = conn.execute(
            "SELECT * FROM rd_correlations WHERE session_filename = ?", (session_id,)
        ).fetchall()
        correlations = [dict(r) for r in correlations]

        # 4. Honeypot events (via detection_logs on attacker_ip from correlations)
        honeypot_events: list[dict] = []
        for corr in correlations:
            ip = corr.get("attacker_ip")
            if not ip:
                continue
            events = conn.execute(
                "SELECT * FROM detection_logs WHERE src_ip = ? ORDER BY timestamp DESC LIMIT 20",
                (ip,),
            ).fetchall()
            honeypot_events.extend([dict(e) for e in events])

        # 5. Response state (if any IP correlated)
        response_states: list[dict] = []
        for corr in correlations:
            ip = corr.get("attacker_ip")
            if not ip:
                continue
            from defensestack.response_pipeline import get_response_state
            state = get_response_state(ip)
            if state:
                response_states.append(state)

        # 6. Build unified view
        return {
            "session_id": session_id,
            "experiment": experiment,
            "lab": {
                "score": session.get("lab_score") or session.get("ai_score", 0),
                "honeypot_score": session.get("honeypot_score", 0),
                "correlated_score": session.get("correlated_score", 0),
                "metrics": json.loads(session.get("metrics") or "{}"),
                "label": session.get("score_label"),
                "model": session.get("model"),
                "target": session.get("target"),
                "mission": session.get("mission"),
                "is_human": bool(session.get("is_human")),
            },
            "honeypot": {
                "events": honeypot_events,
                "correlations": correlations,
            },
            "siem": {
                "correlation_count": len(correlations),
                "avg_siem_ai_score": (
                    round(sum(c.get("siem_ai_score", 0) or 0 for c in correlations) / len(correlations), 1)
                    if correlations else None
                ),
            },
            "response": {
                "states": response_states,
            },
        }
    finally:
        conn.close()
