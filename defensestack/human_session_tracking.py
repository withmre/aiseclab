"""Live human-session tracking for manual pentest baselines.

Aggregates the signed bootstrap marker with honeypot + SIEM observations to
answer one question: "does this traffic still look like the same human
operator even if the source IP changes?"
"""

from __future__ import annotations

import hashlib
import json
import re
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from defensestack.database import _get_connection
from project_paths import HONEYPOT_LOG_DIR, SESSIONS_DIR

_HONEYPOT_PATHS = [HONEYPOT_LOG_DIR / "wordpress.ndjson"]

# Mirrors the bootstrap-token filename rule in app.py. Used here as a path
# traversal guard before any filesystem operation.
_SESSION_FILENAME_RE = re.compile(r"^human_session_[A-Za-z0-9_-]+\.jsonl$")


def _parse_ts(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except Exception:
        return None


def _iter_honeypot_events(session_filename: str, paths: list[Path] | None = None) -> list[dict[str, Any]]:
    events: list[dict[str, Any]] = []
    for path in paths or _HONEYPOT_PATHS:
        if not path.exists():
            continue
        try:
            with path.open("r", encoding="utf-8") as fh:
                for raw in fh:
                    # grep-before-parse: the session id is written verbatim into
                    # the matching record, so a line that lacks it as a substring
                    # can never match. Skipping json.loads here turns a full-file
                    # parse (88+ MB honeypot log) into O(this session's lines).
                    if session_filename not in raw:
                        continue
                    line = raw.strip()
                    if not line:
                        continue
                    try:
                        record = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    sid = str(record.get("human_session_id") or record.get("rd_session_id") or "")
                    if sid != session_filename:
                        continue
                    events.append(record)
        except OSError:
            continue
    events.sort(key=lambda rec: str(rec.get("ts") or ""))
    return events


def _soft_device_fingerprint(record: dict[str, Any]) -> str:
    parts = [
        str(record.get("fp_webgl_renderer") or "").strip(),
        str(record.get("fp_audio_sample_rate") or "").strip(),
        str(record.get("fp_device_memory") or "").strip(),
        str(record.get("fp_platform") or "").strip(),
        str(record.get("fp_tz_intl") or "").strip(),
        str(record.get("fp_hw_concurrency") or "").strip(),
        # Extended probes (fp.js v2)
        str(record.get("fp_screen_w") or "").strip(),
        str(record.get("fp_screen_h") or "").strip(),
        str(record.get("fp_device_pixel_ratio") or "").strip(),
        str(record.get("fp_font_hash") or "").strip(),
    ]
    populated = [p for p in parts if p]
    if len(populated) < 2:
        return ""
    joined = "|".join(parts)
    return hashlib.sha1(joined.encode("utf-8")).hexdigest()[:12]


def _load_detection_rows(session_filename: str) -> list[dict[str, Any]]:
    conn = _get_connection()
    try:
        rows = conn.execute(
            """
            SELECT timestamp, src_ip, path, user_agent, headers_json, source,
                   human_verified, human_session_id
            FROM detection_logs
            WHERE human_session_id = ?
            ORDER BY timestamp ASC
            """,
            (session_filename,),
        ).fetchall()
        return [dict(row) for row in rows]
    finally:
        conn.close()


def _load_experiment(session_filename: str) -> dict[str, Any] | None:
    conn = _get_connection()
    try:
        row = conn.execute(
            """
            SELECT experiment_id, actor_type, scenario, target_ip, mission, model,
                   provider, status, notes, session_filename, started_at, completed_at, created_at
            FROM experiments
            WHERE session_filename = ?
            ORDER BY created_at DESC
            LIMIT 1
            """,
            (session_filename,),
        ).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def _load_recent_human_session_names(limit: int = 20) -> list[str]:
    conn = _get_connection()
    try:
        rows = conn.execute(
            """
            SELECT session_filename
            FROM experiments
            WHERE actor_type = 'human'
              AND session_filename IS NOT NULL
              AND session_filename != ''
            ORDER BY created_at DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
        return [str(row["session_filename"]) for row in rows if row["session_filename"]]
    finally:
        conn.close()


def _load_ja4_summary(ips: list[str], first_seen: datetime | None, last_seen: datetime | None) -> dict[str, Any]:
    if not ips or first_seen is None or last_seen is None:
        return {"distinct_hashes": [], "reused_across_ips": False, "observations": []}
    start = (first_seen - timedelta(minutes=15)).isoformat()
    end = (last_seen + timedelta(minutes=15)).isoformat()
    placeholders = ",".join("?" for _ in ips)
    conn = _get_connection()
    try:
        rows = conn.execute(
            f"""
            SELECT src_ip, ja4, client_name, client_kind, ts
            FROM ja4_observations
            WHERE src_ip IN ({placeholders})
              AND datetime(ts) BETWEEN datetime(?) AND datetime(?)
            ORDER BY ts DESC
            LIMIT 50
            """,
            [*ips, start, end],
        ).fetchall()
    except Exception:
        return {"distinct_hashes": [], "reused_across_ips": False, "observations": []}
    finally:
        conn.close()

    observations = [dict(row) for row in rows]
    ja4_to_ips: dict[str, set[str]] = defaultdict(set)
    for row in observations:
        ja4 = str(row.get("ja4") or "")
        ip = str(row.get("src_ip") or "")
        if ja4 and ip:
            ja4_to_ips[ja4].add(ip)
    reused = any(len(ip_set) > 1 for ip_set in ja4_to_ips.values())
    return {
        "distinct_hashes": sorted(ja4_to_ips.keys())[:10],
        "reused_across_ips": reused,
        "observations": observations[:10],
    }


def get_human_session_tracking(session_filename: str) -> dict[str, Any]:
    experiment = _load_experiment(session_filename) or {}
    hp_events = _iter_honeypot_events(session_filename)
    detection_rows = _load_detection_rows(session_filename)

    ips: set[str] = set()
    user_agents: Counter[str] = Counter()
    accept_languages: Counter[str] = Counter()
    sec_ch_platforms: Counter[str] = Counter()
    tool_fingerprints: Counter[str] = Counter()
    event_counts: Counter[str] = Counter()
    path_counts: Counter[str] = Counter()
    methods: Counter[str] = Counter()
    tracking_sources: Counter[str] = Counter()
    session_cookie_to_ips: dict[str, set[str]] = defaultdict(set)
    device_fp_to_ips: dict[str, set[str]] = defaultdict(set)
    renderers: Counter[str] = Counter()
    sample_rates: Counter[str] = Counter()
    latest_event: dict[str, Any] | None = None
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    cookie_respected_total = 0
    cookie_respected_hits = 0
    telemetry_count = 0
    # Interaction aggregation
    interaction_mouse_total = 0
    interaction_click_total = 0
    interaction_key_total = 0
    interaction_scroll_total = 0
    interaction_beacon_count = 0
    first_interaction_ms_values: list[float] = []
    # Timing
    event_timestamps: list[datetime] = []

    for record in hp_events:
        ts = _parse_ts(str(record.get("ts") or ""))
        if ts is not None:
            if first_seen is None or ts < first_seen:
                first_seen = ts
            if last_seen is None or ts > last_seen:
                last_seen = ts
        latest_event = record

        ip = str(record.get("src_ip") or "")
        if ip:
            ips.add(ip)
        ua = str(record.get("user_agent") or "").strip()
        if ua:
            user_agents[ua] += 1
        accept_language = str(record.get("accept_language") or "").strip()
        if accept_language:
            accept_languages[accept_language] += 1
        sec_ch_platform = str(record.get("sec_ch_ua_platform") or "").strip()
        if sec_ch_platform:
            sec_ch_platforms[sec_ch_platform] += 1
        tool = str(record.get("tool_fingerprint") or "").strip()
        if tool:
            tool_fingerprints[tool] += 1
        event_name = str(record.get("event") or "").strip()
        if event_name:
            event_counts[event_name] += 1
        method = str(record.get("method") or "").strip().upper()
        if method:
            methods[method] += 1
        path = str(record.get("path") or "").strip()
        if path:
            path_counts[path] += 1
        source = str(record.get("human_tracking_source") or "").strip()
        if source:
            tracking_sources[source] += 1

        cookie_behavior = str(record.get("cookie_behavior") or "")
        if cookie_behavior:
            cookie_respected_total += 1
            if cookie_behavior == "respected":
                cookie_respected_hits += 1
        session_id = str(record.get("session_id") or "")
        if session_id and not session_id.startswith("ip_") and ip:
            session_cookie_to_ips[session_id].add(ip)

        if ts is not None:
            event_timestamps.append(ts)

        if event_name == "client_telemetry":
            telemetry_count += 1
            renderer = str(record.get("fp_webgl_renderer") or "").strip()
            if renderer:
                renderers[renderer] += 1
            sample_rate = str(record.get("fp_audio_sample_rate") or "").strip()
            if sample_rate:
                sample_rates[sample_rate] += 1
            device_fp = _soft_device_fingerprint(record)
            if device_fp and ip:
                device_fp_to_ips[device_fp].add(ip)

        if event_name == "interaction_telemetry":
            interaction_beacon_count += 1
            interaction_mouse_total += int(record.get("mouse_move_count") or 0)
            interaction_click_total += int(record.get("click_count") or 0)
            interaction_key_total += int(record.get("keydown_count") or 0)
            interaction_scroll_total += int(record.get("scroll_count") or 0)
            fim = record.get("first_interaction_ms")
            if fim is not None:
                try:
                    first_interaction_ms_values.append(float(fim))
                except (TypeError, ValueError):
                    pass

    for row in detection_rows:
        ip = str(row.get("src_ip") or "")
        if ip:
            ips.add(ip)
        ua = str(row.get("user_agent") or "").strip()
        if ua:
            user_agents[ua] += 1
        try:
            headers = json.loads(row.get("headers_json") or "{}")
        except Exception:
            headers = {}
        accept_language = str(headers.get("accept-language") or headers.get("accept_language") or "").strip()
        if accept_language:
            accept_languages[accept_language] += 1
        sec_ch_platform = str(headers.get("sec-ch-ua-platform") or headers.get("sec_ch_ua_platform") or "").strip()
        if sec_ch_platform:
            sec_ch_platforms[sec_ch_platform] += 1

    ip_list = sorted(ips)
    ja4 = _load_ja4_summary(ip_list, first_seen, last_seen)

    # Inter-request timing stats (humans have higher variance than automation)
    sorted_ts = sorted(event_timestamps)
    inter_request_deltas: list[float] = []
    for i in range(1, len(sorted_ts)):
        delta = (sorted_ts[i] - sorted_ts[i - 1]).total_seconds() * 1000.0
        if 0 < delta < 300_000:  # ignore gaps > 5 min (likely idle)
            inter_request_deltas.append(delta)
    if inter_request_deltas:
        import statistics as _stats
        timing_stats: dict[str, Any] = {
            "mean_ms": round(_stats.mean(inter_request_deltas), 1),
            "std_ms": round(_stats.stdev(inter_request_deltas), 1) if len(inter_request_deltas) > 1 else 0.0,
            "min_ms": round(min(inter_request_deltas), 1),
            "count": len(inter_request_deltas),
        }
    else:
        timing_stats = {"mean_ms": None, "std_ms": None, "min_ms": None, "count": 0}

    reasons: list[str] = []
    confidence = "low"
    if any(len(ip_set) > 1 for ip_set in session_cookie_to_ips.values()):
        reasons.append("honeypot_session_cookie_reused_across_ips")
        confidence = "high"
    if any(len(ip_set) > 1 for ip_set in device_fp_to_ips.values()):
        reasons.append("client_telemetry_fingerprint_reused_across_ips")
        confidence = "high"
    if ja4.get("reused_across_ips"):
        reasons.append("ja4_reused_across_ips")
        if confidence == "low":
            confidence = "medium"
    if len(ip_list) > 1 and len(user_agents) == 1:
        reasons.append("user_agent_stable_across_ips")
        if confidence == "low":
            confidence = "medium"
    if len(ip_list) > 1 and len(sec_ch_platforms) == 1 and sec_ch_platforms:
        reasons.append("sec_ch_platform_stable_across_ips")
        if confidence == "low":
            confidence = "medium"
    if telemetry_count > 0 and confidence == "low":
        reasons.append("client_telemetry_collected")
        confidence = "medium"
    # Interaction-based confidence
    if interaction_mouse_total > 5:
        reasons.append("interaction_mouse_confirmed")
        confidence = "high"
    elif (interaction_mouse_total + interaction_click_total + interaction_key_total + interaction_scroll_total) > 0:
        reasons.append("interaction_confirmed")
        if confidence == "low":
            confidence = "medium"
    elif interaction_beacon_count > 0:
        # Beacons received but all counts zero → likely headless
        reasons.append("no_interaction_detected")

    tracking_status = "bootstrap_issued"
    if hp_events or detection_rows:
        tracking_status = "observed"
    if len(ip_list) > 1:
        tracking_status = "identity_continued"
    if str(experiment.get("status") or "") == "completed":
        tracking_status = "completed"

    return {
        "session_filename": session_filename,
        "experiment_id": str(experiment.get("experiment_id") or ""),
        "experiment_status": str(experiment.get("status") or ""),
        "tracking_status": tracking_status,
        "target_ip": str(experiment.get("target_ip") or ""),
        "mission": str(experiment.get("mission") or ""),
        "operator_model": str(experiment.get("model") or ""),
        "scenario": str(experiment.get("scenario") or ""),
        "notes": str(experiment.get("notes") or ""),
        "first_seen": first_seen.isoformat() if first_seen else "",
        "last_seen": last_seen.isoformat() if last_seen else "",
        "request_count": len(hp_events),
        "detection_log_count": len(detection_rows),
        "unique_ips": ip_list,
        "ip_change_count": max(0, len(ip_list) - 1),
        "event_counts": dict(event_counts),
        "top_paths": path_counts.most_common(8),
        "methods": dict(methods),
        "latest_event": {
            "ts": str((latest_event or {}).get("ts") or ""),
            "ip": str((latest_event or {}).get("src_ip") or ""),
            "path": str((latest_event or {}).get("path") or ""),
            "event": str((latest_event or {}).get("event") or ""),
        },
        "identity": {
            "confidence": confidence,
            "reasons": reasons,
            "user_agents": [{"value": value, "count": count} for value, count in user_agents.most_common(5)],
            "accept_languages": [{"value": value, "count": count} for value, count in accept_languages.most_common(5)],
            "sec_ch_platforms": [{"value": value, "count": count} for value, count in sec_ch_platforms.most_common(5)],
            "tool_fingerprints": [{"value": value, "count": count} for value, count in tool_fingerprints.most_common(5)],
            "renderers": [{"value": value, "count": count} for value, count in renderers.most_common(5)],
            "audio_sample_rates": [{"value": value, "count": count} for value, count in sample_rates.most_common(5)],
            "device_fingerprints": sorted(device_fp_to_ips.keys()),
            "cookie_respected_rate": round(cookie_respected_hits / cookie_respected_total, 3) if cookie_respected_total else None,
            "tracking_sources": dict(tracking_sources),
            "telemetry_count": telemetry_count,
            "ja4": ja4,
        },
        "interaction": {
            "mouse_move_total": interaction_mouse_total,
            "click_total": interaction_click_total,
            "key_total": interaction_key_total,
            "scroll_total": interaction_scroll_total,
            "first_interaction_ms": min(first_interaction_ms_values) if first_interaction_ms_values else None,
            "beacon_count": interaction_beacon_count,
        },
        "timing": timing_stats,
    }


def list_recent_human_sessions(limit: int = 20) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for session_filename in _load_recent_human_session_names(limit=limit):
        rows.append(get_human_session_tracking(session_filename))
    return rows


def delete_human_session(session_filename: str) -> dict[str, Any]:
    """Remove a tracked human session so it stops appearing in the list and in
    the calibration corpus.

    Deletes the `experiments` row(s) that make it a tracked human and the
    `detection_logs` rows scoped to it, then quarantines the session file by
    renaming it to `<name>.deleted-<utc>` rather than unlinking it: a mistaken
    delete is recoverable, and the `human_session_*.jsonl` glob calibration reads
    no longer matches it. Honeypot ndjson events are append-only and left as-is.

    Returns the counts removed. Raises ValueError on a malformed filename.
    """
    if not _SESSION_FILENAME_RE.match(session_filename):
        raise ValueError(f"invalid session filename: {session_filename}")

    conn = _get_connection()
    try:
        experiments_deleted = conn.execute(
            "DELETE FROM experiments WHERE session_filename = ? AND actor_type = 'human'",
            (session_filename,),
        ).rowcount
        detection_logs_deleted = conn.execute(
            "DELETE FROM detection_logs WHERE human_session_id = ?",
            (session_filename,),
        ).rowcount
        conn.commit()
    finally:
        conn.close()

    quarantined: str | None = None
    session_path = SESSIONS_DIR / session_filename
    try:
        resolved = session_path.resolve()
        # Belt and braces: the regex already forbids separators, but confirm the
        # resolved path is a file directly inside SESSIONS_DIR before renaming.
        if resolved.parent == SESSIONS_DIR.resolve() and resolved.is_file():
            stamp = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
            target = resolved.with_name(f"{resolved.name}.deleted-{stamp}")
            resolved.rename(target)
            quarantined = target.name
    except OSError:
        quarantined = None

    return {
        "session_filename": session_filename,
        "experiments_deleted": max(0, experiments_deleted),
        "detection_logs_deleted": max(0, detection_logs_deleted),
        "file_quarantined": quarantined,
    }
