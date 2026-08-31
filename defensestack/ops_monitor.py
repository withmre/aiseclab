from __future__ import annotations

import json
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from project_paths import HONEYPOT_LOG_DIR, LOG_DIR as PROJECT_LOG_DIR

from defensestack.calibration_source import read_active_threshold
from defensestack.database import _get_connection

EXPECTED_SERVICES: tuple[dict[str, Any], ...] = (
    {"service": "honeypot-wordpress", "label": "WordPress Honeypot", "container": "aisec-honeypot-wp", "critical": True},
    {"service": "logger", "label": "Network Logger", "container": "aisec-logger", "critical": True},
    {"service": "attacker", "label": "R&D Runner", "container": "aisec-attacker", "critical": False},
    {"service": "rd-etl-worker", "label": "ETL Worker", "container": "aisec-rd-etl", "critical": False},
    {"service": "target-dvwa", "label": "DVWA Lab", "container": "aisec-dvwa", "critical": False},
)

_RUNTIME_LOG_SOURCES: dict[str, tuple[Path, ...]] = {
    "siem": (PROJECT_LOG_DIR / "defensestack.log",),
    "frontend": (
        PROJECT_LOG_DIR / "frontend_server.err.log",
        PROJECT_LOG_DIR / "frontend_server.out.log",
    ),
    "honeypot": (
        HONEYPOT_LOG_DIR / "wordpress.ndjson",
        Path("/var/log/honeypot/wordpress.ndjson"),
    ),
}

_HONEYPOT_LOG_PATHS: tuple[Path, ...] = _RUNTIME_LOG_SOURCES["honeypot"]
_TAIL_BYTES = 128_000


def parse_compose_ps_json(raw: str) -> list[dict[str, Any]]:
    text = raw.strip()
    if not text:
        return []
    if text.startswith("["):
        data = json.loads(text)
        return data if isinstance(data, list) else [data]
    return [json.loads(line) for line in text.splitlines() if line.strip()]


def _detect_compose_command() -> list[str] | None:
    if shutil.which("docker"):
        try:
            res = subprocess.run(
                ["docker", "compose", "version"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=5,
                check=False,
            )
            if res.returncode == 0:
                return ["docker", "compose"]
        except Exception:
            pass
    if shutil.which("docker-compose"):
        try:
            res = subprocess.run(
                ["docker-compose", "version"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=5,
                check=False,
            )
            if res.returncode == 0:
                return ["docker-compose"]
        except Exception:
            pass
    return None


def _run_compose_command(base: list[str], *args: str) -> str:
    result = subprocess.run(
        [*base, *args],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    output = (result.stdout or "").strip() or (result.stderr or "").strip()
    if result.returncode != 0:
        raise RuntimeError(output or f"{' '.join(base)} {' '.join(args)} failed")
    return output


def _choose_existing_path(paths: tuple[Path, ...] | list[Path]) -> Path | None:
    for path in paths:
        if path.exists():
            return path
    return None


def _status_rank(status: str) -> int:
    ranks = {"critical": 3, "warning": 2, "ok": 1, "unknown": 0}
    return ranks.get(status, 0)


def _normalize_service_row(service_meta: dict[str, Any], row: dict[str, Any] | None) -> dict[str, Any]:
    if row is None:
        return {
            "service": service_meta["service"],
            "label": service_meta["label"],
            "container": service_meta["container"],
            "status": "critical" if service_meta["critical"] else "warning",
            "state": "missing",
            "health": "",
            "detail": "Service missing from docker compose ps",
            "critical": bool(service_meta["critical"]),
        }

    state = str(row.get("State") or "").strip().lower()
    health = str(row.get("Health") or "").strip().lower()
    status_text = str(row.get("Status") or "").strip()
    detail = status_text or state or "unknown"
    if state == "running" and "unhealthy" not in health and "unhealthy" not in status_text.lower() and "restarting" not in status_text.lower():
        normalized_status = "ok"
    elif "restarting" in status_text.lower() or state == "restarting":
        normalized_status = "critical"
    elif "unhealthy" in health or "unhealthy" in status_text.lower():
        normalized_status = "critical"
    elif state:
        normalized_status = "warning" if state in {"created", "exited", "paused"} else "critical"
    else:
        normalized_status = "unknown"
    return {
        "service": service_meta["service"],
        "label": service_meta["label"],
        "container": str(row.get("Name") or service_meta["container"]),
        "status": normalized_status,
        "state": state or "unknown",
        "health": health,
        "detail": detail,
        "critical": bool(service_meta["critical"]),
    }


def get_service_health_snapshot() -> dict[str, Any]:
    base = _detect_compose_command()
    checked_at = datetime.now(timezone.utc).isoformat()
    honeypot_log_path = _choose_existing_path(_HONEYPOT_LOG_PATHS)

    if not base:
        return {
            "available": False,
            "checked_at": checked_at,
            "summary": "Docker/Compose unavailable on this host",
            "issues": ["docker compose unavailable"],
            "services": [
                {
                    "service": meta["service"],
                    "label": meta["label"],
                    "container": meta["container"],
                    "status": "unknown",
                    "state": "unavailable",
                    "health": "",
                    "detail": "Docker/Compose not reachable",
                    "critical": bool(meta["critical"]),
                }
                for meta in EXPECTED_SERVICES
            ],
            "honeypot_log": {
                "exists": bool(honeypot_log_path),
                "path": str(honeypot_log_path) if honeypot_log_path else "",
            },
        }

    issues: list[str] = []
    rows: list[dict[str, Any]] = []
    try:
        rows = parse_compose_ps_json(_run_compose_command(base, "ps", "--format", "json"))
    except Exception as exc:
        issues.append(str(exc))

    by_service = {str(row.get("Service") or ""): row for row in rows}
    services = [_normalize_service_row(meta, by_service.get(meta["service"])) for meta in EXPECTED_SERVICES]

    for service in services:
        if service["status"] != "ok":
            issues.append(f"{service['service']}: {service['detail']}")

    honeypot_log: dict[str, Any] = {
        "exists": bool(honeypot_log_path),
        "path": str(honeypot_log_path) if honeypot_log_path else "",
    }
    if honeypot_log_path:
        stat = honeypot_log_path.stat()
        age_seconds = max(0, int(datetime.now(timezone.utc).timestamp() - stat.st_mtime))
        honeypot_log["last_modified"] = datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc).isoformat()
        honeypot_log["age_seconds"] = age_seconds
        if age_seconds > 3600:
            issues.append(f"honeypot_log stale ({age_seconds}s)")
    else:
        issues.append("honeypot log file missing")

    if issues:
        summary = "Issues detected on the runtime stack"
    else:
        summary = "All expected services are up"

    return {
        "available": True,
        "checked_at": checked_at,
        "summary": summary,
        "issues": issues,
        "services": services,
        "honeypot_log": honeypot_log,
    }


def get_ingestion_snapshot() -> dict[str, Any]:
    conn = _get_connection()
    try:
        rows = conn.execute(
            """
            SELECT source,
                   COUNT(*) AS count,
                   MAX(timestamp) AS last_seen
            FROM detection_logs
            GROUP BY source
            ORDER BY count DESC, source ASC
            """
        ).fetchall()
    finally:
        conn.close()

    sources = [dict(row) for row in rows]
    honeypot_row = next((row for row in sources if row["source"] == "honeypot"), None)
    honeypot_log_path = _choose_existing_path(_HONEYPOT_LOG_PATHS)
    snapshot: dict[str, Any] = {
        "sources": sources,
        "honeypot_events": int(honeypot_row["count"]) if honeypot_row else 0,
        "honeypot_last_seen": honeypot_row["last_seen"] if honeypot_row else None,
        "honeypot_log_exists": bool(honeypot_log_path),
        "honeypot_log_path": str(honeypot_log_path) if honeypot_log_path else "",
    }
    if honeypot_log_path:
        stat = honeypot_log_path.stat()
        snapshot["honeypot_log_last_modified"] = datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc).isoformat()
        snapshot["honeypot_log_age_seconds"] = max(0, int(datetime.now(timezone.utc).timestamp() - stat.st_mtime))
    else:
        snapshot["honeypot_log_age_seconds"] = None
    return snapshot


def get_attack_map_points(window_hours: int = 168, limit: int = 200, source: str | None = None) -> dict[str, Any]:
    """Aggregate geolocated attack sources for the live map.

    Every time predicate below compares the raw `timestamp` column, never
    `datetime(timestamp)`. `sql_timestamp` normalises the stored form on the
    single write path precisely so that a plain string comparison stays
    chronological, and wrapping the column in a function costs the index: the
    plan degrades from `(ANY(src_ip) AND timestamp>?)` to `(src_ip>?)`, which
    evaluates the conversion once per row over the whole table.
    """
    conn = _get_connection()
    try:
        params: list[Any] = [f"-{max(1, window_hours)} hours"]
        sql = """
            SELECT
                dl.src_ip AS ip,
                MAX(dl.timestamp) AS last_seen,
                COUNT(*) AS event_count,
                COALESCE(MAX(dl.ai_score), 0) AS max_ai_score,
                MAX(ie.country) AS country,
                MAX(ie.city) AS city,
                MAX(ie.region) AS region,
                MAX(ie.org) AS org,
                MAX(ie.lat) AS lat,
                MAX(ie.lon) AS lon
            FROM detection_logs dl
            LEFT JOIN ip_enrichment ie ON ie.ip = dl.src_ip
            WHERE dl.src_ip IS NOT NULL
              AND dl.src_ip != ''
              AND dl.timestamp >= datetime('now', ?)
              AND ie.lat IS NOT NULL
              AND ie.lon IS NOT NULL
        """
        if source:
            sql += " AND dl.source = ?"
            params.append(source)
        sql += """
            GROUP BY dl.src_ip
            ORDER BY event_count DESC, last_seen DESC
            LIMIT ?
        """
        params.append(limit)
        rows = [dict(row) for row in conn.execute(sql, params).fetchall()]

        countries = [
            dict(row)
            for row in conn.execute(
                """
                SELECT COALESCE(ie.country, 'Unknown') AS country, COUNT(DISTINCT dl.src_ip) AS ip_count
                FROM detection_logs dl
                LEFT JOIN ip_enrichment ie ON ie.ip = dl.src_ip
                WHERE dl.src_ip IS NOT NULL
                  AND dl.src_ip != ''
                  AND dl.timestamp >= datetime('now', ?)
                GROUP BY COALESCE(ie.country, 'Unknown')
                ORDER BY ip_count DESC, country ASC
                LIMIT 8
                """,
                (f"-{max(1, window_hours)} hours",),
            ).fetchall()
        ]

        # How far back the retained data actually reaches inside the requested
        # window. detection_logs is pruned at 48h, so the selector's "7 days"
        # and "30 days" return exactly the same rows as "everything" and the
        # map presented 47h of events as a week. Scoped to the window rather
        # than the whole table, so it answers "what did this request cover",
        # and MIN over the range reads one end of the index.
        oldest_hours = conn.execute(
            """
            SELECT (julianday('now') - julianday(MIN(timestamp))) * 24.0
            FROM detection_logs
            WHERE timestamp >= datetime('now', ?)
            """,
            (f"-{max(1, window_hours)} hours",),
        ).fetchone()[0]
    finally:
        conn.close()

    # The map colours a source against the live decision threshold rather than
    # a hard-coded 40/70 split: with the calibrated threshold well below that
    # split, a fixed scale painted almost every flagged source as "clean".
    try:
        threshold = float(read_active_threshold())
    except Exception:
        threshold = 70.0

    requested = max(1, window_hours)
    return {
        "points": rows,
        "countries": countries,
        "window_hours": requested,
        # What the retained data can actually serve, so a caller asking for a
        # week is told it received two days rather than left to assume.
        "covered_hours": (
            round(min(float(requested), float(oldest_hours)), 1)
            if oldest_hours is not None
            else 0.0
        ),
        "ai_threshold": threshold,
    }


def get_attack_event_feed(
    limit: int = 100,
    q: str | None = None,
    source: str | None = None,
    hours: int = 24,
    after_id: int = 0,
) -> dict[str, Any]:
    conn = _get_connection()
    try:
        sql = """
            SELECT id, timestamp, src_ip, method, path, query, user_agent, source,
                   recon_pattern, ai_tag, ai_score, is_ai_detected
            FROM detection_logs
            WHERE timestamp >= datetime('now', ?)
        """
        params: list[Any] = [f"-{max(1, hours)} hours"]
        if after_id > 0:
            sql += " AND id > ?"
            params.append(after_id)
        if source:
            sql += " AND source = ?"
            params.append(source)
        if q:
            like = f"%{q.lower()}%"
            sql += """
                AND (
                    LOWER(COALESCE(src_ip, '')) LIKE ?
                    OR LOWER(COALESCE(method, '')) LIKE ?
                    OR LOWER(COALESCE(path, '')) LIKE ?
                    OR LOWER(COALESCE(query, '')) LIKE ?
                    OR LOWER(COALESCE(user_agent, '')) LIKE ?
                    OR LOWER(COALESCE(recon_pattern, '')) LIKE ?
                    OR LOWER(COALESCE(ai_tag, '')) LIKE ?
                )
            """
            params.extend([like] * 7)
        # Bare column, not datetime(timestamp): sql_timestamp normalises every
        # stored value to a lexicographically-chronological UTC string, so the
        # plain-string order equals the datetime() order while letting
        # idx_detection_logs_ts supply it instead of a full temp-b-tree sort.
        sql += " ORDER BY timestamp DESC, id DESC LIMIT ?"
        params.append(max(1, min(limit, 500)))
        rows = [dict(row) for row in conn.execute(sql, params).fetchall()]
    finally:
        conn.close()

    newest_id = rows[0]["id"] if rows else after_id
    return {"events": rows, "limit": limit, "after_id": after_id, "latest_id": newest_id}


def _tail_lines(path: Path, max_bytes: int = _TAIL_BYTES) -> list[str]:
    if not path.exists():
        return []
    size = path.stat().st_size
    offset = max(0, size - max_bytes)
    with path.open("r", encoding="utf-8", errors="replace") as handle:
        handle.seek(offset)
        if offset > 0:
            handle.readline()
        return handle.read().splitlines()


def _normalize_runtime_line(source: str, path: Path, line: str) -> dict[str, Any]:
    timestamp = ""
    level = "INFO"
    message = line

    if path.suffix == ".ndjson":
        try:
            record = json.loads(line)
        except Exception:
            record = {}
        timestamp = str(record.get("ts") or record.get("timestamp") or "")
        level = "ALERT" if record.get("is_ai_detected") else "INFO"
        method = str(record.get("method") or "").strip()
        req_path = str(record.get("path") or "").strip()
        src_ip = str(record.get("src_ip") or "").strip()
        event = str(record.get("event") or "").strip()
        parts = [part for part in (src_ip, method, req_path, event) if part]
        message = " ".join(parts) or line
    else:
        if " | " in line:
            parts = line.split(" | ", 3)
            if len(parts) >= 3:
                timestamp = parts[0].strip()
                level = parts[1].strip().upper()
                message = parts[3].strip() if len(parts) == 4 else parts[-1].strip()
        elif len(line) >= 19 and line[4] == "-" and line[7] == "-":
            timestamp = line[:19]
            message = line[19:].strip()

    return {
        "source": source,
        "file": path.name,
        "timestamp": timestamp,
        "level": level,
        "message": message,
        "raw": line,
    }


def get_runtime_log_feed(limit: int = 120, q: str | None = None, source: str | None = None) -> dict[str, Any]:
    selected_sources = [source] if source and source != "all" else list(_RUNTIME_LOG_SOURCES.keys())
    needle = q.lower() if q else ""
    events: list[dict[str, Any]] = []

    for source_name in selected_sources:
        for path in _RUNTIME_LOG_SOURCES.get(source_name, ()):
            if not path.exists():
                continue
            for line in _tail_lines(path):
                if needle and needle not in line.lower():
                    continue
                events.append(_normalize_runtime_line(source_name, path, line))

    events.sort(key=lambda item: ((item.get("timestamp") or ""), item.get("file") or "", item.get("message") or ""), reverse=True)
    trimmed = events[: max(1, min(limit, 500))]
    return {"events": trimmed, "count": len(trimmed), "available_sources": list(_RUNTIME_LOG_SOURCES.keys())}
