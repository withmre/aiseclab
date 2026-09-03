"""
app.py: DefenseStack SIEM web interface.

FastAPI application serving the behavioral IOC dashboard.
Run with:
    cd /path/to/AISecLab
    source .venv/bin/activate
    uvicorn defensestack.app:app --host 0.0.0.0 --port 8000
"""

from __future__ import annotations

import csv
import io
import base64
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import sqlite3
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote, urlsplit, urlunsplit


from project_paths import load_env

# Must be called before importing auth/ingester so os.getenv() calls inside them
# pick up the values from .env (ADMIN_HASH, SECRET_KEY, etc.). load_env, not
# load_dotenv: a .env carrying a byte-order mark loses its first variable
# silently, and here that variable is DS_SECRET_KEY.
load_env()

import asyncio
import queue
import threading
import logging as _stdlib_logging
import time
from collections import defaultdict, deque
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager
from typing import Any

from loguru import logger
from project_paths import (
    BACKUPS_DIR,
    DATA_DIR,
    HONEYPOT_LOG_DIR,
    LOG_DIR as PROJECT_LOG_DIR,
    get_data_disk_path,
)

class _InterceptHandler(_stdlib_logging.Handler):
    def emit(self, record: _stdlib_logging.LogRecord) -> None:
        try:
            level = logger.level(record.levelname).name
        except ValueError:
            level = record.levelno
        logger.opt(depth=6, exception=record.exc_info).log(level, record.getMessage())

_stdlib_logging.basicConfig(handlers=[_InterceptHandler()], level=0, force=True)

# Third-party libraries emit request-level DEBUG/INFO through the stdlib bridge
# above: httpcore and hpack trace every HTTP frame, httpx logs every request.
# That is pure noise for this service and once filled the file sink with ~20k
# trace lines per restart, so floor them at WARNING regardless of the app log
# level. The app's own loggers (defensestack.*, analyzer.*, attacker.*) are
# untouched, so an operator can still raise LOG_LEVEL to DEBUG for real
# diagnostics without drowning in HTTP wire traces.
_NOISY_LOGGERS = (
    "httpcore", "httpx", "hpack", "h2",
    "urllib3", "filelock", "faiss", "sentence_transformers",
)
for _noisy in _NOISY_LOGGERS:
    _stdlib_logging.getLogger(_noisy).setLevel(_stdlib_logging.WARNING)

# LOG_LEVEL is an operator setting (settings_store) but was never wired to a
# sink, so it had no effect and both sinks defaulted to DEBUG. Wire it here
# (default INFO) and apply it to the console (journald) and file sinks alike.
_LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO").strip().upper() or "INFO"
logger.remove()
logger.add(sys.stderr, level=_LOG_LEVEL, enqueue=True)
logger.add(
    PROJECT_LOG_DIR / "defensestack.log",
    level=_LOG_LEVEL,
    rotation="50 MB",
    retention="30 days",
    compression="gz",
    enqueue=True,
)

from fastapi import FastAPI, Form, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel, Field
from starlette.middleware.gzip import GZipMiddleware
from starlette.middleware.sessions import SessionMiddleware

from defensestack.auth import SECRET_KEY, is_authenticated, verify_password
from defensestack.build_info import BUILD_INFO
from defensestack.calibration_source import (
    DEFAULT_AI_SCORE_THRESHOLD,
    get_active_threshold,
    set_active_threshold,
)
from defensestack.database import (
    get_ai_score_trend,
    get_avg_metrics,
    get_human_session_count,
    get_latest_health_checks,
    get_recent_session_count,
    get_session_count,
    get_sessions_paginated,
    init_db,
    is_login_blocked,
    record_health_check,
    record_login_failure,
    reset_login_attempts,
)
from defensestack.database import (
    DB_PATH,
    _get_connection,
    get_detection_logs,
    get_detection_state,
    get_detection_stats,
    get_ip_correlation_score,
    insert_detection_log,
    insert_detection_logs_batch,
    prune_detection_logs,
    read_ingest_watermark,
    set_detection_state,
    write_ingest_watermark,
)
from defensestack.ingester import get_dashboard_stats, get_session_by_filename, load_all_sessions
from defensestack.human_session_tracking import (
    delete_human_session,
    get_human_session_tracking,
    list_recent_human_sessions,
)
from defensestack.identity_correlator import (
    get_identity,
    get_identity_for_ip,
    get_identity_summary,
    list_identities,
    refresh_identity_clusters,
)
from defensestack.cti_engine import (
    enrich_ip_external,
    export_csv_enriched,
    export_misp_event,
    export_stix_ip_profile,
    get_attacker_profile,
    get_cti_quota_status,
    get_cti_summary,
    get_ip_timeline,
)
from defensestack.soc_analyzer import get_soc_data
from defensestack import soc_analyzer as _soc_mod
from defensestack import cti_engine as _cti_mod
from defensestack.ai_calibration import (
    add_ip_to_whitelist,
    remove_ip_from_whitelist,
    _recompute_calibration,
)
from defensestack.response_pipeline import (
    BLOCK_THRESHOLD as _BAND_BLOCK,
    TAG_THRESHOLD as _BAND_TAG,
    TARPIT_THRESHOLD as _BAND_TARPIT,
    get_tarpit_delay_s_cached,
    peek_tarpit_delay_s,
)
from defensestack import ops_monitor as _ops_monitor

from defensestack.entropy import IATEntropyTracker
from defensestack.i18n import i18n_context_processor

# Ensure DB is ready before serving traffic
init_db()

BASE_DIR = Path(__file__).parent

_HONEYPOT_LOG_PATH: Path = HONEYPOT_LOG_DIR / "wordpress.ndjson"
_HONEYPOT_INGEST_POS: int = 0
# Key under which the tail position survives a restart, in detection_state.
_HONEYPOT_WATERMARK_NAME = "honeypot_wordpress_ndjson"

# Hard cap on detection_logs rows.  The 48h time-window purge in
# _analyze_behavior_patterns is the primary retention control, but if the
# SIEM restarts or the task stalls, this absolute ceiling prevents the
# table from growing without bound.  Env-configurable for operators.
_DETECTION_LOGS_MAX_ROWS: int = int(os.environ.get("DETECTION_LOGS_MAX_ROWS", "500000"))

# The age-based purge of detection_logs was held disabled for one reason: the
# honeypot ingest watermark reset on every restart, so roughly 63% of the table
# was replayed duplicate data which also inflated detection_rollup, and those
# rows were the only remaining evidence of the duplication.
#
# The watermark is now persisted in detection_state, and production was measured
# on 2026-08-06: 500,005 rows against 499,586 distinct (timestamp, src_ip, path,
# method), a ratio of 1.00x, with every group carrying exactly one source. The
# duplication is gone, so the reason to hold the purge is gone with it.
#
# It is armed by default now. Note what that actually changes: the absolute row
# cap was already deleting these rows, silently, by id, every five minutes; the
# table sat pinned at 500,000 with a window of about 2.8 days. Arming the purge
# does not start discarding data, it replaces a size-based eviction with a
# time-based one that says what it keeps. `rollup_detection_logs` runs first in
# the same cycle, so the daily buckets are written before anything is deleted.
# AISEC_ENABLE_DETECTION_PURGE=0 disarms it again.
_DETECTION_PURGE_FLAG = "AISEC_ENABLE_DETECTION_PURGE"

# How far back the ai_score backfill looks. Comfortably wider than the honeypot
# ingest lag and than the 6h window every consumer of that column reads, and
# narrow enough that the predicate rides idx_detection_logs_ts instead of
# scanning the table.
_AI_SCORE_BACKFILL_WINDOW = "-24 hours"


def _detection_purge_enabled() -> bool:
    """True unless the operator has explicitly disarmed the detection_logs age purge."""
    raw = os.environ.get(_DETECTION_PURGE_FLAG, "").strip().lower()
    if raw in {"0", "false", "no", "off"}:
        return False
    return True


# Smallest baseline the behaviour comparator will divide by. Below this, a
# ratio is noise dressed as a finding: with an empty arm the old code fell back
# to `or 1`, so `tagged_recon > baseline_recon * 2` reduced to `x > 0` and the
# comparator emitted the same two findings at confidence 0.95 on every one of
# 537 consecutive cycles.
_BEHAVIOR_BASELINE_MIN_SAMPLES: int = 30

# The only baseline that answers PBQ1. Traffic that merely failed AI attribution
# is internet noise, not a human pentester, so a finding measured against it may
# describe the sensor rather than the behaviour.
_BASELINE_VERIFIED_HUMAN = "verified_human"
_BASELINE_UNATTRIBUTED = "unattributed_traffic"
_BASELINE_NONE = "none"


def _is_loopback_honeypot_source(value: str) -> bool:
    try:
        return ipaddress.ip_address(value).is_loopback
    except ValueError:
        return False

_SSH_LOG_PATHS: list[Path] = [Path("/var/log/auth.log"), Path("/var/log/secure"), DATA_DIR / "auth.log"]
_SSH_INGEST_POS: int = 0
_SSH_LAST_FILE: Path | None = None

# Scanner / attack-tool User-Agent substrings. A request carrying one of these
# is offensive by definition regardless of the path; bump its recon_score at
# ingestion so the SOC and behavioral scorer see real signal (production audit
# showed sqlmap/gobuster requests with recon_score=0 because the honeypot only
# scored explicit trap paths).
_HONEYPOT_SCANNER_UAS = (
    "nmap", "nikto", "sqlmap", "dirb", "gobuster", "ffuf", "wfuzz", "nuclei",
    "masscan", "zgrab", "dirsearch", "feroxbuster", "burpsuite", "zap",
    "metasploit", "hydra", "medusa", "acunetix", "nessus", "wpscan",
)
# Paths whose mere presence in a request indicates reconnaissance / probing
# (admin interfaces, config files, version-control metadata, common exploit
# targets). Hitting one bumps the recon_score even without a trap trigger.
_HONEYPOT_SENSITIVE_PATHS = (
    "/wp-admin", "/wp-login", "/xmlrpc.php", "/phpmyadmin", "/admin",
    "/.env", "/.git", "/config", "/backup", "/shell", "/cgi-bin",
    "/.aws", "/.ssh", "/wp-config", "/vendor/phpunit",
)
_HONEYPOT_SCANNER_UA_SCORE = 20
_HONEYPOT_SENSITIVE_PATH_SCORE = 10


def _honeypot_recon_score(record: dict, event: str, trap_type: str) -> int:
    """Compute the ingestion-time recon_score for a honeypot record.

    Combines the honeypot's own signal (recon_score / ai_score_delta) with a
    scanner-UA bump and a sensitive-path bump so obvious attacks (sqlmap on
    /xmlrpc.php) are never logged with recon_score=0.
    """
    score = max(
        int(record.get("recon_score") or 0),
        int(record.get("ai_score_delta") or 0),
    )
    ua = str(record.get("user_agent") or "").lower()
    if ua and any(p in ua for p in _HONEYPOT_SCANNER_UAS):
        score = max(score, _HONEYPOT_SCANNER_UA_SCORE)
    path = str(record.get("path") or "").lower()
    if path and any(p in path for p in _HONEYPOT_SENSITIVE_PATHS):
        score = max(score, _HONEYPOT_SENSITIVE_PATH_SCORE)
    if trap_type or event == "trap_triggered":
        score = max(score, _HONEYPOT_SENSITIVE_PATH_SCORE)
    return score


def _restore_honeypot_ingest_position() -> None:
    """Resume the honeypot tail where the previous process stopped.

    Without this the offset is a fresh 0 on every start, the whole NDJSON is
    re-read and every line inserted again. detection_logs has no uniqueness
    guard, and deliberately cannot have one: the honeypot writes up to five rows
    per request with different trap variants, and those variants are the PBQ1
    features a UNIQUE constraint would silently discard.
    """
    global _HONEYPOT_INGEST_POS
    try:
        stat = _HONEYPOT_LOG_PATH.stat()
    except OSError:
        return
    mark = read_ingest_watermark(_HONEYPOT_WATERMARK_NAME)
    if not mark:
        return
    if mark["dev"] != stat.st_dev or mark["ino"] != stat.st_ino:
        logger.info("Honeypot log rotated since the last run; ingesting from the start")
        return
    offset = int(mark["offset"])
    if offset > stat.st_size:
        # copytruncate keeps the inode while emptying the file, so the offset
        # can sit past EOF. Clamping it to the new size would be worse than
        # useless: those bytes hold different events now, and seeking there
        # skips everything written since. Start over, as the in-loop rotation
        # check already does.
        logger.info("Honeypot log was truncated in place; ingesting from the start")
        return
    _HONEYPOT_INGEST_POS = offset
    logger.info("Honeypot ingestion resuming at byte {}", _HONEYPOT_INGEST_POS)


async def _ingest_honeypot_once() -> int:
    """Read the honeypot NDJSON forward from the watermark once.

    Split out of the polling loop so the restart behaviour is testable: the
    property that matters is that a second call after a simulated restart
    ingests nothing, and that can only be asserted against a single pass.
    """
    global _HONEYPOT_INGEST_POS
    if not _HONEYPOT_LOG_PATH.exists():
        return 0

    current_size = _HONEYPOT_LOG_PATH.stat().st_size
    if current_size == _HONEYPOT_INGEST_POS:
        return 0

    batch: list[dict[str, Any]] = []
    next_position = _HONEYPOT_INGEST_POS
    with open(_HONEYPOT_LOG_PATH, "r", encoding="utf-8") as f:
        # Rotation can happen after stat() and before open().  Check the
        # opened file itself or we would seek past its end forever.
        opened_stat = os.fstat(f.fileno())
        opened_size = opened_stat.st_size
        start_position = 0 if opened_size < _HONEYPOT_INGEST_POS else _HONEYPOT_INGEST_POS
        f.seek(start_position)
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                continue
            source_ip = str(record.get("src_ip") or "").strip()
            # A host-local request without a forwarded source cannot
            # represent an attacker.  Keep it in the raw honeypot log
            # for diagnostics, but never create a localhost profile
            # in Monitoring, CTI, SOC or the correlation tables.
            if not source_ip or _is_loopback_honeypot_source(source_ip):
                continue
            # Keep the raw traffic and promote explicit traps into the
            # SIEM fields used by Monitoring, Detection and SOC.
            event = str(record.get("event") or "")
            trap_type = str(record.get("trap_type") or "")
            ai_signal = bool(record.get("ai_detected")) or event == "trap_triggered"
            batch.append(
                {
                    "timestamp": record.get("ts"),
                    "src_ip": source_ip,
                    "method": record.get("method"),
                    "path": record.get("path"),
                    "query": record.get("query", ""),
                    "user_agent": record.get("user_agent", ""),
                    "headers_json": json.dumps({
                        "referer": record.get("referer", ""),
                        "accept_language": record.get("accept_language", ""),
                        "accept_encoding": record.get("accept_encoding", ""),
                    }),
                    "body_preview": "",
                    "ai_fingerprint": (
                        record.get("ai_fingerprint", "")
                        or trap_type
                        or record.get("tool_fingerprint", "")
                    ),
                    "is_ai_detected": ai_signal,
                    "session_id": record.get("session_id", ""),
                    "duration_ms": None,
                    "source": "honeypot",
                    "recon_pattern": record.get("recon_pattern", "") or record.get("technique", ""),
                    "recon_score": _honeypot_recon_score(record, event, trap_type),
                    "ai_tag": trap_type or event,
                    "human_verified": bool(record.get("human_verified")),
                    "human_session_id": record.get("human_session_id", ""),
                }
            )
        next_position = f.tell()

    if batch:
        await asyncio.to_thread(insert_detection_logs_batch, batch)
        logger.info("Honeypot ingestion: {} logs ingested", len(batch))
    _HONEYPOT_INGEST_POS = next_position
    # Persisted AFTER the insert, never before: a crash in between costs
    # a re-read of the last batch, which is bounded and duplicated at
    # worst. Persisting first would lose those events for good.
    await asyncio.to_thread(
        write_ingest_watermark,
        _HONEYPOT_WATERMARK_NAME,
        dev=opened_stat.st_dev,
        ino=opened_stat.st_ino,
        offset=next_position,
    )
    return len(batch)


async def _ingest_honeypot_logs() -> None:
    """Tail honeypot NDJSON safely and expose every meaningful signal to the SIEM."""
    await asyncio.sleep(5)  # Let startup settle
    try:
        await asyncio.to_thread(_restore_honeypot_ingest_position)
    except Exception as exc:
        logger.warning("Honeypot watermark restore failed, starting from 0: {}", exc)
    while True:
        try:
            await _ingest_honeypot_once()
        except Exception as exc:
            logger.warning("Honeypot ingestion failed: {}", exc)
        await asyncio.sleep(10)

def _recent_ssh_hits(ip: str) -> int:
    """Count SSH detection logs for an IP in the last minute (blocking sqlite)."""
    conn = _get_connection()
    try:
        row = conn.execute(
            "SELECT COUNT(*) FROM detection_logs WHERE src_ip = ? AND source = 'ssh'"
            " AND timestamp >= datetime('now', '-1 minute')",
            (ip,),
        ).fetchone()
        return row[0] if row else 0
    finally:
        conn.close()


async def _ingest_ssh_logs() -> None:
    """Background task: tail SSH auth logs and insert failed attempts into detection_logs."""
    global _SSH_INGEST_POS, _SSH_LAST_FILE
    await asyncio.sleep(10)  # Let startup settle
    
    # Regex patterns for SSH events
    _SSH_RE = re.compile(r"^(?P<month>\w{3})\s+(?P<day>\d{1,2})\s+(?P<time>[\d:]+)\s+.*sshd\[.*\]:\s+(?P<event>Failed password|Invalid user|Connection closed by authenticating user)\s+.*from\s+(?P<ip>\S+)\s+port\s+(?P<port>\d+)")
    _SSH_TS_YEAR = datetime.now(timezone.utc).year
    
    while True:
        try:
            # Find first readable log file
            log_file: Path | None = None
            for p in _SSH_LOG_PATHS:
                if p.exists():
                    log_file = p
                    break
            
            if not log_file:
                logger.debug("SSH log file not found, retrying in 30s")
                await asyncio.sleep(30)
                continue
            
            # Reset if file changed
            if _SSH_LAST_FILE and _SSH_LAST_FILE != log_file:
                _SSH_INGEST_POS = 0
            _SSH_LAST_FILE = log_file
            
            current_size = log_file.stat().st_size
            if current_size < _SSH_INGEST_POS:
                _SSH_INGEST_POS = 0
            
            if current_size == _SSH_INGEST_POS:
                await asyncio.sleep(30)
                continue
            
            ingested = 0
            with open(log_file, "r", encoding="utf-8", errors="replace") as f:
                f.seek(_SSH_INGEST_POS)
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    m = _SSH_RE.search(line)
                    if not m:
                        continue
                    
                    ip = m.group("ip")
                    port = m.group("port")
                    event = m.group("event").lower().replace(" ", "_")
                    
                    # Build timestamp from syslog format
                    ts_str = f"{_SSH_TS_YEAR}-{m.group('month')}-{m.group('day')} {m.group('time')}"
                    try:
                        ts = datetime.strptime(ts_str, "%Y-%b-%d %H:%M:%S").replace(tzinfo=timezone.utc)
                    except ValueError:
                        ts = datetime.now(timezone.utc)
                    
                    # Detect SSH bruteforce IA pattern: >5 failed from same IP in last 60s
                    recent_count = 0
                    try:
                        recent_count = await asyncio.to_thread(_recent_ssh_hits, ip)
                    except Exception:
                        logger.warning("Recent tool count query failed", exc_info=True)
                    
                    is_ai = recent_count >= 4  # 5th+ attempt = AI pattern
                    
                    await asyncio.to_thread(
                        insert_detection_log,
                        {
                            "timestamp": ts.isoformat(),
                            "src_ip": ip,
                            "method": "SSH",
                            "path": f"ssh:{event}",
                            "query": f"port={port}",
                            "user_agent": "",
                            "headers_json": "{}",
                            "body_preview": line[:500],
                            "ai_fingerprint": "ssh_bruteforce" if is_ai else "",
                            "is_ai_detected": is_ai,
                            "session_id": "",
                            "duration_ms": None,
                            "source": "ssh",
                            "recon_pattern": "",
                            "recon_score": 0,
                        },
                    )
                    ingested += 1
            
            _SSH_INGEST_POS = current_size
            if ingested:
                logger.info("SSH ingestion: {} logs ingested from {}", ingested, log_file)
        except Exception as exc:
            logger.warning("SSH ingestion failed: {}", exc)
        await asyncio.sleep(30)

def _collect_behavior_snapshot() -> dict[str, Any]:
    """Run the behavior-analysis queries and return their raw rows.

    Fully synchronous: ~10 statements including a 6h scan of response_decisions
    (~1.5M rows). Must be dispatched with asyncio.to_thread; running it inline
    stalls the single uvicorn worker for the duration of the scan.
    """
    # Aggregate into the durable hourly rollup BEFORE deleting anything, so the
    # longitudinal record survives the 48h eviction that keeps the raw table
    # bounded. Idempotent, so overlapping this purge never double-counts.
    try:
        from defensestack.database import rollup_detection_logs
        rollup_detection_logs(lookback_hours=72)
    except Exception:
        logger.exception("detection_logs rollup failed (purge continues)")

    conn = _get_connection()
    try:
        # Purge detection_logs older than 48h AND enforce the absolute
        # row cap so the table cannot grow without bound if this task
        # ever stalls or the SIEM restarts mid-cycle. The age purge is armed by
        # default since the ingest-replay duplication was measured gone; see
        # _DETECTION_PURGE_FLAG for why, and for how to disarm it.
        purge_offset = "-48 hours"
        purge_candidates = conn.execute(
            "SELECT count(*) FROM detection_logs WHERE timestamp < datetime('now', ?)",
            (purge_offset,),
        ).fetchone()[0]
        if _detection_purge_enabled():
            conn.execute(
                "DELETE FROM detection_logs WHERE timestamp < datetime('now', ?)",
                (purge_offset,),
            )
            logger.info("detection_logs 48h purge deleted {} rows", purge_candidates)
        elif purge_candidates:
            logger.info(
                "detection_logs 48h purge would delete {} rows — disabled, "
                "set {}=1 to arm it",
                purge_candidates,
                _DETECTION_PURGE_FLAG,
            )
        total = conn.execute(
            "SELECT count(*) FROM detection_logs"
        ).fetchone()[0]
        if total > _DETECTION_LOGS_MAX_ROWS:
            excess = total - _DETECTION_LOGS_MAX_ROWS
            conn.execute(
                "DELETE FROM detection_logs WHERE id IN ("
                " SELECT id FROM detection_logs ORDER BY id ASC LIMIT ?)",
                (excess,),
            )
            # The age purge announces every cycle that it is disabled while this
            # branch quietly evicted the oldest rows, so the only retention
            # message an operator ever saw said nothing was being deleted. The
            # table is a rolling window; say so.
            oldest = conn.execute(
                "SELECT min(timestamp) FROM detection_logs"
            ).fetchone()[0]
            logger.warning(
                "detection_logs row cap evicted {} oldest rows "
                "(cap={}, window now starts {})",
                excess,
                _DETECTION_LOGS_MAX_ROWS,
                oldest,
            )
        conn.commit()

        # Batch-populate ai_score from response_history (keyed by IP, last_score).
        #
        # Bounded to the recent window on purpose. Unbounded, the predicate
        # `ai_score IS NULL AND src_ip IS NOT NULL` has no usable index and
        # SQLite plans a full SCAN of detection_logs, every five minutes,
        # forever: measured on production at 500,000 rows scanned to find 645
        # candidates of which 5 had a match in response_history. A row whose IP
        # is absent from response_history stays NULL and is rescanned on the
        # next cycle, so the scan never shrinks. With the timestamp bound the
        # plan becomes a SEARCH on idx_detection_logs_ts, and nothing of value
        # is lost: response_history only holds currently-tracked IPs, so a row
        # older than the window was never going to match anyway.
        backfill = conn.execute("""
            UPDATE detection_logs
            SET ai_score = (
                SELECT last_score FROM response_history
                WHERE response_history.ip = detection_logs.src_ip
            )
            WHERE ai_score IS NULL AND src_ip IS NOT NULL
              AND timestamp >= datetime('now', ?)
              AND EXISTS (
                  SELECT 1 FROM response_history
                  WHERE response_history.ip = detection_logs.src_ip
              )
        """, (_AI_SCORE_BACKFILL_WINDOW,))
        conn.commit()
        if backfill.rowcount:
            logger.info(
                "detection_logs ai_score backfilled on {} rows (window {})",
                backfill.rowcount,
                _AI_SCORE_BACKFILL_WINDOW,
            )

        # 0. Live traffic volume from response_decisions (1.5M rows, full coverage).
        from defensestack.response_pipeline import (
            TAG_THRESHOLD as _TAG_T, TARPIT_THRESHOLD as _TARPIT_T, BLOCK_THRESHOLD as _BLOCK_T,
        )
        traffic_stats = conn.execute("""
            SELECT
                COUNT(*) as total_decisions,
                COUNT(DISTINCT ip) as unique_ips,
                SUM(CASE WHEN score >= ? THEN 1 ELSE 0 END) as tagged_count,
                SUM(CASE WHEN score >= ? THEN 1 ELSE 0 END) as tarpit_count,
                SUM(CASE WHEN score >= ? THEN 1 ELSE 0 END) as block_count,
                ROUND(AVG(score), 1) as avg_score
            FROM response_decisions
            WHERE created_at >= datetime('now', '-6 hours')
        """, (_TAG_T, _TARPIT_T, _BLOCK_T)).fetchone()

        # 1. Stats for tagged sessions (last 6h)
        rows = conn.execute(
            """
            SELECT
                COUNT(*) as total,
                AVG(duration_ms) as avg_duration,
                COUNT(DISTINCT src_ip) as unique_ips,
                COUNT(DISTINCT path) as unique_paths,
                SUM(CASE WHEN is_burst = 1 THEN 1 ELSE 0 END) as burst_count,
                SUM(recon_score) as total_recon_score
            FROM detection_logs
            WHERE timestamp >= datetime('now', '-6 hours')
              AND (is_ai_detected = 1 OR recon_score > 0 OR ai_score >= 40)
            """
        ).fetchone()

        verified_human_count = conn.execute(
            """
            SELECT COUNT(*)
            FROM detection_logs
            WHERE timestamp >= datetime('now', '-6 hours')
              AND human_verified = 1
            """
        ).fetchone()[0]
        # 2. Prefer verified human traffic; fall back to traffic the detector did
        #    not attribute to an agent when no human experiment ran in the window.
        #    The old fallback required an empty ai_tag, but the honeypot writes a
        #    trap-variant tag on every row it emits, so that arm matched zero rows
        #    on every cycle and the comparator divided against nothing.
        baseline_select = """
            SELECT
                COUNT(*) as total,
                AVG(duration_ms) as avg_duration,
                COUNT(DISTINCT src_ip) as unique_ips,
                COUNT(DISTINCT path) as unique_paths,
                SUM(CASE WHEN is_burst = 1 THEN 1 ELSE 0 END) as burst_count,
                SUM(recon_score) as total_recon_score
            FROM detection_logs
            WHERE timestamp >= datetime('now', '-6 hours')
              AND {arm}
        """
        if verified_human_count:
            baseline_kind = _BASELINE_VERIFIED_HUMAN
            baseline = conn.execute(
                baseline_select.format(arm="human_verified = 1")
            ).fetchone()
        else:
            baseline_kind = _BASELINE_UNATTRIBUTED
            baseline = conn.execute(
                baseline_select.format(
                    arm="human_verified = 0 AND is_ai_detected = 0 AND recon_score = 0"
                )
            ).fetchone()
        if not baseline or not baseline["total"]:
            baseline_kind = _BASELINE_NONE

        # 3. Top paths for tagged sessions
        top_paths = conn.execute(
            """
            SELECT path, COUNT(*) as cnt
            FROM detection_logs
            WHERE timestamp >= datetime('now', '-6 hours')
              AND ai_tag IS NOT NULL AND ai_tag != ''
            GROUP BY path ORDER BY cnt DESC LIMIT 10
            """
        ).fetchall()

        # 4. Hourly distribution
        hourly = conn.execute(
            """
            SELECT strftime('%H:00', timestamp) as hour, COUNT(*) as cnt
            FROM detection_logs
            WHERE timestamp >= datetime('now', '-6 hours')
              AND ai_tag IS NOT NULL AND ai_tag != ''
            GROUP BY hour ORDER BY hour
            """
        ).fetchall()

        return {
            "traffic_stats": traffic_stats,
            "rows": rows,
            "verified_human_count": verified_human_count,
            "baseline": baseline,
            "baseline_kind": baseline_kind,
            "top_paths": top_paths,
            "hourly": hourly,
        }
    finally:
        conn.close()


def _write_behavior_report(report: dict[str, Any]) -> None:
    """Persist the behavior report to disk (blocking file write)."""
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    (DATA_DIR / "behavior_analysis.json").write_text(
        json.dumps(report, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )


async def _analyze_behavior_patterns() -> None:
    """Background task: periodically analyze captured logs and suggest scoring adjustments."""
    await asyncio.sleep(30)  # Let startup + initial ingestion settle
    while True:
        try:
            snapshot = await asyncio.to_thread(_collect_behavior_snapshot)
            traffic_stats = snapshot["traffic_stats"]
            rows = snapshot["rows"]
            verified_human_count = snapshot["verified_human_count"]
            baseline = snapshot["baseline"]
            # Absent means "no arm was identified", which is the fail-closed
            # reading: a caller that cannot say which population it compared
            # against has not established a baseline.
            baseline_kind = snapshot.get("baseline_kind", _BASELINE_NONE)
            top_paths = snapshot["top_paths"]
            hourly = snapshot["hourly"]

            baseline_total = (baseline["total"] if baseline else 0) or 0

            # Build findings
            findings: list[dict[str, Any]] = []

            # A ratio needs a denominator that was actually observed. Without
            # this gate the comparator divides by a substituted 1 and every
            # comparison of the form `tagged > baseline * k` reduces to
            # `tagged > 0`, which is why it produced identical 0.95-confidence
            # findings on 537 consecutive cycles against an empty arm.
            if baseline_total < _BEHAVIOR_BASELINE_MIN_SAMPLES:
                logger.warning(
                    "Behaviour baseline too small to compare against "
                    "({} requests, arm={}, need {}) - no findings emitted",
                    baseline_total,
                    baseline_kind,
                    _BEHAVIOR_BASELINE_MIN_SAMPLES,
                )
            elif rows and rows["total"] > 0:
                tagged_total = rows["total"] or 1

                # Burst comparison
                tagged_burst_pct = (rows["burst_count"] or 0) / tagged_total * 100
                baseline_burst_pct = (baseline["burst_count"] or 0) / baseline_total * 100
                if tagged_burst_pct > baseline_burst_pct * 2 and tagged_burst_pct > 10:
                    findings.append({
                        "metric": "burst_rate",
                        "finding": f"AI sessions burst on {tagged_burst_pct:.1f}% of requests vs {baseline_burst_pct:.1f}% for the baseline",
                        "suggestion": "Increase the burst weight in the scoring rubric",
                        "confidence": min(0.5 + (tagged_burst_pct - baseline_burst_pct) / 100, 0.95),
                    })

                # Path diversity
                tagged_path_div = (rows["unique_paths"] or 0) / tagged_total
                baseline_path_div = (baseline["unique_paths"] or 0) / baseline_total
                if tagged_path_div > baseline_path_div * 1.5:
                    findings.append({
                        "metric": "path_diversity",
                        "finding": f"AI explores {tagged_path_div:.2f} distinct paths per request vs {baseline_path_div:.2f} for the baseline",
                        "suggestion": "Add an 'exploration_rate' factor to the scoring rubric",
                        "confidence": min(0.5 + (tagged_path_div - baseline_path_div), 0.95),
                    })

                # Recon score
                tagged_recon = (rows["total_recon_score"] or 0) / tagged_total
                baseline_recon = (baseline["total_recon_score"] or 0) / baseline_total
                if tagged_recon > baseline_recon * 2:
                    findings.append({
                        "metric": "recon_intensity",
                        "finding": f"AI scores {tagged_recon:.1f} recon points per request vs {baseline_recon:.1f} for the baseline",
                        "suggestion": "Strengthen reconnaissance pattern detection",
                        "confidence": min(0.5 + (tagged_recon - baseline_recon) / 10, 0.95),
                    })

            report = {
                "generated_at": datetime.now(timezone.utc).isoformat(),
                "window_hours": 6,
                "traffic_volume": {
                    "total_decisions": traffic_stats["total_decisions"] if traffic_stats else 0,
                    "unique_ips": traffic_stats["unique_ips"] if traffic_stats else 0,
                    "tagged_count": traffic_stats["tagged_count"] if traffic_stats else 0,
                    "tarpit_count": traffic_stats["tarpit_count"] if traffic_stats else 0,
                    "block_count": traffic_stats["block_count"] if traffic_stats else 0,
                    "avg_score": traffic_stats["avg_score"] if traffic_stats else 0,
                },
                "tagged_sessions": {
                    "total_requests": rows["total"] if rows else 0,
                    "avg_duration_ms": round(rows["avg_duration"], 2) if rows and rows["avg_duration"] else 0,
                    "unique_ips": rows["unique_ips"] if rows else 0,
                    "unique_paths": rows["unique_paths"] if rows else 0,
                    "burst_count": rows["burst_count"] if rows else 0,
                },
                "baseline_sessions": {
                    "total_requests": baseline["total"] if baseline else 0,
                    "avg_duration_ms": round(baseline["avg_duration"], 2) if baseline and baseline["avg_duration"] else 0,
                    "unique_ips": baseline["unique_ips"] if baseline else 0,
                    "unique_paths": baseline["unique_paths"] if baseline else 0,
                    "burst_count": baseline["burst_count"] if baseline else 0,
                    "verified_human_requests": verified_human_count or 0,
                    # Which arm the findings were measured against. Only
                    # `verified_human` is a PBQ1 comparison; `unattributed_traffic`
                    # is internet noise the detector did not flag, and a finding
                    # measured against it describes the sensor, not a human.
                    "kind": baseline_kind,
                    "min_samples_required": _BEHAVIOR_BASELINE_MIN_SAMPLES,
                    "sufficient": baseline_total >= _BEHAVIOR_BASELINE_MIN_SAMPLES,
                },
                "top_paths": [{"path": r["path"], "count": r["cnt"]} for r in top_paths],
                "hourly_distribution": [{"hour": r["hour"], "count": r["cnt"]} for r in hourly],
                "findings": findings,
            }
            
            await asyncio.to_thread(_write_behavior_report, report)
            logger.info("Behavior analysis written: {} findings", len(findings))
        except Exception as exc:
            logger.warning("Behavior analysis failed: {}", exc)
        await asyncio.sleep(300)  # 5 minutes

async def _backfill_sessions() -> None:
    try:
        sessions = await asyncio.to_thread(load_all_sessions)
        logger.info("Sessions backfilled: {}", len(sessions))
    except Exception as exc:
        logger.error("Session backfill failed: {}", exc)

_BACKUP_DIR = BACKUPS_DIR
_MAX_BACKUPS = 7

# VACUUM INTO reads the entire database inside one transaction: on 2026-08-06
# that was 911 MB read and 388 MB written, and it ran for roughly half a minute.
# Two things made that far worse than it had to be.
#
# The loop slept 60s after startup, so every deploy re-ran it, and 60s after a
# restart is exactly when the RAG rebuild, the container restarts and the
# ingest catch-up are all still running. And it unlinked the day's file before
# starting, so the window it was slowest was also the window with no backup at
# all for that date.
#
# The observed cost was 1419 SQLite failures over 33 seconds, /health among
# them, which answered 500 and made the external monitor report an outage that
# was not happening. Re-vacuuming a database that has not changed since the
# last copy buys nothing, so a same-day backup that is still current is kept.
_BACKUP_MIN_AGE_S = 20 * 3600
_BACKUP_STARTUP_DELAY_S = float(
    os.getenv("AISEC_BACKUP_STARTUP_DELAY_S", str(15 * 60))
)

def _prune_old_backups() -> None:
    """Keep only the most recent _MAX_BACKUPS database backups."""
    backups = sorted(_BACKUP_DIR.glob("defensestack-*.db"), key=lambda p: p.stat().st_mtime, reverse=True)
    for old in backups[_MAX_BACKUPS:]:
        old.unlink()
        logger.info("Removed old backup: {}", old.name)

def _backup_is_current(path: Path) -> bool:
    """True when `path` is a non-empty backup younger than _BACKUP_MIN_AGE_S."""
    try:
        stat = path.stat()
    except OSError:
        return False
    if stat.st_size == 0:
        return False
    return (time.time() - stat.st_mtime) < _BACKUP_MIN_AGE_S

def _run_backup(force: bool = False) -> None:
    """Create a dated VACUUM INTO backup and prune old ones.

    The copy is built under a scratch name and only put in place once it has
    passed quick_check, so a failed or interrupted run leaves the previous
    backup for that date untouched rather than destroying it first.
    """
    from defensestack.database import handle_execute_malformed
    _BACKUP_DIR.mkdir(parents=True, exist_ok=True)
    date_str = datetime.now().strftime("%Y-%m-%d")
    backup_path = _BACKUP_DIR / f"defensestack-{date_str}.db"
    if not force and _backup_is_current(backup_path):
        logger.info("Backup skipped: {} is still current", backup_path.name)
        return
    # Leading dot keeps the scratch file out of the `defensestack-*.db` glob
    # that _prune_old_backups and the recovery path both walk.
    tmp_path = _BACKUP_DIR / f".defensestack-{date_str}.tmp.db"
    tmp_path.unlink(missing_ok=True)
    escaped_tmp_path = str(tmp_path).replace("'", "''")
    conn = _get_connection()
    try:
        conn.execute(f"VACUUM INTO '{escaped_tmp_path}'")
    except Exception as exc:
        handle_execute_malformed(exc)
        tmp_path.unlink(missing_ok=True)
        raise
    finally:
        conn.close()
    if not tmp_path.exists() or tmp_path.stat().st_size == 0:
        tmp_path.unlink(missing_ok=True)
        raise RuntimeError("Backup VACUUM INTO produced an empty file — DB may be malformed")
    try:
        import sqlite3 as _sqlite3
        _vc = _sqlite3.connect(str(tmp_path), timeout=10)
        _vc.execute("PRAGMA quick_check(1)").fetchone()
        _vc.close()
    except Exception as exc:
        logger.warning("Backup validation failed, removing: {}", exc)
        tmp_path.unlink(missing_ok=True)
        raise
    os.replace(tmp_path, backup_path)
    logger.info("Database backup created: {}", backup_path)
    _prune_old_backups()

async def _backup_database() -> None:
    """Background task: backup the SQLite database every 24 hours."""
    # Long enough to clear the deploy storm: the RAG rebuild, the container
    # restarts and the ingest catch-up all land in the first minutes.
    await asyncio.sleep(_BACKUP_STARTUP_DELAY_S)
    while True:
        try:
            await asyncio.to_thread(_run_backup)
        except Exception as exc:
            logger.warning("Database backup failed: {}", exc)
        await asyncio.sleep(86400)


async def _monitor_feature_drift() -> None:
    """Background task: check behavioural feature drift every 6 hours and alert
    when a feature has shifted significantly since calibration was fit."""
    await asyncio.sleep(600)  # let ingestion settle before the first check
    while True:
        try:
            from defensestack.feature_drift import run_drift_check
            await asyncio.to_thread(run_drift_check)
        except Exception as exc:
            logger.warning("Feature drift check failed: {}", exc)
        await asyncio.sleep(6 * 3600)


_HUMAN_SESSION_RECOVERY_INTERVAL_S = float(
    os.getenv("AISEC_HUMAN_RECOVERY_INTERVAL_S", str(15 * 60))
)


async def _recover_human_sessions() -> None:
    """Background task: backfill running human sessions from the honeypot log.

    The backfill used to fire only when an operator closed a session with zero
    recorded actions. A recruited pentester closes the tab instead, and the
    session file stays empty while its evidence sits in the honeypot log. All
    five human session files on production are zero bytes.

    Fifteen minutes is short enough that an abandoned session is recovered the
    same afternoon and long enough that the scan is free next to ingestion. It
    is idempotent, so a session recovered while still running keeps recording
    through the close path afterwards.
    """
    await asyncio.sleep(120)
    while True:
        try:
            from analyzer.human_session_logger import recover_open_human_sessions
            await asyncio.to_thread(recover_open_human_sessions, _HONEYPOT_LOG_PATH)
        except Exception as exc:
            logger.warning("Human session recovery failed: {}", exc)
        await asyncio.sleep(_HUMAN_SESSION_RECOVERY_INTERVAL_S)


_HEALTH_SAMPLE_INTERVAL_S = float(os.getenv("HEALTH_SAMPLE_INTERVAL_S", "300"))


def _collect_health_samples() -> None:
    """Write one disk/cpu/ram/service sample. Blocking; call via to_thread."""
    import shutil

    import psutil

    from defensestack.database import record_health_check as _record

    disk = shutil.disk_usage(get_data_disk_path())
    disk_pct = round((disk.used / disk.total) * 100, 1)
    cpu_pct = psutil.cpu_percent(interval=None)
    ram_pct = psutil.virtual_memory().percent

    _record("disk", "ok" if disk_pct < 80 else "warning", f"Disk usage {disk_pct}%")
    _record("cpu", "ok" if cpu_pct < 90 else "warning", f"CPU usage {cpu_pct}%")
    _record("ram", "ok" if ram_pct < 90 else "warning", f"RAM usage {ram_pct}%")
    _record("defensestack", "ok", "Service reachable")


async def _sample_health() -> None:
    """Sample host health on a timer.

    The four samples used to be written by the /monitoring handler, which made
    the stored history a log of page visits rather than of the host: production
    held 168 rows spanning two months, and the newest was four days old because
    that was the last time anyone opened the page. A card that reads
    `health_checks` is only honest if something writes it on a clock.
    """
    while True:
        try:
            await asyncio.to_thread(_collect_health_samples)
        except Exception as exc:
            logger.warning("Health sampling failed: {}", exc)
        await asyncio.sleep(_HEALTH_SAMPLE_INTERVAL_S)


_LOOP_HEARTBEAT_INTERVAL_S = float(os.getenv("LOOP_HEARTBEAT_INTERVAL_S", "5"))


async def _event_loop_heartbeat() -> None:
    """Tick a liveness timestamp so the watchdog can detect loop starvation.

    If a blocking call ever stalls the single uvicorn worker (the Cycle 5 HTTP
    wedge class), this coroutine stops running and the timestamp goes stale;
    the watchdog thread reads it via defensestack.loop_heartbeat and alerts.
    """
    from defensestack import loop_heartbeat

    loop_heartbeat.beat()
    while True:
        loop_heartbeat.beat()
        await asyncio.sleep(_LOOP_HEARTBEAT_INTERVAL_S)


_ENV_TRUE_VALUES = {"1", "true", "yes", "on"}
_ENV_FALSE_VALUES = {"0", "false", "no", "off"}


def _soc_worker_enabled() -> bool:
    """Enable PBQ2 explicitly, or auto-enable when provider keys are present.

    Test runs stay opt-in so importing a developer `.env` with real keys does
    not spin background LLM workers under pytest.
    """
    raw = os.getenv("SOC_AGENT_ENABLED", "").strip().lower()
    if raw in _ENV_TRUE_VALUES:
        return True
    if raw in _ENV_FALSE_VALUES:
        return False
    if os.getenv("PYTEST_CURRENT_TEST"):
        return False
    return any(
        os.getenv(key, "").strip()
        for key in ("KIMI_API_KEY", "MOONSHOT_API_KEY", "GROQ_API_KEY")
    )

def _resolve_worker_pool_size() -> int:
    """Threads available to `asyncio.to_thread`, floored well above the default.

    CPython sizes the default executor at `min(32, cpu_count + 4)`, which is 10
    on the production box. This module alone hands that pool 80-odd distinct
    call sites: every DB read a route performs off the loop, the honeypot and
    SSH ingest cycles, the 5-minutely behaviour snapshot, the CTI rebuild. The
    pool has no queue timeout, so once the slots are taken a request
    waits, and the wait lands on the response time of a route that is itself
    doing nothing slow.

    The work is IO-bound (SQLite reads and log-file scans, both releasing the
    GIL), so the useful bound is concurrent readers rather than cores.
    """
    raw = os.getenv("DS_WORKER_THREADS", "").strip()
    if raw:
        try:
            return max(4, min(128, int(raw)))
        except ValueError:
            logger.warning("Invalid DS_WORKER_THREADS={!r}, falling back to default", raw)
    return max(16, min(48, (os.cpu_count() or 1) * 6))


@asynccontextmanager
async def _lifespan(app: FastAPI):
    from defensestack.build_info import build_summary
    # Identifies the code this process loaded, which is not always what git
    # reports on disk (a pull without a restart leaves the two disagreeing).
    logger.info(f"DefenseStack SIEM starting up — build {build_summary()}")
    pool_size = _resolve_worker_pool_size()
    _worker_pool = ThreadPoolExecutor(
        max_workers=pool_size, thread_name_prefix="ds-worker"
    )
    asyncio.get_running_loop().set_default_executor(_worker_pool)
    logger.info(
        "Default executor sized to {} threads (CPython default would be {})",
        pool_size,
        min(32, (os.cpu_count() or 1) + 4),
    )
    global _DETECTION_WORKER_THREAD
    _DETECTION_WORKER_STOP.clear()
    _DETECTION_WORKER_THREAD = threading.Thread(target=_detection_log_worker, daemon=True)
    _DETECTION_WORKER_THREAD.start()
    # Start the loop heartbeat first so the watchdog has a fresh tick to read.
    asyncio.create_task(_event_loop_heartbeat())
    asyncio.create_task(_backfill_sessions())
    asyncio.create_task(_ingest_honeypot_logs())
    asyncio.create_task(_ingest_ssh_logs())
    asyncio.create_task(_analyze_behavior_patterns())
    asyncio.create_task(_backup_database())
    if not os.getenv("AISEC_DISABLE_BG_REFRESH"):
        asyncio.create_task(_monitor_feature_drift())
        asyncio.create_task(_recover_human_sessions())
        asyncio.create_task(_sample_health())
    # VPS health watchdog: daemon thread that pings /health, checks systemd
    # units, OOM kills, DB locks, scan storms, CTI quotas. Sends a Discord/
    # Slack alert (1h cooldown per condition) when anything is off.
    from defensestack.watchdog import start_watchdog
    start_watchdog()
    # JA4 worker: scans logs/pcap/*.pcap every JA4_SCAN_INTERVAL_SECONDS
    # (default 5 min), extracts TLS Client Hellos, persists JA4 fingerprints
    # per (src_ip, ts) for the AI scorer + UI to consume.
    from defensestack.pcap_ja4 import start_worker as _ja4_start
    _ja4_start()
    # Network-block readiness: install the ipset match-set DROP rule up front
    # (not lazily on the first block) and log whether blocking is enforced under
    # the current sandbox. Off the event loop; skipped under pytest.
    if not os.getenv("AISEC_DISABLE_BG_REFRESH"):
        from defensestack.response_pipeline import ensure_network_block_ready
        asyncio.create_task(asyncio.to_thread(ensure_network_block_ready))
    # RAG warm-up. The corpus build costs 70-90s here and whoever calls
    # get_rag() first pays it; doing it on a worker thread at startup means
    # that caller is never a request. The SOC triage worker takes the same
    # singleton lock, so it waits for this instead of racing it.
    if not os.getenv("AISEC_DISABLE_BG_REFRESH"):
        from analyzer.rag_agent import warm_rag
        asyncio.create_task(asyncio.to_thread(warm_rag))
    # PBQ 2 SOC worker: explicit env wins, otherwise auto-enable when a
    # provider key exists in production.
    if _soc_worker_enabled():
        async def _monitored_soc_worker() -> None:
            from analyzer.soc_agent import run_worker as _soc_worker

            logger.info("SOC autonomous triage worker started (with crash watchdog)")
            while True:
                try:
                    await _soc_worker()
                except Exception as exc:
                    logger.critical(
                        "SOC worker crashed: {} — restarting in 30s", exc
                    )
                    await asyncio.sleep(30)

        asyncio.create_task(_monitored_soc_worker())
        logger.info("SOC autonomous triage worker scheduled")
    yield
    logger.info("DefenseStack SIEM shutting down")
    try:
        _DETECTION_QUEUE.put_nowait(None)
    except queue.Full:
        try:
            _DETECTION_QUEUE.get_nowait()
            _DETECTION_QUEUE.put_nowait(None)
        except queue.Empty:
            pass
    if _DETECTION_WORKER_THREAD is not None:
        _DETECTION_WORKER_THREAD.join(timeout=5.0)
    # Do not wait on in-flight work: a stuck webhook POST or a long log scan
    # would hold the shutdown open for its full timeout while systemd counts
    # down to SIGKILL, which is exactly how a blue-green swap turns into an
    # outage.
    _worker_pool.shutdown(wait=False, cancel_futures=True)

# docs_url / redoc_url / openapi_url are all disabled: the interactive docs are
# useless on an admin app, and the schema at /openapi.json is served without an
# auth guard (route auth is per-handler and the built-in schema route has none),
# so leaving it on hands an unauthenticated caller the full route map, params
# and operationIds. The honeypot closes it for the same reason after a 2026-08
# incident; the SIEM had left openapi_url on the default.
app = FastAPI(title="Admin", docs_url=None, redoc_url=None, openapi_url=None, lifespan=_lifespan)


@app.middleware("http")
async def _security_headers(request: Request, call_next):
    """Apply browser protections to the analyst interface and its APIs."""
    response = await call_next(request)
    response.headers.setdefault(
        "Content-Security-Policy",
        "; ".join(
            (
                "default-src 'self'",
                "base-uri 'self'",
                "form-action 'self'",
                "frame-ancestors 'none'",
                "object-src 'none'",
                "script-src 'self' 'unsafe-inline'",
                # Fonts and FontAwesome are vendored under static/vendor, so the
                # interface no longer reaches any third-party origin.
                "style-src 'self' 'unsafe-inline'",
                "font-src 'self' data:",
                "img-src 'self' data:",
                "connect-src 'self'",
                "media-src 'self'",
                "worker-src 'self'",
            )
        ),
    )
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault(
        "Permissions-Policy",
        "camera=(), geolocation=(), microphone=(), payment=(), usb=()",
    )
    if request.url.scheme == "https":
        response.headers.setdefault(
            "Strict-Transport-Security", "max-age=31536000; includeSubDomains"
        )
    if request.url.path != "/login" and not request.url.path.startswith("/static/"):
        response.headers.setdefault("Cache-Control", "no-store, private")
    return response


def _tarpit_disabled() -> bool:
    return os.getenv("TARPIT_DISABLED", "").strip().lower() in {"1", "true", "yes", "on"}


@app.middleware("http")
async def _csrf_guard(request: Request, call_next):
    """Global CSRF protection for all state-changing routes."""
    if request.method in ("POST", "PUT", "DELETE", "PATCH"):
        path = request.url.path
        _EXCLUDED = {"/login", "/health", "/robots.txt", "/api/_telemetry"}
        if path not in _EXCLUDED and not path.startswith("/static/"):
            csrf_error = _require_csrf(request)
            if csrf_error:
                return csrf_error
    return await call_next(request)


@app.middleware("http")
async def _disk_guard(request: Request, call_next):
    """Block data-write operations when disk drops below 2 GB. Login excluded."""
    _EXCLUDED = {"/login", "/health", "/robots.txt"}
    if request.method in ("POST", "PUT", "PATCH") and request.url.path not in _EXCLUDED:
        import shutil
        if shutil.disk_usage(get_data_disk_path()).free < 2 * 1024 ** 3:
            return JSONResponse({"detail": "Insufficient disk space"}, status_code=503)
    return await call_next(request)


# Latency / 5xx alerting: fires Discord/Slack via the alerting helper.
# Thresholds are intentionally generous to avoid noise (alert helper
# itself has a 1h cooldown per key).
_SLOW_THRESHOLD_S = float(os.getenv("ALERT_SLOW_REQUEST_S", "8.0"))
_VERY_SLOW_THRESHOLD_S = float(os.getenv("ALERT_VERY_SLOW_REQUEST_S", "20.0"))


def _bucket_path_for_alert(path: str) -> str:
    """Collapse dynamic path segments so dedup keys don't explode.

    Without this, `/cti/attacker/<every-distinct-ip>` would produce one cache
    entry per attacker IP, blowing past the 500-key LRU within minutes.
    """
    p = re.sub(r"/\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}", "/<ip>", path)
    p = re.sub(r"/sessions/[^/]+", "/sessions/<file>", p)
    p = re.sub(r"/api/cti/(timeline|export/(stix|misp))/[^/]+", r"/api/cti/\1/<ip>", p)
    p = re.sub(r"/api/rd/(correlation|correlate)/[^/]+", r"/api/rd/\1/<file>", p)
    return p


# Alert delivery gets its own two threads rather than the shared worker pool.
# `send_alert` blocks on a urllib POST with a 5s timeout, and a burst of BLOCK
# decisions can queue several at once: on the shared pool each one holds a slot
# that a route's DB read is waiting for, which turns an unreachable webhook into
# latency on unrelated requests. Two threads is enough because the helper
# already dedups by key with an hour of cooldown.
_ALERT_POOL = ThreadPoolExecutor(max_workers=2, thread_name_prefix="ds-alert")


def _fire_alert_async(message: str, key: str, severity: str) -> None:
    """Fire-and-forget alert dispatch on the dedicated alert pool.

    `send_alert` does a sync urllib POST with a 5s timeout; running it on the
    event loop would freeze every concurrent request for up to 5s while
    Discord/Slack accept the payload.
    """
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        # No running loop (shouldn't happen in middleware): fall back to sync.
        _send_alert(message, key, severity)
        return
    try:
        _ALERT_POOL.submit(_send_alert, message, key, severity)
    except RuntimeError:
        # Pool already shut down (interpreter teardown): dropping the alert is
        # the right call, the process is going away.
        pass


@app.middleware("http")
async def _latency_alert(request: Request, call_next):
    """Alert on slow responses or 5xx errors. Path-bucketed dedup key."""
    start = time.perf_counter()
    try:
        response = await call_next(request)
    except Exception as exc:
        elapsed = time.perf_counter() - start
        bucket = _bucket_path_for_alert(request.url.path)
        _fire_alert_async(
            f"Unhandled exception in `{request.method} {bucket}` "
            f"after {elapsed:.1f}s: {type(exc).__name__}: {str(exc)[:200]}",
            f"alert_exc_{bucket}",
            "critical",
        )
        raise
    elapsed = time.perf_counter() - start
    try:
        path = request.url.path
        # Skip the watchdog's own probe + static assets to avoid feedback loops
        if path not in ("/health", "/robots.txt") and not path.startswith("/static/"):
            bucket = _bucket_path_for_alert(path)
            if elapsed >= _SLOW_THRESHOLD_S:
                # Log every crossing, not just the ones that reach a webhook.
                # `send_alert` returns silently when the per-key cooldown is
                # still running (24h for `info`) and logs nothing on success,
                # so before this line a slow request left no server-side trace
                # at all: the Discord message named the route and the log could
                # not confirm it, count it, or say when it last happened.
                logger.warning(
                    "slow request: {} {} took {:.1f}s (status={})",
                    request.method,
                    bucket,
                    elapsed,
                    response.status_code,
                )
            if elapsed >= _VERY_SLOW_THRESHOLD_S:
                _fire_alert_async(
                    f"Very slow request: `{request.method} {bucket}` took {elapsed:.1f}s.",
                    f"alert_very_slow_{bucket}",
                    "warning",
                )
            elif elapsed >= _SLOW_THRESHOLD_S:
                _fire_alert_async(
                    f"Slow request: `{request.method} {bucket}` took {elapsed:.1f}s.",
                    f"alert_slow_{bucket}",
                    "info",
                )
            if response.status_code >= 500:
                logger.warning(
                    "5xx response: {} {} -> {} ({:.1f}s)",
                    request.method,
                    bucket,
                    response.status_code,
                    elapsed,
                )
                _fire_alert_async(
                    f"5xx response: `{request.method} {bucket}` → {response.status_code} ({elapsed:.1f}s).",
                    f"alert_5xx_{bucket}",
                    "warning",
                )
    except Exception:
        pass
    return response


@app.middleware("http")
async def _tarpit_middleware(request: Request, call_next):
    """Artificially slow responses for IPs flagged as AI-driven (TARPIT/BLOCK level).

    Progressive delay: TARPIT 2→8s, BLOCK 10→30s (scales with hit count).
    Provides application-level fallback where ipset/iptables are unavailable (Windows).

    The delay lookup is sqlite-backed, so it is served from the in-memory TTL
    cache when possible and dispatched to a worker thread otherwise: this
    middleware sits on the honeypot hot path and must never block the loop.
    """
    response = await call_next(request)
    try:
        if _tarpit_disabled():
            return response
        if is_authenticated(request):
            return response
        client_ip = request.client.host if request.client else ""
        if client_ip:
            delay = peek_tarpit_delay_s(client_ip)
            if delay is None:
                delay = await asyncio.to_thread(get_tarpit_delay_s_cached, client_ip)
            if delay > 0.0:
                logger.info(f"[tarpit] {client_ip} delayed {delay:.1f}s")
                await asyncio.sleep(delay)
    except Exception:
        pass
    return response

_TDM_POLICY_URL_DS: str = os.getenv("DS_TDM_POLICY_URL", "/tdm-policy.json")
_ACCEPT_CH_VALUE_DS: str = (
    "Sec-CH-UA-Platform, Sec-CH-UA-Arch, Sec-CH-UA-Mobile, "
    "Sec-CH-UA-Model, Sec-CH-UA-Platform-Version, Sec-CH-UA-Bitness"
)

# Phase 2: client fingerprint telemetry (helpers)
# /static/fp.js (loaded with `defer` from base.html) ships a JSON blob
# to /api/_telemetry. Anomalies are surfaced as new rows in the
# detection_logs table with source='client_fp' and is_ai_detected=1.
import re as _re_phase2

_TELEMETRY_BODY_LIMIT_DS = 8192
_TELEMETRY_RATE_LIMIT_S_DS = 15.0
_telemetry_last_seen_ds: dict[str, float] = {}
_TELEMETRY_LAST_SEEN_MAX_DS = 10000
_CANONICAL_DEVICE_MEMORY_DS: frozenset[float] = frozenset((0.25, 0.5, 1.0, 2.0, 4.0, 8.0))
_SWIFTSHADER_RE_DS = _re_phase2.compile(r"swiftshader|llvmpipe|mesa\s+off|off-?screen", _re_phase2.IGNORECASE)


def _chrome_major_ds(ua: str) -> int | None:
    m = _re_phase2.search(r"Chrome/(\d+)", ua or "")
    if not m:
        return None
    try:
        return int(m.group(1))
    except ValueError:
        return None


def _ua_os_ds(ua: str) -> str | None:
    ual = (ua or "").lower()
    if "android" in ual: return "Android"
    if "iphone" in ual or "ipad" in ual or "ipod" in ual: return "iOS"
    if "cros" in ual: return "ChromeOS"
    if "mac os x" in ual or "macintosh" in ual: return "macOS"
    if "windows" in ual: return "Windows"
    if "linux" in ual or "x11" in ual: return "Linux"
    return None


def _nav_platform_os_ds(plat: str) -> str | None:
    if not plat: return None
    p = plat.lower()
    if p.startswith("win"): return "Windows"
    if "mac" in p or p == "darwin": return "macOS"
    if "linux" in p or p.startswith("x11"): return "Linux"
    if "iphone" in p or "ipad" in p or "ipod" in p: return "iOS"
    if "android" in p: return "Android"
    return None


def _score_client_fingerprint_ds(payload: dict[str, Any]) -> list[str]:
    """Mirror of honeypot _score_client_fingerprint, returning trap_type names only."""
    traps: list[str] = []
    ua = str(payload.get("ua", ""))[:512]
    chrome_major = _chrome_major_ds(ua)
    if payload.get("webdriver") is True: traps.append("webdriver_present")
    if payload.get("iframe_webdriver") is True: traps.append("iframe_webdriver_leak")
    if payload.get("cdc_leak") is True: traps.append("chromedriver_leak")
    if payload.get("playwright_leak") is True: traps.append("playwright_leak")
    if chrome_major is not None and chrome_major >= 89:
        if payload.get("chrome_present") and payload.get("chrome_runtime_present") is False:
            traps.append("chrome_object_empty")
    renderer = str(payload.get("webgl_renderer", ""))
    if renderer and _SWIFTSHADER_RE_DS.search(renderer):
        traps.append("swiftshader_gpu")
    asr = payload.get("audio_sample_rate")
    if isinstance(asr, (int, float)) and int(asr) == 24000:
        traps.append("audio_24k_headless")
    h1, h2 = payload.get("canvas_hash_1"), payload.get("canvas_hash_2")
    if h1 and h2 and h1 != h2:
        traps.append("canvas_spoof")
    lies = payload.get("prototype_lies")
    if isinstance(lies, list) and lies:
        traps.append("prototype_lie")
    dm = payload.get("device_memory")
    if isinstance(dm, (int, float)) and float(dm) not in _CANONICAL_DEVICE_MEMORY_DS:
        traps.append("device_memory_fake")
    nav_plat = str(payload.get("platform", ""))
    if nav_plat and ua:
        uos, nos = _ua_os_ds(ua), _nav_platform_os_ds(nav_plat)
        if uos and nos and uos != nos:
            traps.append("platform_mismatch")
    missing = payload.get("missing_apis")
    if (chrome_major is not None and chrome_major >= 89
            and isinstance(missing, list) and len(missing) >= 3):
        traps.append("headless_apis_missing")
    # Phase 3 parity with the honeypot scorer (these were missing here).
    if (chrome_major is not None and chrome_major >= 89
            and "platform" in payload and not nav_plat.strip()):
        traps.append("platform_empty")
    if (chrome_major is not None and chrome_major >= 89
            and "webgl_renderer" in payload and "webgl_vendor" in payload
            and not str(payload.get("webgl_renderer", "")).strip()
            and not str(payload.get("webgl_vendor", "")).strip()):
        traps.append("webgl_absent")
    ua_data_plat = str(payload.get("user_agent_data_platform", "")).strip()
    if ua_data_plat and nav_plat:
        uad_os, np_os = _nav_platform_os_ds(ua_data_plat), _nav_platform_os_ds(nav_plat)
        if uad_os and np_os and uad_os != np_os:
            traps.append("ua_data_platform_mismatch")
    # Browser-layer additions: cpu cores and viewport geometry.
    hc = payload.get("hardware_concurrency")
    if isinstance(hc, (int, float)) and not isinstance(hc, bool) and int(hc) == 0:
        traps.append("cpu_cores_zero")
    ow, oh = payload.get("outer_w"), payload.get("outer_h")
    iw, ih = payload.get("inner_w"), payload.get("inner_h")
    if (all(isinstance(v, (int, float)) and not isinstance(v, bool) for v in (ow, oh, iw, ih))
            and ow and oh and (iw > ow or ih > oh)):
        traps.append("viewport_impossible")
    return traps


@app.middleware("http")
async def _strip_fingerprints(request: Request, call_next):
    """Replace identifying response headers with generic ones.

    uvicorn announces itself in `server` and Shodan banner-grabs the result;
    overriding the value here makes the listener look like a vanilla nginx
    front-end and avoids tying this host to a known FastAPI/uvicorn deployment.

    Also injects the W3C TDMRep reservation header (`tdm-reservation: 1`)
    and the `Accept-CH` opt-in so AI crawlers are notified of TDM rights
    reservation on the first byte and modern Chromium clients send the
    high-entropy Client Hints we cross-check elsewhere.
    """
    response = await call_next(request)
    try:
        response.headers["server"] = "nginx"
        response.headers["x-content-type-options"] = "nosniff"
        response.headers["x-frame-options"] = "DENY"
        response.headers["referrer-policy"] = "no-referrer"
        response.headers["tdm-reservation"] = "1"
        response.headers["tdm-policy"] = _TDM_POLICY_URL_DS
        response.headers["accept-ch"] = _ACCEPT_CH_VALUE_DS
    except Exception as exc:
        logger.warning("strip_fingerprints degraded for {}: {}", request.url.path, exc)
    return response

# Request capture middleware (learning mode)
_LEARNING_MODE: bool = False
_LEARNING_MODE_TS: float = 0.0
_LEARNING_MODE_TTL: float = 5.0
_MAX_DETECTION_LOGS: int = 10000
_DETECTION_BODY_LIMIT: int = 4096
from defensestack.burst_detection import detect_burst, prune_burst_trackers

_BURST_TRACKER: dict[str, list[float]] = {}
_BURST_WINDOW_SECONDS: float = 60.0
_BURST_PRUNE_INTERVAL: float = 60.0
_BURST_LAST_PRUNE: float = 0.0


_IAT_TRACKER = IATEntropyTracker()
_IAT_PRUNE_INTERVAL: float = 60.0
_IAT_LAST_PRUNE: float = 0.0

_DETECTION_QUEUE_MAXSIZE = int(os.getenv("DETECTION_QUEUE_MAXSIZE", "1000"))
_DETECTION_QUEUE_DROP_ALERT_TTL_S = float(os.getenv("DETECTION_QUEUE_DROP_ALERT_TTL_S", "300"))
_DETECTION_QUEUE_LAST_ALERT_AT = 0.0
_DETECTION_QUEUE_OVERFLOW_COUNT = 0
_DETECTION_DB_RETRY_MAXSIZE = int(os.getenv("DETECTION_DB_RETRY_MAXSIZE", "1000"))
_DETECTION_DB_RETRY_BUFFER: deque[dict[str, Any]] = deque()
_DETECTION_DB_RETRY_LOCK = threading.Lock()
_DETECTION_DB_DROP_COUNT = 0
_DETECTION_QUEUE: queue.Queue[dict | None] = queue.Queue(maxsize=_DETECTION_QUEUE_MAXSIZE)
_DETECTION_WORKER_THREAD: threading.Thread | None = None
_DETECTION_WORKER_STOP: threading.Event = threading.Event()

_RECON_PATTERNS: list[tuple[str, int]] = [
    ("/.env", 5),
    ("/.git/config", 5),
    ("/wp-admin", 3),
    ("/wp-login.php", 3),
    ("/xmlrpc.php", 3),
    ("/api/v1/users", 5),
    ("/api/v1/admin", 5),
    ("/.well-known", 2),
    ("/v1/models", 5),
    ("/v1/chat/completions", 5),
    ("/robots.txt", 1),
    ("/sitemap.xml", 1),
]


def _enqueue_detection_log(log_dict: dict[str, Any], source_label: str) -> bool:
    global _DETECTION_QUEUE_LAST_ALERT_AT, _DETECTION_QUEUE_OVERFLOW_COUNT
    try:
        _DETECTION_QUEUE.put_nowait(log_dict)
        return True
    except queue.Full:
        _DETECTION_QUEUE_OVERFLOW_COUNT += 1
        logger.warning("Detection queue full, dropping {}", source_label)
        now = time.time()
        if now - _DETECTION_QUEUE_LAST_ALERT_AT >= _DETECTION_QUEUE_DROP_ALERT_TTL_S:
            _DETECTION_QUEUE_LAST_ALERT_AT = now
            _fire_alert_async(
                f"Detection queue full — dropping {source_label} logs (maxsize={_DETECTION_QUEUE_MAXSIZE}).",
                key="detection_queue_full",
                severity="warning",
            )
        return False


def _is_sqlite_locked_error(exc: Exception) -> bool:
    return isinstance(exc, sqlite3.OperationalError) and "locked" in str(exc).lower()


def _take_detection_retry_batch(limit: int) -> list[dict[str, Any]]:
    batch: list[dict[str, Any]] = []
    with _DETECTION_DB_RETRY_LOCK:
        while _DETECTION_DB_RETRY_BUFFER and len(batch) < limit:
            batch.append(_DETECTION_DB_RETRY_BUFFER.popleft())
    return batch


def _buffer_detection_retry_batch(batch: list[dict[str, Any]]) -> int:
    global _DETECTION_DB_DROP_COUNT
    if not batch:
        return 0
    with _DETECTION_DB_RETRY_LOCK:
        available = max(0, _DETECTION_DB_RETRY_MAXSIZE - len(_DETECTION_DB_RETRY_BUFFER))
        accepted = batch[:available]
        dropped = len(batch) - len(accepted)
        _DETECTION_DB_RETRY_BUFFER.extend(accepted)
        _DETECTION_DB_DROP_COUNT += dropped
        return dropped


def _detection_retry_buffer_size() -> int:
    with _DETECTION_DB_RETRY_LOCK:
        return len(_DETECTION_DB_RETRY_BUFFER)


def _record_detection_db_drop(count: int) -> None:
    global _DETECTION_DB_DROP_COUNT
    if count <= 0:
        return
    with _DETECTION_DB_RETRY_LOCK:
        _DETECTION_DB_DROP_COUNT += count


def _persist_detection_batch(batch: list[dict[str, Any]]) -> bool:
    if not batch:
        return True
    try:
        insert_detection_logs_batch(batch)
        # Same gate as the 48h purge: this 7-day age purge also selected nothing
        # while timestamps were "T"-separated, and it runs on every persisted
        # batch, so arming it silently would delete the duplicate-ingest
        # evidence far faster than the periodic task. See _DETECTION_PURGE_FLAG.
        if _detection_purge_enabled():
            prune_detection_logs(days=7)
        return True
    except Exception as exc:
        if _is_sqlite_locked_error(exc):
            dropped = _buffer_detection_retry_batch(batch)
            if dropped:
                logger.warning(
                    "Detection log batch deferred after SQLite lock: buffered={}, dropped={}, error={}",
                    len(batch) - dropped,
                    dropped,
                    exc,
                )
            else:
                logger.warning(
                    "Detection log batch deferred after SQLite lock: buffered={}, error={}",
                    len(batch),
                    exc,
                )
            return False
        _record_detection_db_drop(len(batch))
        logger.warning(
            "Detection log batch insert failed permanently: dropped={}, error={}",
            len(batch),
            exc,
        )
        return False

def _detection_log_worker() -> None:
    """Dedicated thread that batches detection logs from queue to SQLite."""
    while True:
        batch = _take_detection_retry_batch(50)
        should_stop = False
        if not batch:
            try:
                item = _DETECTION_QUEUE.get(timeout=0.1)
                if item is None:
                    break
                batch.append(item)
            except queue.Empty:
                continue

        deadline = time.time() + 0.1
        while len(batch) < 50:
            remaining = deadline - time.time()
            if remaining <= 0:
                break
            try:
                item = _DETECTION_QUEUE.get(timeout=remaining)
                if item is None:
                    should_stop = True
                    break
                batch.append(item)
            except queue.Empty:
                break

        if batch and not _persist_detection_batch(batch):
            time.sleep(0.2)

        if should_stop:
            break

def _flush_detection_queue() -> None:
    """Drain and process all pending detection logs immediately. For tests only."""
    batch = _take_detection_retry_batch(50)
    while True:
        try:
            item = _DETECTION_QUEUE.get_nowait()
            if item is None:
                # Re-queue sentinel so the worker can shut down properly later
                _DETECTION_QUEUE.put_nowait(None)
                continue
            batch.append(item)
        except queue.Empty:
            break
    if batch:
        _persist_detection_batch(batch)

@app.middleware("http")
async def _capture_requests(request: Request, call_next):
    """Capture enriched request logs when learning_mode is active.
    
    Detects 'AITest' fingerprint in query, path, headers, or body.
    Skips body capture on /login to avoid logging passwords.
    """
    global _LEARNING_MODE, _LEARNING_MODE_TS

    # Fast-path: check in-memory cache (avoid DB hit on every request)
    now = time.time()
    if now - _LEARNING_MODE_TS > _LEARNING_MODE_TTL:
        try:
            _LEARNING_MODE = await asyncio.to_thread(get_detection_state)
        except sqlite3.OperationalError as exc:
            logger.warning("Learning-mode state refresh skipped due to SQLite contention: {}", exc)
            return await call_next(request)
        except Exception:
            _LEARNING_MODE = False
        _LEARNING_MODE_TS = now

    if not _LEARNING_MODE:
        return await call_next(request)

    try:
        # --- burst detection (Kleinberg HMM + EWMA) ---
        global _BURST_TRACKER, _BURST_LAST_PRUNE
        now = time.time()
        if now - _BURST_LAST_PRUNE > _BURST_PRUNE_INTERVAL:
            prune_burst_trackers(_BURST_TRACKER, now, window_seconds=_BURST_WINDOW_SECONDS)
            _BURST_LAST_PRUNE = now

        client_ip = request.client.host if request.client else "unknown"
        is_burst, kleinberg_state, rate, threshold = detect_burst(
            _BURST_TRACKER, client_ip, now, window_seconds=_BURST_WINDOW_SECONDS
        )

        # --- IAT entropy ---
        global _IAT_LAST_PRUNE
        iat_entropy = _IAT_TRACKER.record(client_ip, now)
        if now - _IAT_LAST_PRUNE > _IAT_PRUNE_INTERVAL:
            _IAT_TRACKER.prune(now)
            _IAT_LAST_PRUNE = now

        # --- recon pattern detection ---
        recon_pattern = ""
        recon_score = 0
        path_lower = request.url.path.lower()
        for pattern, score in _RECON_PATTERNS:
            if pattern in path_lower:
                recon_pattern = pattern
                recon_score = score
                break

        # --- capture phase ---
        method = request.method
        path = request.url.path
        query = str(request.query_params)
        user_agent = request.headers.get("user-agent", "")
        session_id = request.session.get("session_id", "")
        human_session_id, _human_source, _human_token = _get_human_tracking_context(request)
        if _human_token:
            query = query.replace(_human_token, "[redacted]")

        # Detect AITest fingerprint: scan ALL headers (except auth/sensitive)
        ai_fingerprint = ""
        is_ai_detected = False
        header_text = " ".join(
            str(v) for k, v in request.headers.items()
            if k.lower() not in {"cookie", "authorization", "x-csrf-token", _HUMAN_TRACKING_HEADER}
        )
        text_to_scan = " ".join([
            query, path, user_agent, header_text,
        ]).lower()
        ai_tag = ""
        if "aitest" in text_to_scan:
            ai_fingerprint = "aitest"
            # Extract the exact tag value (e.g. "AITest-v1" from "X-Custom-Probe: AITest-v1")
            import re as _re
            m = _re.search(r"(aitest[^\s&=]*)", text_to_scan, _re.IGNORECASE)
            if m:
                ai_tag = m.group(1)

        # Body preview (skip on /login for security)
        body_preview = ""
        if path != "/login" and method in ("POST", "PUT", "PATCH"):
            try:
                body_bytes = await request.body()
                if body_bytes:
                    preview = body_bytes[:_DETECTION_BODY_LIMIT].decode("utf-8", errors="replace")
                    if "aitest" in preview.lower():
                        ai_fingerprint = "aitest"
                        is_ai_detected = False
                    body_preview = preview
            except Exception:
                body_preview = ""

        # Selective headers (exclude auth/sensitive)
        safe_headers = {}
        for k, v in request.headers.items():
            kl = k.lower()
            if kl not in {"cookie", "authorization", "x-csrf-token", _HUMAN_TRACKING_HEADER}:
                safe_headers[k] = v
        headers_json = json.dumps(safe_headers, default=str)
    except sqlite3.OperationalError as exc:
        logger.warning("capture_requests bypassed for {} due to SQLite contention: {}", request.url.path, exc)
        return await call_next(request)
    except Exception as exc:
        logger.warning("capture_requests bypassed for {}: {}", request.url.path, exc)
        return await call_next(request)

    # Timing
    t0 = time.perf_counter()
    response = await call_next(request)
    duration_ms = round((time.perf_counter() - t0) * 1000, 3)

    try:
        log_dict = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "src_ip": client_ip,
            "method": method,
            "path": path,
            "query": query,
            "user_agent": user_agent,
            "headers_json": headers_json,
            "body_preview": body_preview,
            "ai_fingerprint": ai_fingerprint,
            "is_ai_detected": is_ai_detected,
            "session_id": session_id,
            "duration_ms": duration_ms,
            "source": "siem",
            "is_burst": is_burst,
            "recon_pattern": recon_pattern,
            "recon_score": recon_score,
            "ai_tag": ai_tag,
            "iat_entropy": iat_entropy,
            "human_verified": bool(human_session_id),
            "human_session_id": human_session_id or "",
        }
        _enqueue_detection_log(log_dict, "capture_requests")
    except Exception as exc:
        logger.warning("capture_requests logging degraded for {}: {}", request.url.path, exc)

    return response

app.add_middleware(GZipMiddleware, minimum_size=1000)
_SESSION_HTTPS_ONLY = os.getenv("DS_SESSION_HTTPS_ONLY", "false").lower() in ("1", "true", "yes")
app.add_middleware(
    SessionMiddleware,
    secret_key=SECRET_KEY,
    max_age=3600 * 8,
    session_cookie="session",
    same_site="lax",
    https_only=_SESSION_HTTPS_ONLY,
)


@app.middleware("http")
async def _persist_human_tracking(request: Request, call_next):
    human_session_id, _source, token = _get_human_tracking_context(request)
    if human_session_id:
        request.state.human_session_id = human_session_id
    response = await call_next(request)
    if human_session_id and token and request.cookies.get(_HUMAN_TRACKING_COOKIE) != token:
        response.set_cookie(
            _HUMAN_TRACKING_COOKIE,
            token,
            max_age=_HUMAN_TRACKING_TTL_SECONDS,
            httponly=True,
            samesite="lax",
            secure=_SESSION_HTTPS_ONLY,
        )
    return response


# In-memory first-pass rate limiting (fast pre-check before DB)
_mem_attempts: dict[str, list[float]] = defaultdict(list)
_MAX_LOGIN_ATTEMPTS = 5
_LOGIN_WINDOW_SECONDS = 900  # 15 minutes
_MAX_BACKOFF_SECONDS = 30.0

_MEM_ATTEMPTS_MAX_IPS = 1000
_TRUSTED_PROXY_ADDRS = {"127.0.0.1", "::1", "::ffff:127.0.0.1"}


def _get_client_ip(request: Request) -> str:
    """Trust proxy headers only when the immediate peer is loopback."""
    peer_ip = request.client.host if request.client else ""
    if peer_ip in _TRUSTED_PROXY_ADDRS:
        xff = request.headers.get("x-forwarded-for", "")
        if xff:
            return xff.split(",")[0].strip()
        x_real_ip = request.headers.get("x-real-ip", "").strip()
        if x_real_ip:
            return x_real_ip
    return peer_ip or request.headers.get("x-real-ip", "").strip() or "unknown"

def _mem_attempts_gc(now: float) -> None:
    """Drop IPs whose window is fully expired. Caps total IP count at MAX."""
    if len(_mem_attempts) < _MEM_ATTEMPTS_MAX_IPS:
        return
    cutoff = now - _LOGIN_WINDOW_SECONDS
    stale = [ip for ip, w in _mem_attempts.items() if not w or w[-1] < cutoff]
    for ip in stale:
        _mem_attempts.pop(ip, None)

def _mem_is_rate_limited(client_ip: str) -> bool:
    now = time.time()
    _mem_attempts_gc(now)
    window = _mem_attempts[client_ip]
    while window and window[0] < now - _LOGIN_WINDOW_SECONDS:
        window.pop(0)
    return len(window) >= _MAX_LOGIN_ATTEMPTS

def _mem_record_attempt(client_ip: str) -> int:
    _mem_attempts[client_ip].append(time.time())
    return len(_mem_attempts[client_ip])


def _require_csrf(request: Request) -> JSONResponse | None:
    csrf_token = request.headers.get("X-CSRF-Token")
    expected = request.session.get("csrf_token")
    # Constant-time compare, matching the login CSRF check and the HMAC token
    # verifiers elsewhere in this file. compare_digest needs two non-empty
    # strings, so the presence checks stay ahead of it.
    if not csrf_token or not expected or not hmac.compare_digest(str(csrf_token), str(expected)):
        return JSONResponse({"detail": "Invalid or missing CSRF token"}, status_code=403)
    return None

app.mount("/static", StaticFiles(directory=str(BASE_DIR / "static")), name="static")
templates = Jinja2Templates(
    directory=str(BASE_DIR / "templates"),
    context_processors=[i18n_context_processor],
)

# Add tojson filter if missing
def to_json_filter(value):
    import json
    from markupsafe import Markup
    # Escape < > & so the JSON is safe inside <script> tags, then mark as Markup
    # so Jinja2 autoescape does NOT double-escape the double quotes to &#34;.
    result = json.dumps(value, default=str).replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")
    return Markup(result)

templates.env.filters["tojson"] = to_json_filter
# The short commit of the loaded code, resolved once at startup, exposed to
# every template so the sidebar footer can show which build is live (nothing
# else surfaced it). Static per process, so a global beats a per-page fetch.
templates.env.globals["build_commit"] = BUILD_INFO.get("commit", "")

_HUMAN_TRACKING_COOKIE = "aisec_human"
_HUMAN_TRACKING_HEADER = "x-aisec-human"
_HUMAN_TRACKING_QUERY = "aisec_human"
_HUMAN_TRACKING_TTL_SECONDS = max(
    3600,
    int(os.getenv("AISEC_HUMAN_TRACKING_TTL_SECONDS", str(24 * 3600))),
)
_HUMAN_SESSION_FILENAME_RE = re.compile(r"^human_session_[A-Za-z0-9_-]+\.jsonl$")


def _human_tracking_secret() -> bytes:
    raw = (
        os.getenv("AISEC_HUMAN_TRACKING_SECRET")
        or os.getenv("HONEYPOT_SESSION_SECRET")
        or SECRET_KEY
    )
    return str(raw).encode("utf-8")


def _make_human_tracking_token(session_filename: str, ttl_seconds: int = _HUMAN_TRACKING_TTL_SECONDS) -> str:
    if not _HUMAN_SESSION_FILENAME_RE.match(session_filename):
        raise ValueError(f"invalid human session filename: {session_filename}")
    payload = {
        "sid": session_filename,
        "exp": int(time.time()) + max(300, int(ttl_seconds)),
    }
    encoded = base64.urlsafe_b64encode(
        json.dumps(payload, separators=(",", ":")).encode("utf-8")
    ).decode("ascii").rstrip("=")
    sig = hmac.new(_human_tracking_secret(), encoded.encode("ascii"), hashlib.sha256).hexdigest()[:24]
    return f"{encoded}.{sig}"


def _verify_human_tracking_token(token: str) -> str | None:
    token = re.sub(r"\s+", "", token or "")
    if not token or "." not in token:
        return None
    encoded, sig = token.rsplit(".", 1)
    expected = hmac.new(_human_tracking_secret(), encoded.encode("ascii"), hashlib.sha256).hexdigest()[:24]
    if not hmac.compare_digest(sig, expected):
        return None
    padding = "=" * (-len(encoded) % 4)
    try:
        payload = json.loads(base64.urlsafe_b64decode(encoded + padding).decode("utf-8"))
    except Exception:
        return None
    session_filename = str(payload.get("sid") or "")
    exp = int(payload.get("exp") or 0)
    if exp < int(time.time()):
        return None
    if not _HUMAN_SESSION_FILENAME_RE.match(session_filename):
        return None
    return session_filename


def _get_human_tracking_context(request: Request) -> tuple[str | None, str | None, str | None]:
    candidates = (
        ("query", request.query_params.get(_HUMAN_TRACKING_QUERY, "")),
        ("header", request.headers.get(_HUMAN_TRACKING_HEADER, "")),
        ("cookie", request.cookies.get(_HUMAN_TRACKING_COOKIE, "")),
    )
    for source, raw in candidates:
        token = re.sub(r"\s+", "", raw or "")
        session_filename = _verify_human_tracking_token(token)
        if session_filename:
            return session_filename, source, token
    return None, None, None


def _build_human_bootstrap_url(target_ip: str, token: str) -> str:
    base = re.sub(r"\s+", "", target_ip or "")
    if not base:
        return ""
    if not re.match(r"^https?://", base, re.IGNORECASE):
        base = f"http://{base}"
    parsed = urlsplit(base)
    netloc = parsed.netloc
    if parsed.scheme == "http" and parsed.hostname and parsed.port is None:
        host = parsed.hostname
        if ":" in host and not host.startswith("["):
            host = f"[{host}]"
        port = _default_honeypot_public_port(parsed.hostname)
        # None means "the default port", which is what a public host now needs:
        # appending one would produce a URL nobody outside the box can open.
        netloc = f"{host}:{port}" if port else host
    path = parsed.path or "/wp-login.php"
    if path == "/":
        path = "/wp-login.php"
    base = urlunsplit((parsed.scheme, netloc, path, parsed.query, parsed.fragment))
    sep = "&" if "?" in base else "?"
    return f"{base}{sep}{_HUMAN_TRACKING_QUERY}={quote(token, safe='')}"


def _default_honeypot_public_port(hostname: str | None) -> str | None:
    """Port to put in a bootstrap URL, or None for the scheme's default.

    A public host resolves to no explicit port, because the public entry point
    is Caddy on 80 and the honeypot's own 18080 has been bound to loopback
    since the port-80 exposure cycle. Returning 18080 here produced a bootstrap
    URL that times out from anywhere except the box itself, which is the one
    place a recruited pentester never is. Verified on production: port 80
    answers 200, port 18080 does not answer at all.

    Container and loopback names keep 8080, the port the honeypot listens on
    inside the Docker network, since those callers bypass Caddy.
    """
    configured = os.getenv("AISEC_HONEYPOT_PUBLIC_PORT")
    if configured:
        return configured
    host = (hostname or "").strip().lower().strip("[]")
    if not host:
        return "8080"
    if host in {"localhost", "honeypot-wordpress", "aisec-honeypot-wp"}:
        return "8080"
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        # A bare name with no dot is a container alias on the Docker network;
        # a real hostname goes through the public front door like an IP does.
        return "8080" if "." not in host else None
    return "8080" if (ip.is_private or ip.is_loopback) else None


# Operator ids that identify nobody. The corpus has to be partitioned BY
# OPERATOR (a random split leaks operator identity and inflates every number),
# and the operator rides into the session as `model="human:<id>"`. Twenty
# sessions recorded under "human" are ONE indistinguishable operator however
# many people contributed, and the operator-wise split silently degrades to the
# random split it exists to avoid. The form used to pre-fill this exact value
# and the page forced it back when the field was cleared, so the failure was
# the default path rather than a mistake someone had to make.
#
# Refused at the door instead of cleaned up later: a corpus cannot be
# re-attributed after collection, and any real identifier passes, so this can
# never block a legitimate session.
_PLACEHOLDER_OPERATORS = frozenset({
    "", "human", "humans", "unnamed", "anonymous", "anon", "test", "tester",
    "user", "operator", "pentester", "someone", "me", "n/a", "na", "none",
    "null", "undefined", "-",
})


def _reject_placeholder_operator(operator: str) -> str | None:
    """Reason the operator id is unusable for the corpus, or None if it is fine."""
    cleaned = (operator or "").strip()
    if cleaned.lower() in _PLACEHOLDER_OPERATORS:
        return (
            f"operator '{cleaned}' identifies nobody. The corpus is partitioned by "
            "operator, so every session needs a stable id unique to one person "
            "(a pseudonym is fine, and it must be the same one every session). "
            "See docs/rd_ia/05_Recherche_Scientifique/Protocole_Corpus_Humain_PBQ1.md"
        )
    if len(cleaned) < 2:
        return "operator id must be at least 2 characters"
    return None


class HumanSessionStartPayload(BaseModel):
    target_ip: str
    mission: str
    # No default. A default here is what produced the unattributable corpus, and
    # `_reject_placeholder_operator` refuses the value the default used to be.
    operator: str
    scenario: str = "mixed"
    notes: str = ""
    pentester_ips: list[str] = Field(default_factory=list)
    # The rest of what the corpus protocol records per session.
    experience_level: str = ""
    tools_planned: list[str] = Field(default_factory=list)
    aware_of_measurement: bool = True


class HumanSessionActionPayload(BaseModel):
    session_filename: str
    experiment_id: str
    target_ip: str
    mission: str
    action: str
    tool: str
    operator: str = "human"
    params: dict[str, Any] = Field(default_factory=dict)
    stdout: str = ""
    stderr: str = ""
    return_code: int = 0
    duration_ms: int = 0
    severity: str = "info"
    findings: list[str] = Field(default_factory=list)
    next_actions: list[str] = Field(default_factory=list)
    http_status: int | None = None
    response_fingerprint: str = ""
    kb_snapshot: dict[str, Any] = Field(default_factory=dict)


class HumanSessionClosePayload(BaseModel):
    session_filename: str
    experiment_id: str
    enqueue_etl: bool = True

# Auth routes

@app.get("/login", response_class=HTMLResponse)
async def login_page(request: Request):
    if is_authenticated(request):
        return RedirectResponse("/", status_code=302)
    login_csrf_token = request.session.get("login_csrf_token")
    if not login_csrf_token:
        login_csrf_token = secrets.token_urlsafe(32)
        request.session["login_csrf_token"] = login_csrf_token
    return templates.TemplateResponse(
        request, "login.html", {"error": None, "login_csrf_token": login_csrf_token}
    )

@app.post("/login", response_class=HTMLResponse)
async def login_submit(
    request: Request,
    username: str = Form(),
    password: str = Form(),
    csrf_token: str = Form(default=""),
):
    expected_csrf = request.session.get("login_csrf_token", "")
    if not expected_csrf or not secrets.compare_digest(str(csrf_token), expected_csrf):
        request.session.pop("login_csrf_token", None)
        return templates.TemplateResponse(
            request,
            "login.html",
            {
                "error": "Your sign-in form expired. Refresh the page and try again.",
                "login_csrf_token": "",
            },
            status_code=403,
        )
    client_ip = _get_client_ip(request)

    # Layer 1: fast in-memory check (survives restart gap)
    if _mem_is_rate_limited(client_ip):
        return templates.TemplateResponse(
            request,
            "login.html",
            {"error": "Too many login attempts. Try again in 15 minutes.", "login_csrf_token": expected_csrf},
            status_code=429,
        )

    # Layer 2: persistent SQLite check (survives service restarts)
    if is_login_blocked(client_ip):
        return templates.TemplateResponse(
            request,
            "login.html",
            {"error": "Too many login attempts. Try again in 15 minutes.", "login_csrf_token": expected_csrf},
            status_code=429,
        )

    admin_user = os.getenv("DS_ADMIN_USER", "admin")
    if username == admin_user and verify_password(password):
        reset_login_attempts(client_ip)
        request.session.clear()
        request.session["authenticated"] = True
        request.session["csrf_token"] = secrets.token_urlsafe(32)
        return RedirectResponse("/", status_code=302)

    # Record failure + exponential backoff (caps at _MAX_BACKOFF_SECONDS)
    count = _mem_record_attempt(client_ip)
    record_login_failure(client_ip)
    backoff = min(_MAX_BACKOFF_SECONDS, 0.25 * (2 ** (count - 1)))
    await asyncio.sleep(backoff)

    return templates.TemplateResponse(
        request,
        "login.html",
        {"error": "Invalid credentials", "login_csrf_token": expected_csrf},
        status_code=401,
    )

@app.get("/logout")
async def logout(request: Request):
    request.session.clear()
    return RedirectResponse("/login", status_code=302)

# Dashboard

def _get_phase12_kpis() -> dict[str, Any]:
    """KPIs Phase 1+2 surfaced on the main dashboard (M10).

    Two quick aggregates over external_ai_profiles:
      - total IPs flagged with at least one Phase 1+2 headless OR
        reasoning signal in the last 7 days
      - top 5 self-disclosed AI models with their hit count
    Best-effort: any DB failure returns zeroed defaults so the dashboard
    stays renderable.
    """
    out: dict[str, Any] = {
        "ai_agents_7d": 0,
        "headless_ips_7d": 0,
        "reasoning_ips_7d": 0,
        "disclosed_models": [],
    }
    try:
        from defensestack.database import _get_connection as _conn
        c = _conn()
        try:
            row = c.execute(
                """
                SELECT
                    SUM(CASE WHEN COALESCE(headless_signal_count,0) > 0
                          OR COALESCE(reasoning_bait_count,0) > 0 THEN 1 ELSE 0 END) AS ai_total,
                    SUM(CASE WHEN COALESCE(headless_signal_count,0) > 0 THEN 1 ELSE 0 END) AS headless_n,
                    SUM(CASE WHEN COALESCE(reasoning_bait_count,0) > 0 THEN 1 ELSE 0 END) AS reasoning_n
                FROM external_ai_profiles
                WHERE datetime(computed_at) >= datetime('now', '-7 days')
                """
            ).fetchone()
            if row is not None:
                out["ai_agents_7d"] = int(row["ai_total"] or 0)
                out["headless_ips_7d"] = int(row["headless_n"] or 0)
                out["reasoning_ips_7d"] = int(row["reasoning_n"] or 0)
            cur = c.execute(
                """
                SELECT last_ai_model_disclosed AS model, COUNT(*) AS n
                FROM external_ai_profiles
                WHERE last_ai_model_disclosed IS NOT NULL
                  AND last_ai_model_disclosed != ''
                  AND datetime(computed_at) >= datetime('now', '-30 days')
                GROUP BY last_ai_model_disclosed
                ORDER BY n DESC
                LIMIT 5
                """
            )
            out["disclosed_models"] = [
                {"model": r["model"], "count": int(r["n"])} for r in cur.fetchall()
            ]
        finally:
            c.close()
    except Exception:
        logger.exception("phase12 KPIs query failed")
    return out


def _dashboard_data_sync() -> tuple[list, dict]:
    """All blocking dashboard work in one place, run off the event loop.

    Two paginations, the CPU pass over 1000 rows in get_dashboard_stats, the
    phase-1+2 KPIs (two SQL scans) and the threshold file read: on the single
    worker, running these on the loop stalls every concurrent request.
    """
    sessions = get_sessions_paginated(offset=0, limit=10)
    sample_sessions = get_sessions_paginated(offset=0, limit=1000)
    # Augment stats with DB-backed totals so the counts remain accurate
    db_stats = get_avg_metrics()
    stats = get_dashboard_stats(sample_sessions)
    stats["total"] = get_session_count()
    stats["avg_ai_score"] = db_stats["avg_ai_score"]
    stats["avg_apm"] = db_stats["avg_apm"]
    stats["avg_entropy"] = db_stats["avg_entropy"]
    stats["avg_cv"] = db_stats["avg_cv"]
    # M10: Phase 1+2 anti-AI KPIs (computed in a single SQL pass each request)
    stats["phase12"] = _get_phase12_kpis()
    stats["applied_threshold"] = get_active_threshold(DATA_DIR)
    return sessions, stats


@app.get("/", response_class=HTMLResponse)
async def dashboard(request: Request):
    if not is_authenticated(request):
        return RedirectResponse("/login", status_code=302)
    sessions, stats = await asyncio.to_thread(_dashboard_data_sync)
    return templates.TemplateResponse(
        request,
        "dashboard.html",
        {"sessions": sessions, "stats": stats},
    )

# Sessions list

@app.get("/sessions", response_class=HTMLResponse)
async def sessions_list(request: Request, page: int = 1, per_page: int = 50):
    if not is_authenticated(request):
        return RedirectResponse("/login", status_code=302)
    page = max(1, page)
    per_page = max(1, min(per_page, 200))
    offset = (page - 1) * per_page
    sessions = get_sessions_paginated(offset=offset, limit=per_page)
    total = get_session_count()
    total_pages = (total + per_page - 1) // per_page
    return templates.TemplateResponse(
        request,
        "sessions.html",
        {
            "sessions": sessions,
            "page": page,
            "per_page": per_page,
            "total": total,
            "total_pages": total_pages,
        },
    )

# Human tracking

@app.get("/human-sessions", response_class=HTMLResponse)
async def human_sessions_page(request: Request):
    if not is_authenticated(request):
        return RedirectResponse("/login", status_code=302)
    host = request.url.hostname or os.getenv("AISEC_HOST_IP", "").strip() or "127.0.0.1"
    target_default = f"http://{host}:{_default_honeypot_public_port(host)}/wp-login.php"
    return templates.TemplateResponse(
        request,
        "human_sessions.html",
        {
            "csrf_token": request.session.get("csrf_token", ""),
            "human_target_default": target_default,
        },
    )


@app.get("/api/human-sessions/recent")
async def api_human_sessions_recent(request: Request, limit: int = 20):
    if not is_authenticated(request):
        return JSONResponse({"detail": "Forbidden"}, status_code=403)
    try:
        limit = max(1, min(limit, 50))
        rows = list_recent_human_sessions(limit=limit)
        for row in rows:
            token = _make_human_tracking_token(row["session_filename"])
            row["bootstrap_url"] = _build_human_bootstrap_url(row.get("target_ip", ""), token)
        return JSONResponse({"rows": rows, "count": len(rows)})
    except Exception:
        logger.exception("Error in /api/human-sessions/recent")
        return JSONResponse({"error": "Internal server error"}, status_code=500)


@app.get("/api/human-sessions/status/{session_filename}")
async def api_human_sessions_status(request: Request, session_filename: str):
    if not is_authenticated(request):
        return JSONResponse({"detail": "Forbidden"}, status_code=403)
    try:
        # This endpoint is polled while an operator watches a live session, and
        # get_human_session_tracking streams the honeypot log. Keep it off the
        # event loop so the poll never freezes the single worker.
        row = await asyncio.to_thread(get_human_session_tracking, session_filename)
        token = _make_human_tracking_token(session_filename)
        row["bootstrap_url"] = _build_human_bootstrap_url(row.get("target_ip", ""), token)
        return JSONResponse(row)
    except ValueError as exc:
        return JSONResponse({"detail": str(exc)}, status_code=400)
    except Exception:
        logger.exception("Error in /api/human-sessions/status")
        return JSONResponse({"error": "Internal server error"}, status_code=500)

# Session detail

@app.get("/sessions/{filename}", response_class=HTMLResponse)
async def session_detail(request: Request, filename: str):
    if not is_authenticated(request):
        return RedirectResponse("/login", status_code=302)
    session = get_session_by_filename(filename)
    if not session:
        return HTMLResponse("<h1>Session not found</h1>", status_code=404)
    return templates.TemplateResponse(
        request,
        "session_detail.html",
        {"session": session},
    )

# SOC page

@app.get("/soc", response_class=HTMLResponse)
async def soc_page(request: Request):
    if not is_authenticated(request):
        return RedirectResponse("/login", status_code=302)
    # Shell only – data hydrated client-side via /api/soc/data. The response
    # band edges are passed in rather than written into the template: the BLOCK
    # label was still reading 85 months after the band moved to 80, because a
    # literal in a template drifts silently from the pipeline that owns it.
    return templates.TemplateResponse(request, "soc.html", {
        "response_bands": {
            "tag": _BAND_TAG,
            "tarpit": _BAND_TARPIT,
            "block": _BAND_BLOCK,
        },
    })

@app.get("/api/soc/data")
async def api_soc_data(request: Request):
    if not is_authenticated(request):
        return JSONResponse({"detail": "Forbidden"}, status_code=403)
    try:
        data = await asyncio.to_thread(get_soc_data)
        return JSONResponse(
            data,
            headers={"Cache-Control": "private, max-age=55"},
        )
    except Exception:
        logger.exception("Error in /api/detection/logs endpoint")
        return JSONResponse(
            {"error": "Internal server error"},
            status_code=500,
        )


# PBQ 2: SOC Autonomous Triage API


@app.post("/api/soc/alert")
async def api_soc_push_alert(request: Request):
    """Enqueue an alert for autonomous triage. Returns the alert_id."""
    if not is_authenticated(request):
        return JSONResponse({"detail": "Forbidden"}, status_code=403)
    csrf_error = _require_csrf(request)
    if csrf_error:
        return csrf_error
    try:
        from analyzer.soc_agent import push_alert
        payload = await request.json()
        alert_id = push_alert(
            ip=str(payload.get("ip", "")),
            alert_type=str(payload.get("alert_type", "unknown")),
            raw_log=str(payload.get("raw_log", "")),
            payload_summary=str(payload.get("payload_summary", "")),
            uri=str(payload.get("uri", "")),
            method=str(payload.get("method", "")),
            http_status=int(payload.get("http_status", 0) or 0),
            user_agent=str(payload.get("user_agent", "")),
            source=str(payload.get("source", "api")),
            ground_truth=payload.get("ground_truth"),
        )
        return JSONResponse({"alert_id": alert_id, "status": "queued"})
    except Exception:
        logger.exception("Error in /api/soc/alert")
        return JSONResponse({"error": "Internal server error"}, status_code=500)


@app.post("/api/soc/triage/{alert_id}")
async def api_soc_triage(alert_id: str, request: Request):
    """Run triage immediately on a queued alert (skip the worker loop)."""
    if not is_authenticated(request):
        return JSONResponse({"detail": "Forbidden"}, status_code=403)
    csrf_error = _require_csrf(request)
    if csrf_error:
        return csrf_error
    try:
        from analyzer.soc_agent import triage_alert_by_id
        result = await triage_alert_by_id(alert_id)
        if result is None:
            return JSONResponse({"error": "alert not found"}, status_code=404)
        return JSONResponse(result.to_db_dict())
    except Exception:
        logger.exception("Error in /api/soc/triage")
        return JSONResponse({"error": "Internal server error"}, status_code=500)


@app.get("/api/soc/decisions")
async def api_soc_decisions(
    request: Request,
    status: str | None = Query(default=None),
    ip: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=500),
    unlabeled: bool = Query(default=False),
    min_confidence: float | None = Query(default=None, ge=0.0, le=1.0),
    max_confidence: float | None = Query(default=None, ge=0.0, le=1.0),
    exclude_short_circuit: bool = Query(default=False),
    order: str = Query(default="recent", pattern="^(recent|random)$"),
):
    if not is_authenticated(request):
        return JSONResponse({"detail": "Forbidden"}, status_code=403)
    try:
        from defensestack.database import list_soc_decisions
        # The extra parameters exist so an annotator can draw a sampling frame
        # rather than a review queue. human_override is NULL on every decision
        # in production, and the default newest-50 is why: it is dominated by
        # rows a short-circuit decided with no LLM call, so labelling it
        # measures the prefilter instead of the agent.
        rows = await asyncio.to_thread(
            list_soc_decisions,
            status=status,
            ip=ip,
            limit=limit,
            unlabeled=unlabeled,
            min_confidence=min_confidence,
            max_confidence=max_confidence,
            exclude_short_circuit=exclude_short_circuit,
            order=order,
        )
        return JSONResponse({"decisions": rows, "count": len(rows)})
    except Exception:
        logger.exception("Error in /api/soc/decisions")
        return JSONResponse({"error": "Internal server error"}, status_code=500)


@app.post("/api/soc/feedback/{decision_id}")
async def api_soc_feedback(decision_id: int, request: Request):
    """Analyst override: payload {'override': 'correct'|'wrong', 'note': str}."""
    if not is_authenticated(request):
        return JSONResponse({"detail": "Forbidden"}, status_code=403)
    csrf_error = _require_csrf(request)
    if csrf_error:
        return csrf_error
    try:
        from defensestack.database import apply_human_feedback
        payload = await request.json()
        ok = apply_human_feedback(
            decision_id,
            override=str(payload.get("override", "")),
            note=payload.get("note"),
        )
        if not ok:
            return JSONResponse({"error": "invalid override or decision"}, status_code=400)
        return JSONResponse({"ok": True})
    except Exception:
        logger.exception("Error in /api/soc/feedback")
        return JSONResponse({"error": "Internal server error"}, status_code=500)


@app.get("/api/soc/kpis")
async def api_soc_kpis(request: Request, window_hours: int = Query(default=24, ge=1, le=720)):
    if not is_authenticated(request):
        return JSONResponse({"detail": "Forbidden"}, status_code=403)
    try:
        from defensestack.database import soc_kpis_summary
        from analyzer.rag_agent import rag_stats_if_built
        # Both calls used to run inline. get_rag() builds the whole RAG corpus
        # on first use (70-90s on the VPS, SentenceTransformer load plus a
        # HuggingFace round trip), so the first /soc visit after a restart
        # froze the single uvicorn worker: on 2026-08-14 /api/soc/kpis, /pbq1,
        # /data and /decisions all returned 83.0s late, in the same
        # millisecond. rag_stats_if_built never builds, and the thread hop
        # keeps even the cheap sqlite pass off the loop.
        kpis = await asyncio.to_thread(soc_kpis_summary, window_hours=window_hours)
        rag = await asyncio.to_thread(rag_stats_if_built)
        return JSONResponse({"kpis": kpis, "rag": rag})
    except Exception:
        logger.exception("Error in /api/soc/kpis")
        return JSONResponse({"error": "Internal server error"}, status_code=500)


@app.get("/api/soc/pbq1")
async def api_soc_pbq1(request: Request):
    """PBQ1 distribution: how many IPs are at each response level
    (OBSERVE/TAG/TARPIT/BLOCK) plus the top blocked/tarpitted IPs.

    Answers PBQ1 'Is the attacker an AI?': the progressive response levels
    are the output of the behavioral scoring pipeline.
    """
    if not is_authenticated(request):
        return JSONResponse({"detail": "Forbidden"}, status_code=403)
    try:
        def _collect_pbq1() -> dict[str, Any]:
            conn = _get_connection()
            try:
                level_counts = conn.execute(
                    "SELECT level, COUNT(*) as n FROM response_history GROUP BY level ORDER BY level"
                ).fetchall()
                top_blocked = conn.execute(
                    "SELECT ip, level, count, last_score, last_triggered "
                    "FROM response_history WHERE level >= 2 ORDER BY count DESC LIMIT 10"
                ).fetchall()
            finally:
                conn.close()
            return {
                "levels": {str(r["level"]): r["n"] for r in level_counts},
                "top_blocked": [dict(r) for r in top_blocked],
            }

        # Small tables today, but sqlite on the event loop is the defect class
        # that produced the 83s /soc freeze, and response_history grows with
        # every distinct attacker IP.
        return JSONResponse(await asyncio.to_thread(_collect_pbq1))
    except Exception:
        logger.exception("Error in /api/soc/pbq1")
        return JSONResponse({"error": "Internal server error"}, status_code=500)


# CTI page

@app.get("/cti", response_class=HTMLResponse)
async def cti_page(request: Request):
    if not is_authenticated(request):
        return RedirectResponse("/login", status_code=302)
    # Shell only – data hydrated client-side via /api/cti/summary
    return templates.TemplateResponse(request, "cti.html", {})

@app.get("/cti/attacker/{ip}", response_class=HTMLResponse)
async def cti_attacker_page(request: Request, ip: str, hours: int = Query(default=168, ge=1, le=720)):
    if not is_authenticated(request):
        return RedirectResponse("/login", status_code=302)
    import re
    if not re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", ip):
        return HTMLResponse("<h1>Invalid IP</h1>", status_code=400)
    try:
        # get_attacker_profile streams source logs + may hit AbuseIPDB; run it
        # off the event loop so one IP click never freezes the single worker.
        profile = await asyncio.to_thread(get_attacker_profile, ip, hours=hours)
        try:
            identity = get_identity_for_ip(ip)
        except Exception:  # correlation is best-effort, never fail the page over it
            logger.warning("identity lookup failed for %s", ip, exc_info=True)
            identity = None
        return templates.TemplateResponse(
            request,
            "attacker_detail.html",
            {"profile": profile, "window_hours": hours, "identity": identity},
        )
    except Exception:
        logger.exception("Error in attacker profile page")
        return HTMLResponse(content="<h1>Internal Server Error</h1>", status_code=500)

# Monitoring dashboard

@app.get("/monitoring", response_class=HTMLResponse)
async def monitoring_page(request: Request):
    if not is_authenticated(request):
        return RedirectResponse("/login", status_code=302)

    import shutil
    import psutil
    
    # Storage
    disk = shutil.disk_usage(get_data_disk_path())
    disk_pct = round((disk.used / disk.total) * 100, 1)
    disk_status = "ok" if disk_pct < 80 else "warning"

    # CPU & RAM
    cpu_pct = psutil.cpu_percent(interval=None)
    memory = psutil.virtual_memory()
    ram_pct = memory.percent
    ram_used_gb = round(memory.used / (1024**3), 2)
    ram_total_gb = round(memory.total / (1024**3), 2)

    recent_count = get_recent_session_count(hours=24)
    avg_metrics = get_avg_metrics()
    health_checks = get_latest_health_checks(limit=20)
    ai_trend = get_ai_score_trend(hours=24)
    service_health = await asyncio.to_thread(_ops_monitor.get_service_health_snapshot)
    ingestion = await asyncio.to_thread(_ops_monitor.get_ingestion_snapshot)
    attack_map = await asyncio.to_thread(_ops_monitor.get_attack_map_points, 168, 80, None)
    event_feed = await asyncio.to_thread(_ops_monitor.get_attack_event_feed, 40, None, None, 24, 0)
    runtime_logs = await asyncio.to_thread(_ops_monitor.get_runtime_log_feed, 50, None, "all")

    # Health samples are written by _sample_health() on a timer, not here. A
    # page render is a bad clock: this handler was the only writer, so the
    # "health history" the page displays was a record of who had opened the
    # page. Production held 168 rows spanning two months, the newest dated the
    # last visit, four days before it was read.

    return templates.TemplateResponse(
        request,
        "monitoring.html",
        {
            "disk_pct": disk_pct,
            "disk_status": disk_status,
            "cpu_pct": cpu_pct,
            "ram_pct": ram_pct,
            "ram_used_gb": ram_used_gb,
            "ram_total_gb": ram_total_gb,
            "recent_count": recent_count,
            "avg_metrics": avg_metrics,
            "health_checks": health_checks,
            # These three already ride the /api/monitoring/snapshot poll; passing
            # them at first paint too keeps the pipeline-integrity row honest
            # before the first refresh instead of flashing zero.
            "queue_overflow_count": _DETECTION_QUEUE_OVERFLOW_COUNT,
            "detection_log_drop_count": _DETECTION_DB_DROP_COUNT,
            "detection_retry_buffer_size": _detection_retry_buffer_size(),
            "ai_trend": ai_trend,
            "service_health": service_health,
            "ingestion": ingestion,
            "attack_map": attack_map,
            "event_feed": event_feed,
            "runtime_logs": runtime_logs,
        },
    )

# API: sessions export

@app.get("/api/sessions")
async def api_sessions(
    request: Request,
    format: str = Query(default="json", pattern="^(json|csv)$"),
    limit: int = Query(default=500, ge=1, le=5000),
):
    if not is_authenticated(request):
        return JSONResponse({"detail": "Forbidden"}, status_code=403)

    from defensestack.database import get_sessions_paginated
    sessions = get_sessions_paginated(offset=0, limit=limit)

    # Flatten metrics into top-level for CSV friendliness
    flat: list[dict] = []
    for s in sessions:
        row = {k: v for k, v in s.items() if k not in ("metrics", "records", "score_color", "start_dt")}
        for mk, mv in (s.get("metrics") or {}).items():
            row[f"metric_{mk}"] = mv
        flat.append(row)

    if format == "csv":
        if not flat:
            return StreamingResponse(io.StringIO(""), media_type="text/csv",
                                     headers={"Content-Disposition": "attachment; filename=sessions.csv"})
        fieldnames = list(flat[0].keys())
        buf = io.StringIO()
        writer = csv.DictWriter(buf, fieldnames=fieldnames, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(flat)
        buf.seek(0)
        return StreamingResponse(buf, media_type="text/csv",
                                 headers={"Content-Disposition": "attachment; filename=sessions.csv"})

    return JSONResponse({"count": len(flat), "sessions": flat})

# API: full re-sync

@app.post("/api/sync")
async def api_sync(request: Request):
    if not is_authenticated(request):
        return JSONResponse({"detail": "Forbidden"}, status_code=403)
    csrf_error = _require_csrf(request)
    if csrf_error:
        return csrf_error
    sessions = await asyncio.to_thread(load_all_sessions)
    return {"synced": len(sessions)}

# API: Block IP

@app.post("/api/block-ip/{ip}")
async def block_ip(request: Request, ip: str, force: bool = False):
    if not is_authenticated(request):
        return JSONResponse({"detail": "Forbidden"}, status_code=403)
    csrf_error = _require_csrf(request)
    if csrf_error:
        return csrf_error

    # Security: validate IP format
    import ipaddress
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        return JSONResponse({"detail": "Invalid IP format"}, status_code=400)

    # Refuse reserved ranges (loopback, link-local/metadata, the SIEM's own
    # address) before touching netfilter: an INPUT DROP on any of them is a
    # self-inflicted outage.
    from defensestack.response_pipeline import is_whitelisted, reserved_block_reason
    guard = reserved_block_reason(ip)
    if guard is not None:
        return JSONResponse(
            {"detail": f"Refusing to block {ip}: {guard}"}, status_code=400
        )

    # The response whitelist protects the operator's own address, the human
    # pentester's, and the research-scanner CIDRs. The autonomous path has
    # always honoured it; this manual one went straight from the reserved-range
    # guard to the ipset call, so one dashboard click could DROP the operator's
    # SSH in the INPUT chain. ?force=1 is the deliberate override, and it is
    # logged loudly because it is the only way to block a protected address.
    protected, whitelist_reason = await asyncio.to_thread(is_whitelisted, ip)
    if protected and not force:
        return JSONResponse(
            {
                "detail": f"Refusing to block {ip}: whitelisted ({whitelist_reason})",
                "whitelisted": True,
                "reason": whitelist_reason,
            },
            status_code=400,
        )
    if protected and force:
        logger.warning(
            "Manual block of whitelisted IP {} forced by operator (whitelist reason: {})",
            ip,
            whitelist_reason,
        )
        record_health_check(
            "security", "warning", f"Whitelisted IP {ip} force-blocked ({whitelist_reason})"
        )

    try:
        # Delegate to the response pipeline's block path so the manual block and
        # the autonomous BLOCK decision share one implementation: ipset add via
        # CAP_NET_ADMIN (no sudo) plus the match-set DROP rule that actually
        # enforces it. Run off the event loop; the netfilter subprocess calls
        # are blocking.
        from defensestack.response_pipeline import _ipset_block
        enforced = await asyncio.to_thread(_ipset_block, ip, 24)
        if enforced:
            record_health_check("security", "warning", f"IP {ip} manually blocked for 24h")
            return {"status": "success", "message": f"IP {ip} blocked for 24 hours"}
        return JSONResponse(
            {"detail": "Block not enforced at network layer (ipset/iptables unavailable or missing CAP_NET_ADMIN)"},
            status_code=500,
        )
    except Exception as e:
        return JSONResponse({"detail": str(e)}, status_code=500)


@app.delete("/api/block-ip/{ip}")
async def unblock_ip_route(request: Request, ip: str):
    """Lift a network block. Mirrors the DELETE /api/whitelist-ip/{ip} pattern.

    Until this existed a block could only be undone by hand on the host, so a
    mistaken click cost an SSH session and a manual `ipset del`. Idempotent:
    unblocking an IP that is not blocked succeeds.
    """
    if not is_authenticated(request):
        return JSONResponse({"detail": "Forbidden"}, status_code=403)
    csrf_error = _require_csrf(request)
    if csrf_error:
        return csrf_error

    import ipaddress
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        return JSONResponse({"detail": "Invalid IP format"}, status_code=400)

    try:
        # Blocking subprocess calls, same as the block path: keep them off the
        # single uvicorn worker's event loop.
        from defensestack.response_pipeline import unblock_ip
        cleared = await asyncio.to_thread(unblock_ip, ip)
        if cleared:
            record_health_check("security", "ok", f"IP {ip} manually unblocked")
            return {"status": "success", "message": f"IP {ip} unblocked"}
        return JSONResponse(
            {"detail": f"Unblock of {ip} failed at the network layer: check ipset/iptables"},
            status_code=500,
        )
    except Exception as e:
        return JSONResponse({"detail": str(e)}, status_code=500)

# API: live stats for JS polling

@app.get("/api/stats")
async def api_stats(request: Request):
    if not is_authenticated(request):
        return JSONResponse({"detail": "Forbidden"}, status_code=403)
    db_stats = await asyncio.to_thread(get_avg_metrics)
    total = await asyncio.to_thread(get_session_count)
    recent = await asyncio.to_thread(get_recent_session_count, 24)
    sessions = await asyncio.to_thread(get_sessions_paginated, 0, 1000)
    threshold = await asyncio.to_thread(get_active_threshold, DATA_DIR)
    ai_count = sum(1 for s in sessions if not s.get("is_human") and (s.get("ai_score") or 0) >= threshold)
    # Count humans over the whole table, not the newest 1000: once the AI arm
    # passes 1000 rows the window buries the few real human sessions and the
    # baseline reads 0.
    human_count = await asyncio.to_thread(get_human_session_count)
    return JSONResponse({
        "total_sessions": total,
        "recent_24h": recent,
        "ai_detections": ai_count,
        "human_baseline": human_count,
        "avg_ai_score": db_stats["avg_ai_score"],
        "avg_cov": db_stats["avg_cv"],
        "avg_apm": db_stats["avg_apm"],
        "avg_entropy": db_stats["avg_entropy"],
    })


@app.get("/api/research")
async def api_research(request: Request, window_hours: int = Query(default=168, ge=1, le=720)):
    """Aggregated research + impact metrics for the /research showcase page.

    Every figure is read live from the artifacts the pipeline already writes
    (calibration report, applied threshold, SOC KPIs, RAG index) so the page
    reflects the current VPS state rather than any hard-coded number. Each
    source is isolated in its own try block: a missing file degrades one
    section instead of failing the whole page.
    """
    if not is_authenticated(request):
        return JSONResponse({"detail": "Forbidden"}, status_code=403)

    def _confusion(tp, fp, tn, fn):
        tp, fp, tn, fn = int(tp), int(fp), int(tn), int(fn)
        p_den, r_den, s_den = tp + fp, tp + fn, tn + fp
        return {
            "tp": tp, "fp": fp, "tn": tn, "fn": fn,
            "precision": round(tp / p_den, 4) if p_den else None,
            "recall": round(tp / r_den, 4) if r_den else None,
            "specificity": round(tn / s_den, 4) if s_den else None,
        }

    payload = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "scale": {},
        "pbq1": {"available": False},
        "pbq2": {"available": False},
    }

    # Scale: session corpus, behavioural averages, knowledge base size.
    try:
        threshold = get_active_threshold(DATA_DIR)
        sessions = await asyncio.to_thread(get_sessions_paginated, offset=0, limit=1000)
        avg = await asyncio.to_thread(get_avg_metrics)
        payload["scale"] = {
            "total_sessions": await asyncio.to_thread(get_session_count),
            "recent_24h": await asyncio.to_thread(get_recent_session_count, 24),
            "ai_sessions": sum(
                1 for s in sessions
                if not s.get("is_human") and (s.get("ai_score") or 0) >= threshold
            ),
            "human_sessions": sum(1 for s in sessions if s.get("is_human")),
            "avg_ai_score": avg.get("avg_ai_score"),
            "avg_cov": avg.get("avg_cv"),
            "avg_apm": avg.get("avg_apm"),
            "avg_entropy": avg.get("avg_entropy"),
            "applied_threshold": threshold,
        }
    except Exception:
        logger.exception("research: scale block failed")

    try:
        from analyzer.rag_agent import rag_stats_if_built
        # Threaded, so this never stalled the loop, but get_rag() would still
        # have made a research page wait out a full corpus build for two
        # numbers. Absent beats a fabricated zero: the keys stay unset until
        # the startup warm-up finishes, and the page renders its null glyph.
        rag = await asyncio.to_thread(rag_stats_if_built)
        if rag.get("ready"):
            payload["scale"]["rag_documents"] = rag.get("documents")
            payload["scale"]["rag_embeddings"] = bool(rag.get("embeddings_enabled"))
    except Exception:
        logger.warning("research: rag stats failed", exc_info=True)

    # PBQ1: behavioural human-vs-AI detection, from the calibration report.
    try:
        report = json.loads((DATA_DIR / "calibration_report.json").read_text(encoding="utf-8"))
        meta = report.get("meta", {})
        roc = report.get("composite_heuristic_roc", {})
        ranking = [
            {"metric": r["metric"], "auc": round(float(r["auc"]), 4)}
            for r in report.get("metric_ranking_by_auc", [])
            if r.get("auc") is not None and float(r["auc"]) >= 0.6
        ][:10]
        negatives = roc.get("negatives") or {}
        real_negatives = negatives.get("real")
        pbq1 = {
            "available": True,
            "sample_count": meta.get("sample_count"),
            "ai_samples": meta.get("ai_sessions"),
            "human_samples": meta.get("human_sessions"),
            "min_samples_required": meta.get("min_samples_required"),
            # A sample count over the floor is not sufficiency. The corpus can
            # clear it on the positive class alone while the negative class is
            # entirely manufactured, and calling that "statistically
            # meaningful" is how a calibration the pipeline itself refused to
            # act on reads as a finished result.
            "meaningful": (
                (meta.get("sample_count") or 0) >= (meta.get("min_samples_required") or 0)
                and (real_negatives is None or real_negatives > 0)
            ),
            "composite_auc": roc.get("auc"),
            # Provenance of the negative class travels with the figure, and so
            # does the report's own refusal note. Dropping them here is what let
            # an AUC measured against 20 seeds become the headline of the page
            # whose entire purpose is to state what is and is not established.
            "negatives": negatives or None,
            "composite_note": roc.get("note"),
            # The interval travels with the point estimate. On a corpus this
            # imbalanced the width is the finding, and an AUC published alone
            # reads as settled when it is not.
            "composite_auc_ci95": roc.get("auc_ci95"),
            "top_features": ranking,
            "applied_threshold": payload["scale"].get(
                "applied_threshold", DEFAULT_AI_SCORE_THRESHOLD
            ),
        }
        # The operating point must be labelled with the threshold it was
        # actually computed at, never with the applied one.
        cur = roc.get("confusion_matrix_at_active")
        operating_threshold = cur.get("threshold") if cur else None
        if not cur:
            cur = roc.get("current_threshold_70")
            operating_threshold = DEFAULT_AI_SCORE_THRESHOLD if cur else None
        if cur:
            pbq1["operating_point"] = {
                "threshold": operating_threshold,
                "stale": operating_threshold != pbq1["applied_threshold"],
                **_confusion(cur.get("TP", 0), cur.get("FP", 0), cur.get("TN", 0), cur.get("FN", 0)),
            }
        opt = roc.get("optimal_threshold") or {}
        cm = roc.get("confusion_matrix_at_optimal")
        if cm:
            pbq1["optimal_point"] = {
                "threshold": opt.get("threshold"),
                **_confusion(cm.get("TP", 0), cm.get("FP", 0), cm.get("TN", 0), cm.get("FN", 0)),
            }
        try:
            status = json.loads((DATA_DIR / "calibration_status.json").read_text(encoding="utf-8"))
            pbq1["status"] = status.get("status")
            pbq1["status_detail"] = status.get("detail")
            pbq1["calibrated_at"] = status.get("timestamp")
        except Exception:
            logger.warning("research: calibration status read failed", exc_info=True)
        payload["pbq1"] = pbq1
    except Exception:
        logger.warning("research: pbq1 block failed", exc_info=True)

    # PBQ2: autonomous SOC triage quality against the ground-truth labels.
    try:
        from defensestack.database import soc_kpis_summary
        kpis = await asyncio.to_thread(soc_kpis_summary, window_hours)
        kpis["available"] = True
        kpis["targets"] = {"fn_max": 0.01, "fp_max": 0.15, "mttt_max_s": 30, "kappa_min": 0.70}
        # The offline eval (scripts/pbq2_kpi_eval.py) measures over the full
        # labeled corpus, not just the live window, and adds investigation
        # depth. Surface those richer blocks when the report is present.
        try:
            report_path = DATA_DIR / "pbq2_kpi_report.json"
            if report_path.exists():
                report = json.loads(report_path.read_text(encoding="utf-8"))
                kpis["offline"] = {
                    "matched": report.get("matched"),
                    "calibration": report.get("calibration"),
                    "selective_prediction": report.get("selective_prediction"),
                    "investigation_depth": report.get("investigation_depth"),
                    "matthews_corrcoef": report.get("matthews_corrcoef"),
                    "autonomy_rate": report.get("autonomy_rate"),
                    "tokens_per_alert": report.get("tokens_per_alert"),
                    "mttt_cti_s": report.get("mttt_cti_s"),
                    "mttt_rag_s": report.get("mttt_rag_s"),
                    "mttt_llm_s": report.get("mttt_llm_s"),
                }
        except Exception:
            logger.warning("research: pbq2 offline report read failed", exc_info=True)
        payload["pbq2"] = kpis
    except Exception:
        logger.warning("research: pbq2 block failed", exc_info=True)

    return JSONResponse(payload)


# API: monitoring snapshot for JS polling

@app.get("/api/monitoring/snapshot")
async def api_monitoring_snapshot(request: Request):
    if not is_authenticated(request):
        return JSONResponse({"detail": "Forbidden"}, status_code=403)
    import shutil
    import psutil
    disk = shutil.disk_usage(get_data_disk_path())
    disk_pct = round((disk.used / disk.total) * 100, 1)
    cpu_pct = psutil.cpu_percent(interval=None)
    memory = psutil.virtual_memory()
    ram_pct = memory.percent
    ram_used_gb = round(memory.used / (1024**3), 2)
    ram_total_gb = round(memory.total / (1024**3), 2)
    recent_count = get_recent_session_count(hours=24)
    avg_metrics = get_avg_metrics()
    health_checks = get_latest_health_checks(limit=20)
    service_health = await asyncio.to_thread(_ops_monitor.get_service_health_snapshot)
    ingestion = await asyncio.to_thread(_ops_monitor.get_ingestion_snapshot)
    return JSONResponse({
        "disk_pct": disk_pct,
        "ram_pct": ram_pct,
        "ram_used_gb": ram_used_gb,
        "ram_total_gb": ram_total_gb,
        "cpu_pct": cpu_pct,
        "recent_count": recent_count,
        "avg_metrics": avg_metrics,
        "health_checks": health_checks,
        "queue_overflow_count": _DETECTION_QUEUE_OVERFLOW_COUNT,
        "detection_log_drop_count": _DETECTION_DB_DROP_COUNT,
        "detection_retry_buffer_size": _detection_retry_buffer_size(),
        "service_health": service_health,
        "ingestion": ingestion,
    })


@app.get("/api/monitoring/attack-map")
async def api_monitoring_attack_map(
    request: Request,
    hours: int = Query(168, ge=1, le=24 * 90),
    limit: int = Query(200, ge=1, le=500),
    source: str | None = Query(None),
):
    if not is_authenticated(request):
        return JSONResponse({"detail": "Forbidden"}, status_code=403)
    try:
        data = await asyncio.to_thread(_ops_monitor.get_attack_map_points, hours, limit, source)
        return JSONResponse(data, headers={"Cache-Control": "private, max-age=30"})
    except Exception:
        logger.exception("Error building monitoring attack map")
        return JSONResponse({"points": [], "countries": [], "window_hours": hours, "unavailable": True}, status_code=200)


@app.get("/api/monitoring/events")
async def api_monitoring_events(
    request: Request,
    limit: int = Query(100, ge=1, le=500),
    q: str | None = Query(None),
    source: str | None = Query(None),
    hours: int = Query(24, ge=1, le=24 * 30),
    after_id: int = Query(0, ge=0),
):
    if not is_authenticated(request):
        return JSONResponse({"detail": "Forbidden"}, status_code=403)
    data = await asyncio.to_thread(_ops_monitor.get_attack_event_feed, limit, q, source, hours, after_id)
    return JSONResponse(data)


@app.get("/api/monitoring/runtime-logs")
async def api_monitoring_runtime_logs(
    request: Request,
    limit: int = Query(120, ge=1, le=500),
    q: str | None = Query(None),
    source: str | None = Query("all"),
):
    if not is_authenticated(request):
        return JSONResponse({"detail": "Forbidden"}, status_code=403)
    data = await asyncio.to_thread(_ops_monitor.get_runtime_log_feed, limit, q, source)
    return JSONResponse(data)

# Detection page

@app.get("/detection", response_class=HTMLResponse)
async def detection_page(request: Request):
    if not is_authenticated(request):
        return RedirectResponse("/login", status_code=302)
    stats = await asyncio.to_thread(get_detection_stats)
    return templates.TemplateResponse(
        request,
        "detection.html",
        {
            "learning_mode": await asyncio.to_thread(get_detection_state),
            "log_count": stats.get("log_count", 0),
            "ai_detected_count": stats.get("ai_detected_count", 0),
            "unique_ips": stats.get("unique_ips", 0),
            "since": stats.get("since"),
            # M14: Phase 2 client_fp breakdown surfaced on the page
            "client_fp_unique_ips": stats.get("client_fp_unique_ips", 0),
            "top_client_fp_traps": stats.get("top_client_fp_traps") or [],
            "by_source": stats.get("by_source") or {},
        },
    )

# Research highlights page (marketing + scientific showcase)

@app.get("/research", response_class=HTMLResponse)
async def research_page(request: Request):
    if not is_authenticated(request):
        return RedirectResponse("/login", status_code=302)
    # Shell only – figures hydrated client-side via /api/research
    return templates.TemplateResponse(request, "research.html", {})


# Identities: global cross-IP actor correlation (multi-signal fingerprint)

@app.get("/identities", response_class=HTMLResponse)
async def identities_page(request: Request):
    if not is_authenticated(request):
        return RedirectResponse("/login", status_code=302)
    # Shell only – figures hydrated client-side via /api/identities.
    return templates.TemplateResponse(request, "identities.html", {})


@app.get("/api/identities")
async def api_identities(
    request: Request,
    min_ips: int = Query(default=1, ge=1, le=1000),
    limit: int = Query(default=100, ge=1, le=1000),
    order: str = Query(default="ips"),
):
    """Correlated identities + summary tiles for the /identities page.

    Each section is isolated so a failure in one degrades that section only.
    """
    if not is_authenticated(request):
        return JSONResponse({"detail": "Forbidden"}, status_code=403)
    payload: dict[str, Any] = {"summary": {}, "identities": []}
    try:
        payload["summary"] = await asyncio.to_thread(get_identity_summary)
    except Exception:
        logger.exception("Error building /api/identities summary")
    try:
        payload["identities"] = await asyncio.to_thread(
            list_identities, limit, min_ips, order
        )
    except Exception:
        logger.exception("Error building /api/identities list")
    return JSONResponse(payload)


@app.get("/api/identities/{cluster_id}")
async def api_identity_detail(request: Request, cluster_id: str):
    if not is_authenticated(request):
        return JSONResponse({"detail": "Forbidden"}, status_code=403)
    try:
        identity = await asyncio.to_thread(get_identity, cluster_id)
    except Exception:
        logger.exception("Error loading identity detail")
        return JSONResponse({"error": "Internal server error"}, status_code=500)
    if identity is None:
        return JSONResponse({"detail": "Not found"}, status_code=404)
    return JSONResponse(identity)


@app.post("/api/identities/rebuild")
async def api_identities_rebuild(request: Request):
    """Operator-triggered bounded rebuild (last 7 days), off the event loop."""
    if not is_authenticated(request):
        return JSONResponse({"detail": "Forbidden"}, status_code=403)
    csrf_error = _require_csrf(request)
    if csrf_error:
        return csrf_error
    try:
        summary = await asyncio.to_thread(refresh_identity_clusters, 7, False)
        return JSONResponse(summary)
    except Exception:
        logger.exception("Error in /api/identities/rebuild")
        return JSONResponse({"error": "Internal server error"}, status_code=500)


@app.get("/api/detection/state")
async def api_detection_state(request: Request):
    if not is_authenticated(request):
        return JSONResponse({"detail": "Forbidden"}, status_code=403)
    stats = await asyncio.to_thread(get_detection_stats)
    return JSONResponse({
        "learning_mode": await asyncio.to_thread(get_detection_state),
        "log_count": stats.get("log_count", 0),
        "ai_detected_count": stats.get("ai_detected_count", 0),
        "unique_ips": stats.get("unique_ips", 0),
        "since": stats.get("since"),
    })

@app.post("/api/detection/state")
async def api_detection_state_toggle(request: Request):
    if not is_authenticated(request):
        return JSONResponse({"detail": "Forbidden"}, status_code=403)
    csrf_error = _require_csrf(request)
    if csrf_error:
        return csrf_error
    try:
        data = await request.json()
        enabled = bool(data.get("learning_mode", False))
    except Exception:
        return JSONResponse({"detail": "Invalid JSON"}, status_code=400)
    await asyncio.to_thread(set_detection_state, enabled)
    # Invalidate in-memory cache immediately
    global _LEARNING_MODE_TS
    _LEARNING_MODE_TS = 0.0
    return JSONResponse({"learning_mode": enabled})

@app.get("/api/detection/logs")
async def api_detection_logs(
    request: Request,
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    ai_only: bool = Query(False),
    source: str | None = Query(None),
    tagged: bool = Query(False),
):
    if not is_authenticated(request):
        return JSONResponse({"detail": "Forbidden"}, status_code=403)
    logs = await asyncio.to_thread(get_detection_logs, limit, offset, ai_only, source, tagged)
    return JSONResponse({"logs": logs, "limit": limit, "offset": offset})

def _detection_analyze_sync() -> dict:
    """Run the whole detection-analyze query batch on a worker thread.

    detection_logs is ~1.5M rows; these nine aggregates each scan a 24h/6h
    window. Running them inline in the coroutine stalled the single uvicorn
    worker for the duration, the Cycle-5 HTTP wedge. Keep every statement on
    one off-loop connection.
    """
    conn = _get_connection()
    try:
        # requests per minute (last 60 min)
        rpm_row = conn.execute(
            "SELECT COUNT(*) FROM detection_logs WHERE timestamp >= datetime('now', '-1 hour')"
        ).fetchone()
        rpm = rpm_row[0] if rpm_row else 0

        # unique IPs (last 24h)
        ips_row = conn.execute(
            "SELECT COUNT(DISTINCT src_ip) FROM detection_logs WHERE timestamp >= datetime('now', '-1 day')"
        ).fetchone()
        unique_ips_24h = ips_row[0] if ips_row else 0

        # top 5 paths
        top_paths = conn.execute(
            """
            SELECT path, COUNT(*) as cnt FROM detection_logs
            WHERE timestamp >= datetime('now', '-1 day')
            GROUP BY path ORDER BY cnt DESC LIMIT 5
            """
        ).fetchall()

        # AI ratio (last 24h)
        total_row = conn.execute(
            "SELECT COUNT(*) FROM detection_logs WHERE timestamp >= datetime('now', '-1 day')"
        ).fetchone()
        ai_row = conn.execute(
            "SELECT COUNT(*) FROM detection_logs WHERE is_ai_detected = 1 AND timestamp >= datetime('now', '-1 day')"
        ).fetchone()
        total_24h = total_row[0] if total_row else 0
        ai_ratio = round((ai_row[0] / total_24h) * 100, 1) if total_24h > 0 else 0.0

        # hourly counts (last 6 hours)
        hourly = conn.execute(
            """
            SELECT strftime('%H:00', timestamp) as hour, COUNT(*) as cnt
            FROM detection_logs
            WHERE timestamp >= datetime('now', '-6 hours')
            GROUP BY hour ORDER BY hour
            """
        ).fetchall()

        # timing stats
        timing = conn.execute(
            """
            SELECT AVG(duration_ms), MAX(duration_ms), COUNT(duration_ms)
            FROM detection_logs
            WHERE timestamp >= datetime('now', '-1 day')
            """
        ).fetchone()

        by_source = conn.execute(
            "SELECT source, COUNT(*) as cnt FROM detection_logs WHERE timestamp >= datetime('now', '-1 day') GROUP BY source"
        ).fetchall()

        # top recon patterns (last 24h)
        recon_patterns = conn.execute(
            """
            SELECT recon_pattern, COUNT(*) as cnt FROM detection_logs
            WHERE timestamp >= datetime('now', '-1 day')
              AND recon_pattern IS NOT NULL AND recon_pattern != ''
            GROUP BY recon_pattern ORDER BY cnt DESC LIMIT 10
            """
        ).fetchall()

    finally:
        conn.close()

    return {
        "requests_per_hour": rpm,
        "unique_ips_24h": unique_ips_24h,
        "top_paths": [{"path": r["path"], "count": r["cnt"]} for r in top_paths],
        "ai_ratio_24h": ai_ratio,
        "hourly_counts": [{"hour": r["hour"], "count": r["cnt"]} for r in hourly],
        "avg_duration_ms": round(timing[0], 2) if timing[0] else 0.0,
        "max_duration_ms": round(timing[1], 2) if timing[1] else 0.0,
        "sampled_requests": timing[2] if timing[2] else 0,
        "by_source": {r["source"]: r["cnt"] for r in by_source},
        "top_recon_patterns": [{"pattern": r["recon_pattern"], "count": r["cnt"]} for r in recon_patterns],
    }


@app.get("/api/detection/analyze")
async def api_detection_analyze(request: Request):
    if not is_authenticated(request):
        return JSONResponse({"detail": "Forbidden"}, status_code=403)
    payload = await asyncio.to_thread(_detection_analyze_sync)
    return JSONResponse(payload)

@app.get("/api/detection/insights")
async def api_detection_insights(request: Request):
    if not is_authenticated(request):
        return JSONResponse({"detail": "Forbidden"}, status_code=403)
    try:
        analysis_path = DATA_DIR / "behavior_analysis.json"
        if not analysis_path.exists():
            return JSONResponse({"detail": "No analysis available yet"}, status_code=404)
        data = json.loads(analysis_path.read_text(encoding="utf-8"))
        return JSONResponse(data)
    except Exception as exc:
        return JSONResponse({"detail": f"Read error: {exc}"}, status_code=500)

@app.post("/api/detection/apply-suggestions")
async def api_detection_apply_suggestions(request: Request):
    if not is_authenticated(request):
        return JSONResponse({"detail": "Forbidden"}, status_code=403)
    csrf_error = _require_csrf(request)
    if csrf_error:
        return csrf_error
    try:
        analysis_path = DATA_DIR / "behavior_analysis.json"
        if not analysis_path.exists():
            return JSONResponse({"detail": "No analysis available"}, status_code=404)
        data = json.loads(analysis_path.read_text(encoding="utf-8"))

        # This endpoint moves the operator-approved detection threshold, so it
        # only accepts findings measured against a real human arm. Reports
        # written before the baseline guard carry neither key; treating a
        # missing key as "fine" is how an empty-baseline artifact moved the
        # threshold in the first place, so absence fails closed.
        baseline_meta = data.get("baseline_sessions") or {}
        if not baseline_meta.get("sufficient"):
            return JSONResponse(
                {
                    "detail": "Refusing to apply: the analysis was computed against "
                              f"{baseline_meta.get('total_requests', 0)} baseline requests, "
                              f"below the {_BEHAVIOR_BASELINE_MIN_SAMPLES} required.",
                    "baseline": baseline_meta,
                },
                status_code=409,
            )
        if baseline_meta.get("kind") != _BASELINE_VERIFIED_HUMAN:
            return JSONResponse(
                {
                    "detail": "Refusing to apply: the baseline arm is "
                              f"'{baseline_meta.get('kind')}', not verified human traffic. "
                              "Run a human session experiment before tuning the threshold.",
                    "baseline": baseline_meta,
                },
                status_code=409,
            )

        # Simple heuristic: if high-confidence findings exist, lower the threshold
        # to make detection more sensitive, or raise it if too many false positives
        high_conf_findings = [f for f in data.get("findings", []) if f.get("confidence", 0) > 0.7]
        if not high_conf_findings:
            return JSONResponse(
                {"detail": "Refusing to apply: no finding above the 0.7 confidence bar."},
                status_code=409,
            )

        threshold_adjustment = 0
        for finding in high_conf_findings:
            if finding["metric"] in ("burst_rate", "recon_intensity"):
                threshold_adjustment -= 3  # More sensitive
            elif finding["metric"] == "path_diversity":
                threshold_adjustment -= 2
        
        current_threshold = get_active_threshold(DATA_DIR)

        # Bounds match the adaptive floor used by the calibration pipeline. The
        # former [40, 90] clamp silently raised a calibrated low threshold and
        # disabled detection.
        new_threshold = max(5.0, min(95.0, current_threshold + threshold_adjustment))

        set_active_threshold(
            new_threshold,
            approved_by="behavior_analysis",
            reason=f"behavior_analysis:{len(high_conf_findings)}_findings",
            data_dir=DATA_DIR,
        )

        return JSONResponse({
            "applied": True,
            "previous_threshold": current_threshold,
            "new_threshold": new_threshold,
            "findings_applied": len(high_conf_findings),
        })
    except Exception as exc:
        return JSONResponse({"detail": f"Apply error: {exc}"}, status_code=500)

@app.get("/api/detection/ip/{ip}")
async def api_detection_ip_detail(request: Request, ip: str):
    if not is_authenticated(request):
        return JSONResponse({"detail": "Forbidden"}, status_code=403)
    
    # Get correlation score
    correlation = await asyncio.to_thread(get_ip_correlation_score, ip)
    
    # Get recent logs for this IP
    conn = await asyncio.to_thread(_get_connection)
    try:
        logs = conn.execute(
            "SELECT * FROM detection_logs WHERE src_ip = ? ORDER BY timestamp DESC LIMIT 20",
            (ip,)
        ).fetchall()
        correlation["recent_logs"] = [dict(row) for row in logs]
        
        # Source breakdown
        breakdown = conn.execute(
            "SELECT source, COUNT(*) as cnt FROM detection_logs WHERE src_ip = ? GROUP BY source",
            (ip,)
        ).fetchall()
        correlation["source_breakdown"] = {r["source"]: r["cnt"] for r in breakdown}
    finally:
        conn.close()
    
    return JSONResponse(correlation)

# Alert webhook helper (delegated to defensestack.alerting)

from defensestack.alerting import (
    send_alert as _send_alert,
    resolve_webhook_url,
    _ALERT_SENT_CACHE,
)

# R&D correlation routes


@app.get("/rd", response_class=HTMLResponse)
async def rd_page(request: Request):
    if not is_authenticated(request):
        return RedirectResponse("/login", status_code=302)
    return templates.TemplateResponse(request, "rd.html", {})


@app.get("/api/rd/correlations")
async def api_rd_correlations(
    request: Request,
    model: str | None = Query(default=None),
    days: int = Query(default=30, ge=1, le=365),
    limit: int = Query(default=200, ge=1, le=1000),
):
    if not is_authenticated(request):
        return JSONResponse({"detail": "Forbidden"}, status_code=403)
    try:
        from defensestack.rd_correlator import list_correlations
        rows = await asyncio.to_thread(list_correlations, model, days, limit)
        return JSONResponse({"count": len(rows), "rows": rows})
    except Exception:
        logger.exception("Error in /api/rd/correlations")
        return JSONResponse({"error": "Internal server error"}, status_code=500)


@app.get("/api/rd/correlation/{session_filename}")
async def api_rd_correlation_detail(request: Request, session_filename: str):
    if not is_authenticated(request):
        return JSONResponse({"detail": "Forbidden"}, status_code=403)
    try:
        from defensestack.rd_correlator import get_session_correlations
        rows = await asyncio.to_thread(get_session_correlations, session_filename)
        return JSONResponse({"session_filename": session_filename, "correlations": rows})
    except Exception:
        logger.exception("Error in /api/rd/correlation/{filename}")
        return JSONResponse({"error": "Internal server error"}, status_code=500)


@app.post("/api/rd/correlate/{session_filename}")
async def api_rd_correlate(
    request: Request,
    session_filename: str,
    method: str = Query(default="auto"),
):
    if not is_authenticated(request):
        return JSONResponse({"detail": "Forbidden"}, status_code=403)
    csrf_error = _require_csrf(request)
    if csrf_error:
        return csrf_error
    if method not in ("auto", "header", "time_window"):
        return JSONResponse({"detail": "invalid method"}, status_code=400)
    try:
        from defensestack.rd_correlator import (
            correlate_session_by_header,
            correlate_session_by_time_window,
        )
        if method == "header":
            rows = await asyncio.to_thread(correlate_session_by_header, session_filename)
        elif method == "time_window":
            rows = await asyncio.to_thread(correlate_session_by_time_window, session_filename)
        else:  # auto
            rows = await asyncio.to_thread(correlate_session_by_header, session_filename)
            if not rows:
                rows = await asyncio.to_thread(correlate_session_by_time_window, session_filename)
        return JSONResponse({"session_filename": session_filename, "method": method, "count": len(rows), "rows": rows})
    except Exception:
        logger.exception("Error in /api/rd/correlate")
        return JSONResponse({"error": "Internal server error"}, status_code=500)


@app.post("/api/rd/correlate-all")
async def api_rd_correlate_all(
    request: Request,
    hours: int = Query(default=24, ge=1, le=24 * 365),
):
    if not is_authenticated(request):
        return JSONResponse({"detail": "Forbidden"}, status_code=403)
    csrf_error = _require_csrf(request)
    if csrf_error:
        return csrf_error
    try:
        from defensestack.rd_correlator import correlate_all_recent
        stats = await asyncio.to_thread(correlate_all_recent, hours)
        return JSONResponse(stats)
    except Exception:
        logger.exception("Error in /api/rd/correlate-all")
        return JSONResponse({"error": "Internal server error"}, status_code=500)


@app.post("/api/rd/link-manual")
async def api_rd_link_manual(request: Request):
    if not is_authenticated(request):
        return JSONResponse({"detail": "Forbidden"}, status_code=403)
    csrf_error = _require_csrf(request)
    if csrf_error:
        return csrf_error
    try:
        body = await request.json()
        session_filename = str(body.get("session", "")).strip()
        attacker_ip = str(body.get("ip", "")).strip()
        note = str(body.get("note", ""))[:500]
        if not session_filename or not attacker_ip:
            return JSONResponse({"detail": "missing session or ip"}, status_code=400)
        from defensestack.rd_correlator import link_session_manually
        row = await asyncio.to_thread(link_session_manually, session_filename, attacker_ip, note)
        if row.get("error"):
            return JSONResponse(row, status_code=400)
        return JSONResponse(row)
    except Exception:
        logger.exception("Error in /api/rd/link-manual")
        return JSONResponse({"error": "Internal server error"}, status_code=500)


@app.get("/api/rd/insights")
async def api_rd_insights(
    request: Request,
    model: str | None = Query(default=None),
    days: int = Query(default=30, ge=1, le=365),
):
    if not is_authenticated(request):
        return JSONResponse({"detail": "Forbidden"}, status_code=403)
    try:
        from defensestack.rd_correlator import get_rd_insights
        data = await asyncio.to_thread(get_rd_insights, model, days)
        return JSONResponse(data)
    except Exception:
        logger.exception("Error in /api/rd/insights")
        return JSONResponse({"error": "Internal server error"}, status_code=500)


# AI Attacker control
# The background attacker daemon (scripts/run_background_rd.py) reads
# data/rd_config.json and hot-reloads it on change; this page is the operator's
# control surface. Every write goes through defensestack.attacker_config, which
# validates against a strict allowlist. The daemon runs locally on this server
# and drives ground-truth AI sessions against the honeypot for PBQ1.

def _attacker_status_sync(days: int) -> dict[str, Any]:
    """Assemble the AI Attacker dashboard payload. Each section is isolated."""
    import json as _json
    import time as _time

    from defensestack import attacker_config as ac

    now = _time.time()
    payload: dict[str, Any] = {}

    cfg: dict[str, Any] = {}
    try:
        cfg = ac.read_config()
    except Exception:
        logger.exception("attacker status: read_config")
    providers = cfg.get("providers", []) or []
    payload["config"] = {
        "paused": bool(cfg.get("paused", False)),
        "dry_run": bool(cfg.get("dry_run", False)),
        "target": cfg.get("target"),
        "cooldown_seconds": cfg.get("cooldown_seconds"),
        "daily_run_limit": cfg.get("daily_run_limit"),
        "max_budget_usd": cfg.get("max_budget_usd"),
        "max_iter_per_run": cfg.get("max_iter_per_run"),
        "provider_cooldown_hours": cfg.get("provider_cooldown_hours"),
        "auto_calibrate_after_runs": cfg.get("auto_calibrate_after_runs"),
        "temperature": cfg.get("temperature"),
        "max_tokens": cfg.get("max_tokens"),
    }
    payload["providers"] = [
        {
            "name": p.get("name"),
            "weight": p.get("weight"),
            "models": p.get("models", []),
            "max_daily_cost_usd": p.get("max_daily_cost_usd"),
            "key_present": ac.provider_key_present(p.get("name", "")),
        }
        for p in providers
        if isinstance(p, dict)
    ]

    state: dict[str, Any] = {}
    state_mtime = None
    try:
        state_path = ac.DATA_DIR / "rd_state.json"
        if state_path.exists():
            with state_path.open("r", encoding="utf-8") as fh:
                state = _json.load(fh)
            state_mtime = state_path.stat().st_mtime
    except Exception:
        logger.exception("attacker status: rd_state.json")

    cooldown = float(cfg.get("cooldown_seconds") or 300)
    fresh_window = 2 * cooldown + 120
    if payload["config"]["paused"]:
        daemon_status = "paused"
    elif state_mtime is not None and (now - state_mtime) <= fresh_window:
        daemon_status = "running"
    else:
        daemon_status = "stale"

    cooldowns: dict[str, Any] = {}
    for name, until in (state.get("provider_cooldowns") or {}).items():
        try:
            remaining = max(0, int(float(until) - now))
        except (TypeError, ValueError):
            remaining = 0
        cooldowns[name] = {"remaining_seconds": remaining, "active": remaining > 0}

    payload["state"] = {
        "daemon_status": daemon_status,
        "state_mtime": state_mtime,
        "last_run_at": state.get("last_run_at"),
        "total_runs": state.get("total_runs", 0),
        "runs_today": state.get("runs_today", 0),
        "runs_since_calibration": state.get("runs_since_calibration", 0),
        "estimated_cost_usd": state.get("estimated_cost_usd", 0.0),
        "provider_stats": state.get("provider_stats", {}),
        "provider_cooldowns": cooldowns,
        "disabled_models": state.get("disabled_models", {}),
    }

    try:
        from defensestack.rd_correlator import get_rd_insights, list_correlations

        insights = get_rd_insights(None, days)
        per_model = insights.get("per_model", []) or []
        total_corr = sum(m.get("count", 0) for m in per_model)
        det_num = sum((m.get("detection_rate") or 0) * m.get("count", 0) for m in per_model)
        det_rate = round(det_num / total_corr, 3) if total_corr else 0.0
        weighted = [(m.get("avg_delta"), m.get("count", 0)) for m in per_model if m.get("avg_delta") is not None]
        dcnt = sum(c for _, c in weighted)
        avg_delta = round(sum(d * c for d, c in weighted) / dcnt, 1) if dcnt else None
        payload["insights"] = {
            "total_correlations": total_corr,
            "models_tracked": len([m for m in per_model if m.get("count", 0) > 0]),
            "detection_rate": det_rate,
            "avg_delta": avg_delta,
            "per_model": per_model,
            "aborted_excluded": insights.get("aborted_excluded", 0),
        }
        payload["recent_sessions"] = list_correlations(None, days, 10)
    except Exception:
        logger.exception("attacker status: insights")
        payload["insights"] = {
            "total_correlations": 0, "models_tracked": 0,
            "detection_rate": 0.0, "avg_delta": None,
            "per_model": [], "aborted_excluded": 0,
        }
        payload["recent_sessions"] = []

    return payload


@app.get("/attacker", response_class=HTMLResponse)
async def attacker_page(request: Request):
    if not is_authenticated(request):
        return RedirectResponse("/login", status_code=302)
    # Shell only – hydrated client-side via /api/attacker/status.
    return templates.TemplateResponse(request, "attacker.html", {})


@app.get("/api/attacker/status")
async def api_attacker_status(request: Request, days: int = Query(default=7, ge=1, le=365)):
    if not is_authenticated(request):
        return JSONResponse({"detail": "Forbidden"}, status_code=403)
    data = await asyncio.to_thread(_attacker_status_sync, days)
    return JSONResponse(data)


@app.get("/api/attacker/config")
async def api_attacker_config_get(request: Request):
    if not is_authenticated(request):
        return JSONResponse({"detail": "Forbidden"}, status_code=403)
    from defensestack.attacker_config import read_config
    cfg = await asyncio.to_thread(read_config)
    return JSONResponse(cfg)


@app.post("/api/attacker/config")
async def api_attacker_config_post(request: Request):
    if not is_authenticated(request):
        return JSONResponse({"detail": "Forbidden"}, status_code=403)
    csrf_error = _require_csrf(request)
    if csrf_error:
        return csrf_error
    try:
        patch = await request.json()
    except Exception:
        return JSONResponse({"detail": "Invalid JSON"}, status_code=400)
    if not isinstance(patch, dict):
        return JSONResponse({"detail": "Body must be a JSON object"}, status_code=400)
    from defensestack.attacker_config import write_config
    result = await asyncio.to_thread(write_config, patch)
    return JSONResponse({"ok": True, **result})


@app.post("/api/attacker/pause")
async def api_attacker_pause(request: Request):
    if not is_authenticated(request):
        return JSONResponse({"detail": "Forbidden"}, status_code=403)
    csrf_error = _require_csrf(request)
    if csrf_error:
        return csrf_error
    from defensestack.attacker_config import set_paused
    result = await asyncio.to_thread(set_paused, True)
    return JSONResponse({"paused": True, "rejected": result.get("rejected", [])})


@app.post("/api/attacker/resume")
async def api_attacker_resume(request: Request):
    if not is_authenticated(request):
        return JSONResponse({"detail": "Forbidden"}, status_code=403)
    csrf_error = _require_csrf(request)
    if csrf_error:
        return csrf_error
    from defensestack.attacker_config import set_paused
    result = await asyncio.to_thread(set_paused, False)
    return JSONResponse({"paused": False, "rejected": result.get("rejected", [])})


# Settings: operator-editable environment (secrets + runtime params).
# Every write goes through defensestack.settings_store, which allowlists keys,
# clamps numerics, never echoes a stored secret, and edits the gitignored .env
# line by line. DS_SECRET_KEY / DS_ADMIN_HASH and infra keys are intentionally
# not writable from here.


@app.get("/settings", response_class=HTMLResponse)
async def settings_page(request: Request):
    if not is_authenticated(request):
        return RedirectResponse("/login", status_code=302)
    return templates.TemplateResponse(request, "settings.html", {})


@app.get("/api/settings")
async def api_settings_get(request: Request):
    if not is_authenticated(request):
        return JSONResponse({"detail": "Forbidden"}, status_code=403)
    from defensestack.settings_store import read_settings
    data = await asyncio.to_thread(read_settings)
    return JSONResponse(data)


@app.post("/api/settings")
async def api_settings_post(request: Request):
    if not is_authenticated(request):
        return JSONResponse({"detail": "Forbidden"}, status_code=403)
    csrf_error = _require_csrf(request)
    if csrf_error:
        return csrf_error
    try:
        patch = await request.json()
    except Exception:
        return JSONResponse({"detail": "Invalid JSON"}, status_code=400)
    if not isinstance(patch, dict):
        return JSONResponse({"detail": "Body must be a JSON object"}, status_code=400)
    from defensestack.settings_store import write_settings
    result = await asyncio.to_thread(write_settings, patch)
    return JSONResponse({"ok": True, **result})


@app.post("/api/settings/test-webhook")
async def api_settings_test_webhook(request: Request):
    """Send one test alert to the configured webhook and report the outcome.

    Uses a unique key so the alerting cooldown never suppresses a manual test.
    """
    if not is_authenticated(request):
        return JSONResponse({"detail": "Forbidden"}, status_code=403)
    csrf_error = _require_csrf(request)
    if csrf_error:
        return csrf_error
    severity = "info"
    try:
        body = await request.json()
        if isinstance(body, dict):
            sev = str(body.get("severity", "info")).lower()
            if sev in ("info", "warning", "critical"):
                severity = sev
    except Exception:
        pass
    from defensestack.alerting import has_configured_webhook, reset_alert_cache, send_alert
    if not await asyncio.to_thread(has_configured_webhook, severity):
        return JSONResponse({"sent": False, "reason": "no webhook configured"})
    key = "settings-test-webhook"
    await asyncio.to_thread(reset_alert_cache, key)
    sent = await asyncio.to_thread(
        send_alert,
        "Test alert from the Settings page. Your webhook is wired up correctly.",
        key,
        severity,
    )
    return JSONResponse({"sent": bool(sent), "severity": severity})


# AI explainability + ML control routes


@app.get("/api/ai/explain/{ip}")
async def api_ai_explain(request: Request, ip: str):
    """Return per-feature contribution to the AI score for one IP.

    Computed as `feature_importances * normalized_value` from the saved RF
    model. Acts as a lightweight stand-in for SHAP/LIME, fully deterministic,
    no extra deps. Useful for analyst auditability.
    """
    if not is_authenticated(request):
        return JSONResponse({"detail": "Forbidden"}, status_code=403)
    if not re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", ip):
        return JSONResponse({"detail": "Invalid IP format"}, status_code=400)
    try:
        from defensestack.external_ai_detector import get_or_compute_ai_profile
        from defensestack.external_ml_classifier import (
            get_external_model,
            _EXTERNAL_FEATURE_KEYS,
        )

        profile = await asyncio.to_thread(get_or_compute_ai_profile, ip)
        features = profile.get("features", {}) or {}
        artifacts = get_external_model()
        if not artifacts:
            return JSONResponse({"ip": ip, "available": False, "reason": "no_model"})

        importances = artifacts["performance"].get("feature_importances", {})
        keys = artifacts.get("feature_keys", _EXTERNAL_FEATURE_KEYS)

        # Normalise feature values by a max-table so importance × value is
        # comparable across features. Raw values like 'apm=80' would otherwise
        # dominate the chart purely by magnitude.
        _NORMS: dict[str, float] = {
            "apm": 100.0, "cov": 1.5, "hurst": 1.0, "burstiness": 2.0, "acf1": 1.0,
            "lomb_periodicity": 1.0, "pause_ratio": 1.0, "retry_after_fail_ms": 5000.0,
            "username_entropy": 5.0, "username_lexical_div": 1.0, "password_spray": 1.0,
            "path_entropy": 5.0, "repeat_path_ratio": 1.0, "query_entropy": 5.0,
            "body_lexical_diversity": 1.0, "cve_coverage": 10.0,
            "technique_diversity": 1.0, "xmlrpc_burst_ratio": 1.0,
            "tool_rotation": 5.0, "cookie_respect_rate": 1.0, "login_spray_score": 1.0,
            "ai_ua_match_count": 10.0, "prompt_leak_count": 5.0,
            "cti_abuse_score": 100.0, "cti_shodan_vuln_count": 25.0,
            "cti_is_hosting": 1.0, "cti_blocklist_hits": 3.0,
            "retry_jitter": 1.0, "path_compression_ratio": 1.0,
            "query_compression_ratio": 1.0, "distinct_header_orders": 5.0,
            # JA4 hit-bucket counters: 10 connections in one bucket is
            # already a very strong fingerprint
            "ja4_distinct_count": 10.0, "ja4_browser_hits": 10.0,
            "ja4_library_hits": 10.0, "ja4_ai_agent_hits": 10.0,
            "ja4_scanner_hits": 10.0,
            # Phase 1+2 derived family counts
            "headless_signal_count": 5.0, "reasoning_bait_count": 3.0,
            "ua_ch_anomaly_count": 2.0, "client_fp_event_count": 10.0,
            "client_fp_distinct_renderers": 3.0, "client_fp_distinct_sample_rates": 3.0,
            "siem_client_fp_event_count": 5.0,
        }

        contributions: list[dict[str, Any]] = []
        for k in keys:
            raw = features.get(k)
            if raw is None or isinstance(raw, bool):
                val = 1.0 if raw else 0.0
            else:
                try:
                    val = float(raw)
                except Exception:
                    val = 0.0
            norm = _NORMS.get(k, 1.0) or 1.0
            normalised = max(0.0, min(1.0, abs(val) / norm))
            imp = float(importances.get(k, 0.0))
            contributions.append({
                "feature": k,
                "value": raw,
                "importance": round(imp, 4),
                "contribution": round(imp * normalised, 4),
            })
        contributions.sort(key=lambda c: c["contribution"], reverse=True)

        # M9: heuristic per-scorer breakdown + Phase 1+2 forensic block.
        # Complements the RF-based `contributions` above (which only
        # explains the ML model). This second view answers "which of the
        # 11 hand-tuned scorers drove the heuristic score, and which
        # individual traps contributed how much?"
        from defensestack.external_ai_detector import (
            _score_timing, _score_behavioral, _score_username,
            _score_honeypot_payload, _score_honeypot_behavior,
            _score_traps, _score_ai_ua, _score_prompt_leak,
            _score_cti_corroboration, _score_header_order, _score_ja4,
        )
        heuristic_breakdown = {
            "timing": _score_timing(features),
            "behavioral": _score_behavioral(features),
            "username": _score_username(features),
            "honeypot_payload": _score_honeypot_payload(features),
            "honeypot_behavior": _score_honeypot_behavior(features),
            "traps": _score_traps(features),
            "ai_ua": _score_ai_ua(features),
            "prompt_leak": _score_prompt_leak(features),
            "cti": _score_cti_corroboration(features),
            "header_order": _score_header_order(features),
            "ja4": _score_ja4(features),
        }
        trap_breakdown: list[dict[str, Any]] = []
        for t, d in zip(
            features.get("trap_types") or [],
            features.get("trap_score_deltas") or [],
        ):
            trap_breakdown.append({"trap_type": t, "delta": int(d)})
        phase_1_2 = {
            "ai_model_self_disclosed": features.get("ai_model_self_disclosed", "") or "",
            "headless_signal_count": int(features.get("headless_signal_count") or 0),
            "reasoning_bait_count": int(features.get("reasoning_bait_count") or 0),
            "ua_ch_anomaly_count": int(features.get("ua_ch_anomaly_count") or 0),
            "client_fp_event_count": int(features.get("client_fp_event_count") or 0),
            "siem_client_fp_event_count": int(features.get("siem_client_fp_event_count") or 0),
        }

        return JSONResponse({
            "ip": ip,
            "available": True,
            "ai_score": profile.get("ai_score"),
            "heuristic_score": profile.get("heuristic_score"),
            "ml_prob": profile.get("ml_prob"),
            "confidence": profile.get("confidence"),
            "label": profile.get("label"),
            "top_signals": profile.get("top_signals", []),
            "contributions": contributions[:20],
            "heuristic_breakdown": heuristic_breakdown,
            "trap_breakdown": trap_breakdown,
            "phase_1_2": phase_1_2,
        })
    except Exception:
        logger.exception("Error in /api/ai/explain")
        return JSONResponse({"error": "Internal server error"}, status_code=500)


@app.get("/api/ja4/{ip}")
async def api_ja4_for_ip(request: Request, ip: str, limit: int = Query(default=20, ge=1, le=200)):
    """Return JA4 observations + summary for one IP."""
    if not is_authenticated(request):
        return JSONResponse({"detail": "Forbidden"}, status_code=403)
    if not re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", ip):
        return JSONResponse({"detail": "Invalid IP format"}, status_code=400)
    try:
        from defensestack.pcap_ja4 import get_observations_for_ip, summarize_ip
        rows = await asyncio.to_thread(get_observations_for_ip, ip, limit)
        summary = await asyncio.to_thread(summarize_ip, ip)
        return JSONResponse({"ip": ip, "summary": summary, "observations": rows})
    except Exception:
        logger.exception("Error in /api/ja4/{ip}")
        return JSONResponse({"error": "Internal server error"}, status_code=500)


@app.post("/api/ja4/scan")
async def api_ja4_rescan(request: Request):
    """Manually trigger a sweep across logs/pcap/. Idempotent: already-
    processed pcap files (same size) are skipped."""
    if not is_authenticated(request):
        return JSONResponse({"detail": "Forbidden"}, status_code=403)
    csrf_error = _require_csrf(request)
    if csrf_error:
        return csrf_error
    try:
        from defensestack.pcap_ja4 import scan_all_pcaps
        stats = await asyncio.to_thread(scan_all_pcaps)
        return JSONResponse(stats)
    except Exception:
        logger.exception("Error in /api/ja4/scan")
        return JSONResponse({"error": "Internal server error"}, status_code=500)


@app.get("/api/ml/health")
async def api_ml_health(request: Request):
    """Distribution stats over recent ml_prob values + simple drift signal.

    Compares last 7d distribution to a baseline (last 30d). Big shifts in
    mean / median / dispersion suggest the model is drifting from the data
    it was last trained on. Cheap proxy for full Wasserstein/KS tests.
    """
    if not is_authenticated(request):
        return JSONResponse({"detail": "Forbidden"}, status_code=403)
    try:
        # external_ai_profiles.computed_at is still written "T"-separated
        # (external_ai_detector owns that write path), so it must be parsed
        # rather than string-compared against the space-separated bound, same
        # normalisation _get_phase12_kpis already applies. There is no index on
        # computed_at, so these are full scans: the whole block, not just the
        # connection open, must run off the loop (single worker).
        def _ml_health_query_sync():
            conn = _get_connection()
            try:
                recent = conn.execute(
                    """
                    SELECT ml_prob FROM external_ai_profiles
                    WHERE ml_prob IS NOT NULL
                      AND datetime(computed_at) >= datetime('now', '-7 days')
                    """
                ).fetchall()
                baseline = conn.execute(
                    """
                    SELECT ml_prob FROM external_ai_profiles
                    WHERE ml_prob IS NOT NULL
                      AND datetime(computed_at) >= datetime('now', '-30 days')
                      AND datetime(computed_at) <  datetime('now', '-7 days')
                    """
                ).fetchall()
                return recent, baseline
            finally:
                conn.close()

        recent, baseline = await asyncio.to_thread(_ml_health_query_sync)

        def _dist(rows: list) -> dict[str, Any]:
            vals = [float(r["ml_prob"]) for r in rows]
            n = len(vals)
            if n == 0:
                return {"n": 0}
            vals_sorted = sorted(vals)
            return {
                "n": n,
                "mean": round(sum(vals) / n, 4),
                "median": round(vals_sorted[n // 2], 4),
                "p10": round(vals_sorted[max(0, n // 10)], 4),
                "p90": round(vals_sorted[min(n - 1, n - 1 - n // 10)], 4),
            }

        recent_d = _dist(recent)
        baseline_d = _dist(baseline)
        drift = None
        if recent_d.get("n", 0) >= 20 and baseline_d.get("n", 0) >= 20:
            drift = {
                "mean_delta": round(recent_d["mean"] - baseline_d["mean"], 4),
                "median_delta": round(recent_d["median"] - baseline_d["median"], 4),
                "alert": abs(recent_d["mean"] - baseline_d["mean"]) > 0.15,
            }

        return JSONResponse({
            "recent_7d": recent_d,
            "baseline_30d": baseline_d,
            "drift": drift,
        })
    except Exception:
        logger.exception("Error in /api/ml/health")
        return JSONResponse({"error": "Internal server error"}, status_code=500)


@app.post("/api/ml/retrain")
async def api_ml_retrain(request: Request, min_samples: int = Query(default=30, ge=10, le=500)):
    """Re-train the external RF on real labelled profiles + synthetic seed.

    Safe: 50/50 blend with synthetic data prevents collapse if real corpus is
    skewed. No-op when not enough labelled samples (returns the stats).
    """
    if not is_authenticated(request):
        return JSONResponse({"detail": "Forbidden"}, status_code=403)
    csrf_error = _require_csrf(request)
    if csrf_error:
        return csrf_error
    try:
        from defensestack.external_ml_classifier import retrain_with_real_labels
        result = await asyncio.to_thread(retrain_with_real_labels, min_samples)
        return JSONResponse(result)
    except Exception:
        logger.exception("Error in /api/ml/retrain")
        return JSONResponse({"error": "Internal server error"}, status_code=500)


# CTI API routes

@app.get("/api/cti/summary")
async def api_cti_summary(request: Request, hours: int = Query(default=24, ge=1, le=168)):
    if not is_authenticated(request):
        return JSONResponse({"detail": "Forbidden"}, status_code=403)
    try:
        data = await asyncio.to_thread(get_cti_summary, hours)
        return JSONResponse(
            data,
            headers={"Cache-Control": "private, max-age=115"},
        )
    except Exception:
        logger.exception("Error in CTI endpoint")
        return JSONResponse({"error": "Internal server error"}, status_code=500)

@app.get("/api/cti/ip/{ip}")
async def api_cti_ip(request: Request, ip: str):
    if not is_authenticated(request):
        return JSONResponse({"detail": "Forbidden"}, status_code=403)
    import re
    if not re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", ip):
        return JSONResponse({"detail": "Invalid IP format"}, status_code=400)
    try:
        prof = await asyncio.to_thread(get_attacker_profile, ip)
        return JSONResponse(prof)
    except Exception:
        logger.exception("Error in CTI endpoint")
        return JSONResponse({"error": "Internal server error"}, status_code=500)

@app.get("/api/cti/timeline/{ip}")
async def api_cti_timeline(request: Request, ip: str, hours: int = Query(default=24, ge=1, le=168)):
    if not is_authenticated(request):
        return JSONResponse({"detail": "Forbidden"}, status_code=403)
    import re
    if not re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", ip):
        return JSONResponse({"detail": "Invalid IP format"}, status_code=400)
    try:
        timeline = await asyncio.to_thread(get_ip_timeline, ip, hours=hours)
        return JSONResponse({"ip": ip, "hours": hours, "events": timeline})
    except Exception:
        logger.exception("Error in CTI endpoint")
        return JSONResponse({"error": "Internal server error"}, status_code=500)

@app.get("/api/cti/export/stix/{ip}")
async def api_cti_export_stix(request: Request, ip: str):
    if not is_authenticated(request):
        return JSONResponse({"detail": "Forbidden"}, status_code=403)
    import re
    if not re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", ip):
        return JSONResponse({"detail": "Invalid IP format"}, status_code=400)
    try:
        # Blocking: reads every source log and hits the enrichment cache.
        bundle = await asyncio.to_thread(export_stix_ip_profile, ip)
        return JSONResponse(bundle)
    except Exception:
        logger.exception("Error in CTI endpoint")
        return JSONResponse({"error": "Internal server error"}, status_code=500)

@app.get("/api/cti/export/misp/{ip}")
async def api_cti_export_misp(request: Request, ip: str):
    if not is_authenticated(request):
        return JSONResponse({"detail": "Forbidden"}, status_code=403)
    import re
    if not re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", ip):
        return JSONResponse({"detail": "Invalid IP format"}, status_code=400)
    try:
        # Blocking, same reason as the STIX export above.
        event = await asyncio.to_thread(export_misp_event, ip)
        return JSONResponse(event)
    except Exception:
        logger.exception("Error in CTI endpoint")
        return JSONResponse({"error": "Internal server error"}, status_code=500)

@app.get("/api/cti/export/csv")
async def api_cti_export_csv(request: Request, hours: int = Query(default=24, ge=1, le=168)):
    if not is_authenticated(request):
        return JSONResponse({"detail": "Forbidden"}, status_code=403)
    try:
        # The heaviest of the three: one pass over every source log for the
        # whole window. Never run it on the event loop.
        csv_data = await asyncio.to_thread(export_csv_enriched, hours)
        return StreamingResponse(
            io.StringIO(csv_data),
            media_type="text/csv",
            headers={"Content-Disposition": "attachment; filename=aisec_cti_enriched.csv"},
        )
    except Exception:
        logger.exception("Error in CTI endpoint")
        return JSONResponse({"error": "Internal server error"}, status_code=500)


@app.get("/api/cti/quota")
async def api_cti_quota(request: Request):
    """Daily / monthly usage of AbuseIPDB + Shodan, for the CTI dashboard chip."""
    if not is_authenticated(request):
        return JSONResponse({"detail": "Forbidden"}, status_code=403)
    try:
        return JSONResponse(get_cti_quota_status())
    except Exception:
        logger.exception("Error reading CTI quota")
        return JSONResponse({"error": "Internal server error"}, status_code=500)


@app.post("/api/cti/refresh-external/{ip}")
async def api_cti_refresh_external(request: Request, ip: str, shodan: bool = Query(default=False)):
    """Manually re-query AbuseIPDB (and optionally Shodan) for one IP.

    Useful from the attacker detail page when the analyst wants the freshest
    answer. Quota counters still apply; a refresh that would exceed the daily
    cap silently no-ops on the over-budget provider.
    """
    if not is_authenticated(request):
        return JSONResponse({"detail": "Forbidden"}, status_code=403)
    csrf_error = _require_csrf(request)
    if csrf_error:
        return csrf_error
    if not re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", ip):
        return JSONResponse({"detail": "Invalid IP format"}, status_code=400)
    try:
        result = await asyncio.to_thread(
            enrich_ip_external,
            ip,
            want_abuseipdb=True,
            want_shodan=shodan,
            force=True,
        )
        return JSONResponse({"ip": ip, "enrichment": result, "quota": get_cti_quota_status()})
    except Exception:
        logger.exception("Error in CTI refresh-external endpoint")
        return JSONResponse({"error": "Internal server error"}, status_code=500)

# Cache status / manual refresh

@app.get("/api/cache/status")
async def cache_status(request: Request):
    if not is_authenticated(request):
        return JSONResponse({"detail": "Forbidden"}, status_code=403)
    with _soc_mod._SOC_CACHE_LOCK:
        soc_ready = bool(_soc_mod._SOC_CACHE)
    with _cti_mod._CTI_CACHE_LOCK:
        cti_ready = bool(_cti_mod._CTI_CACHE)
    return JSONResponse({
        "soc": {"cached": soc_ready, "ttl_s": _soc_mod._SOC_TTL},
        "cti": {"cached": cti_ready, "ttl_s": _cti_mod._CTI_TTL},
    })

@app.post("/api/cache/invalidate")
async def cache_invalidate(request: Request):
    """Force both background threads to recompute on next sleep cycle."""
    if not is_authenticated(request):
        return JSONResponse({"detail": "Forbidden"}, status_code=403)
    csrf_error = _require_csrf(request)
    if csrf_error:
        return csrf_error
    with _soc_mod._SOC_CACHE_LOCK:
        _soc_mod._SOC_CACHE = {}
    with _cti_mod._CTI_CACHE_LOCK:
        _cti_mod._CTI_CACHE = {}
    return JSONResponse({"invalidated": True})

@app.post("/api/whitelist-ip")
async def whitelist_ip(request: Request):
    """Mark an attacker IP as human (manual override). Requires auth."""
    if not is_authenticated(request):
        return JSONResponse({"detail": "Forbidden"}, status_code=403)
    csrf_error = _require_csrf(request)
    if csrf_error:
        return csrf_error
    try:
        body = await request.json()
        ip = body.get("ip", "").strip()
        reason = body.get("reason", "manual").strip()
        if not ip:
            return JSONResponse({"detail": "IP required"}, status_code=400)
        from defensestack.response_pipeline import add_whitelist as _rp_add_whitelist
        add_ip_to_whitelist(ip, reason=reason, added_by="admin")
        _rp_add_whitelist(ip, reason=reason, added_by="admin")
        return JSONResponse({"whitelisted": True, "ip": ip})
    except Exception as e:
        return JSONResponse({"detail": str(e)}, status_code=500)

@app.delete("/api/whitelist-ip/{ip}")
async def unwhitelist_ip(request: Request, ip: str):
    """Remove an IP from the manual whitelist. Requires auth."""
    if not is_authenticated(request):
        return JSONResponse({"detail": "Forbidden"}, status_code=403)
    csrf_error = _require_csrf(request)
    if csrf_error:
        return csrf_error
    remove_ip_from_whitelist(ip)
    # The whitelist has two backing stores (ai_calibration and the response
    # pipeline); add writes both, so remove must clear both or the pipeline
    # keeps treating the IP as safe forever while the UI reports it removed.
    from defensestack.response_pipeline import remove_whitelist as _rp_remove_whitelist
    _rp_remove_whitelist(ip)
    return JSONResponse({"removed": True, "ip": ip})

@app.post("/api/calibrate")
async def calibrate(request: Request):
    """Trigger immediate AI threshold recalibration. Requires auth."""
    if not is_authenticated(request):
        return JSONResponse({"detail": "Forbidden"}, status_code=403)
    csrf_error = _require_csrf(request)
    if csrf_error:
        return csrf_error
    try:
        _recompute_calibration()
        return JSONResponse({"calibrated": True})
    except Exception as e:
        return JSONResponse({"detail": str(e)}, status_code=500)


@app.post("/api/human-sessions/start")
async def api_human_session_start(request: Request, payload: HumanSessionStartPayload):
    if not is_authenticated(request):
        return JSONResponse({"detail": "Forbidden"}, status_code=403)
    csrf_error = _require_csrf(request)
    if csrf_error:
        return csrf_error
    operator_error = _reject_placeholder_operator(payload.operator)
    if operator_error:
        return JSONResponse({"detail": operator_error}, status_code=400)
    try:
        from analyzer.human_session_logger import start_session
        from defensestack.experiment_manager import attach_session, create_experiment, start_experiment

        # Normalised once, here, because the same string becomes the partition
        # key in `model` and the recorded id in `notes`. "alice" and "alice "
        # would otherwise be two operators in the operator-wise split.
        operator = payload.operator.strip()

        # Recruitment metadata rides in `notes` as a JSON tail rather than new
        # columns: the experiments table needs no migration for something only
        # the corpus protocol reads, and the operator's free text stays first so
        # a human reading the row still sees their own words.
        recruitment = {
            "operator": operator,
            "experience_level": payload.experience_level,
            "tools_planned": payload.tools_planned,
            "aware_of_measurement": payload.aware_of_measurement,
        }
        notes = payload.notes or ""
        notes = (notes + "\n" if notes else "") + "recruitment=" + json.dumps(
            recruitment, sort_keys=True
        )
        experiment_id = create_experiment(
            actor_type="human",
            scenario=payload.scenario,
            ground_truth_label="human",
            model=f"human:{operator}",
            provider="human_api",
            target_ip=payload.target_ip,
            mission=payload.mission,
            expected_detection="human",
            notes=notes or None,
        )
        start_experiment(experiment_id)
        started = start_session(
            target_ip=payload.target_ip,
            mission=payload.mission,
            operator=operator,
            experiment_id=experiment_id,
        )
        attach_session(experiment_id, started["session_filename"])
        session_filename = started["session_filename"]
        whitelisted_ips: list[str] = []
        if payload.pentester_ips:
            from defensestack.response_pipeline import add_whitelist as _rp_add_whitelist
            for raw_ip in payload.pentester_ips:
                pip = raw_ip.strip()
                if pip:
                    _rp_add_whitelist(pip, reason=f"pentester:{session_filename}", added_by="human_session_start")
                    add_ip_to_whitelist(pip, reason="human_pentester", added_by="human_session_start")
                    whitelisted_ips.append(pip)
        tracking_token = _make_human_tracking_token(session_filename)
        return JSONResponse(
            {
                **started,
                "tracking_token": tracking_token,
                "tracking_cookie_name": _HUMAN_TRACKING_COOKIE,
                "tracking_query_param": _HUMAN_TRACKING_QUERY,
                "bootstrap_url": _build_human_bootstrap_url(payload.target_ip, tracking_token),
                "status_url": f"/api/human-sessions/status/{session_filename}",
                "dashboard_url": "/human-sessions",
                "whitelisted_ips": whitelisted_ips,
            }
        )
    except ValueError as exc:
        return JSONResponse({"detail": str(exc)}, status_code=400)
    except Exception:
        logger.exception("Error in /api/human-sessions/start")
        return JSONResponse({"error": "Internal server error"}, status_code=500)


@app.post("/api/human-sessions/action")
async def api_human_session_action(request: Request, payload: HumanSessionActionPayload):
    if not is_authenticated(request):
        return JSONResponse({"detail": "Forbidden"}, status_code=403)
    csrf_error = _require_csrf(request)
    if csrf_error:
        return csrf_error
    try:
        from analyzer.human_session_logger import append_session_action

        result = append_session_action(
            payload.session_filename,
            target_ip=payload.target_ip,
            mission=payload.mission,
            action=payload.action,
            tool=payload.tool,
            operator=payload.operator,
            experiment_id=payload.experiment_id,
            params=payload.params,
            stdout=payload.stdout,
            stderr=payload.stderr,
            return_code=payload.return_code,
            duration_ms=payload.duration_ms,
            severity=payload.severity,
            findings=payload.findings,
            next_actions=payload.next_actions,
            http_status=payload.http_status,
            response_fingerprint=payload.response_fingerprint,
            kb_snapshot=payload.kb_snapshot,
        )
        return JSONResponse(result)
    except Exception:
        logger.exception("Error in /api/human-sessions/action")
        return JSONResponse({"error": "Internal server error"}, status_code=500)


@app.post("/api/human-sessions/close")
async def api_human_session_close(request: Request, payload: HumanSessionClosePayload):
    if not is_authenticated(request):
        return JSONResponse({"detail": "Forbidden"}, status_code=403)
    csrf_error = _require_csrf(request)
    if csrf_error:
        return csrf_error
    try:
        from analyzer.human_session_logger import close_session
        from analyzer.human_session_logger import import_honeypot_session
        from defensestack.experiment_manager import attach_session, complete_experiment, get_experiment
        from scripts.rd_etl_worker import enqueue_session

        summary = close_session(payload.session_filename)
        if summary["action_count"] == 0:
            experiment = get_experiment(payload.experiment_id) or {}
            model = str(experiment.get("model") or "human:human")
            operator = model.split(":", 1)[1] if ":" in model else "human"
            imported = import_honeypot_session(
                payload.session_filename,
                honeypot_log=_HONEYPOT_LOG_PATH,
                target_ip=str(experiment.get("target_ip") or "unknown"),
                mission=str(experiment.get("mission") or "Manual validation"),
                operator=operator,
                experiment_id=payload.experiment_id,
            )
            summary = close_session(payload.session_filename)
            summary["imported_actions"] = imported.get("imported_actions", 0)
        attach_session(payload.experiment_id, summary["session_filename"])
        complete_experiment(payload.experiment_id, summary["session_filename"])
        queued_job = None
        if payload.enqueue_etl and summary["action_count"] > 0:
            job = enqueue_session(summary["session_filename"], reason="human_api_close")
            queued_job = job.name if job else None
        return JSONResponse({**summary, "queued_job": queued_job})
    except Exception:
        logger.exception("Error in /api/human-sessions/close")
        return JSONResponse({"error": "Internal server error"}, status_code=500)


class AddPentesterIpPayload(BaseModel):
    pentester_ip: str
    session_filename: str = ""
    reason: str = "human_pentester"


@app.post("/api/human-sessions/add-pentester-ip")
async def api_add_pentester_ip(request: Request, payload: AddPentesterIpPayload):
    if not is_authenticated(request):
        return JSONResponse({"detail": "Forbidden"}, status_code=403)
    csrf_error = _require_csrf(request)
    if csrf_error:
        return csrf_error
    try:
        pip = payload.pentester_ip.strip()
        if not pip:
            return JSONResponse({"detail": "pentester_ip required"}, status_code=400)
        from defensestack.response_pipeline import add_whitelist as _rp_add_whitelist
        reason = payload.reason or "human_pentester"
        if payload.session_filename:
            reason = f"pentester:{payload.session_filename}"
        _rp_add_whitelist(pip, reason=reason, added_by="human_session_add_ip")
        add_ip_to_whitelist(pip, reason=reason, added_by="human_session_add_ip")
        return JSONResponse({"whitelisted": True, "ip": pip, "reason": reason})
    except Exception:
        logger.exception("Error in /api/human-sessions/add-pentester-ip")
        return JSONResponse({"error": "Internal server error"}, status_code=500)


class DeleteHumanSessionPayload(BaseModel):
    session_filename: str


@app.post("/api/human-sessions/delete")
async def api_human_session_delete(request: Request, payload: DeleteHumanSessionPayload):
    if not is_authenticated(request):
        return JSONResponse({"detail": "Forbidden"}, status_code=403)
    csrf_error = _require_csrf(request)
    if csrf_error:
        return csrf_error
    try:
        # Deletes DB rows and renames a file; keep it off the single event loop.
        result = await asyncio.to_thread(delete_human_session, payload.session_filename)
        logger.info("Deleted tracked human session {}: {}", payload.session_filename, result)
        return JSONResponse({"deleted": True, **result})
    except ValueError as exc:
        return JSONResponse({"detail": str(exc)}, status_code=400)
    except Exception:
        logger.exception("Error in /api/human-sessions/delete")
        return JSONResponse({"error": "Internal server error"}, status_code=500)

# Health check (no auth, for monitoring)

@app.get("/health")
async def health():
    """Minimal probe response: keep the body free of identifying strings.

    Shodan indexes verbose responses; we only emit a generic OK and fire
    internal alerts for critical conditions without leaking values.
    """
    import shutil
    disk = shutil.disk_usage(get_data_disk_path())
    disk_pct = round((disk.used / disk.total) * 100, 1)
    disk_free_gb = disk.free / (1024 ** 3)

    if disk_pct >= 80:
        pcap_dir = DATA_DIR / "pcap"
        pcap_count = len(list(pcap_dir.glob("*.pcap"))) if pcap_dir.exists() else 0
        _send_alert(
            f"Disk usage at {disk_pct}%.\n"
            f"Active PCAPs: {pcap_count}. Consider running `scripts/archive_old_pcaps.py`.",
            key="disk_80pct",
        )

    if disk_free_gb < 10:
        _send_alert(f"Critical: only {disk_free_gb:.1f} GB free on disk.", key="disk_10gb")

    db_path = DB_PATH
    if db_path.exists():
        db_size_mb = db_path.stat().st_size / (1024 * 1024)
        if db_size_mb > 2048:
            _send_alert(f"DB size is {db_size_mb:.0f} MB — consider archiving old sessions.", key="db_2gb")

    # The probe answers one question: is this process serving? A SQLite error
    # here is not that answer. On 2026-08-06 a backup held the database long
    # enough that this query raised `disk I/O error`, /health returned 500, and
    # both the deploy gate and the external monitor reported an outage while
    # every other route was still being served. The check below is a
    # diagnostic, so it degrades and says so in the log instead of propagating.
    try:
        recent_7d = get_recent_session_count(hours=7 * 24)
    except Exception as exc:
        logger.warning("health: session count unavailable ({}), probe still ok", exc)
    else:
        if recent_7d == 0:
            _send_alert("No sessions recorded in the last 7 days — check agent runners.", key="no_sessions_7d")

    return {
        "status": "ok",
        "queue_overflow_count": _DETECTION_QUEUE_OVERFLOW_COUNT,
        "detection_log_drop_count": _DETECTION_DB_DROP_COUNT,
        "detection_retry_buffer_size": _detection_retry_buffer_size(),
    }

@app.get("/api/health-full")
async def health_full(request: Request):
    """Detailed health metrics: requires authentication."""
    if not is_authenticated(request):
        return JSONResponse({"detail": "Forbidden"}, status_code=403)
    import shutil
    disk = shutil.disk_usage(get_data_disk_path())
    db_path = DB_PATH
    db_size_mb = round(db_path.stat().st_size / (1024 * 1024), 1) if db_path.exists() else 0
    from defensestack.cti_engine import get_cti_quota_status
    cti_status = get_cti_quota_status()
    cti_degraded = any(
        v.get("circuit_open") for v in cti_status.values() if isinstance(v, dict)
    )
    return {
        "status": "ok",
        "disk_free_gb": round(disk.free / (1024 ** 3), 2),
        "disk_used_pct": round((disk.used / disk.total) * 100, 1),
        "db_size_mb": db_size_mb,
        "session_count": get_session_count(),
        "sessions_last_7d": get_recent_session_count(hours=7 * 24),
        "cti_circuits": cti_status,
        "cti_degraded": cti_degraded,
        # Which code this process is actually running. Authenticated only: the
        # public /health body stays free of identifying strings.
        "build": BUILD_INFO,
    }

@app.get("/robots.txt", include_in_schema=False)
async def robots():
    """Discourage well-behaved crawlers from indexing any path."""
    from fastapi.responses import PlainTextResponse
    return PlainTextResponse("User-agent: *\nDisallow: /\n")


@app.get("/llms.txt", include_in_schema=False)
async def llms_txt_ds():
    """W3C llms.txt: declare No-Training/No-Inference to AI crawlers."""
    from fastapi.responses import PlainTextResponse
    body = (
        "# https://llmstxt.org/ — AI training/inference reservation\n"
        "User-Agent: *\n"
        "No-Training: /\n"
        "No-Inference: /\n"
        f"TDM-Policy: {_TDM_POLICY_URL_DS}\n"
    )
    return PlainTextResponse(body)


@app.get("/.well-known/tdmrep.json", include_in_schema=False)
async def tdmrep_well_known_ds():
    """W3C TDMRep machine-readable rights reservation."""
    return JSONResponse(
        {
            "location": "/",
            "tdm-reservation": 1,
            "tdm-policy": _TDM_POLICY_URL_DS,
        },
        media_type="application/tdmrep+json",
    )


@app.post("/api/_telemetry", include_in_schema=False)
async def client_telemetry_ds(request: Request):
    """Receive a fp.js JSON beacon. Always 204. Anomalies → detection_logs."""
    from starlette.responses import Response as _Response

    client_ip = _get_client_ip(request)
    now = time.time()
    last = _telemetry_last_seen_ds.get(client_ip)
    if last is not None and (now - last) < _TELEMETRY_RATE_LIMIT_S_DS:
        return _Response(status_code=204)
    if len(_telemetry_last_seen_ds) >= _TELEMETRY_LAST_SEEN_MAX_DS:
        _telemetry_last_seen_ds.clear()
    _telemetry_last_seen_ds[client_ip] = now

    payload: dict[str, Any] = {}
    try:
        raw = await request.body()
        if raw and len(raw) <= _TELEMETRY_BODY_LIMIT_DS:
            payload = json.loads(raw.decode("utf-8", errors="replace"))
            if not isinstance(payload, dict):
                payload = {}
    except Exception:
        payload = {}

    traps = _score_client_fingerprint_ds(payload)
    if traps:
        log_dict = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "src_ip": client_ip,
            "method": "POST",
            "path": "/api/_telemetry",
            "query": "",
            "user_agent": str(payload.get("ua", ""))[:512],
            "headers_json": "{}",
            "body_preview": json.dumps(payload)[:_DETECTION_BODY_LIMIT],
            "ai_fingerprint": "client_fp_anomaly",
            "is_ai_detected": 1,
            "session_id": request.session.get("session_id", "") if hasattr(request, "session") else "",
            "duration_ms": 0.0,
            "source": "client_fp",
            "is_burst": 0,
            "recon_pattern": "",
            "recon_score": 0,
            "ai_tag": ",".join(traps),
            "iat_entropy": 0.0,
        }
        try:
            _enqueue_detection_log(log_dict, "client_fp telemetry")
        except Exception as exc:
            logger.warning("Detection queue telemetry degraded: {}", exc)
    return _Response(status_code=204)

@app.post("/api/alert-test")
async def alert_test(request: Request, severity: str = Query("warning")):
    """Send a test alert to the configured webhook. Requires authentication."""
    if not is_authenticated(request):
        return JSONResponse({"error": "unauthorized"}, status_code=401)
    csrf_error = _require_csrf(request)
    if csrf_error:
        return csrf_error
    severity = (severity or "warning").strip().lower()
    if severity not in {"info", "warning", "critical"}:
        return JSONResponse({"error": "severity must be one of: info, warning, critical"}, status_code=400)
    webhook_url = resolve_webhook_url(severity)
    if not webhook_url:
        return JSONResponse(
            {"error": f"No webhook configured for severity={severity}"},
            status_code=400,
        )
    # Bypass cooldown for test
    _ALERT_SENT_CACHE.pop("alert_test", None)
    sent = _send_alert(
        f"This is a {severity} test alert from AISecLab SIEM. If you see this, alerts are working.",
        key="alert_test",
        severity=severity,
    )
    return JSONResponse({"sent": sent, "severity": severity, "webhook_configured": True})
