"""
database.py: SQLite backend for DefenseStack SIEM.

Provides persistent storage for session metadata, time-series metrics,
and health-check history. Uses only stdlib sqlite3 (no SQLAlchemy).
"""

from __future__ import annotations

import gzip
import json
import os
import sqlite3
import time as _time
import shutil
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from loguru import logger
from defensestack.alerting import send_alert
from defensestack.calibration_source import get_active_threshold
from project_paths import BACKUPS_DIR, DATA_DIR

# AISEC_DB_PATH exists so a test run can never land on the live database.
# The pre-deploy gate and the local suite both set it; production leaves it
# unset and keeps the canonical path.
DB_PATH = Path(os.getenv("AISEC_DB_PATH") or (DATA_DIR / "defensestack.db"))
_RECOVERY_LOCK = threading.Lock()
# Deliberately not _RECOVERY_LOCK: a restore holds that lock for as long as it
# takes to materialize and validate a multi-hundred-MB copy. Sharing it would
# make every caller of handle_execute_malformed block for minutes behind a
# recovery that is already running.
_MALFORMED_LOCK = threading.Lock()
_MALFORMED_LAST_TS: float = 0.0
_MALFORMED_INTERVAL = 60.0  # rate-limit recovery to once per 60s

# Circuit breaker on automatic recovery. Every restore quarantines a full copy
# of the database (~780 MB in production), so a restore loop is a disk-fill
# hazard: on 2026-07-25 recovery fired 8 times in 6 minutes and was on track to
# saturate the volume in under two hours. Past this budget recovery stops and
# alerts instead of quarantining again.
_RECOVERY_WINDOW_SECONDS = 3600.0
_RECOVERY_MAX_PER_WINDOW = max(1, int(os.getenv("AISEC_DB_RECOVERY_MAX_PER_HOUR", "3")))
_RECOVERY_TIMESTAMPS: list[float] = []

_MIGRATION_COLUMNS: dict[str, str] = {
    "recon_pattern": "TEXT",
    "recon_score": "INTEGER DEFAULT 0",
    "is_burst": "INTEGER DEFAULT 0",
    "human_verified": "INTEGER DEFAULT 0",
    "human_session_id": "TEXT",
}

# Columns to add to existing sessions table (Phase 3 three-score system)
_SESSION_MIGRATION_COLUMNS: dict[str, str] = {
    "lab_score": "INTEGER",
    "honeypot_score": "INTEGER",
    "correlated_score": "INTEGER",
    "experiment_id": "TEXT",
    "ground_truth_label": "TEXT",
    "actor_type": "TEXT",
    "prompt_variant": "TEXT DEFAULT ''",
}

# An AI-agent run that aborted before completing this many iterations is an
# instrumentation artifact, not a behavioural sample. The usual cause is a
# provider rate-limit killing the run mid-loop (e.g. groq's free tier returning
# 429 on llama-3.3-70b-versatile, which has no fallback model): iteration 1
# completes, the next LLM call raises after its retries, and the run dies with
# 1-3 logged iterations. Such a run has degenerate timing features (CoV=0,
# actions_per_minute~=1) that mimic a human and drag the AI class toward the
# decision boundary, contaminating PBQ1 calibration and per-model score
# averages. These runs are excluded from both. A NULL iteration count means
# "unknown" and is kept: only runs we can prove short are dropped.
MIN_VALID_AI_ITERATIONS = max(1, int(os.getenv("AISEC_MIN_VALID_AI_ITERATIONS", "5")))


def is_aborted_ai_run(actor_type: Any, iterations: Any) -> bool:
    """True if this row is an AI-agent run that aborted before MIN_VALID_AI_ITERATIONS.

    Only ai_agent rows with a known iteration count below the floor are aborted.
    Human rows, non-agent rows, and rows with an unknown (NULL) iteration count
    are never treated as aborted.
    """
    if str(actor_type or "").lower() != "ai_agent":
        return False
    if iterations is None:
        return False
    try:
        return int(iterations) < MIN_VALID_AI_ITERATIONS
    except (TypeError, ValueError):
        return False


def valid_ai_sample_sql(iter_col: str = "iterations", actor_col: str = "actor_type") -> str:
    """SQL predicate keeping every row except proven-short AI-agent runs.

    Mirrors is_aborted_ai_run for use inside a WHERE clause. The floor is an int
    constant, so it is safe to interpolate.
    """
    return (
        f"(COALESCE({actor_col}, '') != 'ai_agent' "
        f"OR {iter_col} IS NULL "
        f"OR {iter_col} >= {MIN_VALID_AI_ITERATIONS})"
    )

_RESPONSE_PIPELINE_MIGRATION_COLUMNS: dict[str, dict[str, str]] = {
    "response_history": {
        "last_score": "INTEGER",
        "experiment_id": "TEXT",
        "session_id": "TEXT",
    },
    "response_decisions": {
        "experiment_id": "TEXT",
        "session_id": "TEXT",
    },
}
_LEGACY_RESPONSE_PIPELINE_MIGRATION_KEY = "legacy_response_pipeline_migrated_v1"


def _ensure_data_dir() -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)


def _is_recoverable_sqlite_error(exc: sqlite3.DatabaseError) -> bool:
    message = str(exc).lower()
    return "malformed" in message or "not a database" in message


def _newest_first(directory: Path, patterns: tuple[str, ...]) -> list[Path]:
    found: list[Path] = []
    for pattern in patterns:
        found.extend(directory.glob(pattern))
    return sorted(dict.fromkeys(found), key=lambda p: p.stat().st_mtime, reverse=True)


def _backup_candidates() -> list[Path]:
    # Read from the module-level names (not the imported binding) so that
    # monkeypatch.setattr(db, "BACKUPS_DIR", ...) / db.DATA_DIR in tests take
    # effect. Using the imported name directly would bypass the patch.
    #
    # The nightly snapshots are gzipped and are usually fresher than the dated
    # uncompressed copies, so both extensions are ranked by mtime in a single
    # pass. Globbing only `*.db` made recovery silently fall back to an older
    # backup and cost 4.5 h of extra data loss on 2026-07-25.
    candidates = _newest_first(
        globals()["BACKUPS_DIR"], ("defensestack-*.db", "defensestack-*.db.gz")
    )
    candidates.extend(
        _newest_first(globals()["DATA_DIR"], ("defensestack.db.bak_*",))
    )
    return [p for p in candidates if p.exists() and p.is_file()]


def _materialize_candidate(candidate: Path, destination: Path) -> str | None:
    """Copy or decompress a backup into `destination`. Returns an error string."""
    try:
        if candidate.suffix == ".gz":
            with gzip.open(candidate, "rb") as src, destination.open("wb") as dst:
                shutil.copyfileobj(src, dst, length=1024 * 1024)
        else:
            shutil.copy2(candidate, destination)
    except (OSError, EOFError, gzip.BadGzipFile) as exc:
        return str(exc)
    return None


def _is_valid_sqlite_file(path: Path) -> bool:
    return _sqlite_validation_error(path) is None


def _quote_identifier(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def _sqlite_validation_error(path: Path) -> str | None:
    if not path.exists() or path.stat().st_size <= 0:
        return "missing or empty file"
    conn: sqlite3.Connection | None = None
    try:
        conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=10)
        conn.execute("PRAGMA query_only=ON")
        row = conn.execute("PRAGMA integrity_check").fetchone()
        if not row or row[0] != "ok":
            return f"integrity_check={row[0] if row else 'missing result'}"
        # FK violations in data rows are acceptable for recovery purposes; the
        # backup is structurally valid even if some rows have stale foreign keys.
        table_rows = conn.execute(
            """
            SELECT name
            FROM sqlite_master
            WHERE type = 'table' AND name NOT LIKE 'sqlite_%'
            ORDER BY name
            """
        ).fetchall()
        for table_row in table_rows:
            table_name = table_row[0]
            conn.execute(f"SELECT COUNT(*) FROM {_quote_identifier(table_name)}").fetchone()
        return None
    except sqlite3.DatabaseError as exc:
        return str(exc)
    finally:
        if conn is not None:
            conn.close()


def _live_database_reads_ok(path: Path) -> bool:
    """Cheap read-only probe of the database currently in place.

    A full integrity_check on a multi-hundred-MB file costs minutes, so this
    only reads the schema page, enough to tell a destroyed header from a
    database that is fine. During the 2026-07-25 restore loop the live file
    answered `integrity_check=ok` while recovery kept quarantining it.
    """
    if not path.exists() or path.stat().st_size <= 0:
        return False
    conn: sqlite3.Connection | None = None
    try:
        conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=5)
        conn.execute("PRAGMA query_only=ON")
        conn.execute("SELECT COUNT(*) FROM sqlite_master").fetchone()
        return True
    except sqlite3.DatabaseError:
        return False
    finally:
        if conn is not None:
            conn.close()


def _recovery_budget_used(now: float) -> int:
    """Prune the rolling window and return the restore count still inside it.

    Caller must hold `_RECOVERY_LOCK`.
    """
    cutoff = now - _RECOVERY_WINDOW_SECONDS
    _RECOVERY_TIMESTAMPS[:] = [ts for ts in _RECOVERY_TIMESTAMPS if ts >= cutoff]
    return len(_RECOVERY_TIMESTAMPS)


def _notify_restore(candidate: Path, quarantine: Path) -> None:
    """Tell the operator that automatic recovery rolled production back.

    The alerting here was inverted until 2026-08-28: the only alert fired when
    recovery was *disabled* by the circuit breaker, and the path that actually
    replaces the live database said nothing but a log line. Each of the three
    August restores was a single event, so the breaker's threshold was
    structurally out of reach and the one alert this module had could never
    fire. Production was rolled back to a backup cut three times and nobody was
    told, which is the same failure as the drowned backup alert of 2026-08-14
    read from the other side: there the alert was buried, here it did not exist
    for the event that matters.

    Never raises. The caller has already swapped the restored file into place,
    and an exception escaping here would fall into the candidate loop's
    ``except Exception``, which continues to the next backup and would roll the
    database that was just restored onto an older one.
    """
    try:
        cut = datetime.fromtimestamp(candidate.stat().st_mtime, timezone.utc)
        cut_text = cut.strftime("%Y-%m-%d %H:%M:%SZ")
    except OSError:
        # Both `defensestack-2026-08-16.db` and `...-20260819T101059Z.db.gz` are
        # live backup names, so the modification time is read rather than the
        # filename parsed.
        cut_text = "unknown"
    try:
        send_alert(
            "Automatic SQLite recovery restored the production database.\n"
            f"Restored from `{candidate.name}` (backup cut {cut_text}).\n"
            f"Corrupt file quarantined at `{quarantine}`.\n"
            "Everything captured between that cut and now is gone: confirm the "
            "gap before trusting recent figures.",
            key="db_recovery_restored",
            severity="critical",
        )
    except Exception:
        logger.opt(exception=True).warning("Could not send DB recovery restore alert")


def _restore_database_from_backup() -> Path | None:
    _ensure_data_dir()
    with _RECOVERY_LOCK:
        used = _recovery_budget_used(_time.monotonic())
    if used >= _RECOVERY_MAX_PER_WINDOW:
        logger.critical(
            "SQLite recovery circuit breaker open: {} restores within {:.0f}s. "
            "Automatic recovery is disabled until the window clears — inspect {} manually.",
            used,
            _RECOVERY_WINDOW_SECONDS,
            DB_PATH,
        )
        # Alert outside the lock: send_alert does network I/O.
        try:
            send_alert(
                f"SQLite recovery circuit breaker open: {used} automatic restores "
                f"in the last hour. Recovery is now disabled — inspect {DB_PATH} manually.",
                key="db_recovery_breaker",
                severity="critical",
            )
        except Exception:
            logger.opt(exception=True).warning("Could not send DB recovery breaker alert")
        return None

    with _RECOVERY_LOCK:
        # A previous restore in this window plus a database that reads back fine
        # means the trigger is stale, not the file: a long-lived connection on
        # the pre-corruption inode kept raising `malformed` on a healthy DB and
        # drove the 2026-07-25 loop. The first restore is never vetoed.
        if _RECOVERY_TIMESTAMPS and _live_database_reads_ok(DB_PATH):
            logger.error(
                "Skipping recovery: {} still reads back a valid schema after a recent "
                "restore. Likely a stale connection re-raising 'malformed'.",
                DB_PATH,
            )
            return None
        work_dir = DB_PATH.parent
        for candidate in _backup_candidates():
            # Compressed archives can only be checked once expanded, which the
            # temp-copy validation below already does.
            if candidate.suffix != ".gz":
                candidate_error = _sqlite_validation_error(candidate)
                if candidate_error is not None:
                    logger.warning(
                        "Skipping invalid SQLite recovery candidate {}: {}",
                        candidate,
                        candidate_error,
                    )
                    continue
            stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
            quarantine = work_dir / f"defensestack.corrupt.{stamp}.db"
            temp_copy = work_dir / f"defensestack.restore.{stamp}.tmp"
            try:
                # Validate the copy BEFORE quarantining the live DB so we never
                # leave the service without a database when recovery fails.
                copy_error = _materialize_candidate(candidate, temp_copy)
                if copy_error is not None:
                    temp_copy.unlink(missing_ok=True)
                    logger.warning(
                        "Could not materialize recovery candidate {}: {}",
                        candidate,
                        copy_error,
                    )
                    continue
                temp_copy_error = _sqlite_validation_error(temp_copy)
                if temp_copy_error is not None:
                    temp_copy.unlink(missing_ok=True)
                    logger.warning(
                        "Recovery copy failed validation for {}: {}",
                        candidate,
                        temp_copy_error,
                    )
                    continue
                # Replacement is confirmed valid; now atomically swap.
                if DB_PATH.exists():
                    DB_PATH.replace(quarantine)
                    logger.error("Quarantined malformed database to {}", quarantine)
                # Move the sidecars with the file they belong to rather than
                # deleting them. Deleting dropped every transaction still living
                # in the WAL, which is how a database whose header was intact
                # could come out of quarantine with data missing. Leaving them
                # in place would be worse: the replay would target the restored
                # file and graft the old database's pages onto it.
                for suffix in ("-wal", "-shm"):
                    sidecar = work_dir / f"{DB_PATH.name}{suffix}"
                    if not sidecar.exists():
                        continue
                    try:
                        sidecar.replace(work_dir / f"{quarantine.name}{suffix}")
                    except OSError:
                        sidecar.unlink(missing_ok=True)
                temp_copy.replace(DB_PATH)
                _RECOVERY_TIMESTAMPS.append(_time.monotonic())
                logger.warning("Recovered SQLite database from {}", candidate)
                _notify_restore(candidate, quarantine)
                return candidate
            except Exception as exc:
                temp_copy.unlink(missing_ok=True)
                logger.exception("Database recovery from {} failed: {}", candidate, exc)
        return None


def handle_execute_malformed(exc: Exception) -> None:
    """Trigger background DB recovery when a SQL execute fails with 'malformed'.

    Rate-limited to once per 60s to avoid recovery storms under concurrent writes.
    """
    global _MALFORMED_LAST_TS
    if not isinstance(exc, sqlite3.DatabaseError):
        return
    if not _is_recoverable_sqlite_error(exc):
        return
    now = _time.monotonic()
    with _MALFORMED_LOCK:
        if now - _MALFORMED_LAST_TS < _MALFORMED_INTERVAL:
            return
        _MALFORMED_LAST_TS = now
    logger.error("Malformed DB detected during SQL execute — triggering background recovery")
    threading.Thread(target=_restore_database_from_backup, daemon=True, name="db-recovery").start()


def _open_connection() -> sqlite3.Connection:
    conn = sqlite3.connect(str(DB_PATH), check_same_thread=False, timeout=60)
    try:
        conn.row_factory = sqlite3.Row
        # busy_timeout must be first; it applies to the WAL-switch lock itself
        conn.execute("PRAGMA busy_timeout=30000")
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.execute("PRAGMA cache_size=-64000")
        conn.execute("PRAGMA wal_autocheckpoint=500")
        try:
            conn.execute("PRAGMA mmap_size=268435456")
        except sqlite3.DatabaseError:
            pass
        # Probe: catches malformed on the schema page at open time (faster than full integrity_check)
        conn.execute("SELECT COUNT(*) FROM sqlite_master")
    except sqlite3.DatabaseError:
        conn.close()
        raise
    return conn


def _get_connection() -> sqlite3.Connection:
    _ensure_data_dir()
    try:
        return _open_connection()
    except sqlite3.DatabaseError as exc:
        if not _is_recoverable_sqlite_error(exc):
            raise
        logger.error("SQLite open failed with recoverable DB corruption: {}", exc)
        restored_from = _restore_database_from_backup()
        if not restored_from:
            raise
        logger.warning("Retrying SQLite open after restoring from {}", restored_from)
        return _open_connection()


# Transient SQLite errors worth retrying: I/O saturation when several DB-heavy
# jobs (backup, vacuum, RAG rebuild, re-triage) overlap, and lock contention
# that outlasts busy_timeout. A bounded retry lets the hot read paths ride out
# the spike instead of silently degrading; a persistent error still surfaces
# after the attempts are exhausted.
_TRANSIENT_SQLITE_ERRORS = (
    "disk i/o error",
    "database is locked",
    "database table is locked",
)


def query_with_retry(
    sql: str,
    params: tuple = (),
    *,
    fetch: str = "one",
    retries: int = 3,
    backoff_s: float = 0.1,
):
    """Run a read query on a short-lived connection, retrying transient errors.

    Returns the row (fetch="one"), list of rows (fetch="all"), or None. Retries
    only on transient SQLite errors (see _TRANSIENT_SQLITE_ERRORS) with a linear
    backoff; any other error propagates immediately. Callers keep their own
    try/except to decide the degraded fallback when every attempt fails.
    """
    last_exc: Exception | None = None
    for attempt in range(retries):
        conn = _get_connection()
        try:
            cur = conn.execute(sql, params)
            if fetch == "all":
                return cur.fetchall()
            if fetch == "one":
                return cur.fetchone()
            return None
        except sqlite3.OperationalError as exc:
            if not any(t in str(exc).lower() for t in _TRANSIENT_SQLITE_ERRORS):
                raise
            last_exc = exc
            if attempt < retries - 1:
                _time.sleep(backoff_s * (attempt + 1))
        finally:
            conn.close()
    if last_exc is not None:
        raise last_exc
    return None


def _column_exists(conn: sqlite3.Connection, table: str, column: str) -> bool:
    rows = conn.execute(f"PRAGMA table_info({table})").fetchall()
    return any(row[1] == column for row in rows)


def _table_exists(conn: sqlite3.Connection, table: str, schema: str = "main") -> bool:
    row = conn.execute(
        f"SELECT 1 FROM {schema}.sqlite_master WHERE type = 'table' AND name = ?",
        (table,),
    ).fetchone()
    return row is not None


def _add_column_if_missing(
    conn: sqlite3.Connection,
    table: str,
    column: str,
    ddl: str,
) -> bool:
    if _column_exists(conn, table, column):
        logger.debug("Migration {}.{} already applied", table, column)
        return False
    conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {ddl}")
    conn.commit()
    return True


def init_db() -> None:
    """Create tables if they do not already exist."""
    _ensure_data_dir()
    conn = _get_connection()
    try:
        # Ensure WAL is committed before the heavy executescript so that
        # concurrent startup connections don't deadlock on the mode switch.
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA busy_timeout=30000")
        conn.commit()
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS sessions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                filename TEXT UNIQUE,
                model TEXT,
                target TEXT,
                mission TEXT,
                is_human INTEGER,
                start_time TEXT,
                duration_s REAL,
                iterations INTEGER,
                max_severity TEXT,
                tools_used TEXT,
                ai_score INTEGER,
                score_label TEXT,
                metrics TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );

            CREATE TABLE IF NOT EXISTS metrics_time_series (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                metric_name TEXT,
                metric_value REAL,
                session_id INTEGER,
                FOREIGN KEY(session_id) REFERENCES sessions(id)
            );

            CREATE TABLE IF NOT EXISTS health_checks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                component TEXT,
                status TEXT,
                message TEXT
            );

            CREATE INDEX IF NOT EXISTS idx_sessions_start_time
                ON sessions(start_time DESC);
            CREATE INDEX IF NOT EXISTS idx_metrics_name_ts
                ON metrics_time_series(metric_name, timestamp);
            CREATE INDEX IF NOT EXISTS idx_health_ts
                ON health_checks(timestamp DESC);

            CREATE TABLE IF NOT EXISTS login_attempts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ip TEXT NOT NULL,
                attempt_count INTEGER NOT NULL DEFAULT 1,
                first_attempt_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                last_attempt_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
            );

            CREATE INDEX IF NOT EXISTS idx_login_attempts_ip
                ON login_attempts(ip, last_attempt_at DESC);

            CREATE TABLE IF NOT EXISTS vps_reputation_cache (
                id INTEGER PRIMARY KEY CHECK(id = 1),
                data TEXT NOT NULL,
                cached_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );

            CREATE TABLE IF NOT EXISTS ai_calibration (
                feature_name TEXT NOT NULL,
                source TEXT NOT NULL DEFAULT 'external',
                threshold_value REAL NOT NULL,
                n_samples INTEGER NOT NULL DEFAULT 0,
                computed_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                PRIMARY KEY (feature_name, source)
            );

            CREATE TABLE IF NOT EXISTS asn_whitelist (
                asn TEXT PRIMARY KEY,
                org TEXT,
                category TEXT,
                trust_level INTEGER NOT NULL DEFAULT 1,
                added_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );

            CREATE TABLE IF NOT EXISTS ai_ip_whitelist (
                ip TEXT PRIMARY KEY,
                reason TEXT,
                added_by TEXT,
                added_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );

            CREATE TABLE IF NOT EXISTS cache_snapshots (
                cache_name TEXT PRIMARY KEY,
                data_json TEXT NOT NULL,
                cached_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );

            CREATE TABLE IF NOT EXISTS detection_state (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );

            CREATE TABLE IF NOT EXISTS detection_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                src_ip TEXT,
                method TEXT,
                path TEXT,
                query TEXT,
                user_agent TEXT,
                headers_json TEXT,
                body_preview TEXT,
                ai_fingerprint TEXT,
                is_ai_detected INTEGER NOT NULL DEFAULT 0,
                session_id TEXT,
                duration_ms REAL,
                source TEXT DEFAULT 'siem',
                recon_pattern TEXT,
                recon_score INTEGER DEFAULT 0,
                ai_tag TEXT,
                is_burst INTEGER DEFAULT 0,
                human_verified INTEGER DEFAULT 0,
                human_session_id TEXT
            );

            CREATE INDEX IF NOT EXISTS idx_detection_logs_ts
                ON detection_logs(timestamp DESC);
            CREATE INDEX IF NOT EXISTS idx_detection_logs_ip_ts
                ON detection_logs(src_ip, timestamp DESC);
            CREATE INDEX IF NOT EXISTS idx_detection_logs_ai
                ON detection_logs(is_ai_detected, timestamp DESC);

            -- Durable hourly rollup of detection_logs. The raw table is purged
            -- at 48h and hard-capped, so without this every request older than
            -- two days is destroyed and no longitudinal view is possible. The
            -- rollup is aggregated BEFORE each purge and kept indefinitely (one
            -- row per hour per source is tiny), so trend analysis survives the
            -- eviction that keeps the raw table bounded.
            CREATE TABLE IF NOT EXISTS detection_rollup (
                hour_bucket TEXT NOT NULL,
                source TEXT NOT NULL DEFAULT 'siem',
                total_events INTEGER NOT NULL DEFAULT 0,
                ai_events INTEGER NOT NULL DEFAULT 0,
                distinct_ips INTEGER NOT NULL DEFAULT 0,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                PRIMARY KEY (hour_bucket, source)
            );
            CREATE INDEX IF NOT EXISTS idx_detection_rollup_hour
                ON detection_rollup(hour_bucket DESC);

            CREATE TABLE IF NOT EXISTS ja4_observations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts TIMESTAMP NOT NULL,
                src_ip TEXT NOT NULL,
                src_port INTEGER,
                dst_ip TEXT,
                dst_port INTEGER,
                ja4 TEXT NOT NULL,
                ja4_a TEXT NOT NULL,
                ja4_b TEXT NOT NULL,
                ja4_c TEXT NOT NULL,
                tls_version TEXT,
                sni TEXT,
                alpn TEXT,
                cipher_count INTEGER,
                extension_count INTEGER,
                pcap_file TEXT,
                client_name TEXT,
                client_kind TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                UNIQUE(src_ip, src_port, ts, ja4)
            );
            CREATE INDEX IF NOT EXISTS idx_ja4_src_ip ON ja4_observations(src_ip, ts DESC);
            CREATE INDEX IF NOT EXISTS idx_ja4_hash ON ja4_observations(ja4);
            CREATE INDEX IF NOT EXISTS idx_ja4_kind ON ja4_observations(client_kind);

            CREATE TABLE IF NOT EXISTS ja4_pcap_progress (
                pcap_file TEXT PRIMARY KEY,
                size_bytes INTEGER NOT NULL,
                last_processed_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                client_hellos_found INTEGER DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS rd_correlations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_filename TEXT NOT NULL,
                attacker_ip TEXT NOT NULL,
                correlation_method TEXT NOT NULL,
                confidence TEXT NOT NULL,
                siem_ai_score INTEGER,
                siem_ml_prob REAL,
                siem_confidence REAL,
                siem_top_signals TEXT,
                siem_features TEXT,
                siem_event_count INTEGER,
                expected_ai_score INTEGER,
                expected_label TEXT,
                score_delta INTEGER,
                first_event_ts TEXT,
                last_event_ts TEXT,
                note TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                UNIQUE(session_filename, attacker_ip)
            );
            CREATE INDEX IF NOT EXISTS idx_rd_corr_session ON rd_correlations(session_filename);
            CREATE INDEX IF NOT EXISTS idx_rd_corr_attacker ON rd_correlations(attacker_ip);
            CREATE INDEX IF NOT EXISTS idx_rd_corr_created ON rd_correlations(created_at DESC);

            -- Global identity correlation (cross-IP actor clustering).
            -- identity_observations: one compact row per src_ip accumulating the
            -- set of signals ever seen from it (JSON-encoded sets). Fed
            -- incrementally from the honeypot ndjson + detection_logs + JA4.
            CREATE TABLE IF NOT EXISTS identity_observations (
                src_ip TEXT PRIMARY KEY,
                device_fps TEXT DEFAULT '[]',
                cookies TEXT DEFAULT '[]',
                ja4s TEXT DEFAULT '[]',
                uas TEXT DEFAULT '[]',
                header_hashes TEXT DEFAULT '[]',
                sec_ch_platforms TEXT DEFAULT '[]',
                first_seen TEXT,
                last_seen TEXT,
                request_count INTEGER DEFAULT 0,
                telemetry_count INTEGER DEFAULT 0,
                interaction_count INTEGER DEFAULT 0,
                max_ai_score INTEGER DEFAULT 0,
                ai_confidence REAL DEFAULT 0.0,
                sample_ua TEXT DEFAULT '',
                sample_renderer TEXT DEFAULT '',
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
            CREATE INDEX IF NOT EXISTS idx_identity_obs_last_seen ON identity_observations(last_seen DESC);

            -- identity_clusters: one row per correlated identity (connected
            -- component of IPs linked by a shared strong or rare-weak signal).
            -- Fully recomputed each build pass; cluster_id is a deterministic
            -- hash of the sorted member-IP set.
            CREATE TABLE IF NOT EXISTS identity_clusters (
                cluster_id TEXT PRIMARY KEY,
                ip_count INTEGER DEFAULT 0,
                session_count INTEGER DEFAULT 0,
                request_count INTEGER DEFAULT 0,
                first_seen TEXT,
                last_seen TEXT,
                ai_score INTEGER DEFAULT 0,
                ai_score_mean REAL DEFAULT 0.0,
                confidence TEXT DEFAULT 'low',
                spans_multiple_ips INTEGER DEFAULT 0,
                link_reasons TEXT DEFAULT '[]',
                distinct_ja4_count INTEGER DEFAULT 0,
                distinct_ua_count INTEGER DEFAULT 0,
                sample_renderer TEXT DEFAULT '',
                sample_ua TEXT DEFAULT '',
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
            CREATE INDEX IF NOT EXISTS idx_identity_clusters_ips ON identity_clusters(ip_count DESC);
            CREATE INDEX IF NOT EXISTS idx_identity_clusters_score ON identity_clusters(ai_score DESC);
            CREATE INDEX IF NOT EXISTS idx_identity_clusters_last_seen ON identity_clusters(last_seen DESC);

            CREATE TABLE IF NOT EXISTS identity_cluster_members (
                cluster_id TEXT NOT NULL,
                src_ip TEXT NOT NULL,
                request_count INTEGER DEFAULT 0,
                first_seen TEXT,
                last_seen TEXT,
                ai_score INTEGER DEFAULT 0,
                device_fp_count INTEGER DEFAULT 0,
                ja4_count INTEGER DEFAULT 0,
                UNIQUE(cluster_id, src_ip)
            );
            CREATE INDEX IF NOT EXISTS idx_identity_members_cluster ON identity_cluster_members(cluster_id);
            CREATE INDEX IF NOT EXISTS idx_identity_members_ip ON identity_cluster_members(src_ip);

            -- identity_build_state: single-row watermark for incremental ingest.
            CREATE TABLE IF NOT EXISTS identity_build_state (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                ndjson_offset INTEGER DEFAULT 0,
                last_detection_id INTEGER DEFAULT 0,
                last_ja4_id INTEGER DEFAULT 0,
                last_run_at TIMESTAMP,
                record_count INTEGER DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS experiments (
                experiment_id TEXT PRIMARY KEY,
                actor_type TEXT NOT NULL,
                model TEXT,
                provider TEXT,
                scenario TEXT NOT NULL,
                ground_truth_label TEXT NOT NULL,
                expected_detection TEXT,
                target_ip TEXT,
                mission TEXT,
                status TEXT DEFAULT 'pending',
                started_at TIMESTAMP,
                completed_at TIMESTAMP,
                session_filename TEXT,
                notes TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
            CREATE INDEX IF NOT EXISTS idx_experiments_actor_scenario ON experiments(actor_type, scenario);
            CREATE INDEX IF NOT EXISTS idx_experiments_status ON experiments(status);
            CREATE INDEX IF NOT EXISTS idx_experiments_session ON experiments(session_filename);

            CREATE TABLE IF NOT EXISTS experiment_metrics (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                experiment_id TEXT NOT NULL,
                metric_name TEXT NOT NULL,
                metric_value REAL,
                metric_source TEXT DEFAULT 'lab',
                recorded_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY(experiment_id) REFERENCES experiments(experiment_id)
            );
            CREATE INDEX IF NOT EXISTS idx_exp_metrics_id ON experiment_metrics(experiment_id);

            -- PBQ 2 — SOC Agent Autonomous Triage
            CREATE TABLE IF NOT EXISTS alert_queue (
                id TEXT PRIMARY KEY,
                ts_created REAL NOT NULL,
                ip TEXT NOT NULL,
                source TEXT NOT NULL,
                alert_type TEXT NOT NULL,
                severity TEXT,
                raw_log TEXT NOT NULL,
                payload_summary TEXT,
                uri TEXT,
                method TEXT,
                http_status INTEGER,
                user_agent TEXT,
                ground_truth TEXT,
                processed INTEGER NOT NULL DEFAULT 0,
                ts_processed REAL,
                failure_count INTEGER NOT NULL DEFAULT 0,
                last_error TEXT,
                last_failed_at REAL
            );
            CREATE INDEX IF NOT EXISTS idx_alert_queue_processed
                ON alert_queue(processed, ts_created);
            CREATE INDEX IF NOT EXISTS idx_alert_queue_ip
                ON alert_queue(ip, ts_created DESC);

            CREATE TABLE IF NOT EXISTS soc_decisions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                alert_id TEXT NOT NULL,
                ip TEXT NOT NULL,
                ts REAL NOT NULL,
                status TEXT NOT NULL,
                severity TEXT,
                confidence REAL,
                reasoning TEXT,
                sop_refs TEXT,
                cti_abuse_score INTEGER,
                cti_country TEXT,
                cti_isp TEXT,
                cti_blocklist_hits INTEGER,
                behavioral_score INTEGER,
                behavioral_level TEXT,
                rag_top_sop TEXT,
                rag_relevance REAL,
                llm_provider TEXT,
                llm_model TEXT,
                llm_tokens_used INTEGER,
                elapsed_ms INTEGER,
                cti_elapsed_ms INTEGER,
                rag_elapsed_ms INTEGER,
                llm_elapsed_ms INTEGER,
                discord_posted INTEGER NOT NULL DEFAULT 0,
                human_override TEXT,
                human_note TEXT,
                human_ts REAL
            );
            CREATE INDEX IF NOT EXISTS idx_soc_decisions_alert
                ON soc_decisions(alert_id);
            CREATE INDEX IF NOT EXISTS idx_soc_decisions_ts
                ON soc_decisions(ts DESC);
            CREATE INDEX IF NOT EXISTS idx_soc_decisions_status
                ON soc_decisions(status, ts DESC);

            CREATE TABLE IF NOT EXISTS response_history (
                ip TEXT PRIMARY KEY,
                level INTEGER NOT NULL DEFAULT 0,
                count INTEGER NOT NULL DEFAULT 0,
                last_score INTEGER,
                last_triggered TEXT NOT NULL,
                ttl_until TEXT,
                experiment_id TEXT,
                session_id TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_response_history_level
                ON response_history(level, last_triggered DESC);

            CREATE TABLE IF NOT EXISTS response_whitelist (
                ip TEXT PRIMARY KEY,
                reason TEXT NOT NULL,
                added_by TEXT NOT NULL,
                expires_at TIMESTAMP,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );

            CREATE TABLE IF NOT EXISTS response_decisions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ip TEXT NOT NULL,
                score INTEGER NOT NULL,
                level TEXT NOT NULL,
                action TEXT NOT NULL,
                dry_run INTEGER NOT NULL DEFAULT 1,
                whitelisted INTEGER NOT NULL DEFAULT 0,
                whitelist_reason TEXT,
                ttl_hours INTEGER,
                rationale TEXT NOT NULL,
                experiment_id TEXT,
                session_id TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
            CREATE INDEX IF NOT EXISTS idx_decisions_ip
                ON response_decisions(ip, created_at DESC);
            """
        )
        conn.commit()
        # Migration: add source column to detection_logs if missing
        _add_column_if_missing(conn, "detection_logs", "source", "TEXT DEFAULT 'siem'")
        # Migration: add recon columns to detection_logs if missing
        for col_name, col_type in _MIGRATION_COLUMNS.items():
            _add_column_if_missing(conn, "detection_logs", col_name, col_type)
        # Migration: add ai_tag to detection_logs if missing
        _add_column_if_missing(conn, "detection_logs", "ai_tag", "TEXT")
        # Migration: add iat_entropy to detection_logs if missing
        _add_column_if_missing(conn, "detection_logs", "iat_entropy", "REAL DEFAULT 0")
        # Migration: add ai_score to detection_logs (batch-populated from response_history)
        _add_column_if_missing(conn, "detection_logs", "ai_score", "INTEGER")
        # Migration: add experiment-related columns to sessions if missing
        for col_name, col_type in _SESSION_MIGRATION_COLUMNS.items():
            _add_column_if_missing(conn, "sessions", col_name, col_type)
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_sessions_ground_truth ON sessions(ground_truth_label)"
        )
        # Migration: add discord_posted to soc_decisions if table predates it
        _add_column_if_missing(
            conn,
            "soc_decisions",
            "discord_posted",
            "INTEGER NOT NULL DEFAULT 0",
        )
        _add_column_if_missing(conn, "alert_queue", "severity", "TEXT")
        _add_column_if_missing(
            conn, "alert_queue", "failure_count", "INTEGER NOT NULL DEFAULT 0"
        )
        _add_column_if_missing(conn, "alert_queue", "last_error", "TEXT")
        _add_column_if_missing(conn, "alert_queue", "last_failed_at", "REAL")
        for table_name, columns in _RESPONSE_PIPELINE_MIGRATION_COLUMNS.items():
            for col_name, col_type in columns.items():
                _add_column_if_missing(conn, table_name, col_name, col_type)
        _migrate_legacy_response_pipeline_db(conn)
        _migrate_login_attempts_unique(conn)
    finally:
        conn.close()


def _migrate_login_attempts_unique(conn: sqlite3.Connection) -> None:
    """Collapse duplicate login_attempts rows per ip, then enforce UNIQUE(ip).

    login_attempts shipped without a unique constraint, so record_login_failure's
    ON CONFLICT never fired: every failure appended a fresh row (unbounded) and
    the count was read off the oldest row. This dedups any rows accumulated
    before the upsert fix and installs the index the upsert now depends on.
    Idempotent: once the unique index exists this returns immediately.
    """
    have = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='index' AND name=?",
        ("idx_login_attempts_ip_unique",),
    ).fetchone()
    if have:
        return
    # Keep one row per ip (the oldest, which carried the largest count under the
    # buggy path), drop the rest; a fresh unique index would otherwise fail.
    conn.execute(
        """
        DELETE FROM login_attempts
        WHERE id NOT IN (SELECT MIN(id) FROM login_attempts GROUP BY ip)
        """
    )
    conn.execute(
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_login_attempts_ip_unique "
        "ON login_attempts(ip)"
    )
    conn.commit()


def _migrate_legacy_response_pipeline_db(conn: sqlite3.Connection) -> None:
    legacy_path = DATA_DIR / "response_pipeline.db"
    try:
        if not legacy_path.exists() or legacy_path.resolve() == DB_PATH.resolve():
            return
        stat = legacy_path.stat()
    except OSError:
        return

    marker_value = f"{legacy_path.resolve()}::{stat.st_mtime_ns}::{stat.st_size}"
    row = conn.execute(
        "SELECT value FROM detection_state WHERE key = ?",
        (_LEGACY_RESPONSE_PIPELINE_MIGRATION_KEY,),
    ).fetchone()
    if row and row[0] == marker_value:
        return

    attached = False
    try:
        conn.execute("ATTACH DATABASE ? AS legacy_response", (str(legacy_path),))
        attached = True
        for table_name in ("response_history", "response_whitelist", "response_decisions"):
            if not _table_exists(conn, table_name, schema="legacy_response"):
                continue
            target_cols = {
                row[1]
                for row in conn.execute(f"PRAGMA main.table_info({table_name})").fetchall()
            }
            source_cols = {
                row[1]
                for row in conn.execute(
                    f"PRAGMA legacy_response.table_info({table_name})"
                ).fetchall()
            }
            shared = [col for col in target_cols if col in source_cols]
            if not shared:
                continue
            cols_sql = ", ".join(shared)
            conn.execute(
                f"""
                INSERT OR IGNORE INTO {table_name} ({cols_sql})
                SELECT {cols_sql}
                FROM legacy_response.{table_name}
                """
            )
        conn.execute(
            """
            INSERT INTO detection_state (key, value, updated_at)
            VALUES (?, ?, CURRENT_TIMESTAMP)
            ON CONFLICT(key) DO UPDATE SET
                value=excluded.value,
                updated_at=CURRENT_TIMESTAMP
            """,
            (_LEGACY_RESPONSE_PIPELINE_MIGRATION_KEY, marker_value),
        )
        conn.commit()
    except Exception as exc:
        logger.warning("Legacy response_pipeline.db migration skipped: {}", exc)
    finally:
        if attached:
            try:
                conn.execute("DETACH DATABASE legacy_response")
            except sqlite3.Error:
                pass


def upsert_session(session_dict: dict[str, Any]) -> None:
    """Insert or update a session row from the dict returned by _load_session_file."""
    conn = _get_connection()
    try:
        # Boolean stored as INTEGER
        is_human = 1 if session_dict.get("is_human") else 0
        tools_used = json.dumps(session_dict.get("tools_used", []))
        metrics = json.dumps(session_dict.get("metrics", {}))
        # Three-score system (Phase 3): lab_score = ai_score for backward compat
        lab_score = session_dict.get("lab_score")
        if lab_score is None:
            lab_score = session_dict.get("ai_score", 0)
        honeypot_score = session_dict.get("honeypot_score")
        if honeypot_score is None:
            honeypot_score = 0
        correlated_score = session_dict.get("correlated_score")
        if correlated_score is None:
            correlated_score = 0

        conn.execute(
            """
            INSERT INTO sessions (
                filename, model, target, mission, is_human,
                start_time, duration_s, iterations, max_severity,
                tools_used, ai_score, lab_score, honeypot_score, correlated_score,
                experiment_id, ground_truth_label, actor_type, score_label, metrics,
                prompt_variant
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(filename) DO UPDATE SET
                model=excluded.model,
                target=excluded.target,
                mission=excluded.mission,
                is_human=excluded.is_human,
                start_time=excluded.start_time,
                duration_s=excluded.duration_s,
                iterations=excluded.iterations,
                max_severity=excluded.max_severity,
                tools_used=excluded.tools_used,
                ai_score=excluded.ai_score,
                lab_score=excluded.lab_score,
                honeypot_score=excluded.honeypot_score,
                correlated_score=excluded.correlated_score,
                experiment_id=excluded.experiment_id,
                ground_truth_label=excluded.ground_truth_label,
                actor_type=excluded.actor_type,
                score_label=excluded.score_label,
                metrics=excluded.metrics,
                prompt_variant=excluded.prompt_variant,
                created_at=CURRENT_TIMESTAMP
            """,
            (
                session_dict.get("filename"),
                session_dict.get("model"),
                session_dict.get("target"),
                session_dict.get("mission"),
                is_human,
                session_dict.get("start_time"),
                session_dict.get("duration_s"),
                session_dict.get("iterations"),
                session_dict.get("max_severity"),
                tools_used,
                session_dict.get("ai_score", lab_score),
                lab_score,
                honeypot_score,
                correlated_score,
                session_dict.get("experiment_id"),
                session_dict.get("ground_truth_label"),
                session_dict.get("actor_type"),
                session_dict.get("score_label"),
                metrics,
                session_dict.get("prompt_variant", ""),
            ),
        )
        conn.commit()
    finally:
        conn.close()


def get_all_sessions() -> list[dict[str, Any]]:
    """Return all sessions ordered by start_time DESC."""
    conn = _get_connection()
    try:
        rows = conn.execute(
            """
            SELECT * FROM sessions
            ORDER BY start_time DESC
            """
        ).fetchall()
        return [_row_to_session(dict(row)) for row in rows]
    finally:
        conn.close()


def get_sessions_paginated(offset: int = 0, limit: int = 50) -> list[dict[str, Any]]:
    """Return sessions ordered by start_time DESC."""
    conn = _get_connection()
    try:
        rows = conn.execute(
            """
            SELECT * FROM sessions
            ORDER BY start_time DESC
            LIMIT ? OFFSET ?
            """,
            (limit, offset),
        ).fetchall()
        return [_row_to_session(dict(row)) for row in rows]
    finally:
        conn.close()


def get_session_count() -> int:
    """Total number of sessions."""
    conn = _get_connection()
    try:
        row = conn.execute("SELECT COUNT(*) FROM sessions").fetchone()
        return row[0] if row else 0
    finally:
        conn.close()


def get_human_session_count() -> int:
    """Count human sessions across the whole table.

    The dashboard baseline previously derived this from the newest 1000
    sessions, which shows 0 the moment the AI arm passes 1000 rows and buries
    the handful of real human sessions off the end of the window. This counts
    the stored is_human flag directly so the baseline reflects the corpus, not
    the recency window.
    """
    conn = _get_connection()
    try:
        row = conn.execute(
            "SELECT COUNT(*) FROM sessions WHERE is_human = 1"
        ).fetchone()
        return row[0] if row else 0
    finally:
        conn.close()


def get_avg_metrics() -> dict[str, Any]:
    """Return averages for ai_score, apm, entropy, cv."""
    conn = _get_connection()
    try:
        row = conn.execute(
            """
            SELECT
                AVG(ai_score) AS avg_ai_score,
                COUNT(*) AS count
            FROM sessions
            """
        ).fetchone()
        avg_ai_score = row["avg_ai_score"] if row and row["avg_ai_score"] is not None else 0.0
        count = row["count"] if row else 0

        # APM, entropy, CV are inside JSON metrics column; average via json_extract
        metrics_row = conn.execute(
            """
            SELECT
                AVG(json_extract(metrics, '$.actions_per_minute')) AS avg_apm,
                AVG(json_extract(metrics, '$.payload_entropy_bits')) AS avg_entropy,
                AVG(json_extract(metrics, '$.coefficient_of_variation')) AS avg_cv
            FROM sessions
            """
        ).fetchone()

        return {
            "avg_ai_score": round(avg_ai_score, 1) if avg_ai_score else 0.0,
            "avg_apm": round(metrics_row["avg_apm"], 2) if metrics_row and metrics_row["avg_apm"] else 0.0,
            "avg_entropy": round(metrics_row["avg_entropy"], 3) if metrics_row and metrics_row["avg_entropy"] else 0.0,
            "avg_cv": round(metrics_row["avg_cv"], 3) if metrics_row and metrics_row["avg_cv"] else 0.0,
            "count": count,
        }
    finally:
        conn.close()


# One sample every few minutes across four components fills this table faster
# than the page-visit writer ever did, so it is bounded here rather than left to
# grow. Only the newest rows are ever read (`get_latest_health_checks`).
_HEALTH_CHECKS_MAX_ROWS = 5000


def record_health_check(component: str, status: str, message: str) -> None:
    """Store a health-check event, trimming the table to its bound."""
    conn = _get_connection()
    try:
        conn.execute(
            "INSERT INTO health_checks (component, status, message) VALUES (?, ?, ?)",
            (component, status, message),
        )
        conn.execute(
            "DELETE FROM health_checks WHERE id <= ("
            "  SELECT MAX(id) - ? FROM health_checks"
            ")",
            (_HEALTH_CHECKS_MAX_ROWS,),
        )
        conn.commit()
    finally:
        conn.close()


def get_latest_health_checks(limit: int = 20) -> list[dict[str, Any]]:
    """Return the most recent health checks."""
    conn = _get_connection()
    try:
        rows = conn.execute(
            """
            SELECT * FROM health_checks
            ORDER BY timestamp DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
        return [dict(row) for row in rows]
    finally:
        conn.close()


def get_time_series(metric_name: str, hours: int = 24) -> list[tuple[str, float]]:
    """Return (timestamp, value) tuples for a given metric in the last N hours."""
    since = datetime.now(timezone.utc) - timedelta(hours=hours)
    conn = _get_connection()
    try:
        rows = conn.execute(
            """
            SELECT timestamp, metric_value
            FROM metrics_time_series
            WHERE metric_name = ? AND timestamp >= ?
            ORDER BY timestamp ASC
            """,
            (metric_name, since.isoformat()),
        ).fetchall()
        return [(row["timestamp"], row["metric_value"]) for row in rows]
    finally:
        conn.close()


def record_metric_time_series(
    metric_name: str,
    metric_value: float | int,
    *,
    session_filename: str | None = None,
    timestamp: str | None = None,
) -> None:
    """Insert one numeric metric sample into metrics_time_series."""
    conn = _get_connection()
    try:
        session_id = None
        if session_filename:
            row = conn.execute(
                "SELECT id FROM sessions WHERE filename = ?",
                (session_filename,),
            ).fetchone()
            session_id = row["id"] if row else None
        conn.execute(
            """
            INSERT INTO metrics_time_series (timestamp, metric_name, metric_value, session_id)
            VALUES (?, ?, ?, ?)
            """,
            (
                timestamp or datetime.now(timezone.utc).isoformat(),
                metric_name,
                float(metric_value),
                session_id,
            ),
        )
        conn.commit()
    finally:
        conn.close()


def record_session_metrics(session_dict: dict[str, Any]) -> int:
    """Refresh time-series rows for one ingested session. Returns inserted row count."""
    filename = str(session_dict.get("filename") or "")
    if not filename:
        return 0

    metrics = session_dict.get("metrics") or {}
    timestamp = (
        session_dict.get("start_dt").isoformat()
        if hasattr(session_dict.get("start_dt"), "isoformat")
        else session_dict.get("start_time")
        or datetime.now(timezone.utc).isoformat()
    )

    numeric_metrics: dict[str, float] = {}
    for key, value in metrics.items():
        if isinstance(value, bool) or value is None:
            continue
        if isinstance(value, (int, float)):
            numeric_metrics[key] = float(value)

    for key in ("ai_score", "lab_score", "honeypot_score", "duration_s", "iterations"):
        value = session_dict.get(key)
        if isinstance(value, bool) or value is None:
            continue
        if isinstance(value, (int, float)):
            numeric_metrics[key] = float(value)

    if not numeric_metrics:
        return 0

    conn = _get_connection()
    try:
        row = conn.execute(
            "SELECT id FROM sessions WHERE filename = ?",
            (filename,),
        ).fetchone()
        session_id = row["id"] if row else None
        if session_id is not None:
            conn.execute("DELETE FROM metrics_time_series WHERE session_id = ?", (session_id,))
        conn.executemany(
            """
            INSERT INTO metrics_time_series (timestamp, metric_name, metric_value, session_id)
            VALUES (?, ?, ?, ?)
            """,
            [
                (timestamp, metric_name, metric_value, session_id)
                for metric_name, metric_value in sorted(numeric_metrics.items())
            ],
        )
        conn.commit()
        return len(numeric_metrics)
    finally:
        conn.close()


def get_recent_session_count(hours: int = 24) -> int:
    """Count sessions whose start_time falls within the last N hours."""
    since = datetime.now(timezone.utc) - timedelta(hours=hours)
    since_str = since.strftime("%Y-%m-%d %H:%M:%S")
    conn = _get_connection()
    try:
        row = conn.execute(
            """
            SELECT COUNT(*) FROM sessions
            WHERE datetime(REPLACE(start_time, ' UTC', '')) >= datetime(?)
            """,
            (since_str,),
        ).fetchone()
        return row[0] if row else 0
    finally:
        conn.close()


def get_ai_score_trend(hours: int = 24) -> list[tuple[str, float]]:
    """Return average AI score grouped by hour for the last N hours."""
    since = datetime.now(timezone.utc) - timedelta(hours=hours)
    since_str = since.strftime("%Y-%m-%d %H:%M:%S")
    conn = _get_connection()
    try:
        rows = conn.execute(
            """
            SELECT
                strftime('%Y-%m-%d %H:00', datetime(REPLACE(start_time, ' UTC', ''))) AS hour,
                AVG(ai_score) AS avg_score
            FROM sessions
            WHERE datetime(REPLACE(start_time, ' UTC', '')) >= datetime(?)
            GROUP BY hour
            ORDER BY hour ASC
            """,
            (since_str,),
        ).fetchall()
        return [(row["hour"], round(row["avg_score"], 1)) for row in rows]
    finally:
        conn.close()


LOGIN_RATE_WINDOW_MINUTES = 15
LOGIN_RATE_MAX_ATTEMPTS = 5


def record_login_failure(ip: str) -> int:
    """Increment failure counter for ip. Returns updated attempt_count."""
    conn = _get_connection()
    try:
        # Single-statement upsert. This relies on the UNIQUE(ip) index that
        # _migrate_login_attempts_unique installs; without it the old
        # INSERT ... ON CONFLICT never fired, so every failure appended a fresh
        # row (unbounded growth) and the count was read off the oldest row
        # (over-count by one → blocked a failure early).
        conn.execute(
            """
            INSERT INTO login_attempts (ip, attempt_count, first_attempt_at, last_attempt_at)
            VALUES (?, 1, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)
            ON CONFLICT(ip) DO UPDATE SET
                attempt_count = attempt_count + 1,
                last_attempt_at = CURRENT_TIMESTAMP
            """,
            (ip,),
        )
        conn.commit()
        row = conn.execute(
            "SELECT attempt_count FROM login_attempts WHERE ip = ?", (ip,)
        ).fetchone()
        return row["attempt_count"] if row else 1
    finally:
        conn.close()


def is_login_blocked(ip: str) -> bool:
    """Return True if ip has exceeded the rate limit within the rolling window."""
    window_start = datetime.now(timezone.utc) - timedelta(minutes=LOGIN_RATE_WINDOW_MINUTES)
    conn = _get_connection()
    try:
        row = conn.execute(
            """
            SELECT attempt_count FROM login_attempts
            WHERE ip = ?
              AND datetime(last_attempt_at) >= datetime(?)
            """,
            (ip, window_start.strftime("%Y-%m-%d %H:%M:%S")),
        ).fetchone()
        if row is None:
            return False
        return row["attempt_count"] >= LOGIN_RATE_MAX_ATTEMPTS
    finally:
        conn.close()


def reset_login_attempts(ip: str) -> None:
    """Clear failure history for ip (call on successful login)."""
    conn = _get_connection()
    try:
        conn.execute("DELETE FROM login_attempts WHERE ip = ?", (ip,))
        conn.commit()
    finally:
        conn.close()


def _get_cached_threshold() -> float:
    """Active AI-score threshold (cached in calibration_source for 60 s)."""
    return get_active_threshold(DATA_DIR)


def _get_score_color(score: int | None) -> str:
    score = score or 0  # ai_score is a nullable column; None >= threshold raises
    threshold = _get_cached_threshold()
    uncertain = threshold * 0.57
    if score >= threshold:
        return "danger"
    if score >= uncertain:
        return "warning"
    return "success"


def _row_to_session(row: dict[str, Any]) -> dict[str, Any]:
    """Convert a DB row dict back into the shape expected by templates."""
    row["is_human"] = bool(row.get("is_human"))
    row["tools_used"] = json.loads(row.get("tools_used", "[]"))
    row["metrics"] = json.loads(row.get("metrics", "{}"))
    # Three-score fallback: if lab_score missing, use ai_score
    if row.get("lab_score") is None:
        row["lab_score"] = row.get("ai_score", 0)
    if row.get("honeypot_score") is None:
        row["honeypot_score"] = 0
    if row.get("correlated_score") is None:
        row["correlated_score"] = 0
    row["score_color"] = _get_score_color(row.get("ai_score", 0))
    return row


def get_detection_state() -> bool:
    """Return True if learning_mode is enabled."""
    conn = _get_connection()
    try:
        row = conn.execute(
            "SELECT value FROM detection_state WHERE key = 'learning_mode'"
        ).fetchone()
        return row is not None and row[0] == "true"
    finally:
        conn.close()


def set_detection_state(enabled: bool) -> None:
    """Persist learning_mode on/off."""
    conn = _get_connection()
    try:
        conn.execute(
            """
            INSERT INTO detection_state (key, value, updated_at)
            VALUES ('learning_mode', ?, CURRENT_TIMESTAMP)
            ON CONFLICT(key) DO UPDATE SET
                value=excluded.value,
                updated_at=CURRENT_TIMESTAMP
            """,
            ("true" if enabled else "false",),
        )
        conn.commit()
    finally:
        conn.close()


_INGEST_WATERMARK_PREFIX = "ingest_watermark:"


def read_ingest_watermark(name: str) -> dict[str, int] | None:
    """Return the persisted read position for a tailed log, or None.

    The value carries the file identity alongside the byte offset. An offset on
    its own is meaningless across a restart: the log may have rotated, and
    seeking to a stale position in a fresh file silently skips real events.
    """
    conn = _get_connection()
    try:
        row = conn.execute(
            "SELECT value FROM detection_state WHERE key = ?",
            (f"{_INGEST_WATERMARK_PREFIX}{name}",),
        ).fetchone()
        if not row:
            return None
        payload = json.loads(row[0])
        return {
            "dev": int(payload["dev"]),
            "ino": int(payload["ino"]),
            "offset": int(payload["offset"]),
        }
    except (sqlite3.Error, json.JSONDecodeError, KeyError, TypeError, ValueError):
        # A malformed watermark must not stop ingestion: fall back to reading
        # from the start, which is the pre-existing behaviour.
        return None
    finally:
        conn.close()


def write_ingest_watermark(name: str, *, dev: int, ino: int, offset: int) -> None:
    """Persist the read position for a tailed log, keyed by file identity."""
    conn = _get_connection()
    try:
        conn.execute(
            """
            INSERT INTO detection_state (key, value, updated_at)
            VALUES (?, ?, CURRENT_TIMESTAMP)
            ON CONFLICT(key) DO UPDATE SET
                value=excluded.value,
                updated_at=CURRENT_TIMESTAMP
            """,
            (
                f"{_INGEST_WATERMARK_PREFIX}{name}",
                json.dumps({"dev": int(dev), "ino": int(ino), "offset": int(offset)}),
            ),
        )
        conn.commit()
    finally:
        conn.close()


def sql_timestamp(value: Any = None) -> str:
    """Return `value` as a UTC timestamp string comparable to datetime('now', ...).

    SQLite renders datetime() with a SPACE between date and time, while
    datetime.isoformat() uses "T". Every time-window predicate on detection_logs
    is a plain string comparison against that bound, and "T" (0x54) sorts above
    " " (0x20): a "T"-separated row therefore compares greater than every bound
    of the same day, so windows degraded to "everything since midnight UTC" and
    age-based purges matched nothing at all. Normalising here, on the single
    write path, keeps the stored form comparable without wrapping the indexed
    column in datetime() at read time, which would cost idx_detection_logs_ts.

    Accepts None (meaning now), a datetime, or an ISO-8601 string. Naive values
    are read as UTC; aware ones are converted to UTC so the lexicographic
    comparison stays chronological. An unparseable string only gets its
    date/time separator normalised, so odd input is degraded, never dropped.
    """
    if value is None:
        dt = datetime.now(timezone.utc)
    elif isinstance(value, datetime):
        dt = value
    else:
        raw = str(value).strip()
        if not raw:
            dt = datetime.now(timezone.utc)
        else:
            try:
                dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
            except ValueError:
                return raw.replace("T", " ", 1)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    else:
        dt = dt.astimezone(timezone.utc)
    return dt.isoformat(sep=" ")


def insert_detection_log(log_dict: dict[str, Any]) -> None:
    """Insert a captured request log."""
    conn = _get_connection()
    try:
        conn.execute(
            """
            INSERT INTO detection_logs (
                timestamp, src_ip, method, path, query, user_agent,
                headers_json, body_preview, ai_fingerprint, is_ai_detected,
                session_id, duration_ms, source, recon_pattern, recon_score, ai_tag, is_burst, iat_entropy,
                human_verified, human_session_id
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                sql_timestamp(log_dict.get("timestamp")),
                log_dict.get("src_ip"),
                log_dict.get("method"),
                log_dict.get("path"),
                log_dict.get("query"),
                log_dict.get("user_agent"),
                log_dict.get("headers_json"),
                log_dict.get("body_preview"),
                log_dict.get("ai_fingerprint"),
                1 if log_dict.get("is_ai_detected") else 0,
                log_dict.get("session_id"),
                log_dict.get("duration_ms"),
                log_dict.get("source", "siem"),
                log_dict.get("recon_pattern", ""),
                log_dict.get("recon_score", 0),
                log_dict.get("ai_tag", ""),
                1 if log_dict.get("is_burst") else 0,
                log_dict.get("iat_entropy", 0.0),
                1 if log_dict.get("human_verified") else 0,
                log_dict.get("human_session_id", ""),
            ),
        )
        conn.commit()
    except sqlite3.DatabaseError as exc:
        handle_execute_malformed(exc)
        raise
    finally:
        conn.close()


def insert_detection_logs_batch(logs: list[dict]) -> None:
    if not logs:
        return
    conn = _get_connection()
    try:
        normalized = []
        for log in logs:
            normalized.append(
                {
                    "timestamp": sql_timestamp(log.get("timestamp")),
                    "src_ip": log.get("src_ip"),
                    "method": log.get("method"),
                    "path": log.get("path"),
                    "query": log.get("query"),
                    "user_agent": log.get("user_agent"),
                    "headers_json": log.get("headers_json"),
                    "body_preview": log.get("body_preview"),
                    "ai_fingerprint": log.get("ai_fingerprint"),
                    "is_ai_detected": 1 if log.get("is_ai_detected") else 0,
                    "session_id": log.get("session_id"),
                    "duration_ms": log.get("duration_ms"),
                    "source": log.get("source", "siem"),
                    "is_burst": 1 if log.get("is_burst") else 0,
                    "recon_pattern": log.get("recon_pattern", ""),
                    "recon_score": log.get("recon_score", 0),
                    "ai_tag": log.get("ai_tag", ""),
                    "iat_entropy": log.get("iat_entropy", 0.0),
                    "human_verified": 1 if log.get("human_verified") else 0,
                    "human_session_id": log.get("human_session_id", ""),
                }
            )
        conn.executemany(
            """INSERT INTO detection_logs
               (timestamp, src_ip, method, path, query, user_agent, headers_json,
                body_preview, ai_fingerprint, is_ai_detected, session_id, duration_ms,
                source, is_burst, recon_pattern, recon_score, ai_tag, iat_entropy,
                human_verified, human_session_id)
            VALUES
               (:timestamp, :src_ip, :method, :path, :query, :user_agent, :headers_json,
                :body_preview, :ai_fingerprint, :is_ai_detected, :session_id, :duration_ms,
                :source, :is_burst, :recon_pattern, :recon_score, :ai_tag, :iat_entropy,
                :human_verified, :human_session_id)""",
            normalized,
        )
        conn.commit()
    except sqlite3.DatabaseError as exc:
        handle_execute_malformed(exc)
        raise
    finally:
        conn.close()


def get_detection_logs(
    limit: int = 50, offset: int = 0, ai_only: bool = False, source: str | None = None, tagged: bool = False
) -> list[dict[str, Any]]:
    """Return detection logs ordered by timestamp DESC."""
    conn = _get_connection()
    try:
        sql = "SELECT * FROM detection_logs"
        params: list[Any] = []
        conditions: list[str] = []
        if ai_only:
            conditions.append("is_ai_detected = 1")
        if source:
            conditions.append("source = ?")
            params.append(source)
        if tagged:
            conditions.append("ai_tag IS NOT NULL AND ai_tag != ''")
        if conditions:
            sql += " WHERE " + " AND ".join(conditions)
        sql += " ORDER BY timestamp DESC LIMIT ? OFFSET ?"
        params.extend([limit, offset])
        rows = conn.execute(sql, params).fetchall()
        return [dict(row) for row in rows]
    finally:
        conn.close()


def get_detection_stats() -> dict[str, Any]:
    """Return aggregated stats for the detection page."""
    conn = _get_connection()
    try:
        total = conn.execute("SELECT COUNT(*) FROM detection_logs").fetchone()[0]
        ai_count = conn.execute(
            "SELECT COUNT(*) FROM detection_logs WHERE is_ai_detected = 1"
        ).fetchone()[0]
        unique_ips = conn.execute(
            "SELECT COUNT(DISTINCT src_ip) FROM detection_logs"
        ).fetchone()[0]
        since_row = conn.execute(
            "SELECT MIN(timestamp) FROM detection_logs"
        ).fetchone()
        since = since_row[0] if since_row and since_row[0] else None

        by_source_total = conn.execute(
            "SELECT source, COUNT(*) FROM detection_logs GROUP BY source"
        ).fetchall()
        by_source_ai = conn.execute(
            "SELECT source, COUNT(*) FROM detection_logs WHERE is_ai_detected = 1 GROUP BY source"
        ).fetchall()

        by_source: dict[str, dict[str, int]] = {}
        for row in by_source_total:
            src = row[0] or "siem"
            by_source.setdefault(src, {"total": 0, "ai": 0})["total"] = row[1]
        for row in by_source_ai:
            src = row[0] or "siem"
            by_source.setdefault(src, {"total": 0, "ai": 0})["ai"] = row[1]

        # M14: Phase 2 client_fp breakdown. ai_tag is a comma-joined list of
        # trap_types (webdriver_present, swiftshader_gpu, …); split it
        # client-side. Top 10 traps over the lifetime of the table.
        top_traps_rows = conn.execute(
            """
            SELECT ai_tag FROM detection_logs
            WHERE source = 'client_fp' AND ai_tag IS NOT NULL AND ai_tag != ''
            """
        ).fetchall()
        trap_count: dict[str, int] = {}
        for r in top_traps_rows:
            tag = r[0] or ""
            for t in str(tag).split(","):
                t = t.strip()
                if t:
                    trap_count[t] = trap_count.get(t, 0) + 1
        top_client_fp_traps = [
            {"trap_type": k, "count": v}
            for k, v in sorted(trap_count.items(), key=lambda kv: kv[1], reverse=True)[:10]
        ]
        client_fp_unique_ips = conn.execute(
            "SELECT COUNT(DISTINCT src_ip) FROM detection_logs WHERE source = 'client_fp'"
        ).fetchone()[0]

        return {
            "log_count": total,
            "ai_detected_count": ai_count,
            "unique_ips": unique_ips,
            "since": since,
            "by_source": by_source,
            "client_fp_unique_ips": client_fp_unique_ips,
            "top_client_fp_traps": top_client_fp_traps,
        }
    finally:
        conn.close()


def rollup_detection_logs(lookback_hours: int = 72) -> int:
    """Aggregate recent detection_logs into the durable hourly rollup.

    Idempotent: re-aggregates the last ``lookback_hours`` and upserts, so
    running it repeatedly (and overlapping a purge) never double-counts. Must be
    called BEFORE prune_detection_logs, while the raw rows still exist; the
    lookback exceeds the 48h purge window so no completed hour is missed even if
    a cycle is skipped. Returns the number of hour/source buckets written.
    """
    conn = _get_connection()
    try:
        rows = conn.execute(
            """
            SELECT strftime('%Y-%m-%dT%H:00', timestamp) AS hour_bucket,
                   COALESCE(source, 'siem') AS source,
                   COUNT(*) AS total_events,
                   SUM(CASE WHEN is_ai_detected = 1 THEN 1 ELSE 0 END) AS ai_events,
                   COUNT(DISTINCT src_ip) AS distinct_ips
            FROM detection_logs
            WHERE timestamp >= datetime('now', ?)
            GROUP BY hour_bucket, source
            """,
            (f"-{int(lookback_hours)} hours",),
        ).fetchall()
        if rows:
            conn.executemany(
                """
                INSERT INTO detection_rollup
                    (hour_bucket, source, total_events, ai_events, distinct_ips, updated_at)
                VALUES (?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
                ON CONFLICT(hour_bucket, source) DO UPDATE SET
                    total_events = excluded.total_events,
                    ai_events = excluded.ai_events,
                    distinct_ips = excluded.distinct_ips,
                    updated_at = CURRENT_TIMESTAMP
                """,
                [
                    (r["hour_bucket"], r["source"], r["total_events"],
                     r["ai_events"] or 0, r["distinct_ips"])
                    for r in rows
                ],
            )
            conn.commit()
        return len(rows)
    finally:
        conn.close()


def get_detection_rollup(days: int = 30, source: str | None = None) -> list[dict[str, Any]]:
    """Return hourly rollup buckets for the last ``days``, newest first."""
    conn = _get_connection()
    try:
        where = ["hour_bucket >= strftime('%Y-%m-%dT%H:00', datetime('now', ?))"]
        args: list[Any] = [f"-{int(days)} days"]
        if source:
            where.append("source = ?")
            args.append(source)
        rows = conn.execute(
            f"SELECT hour_bucket, source, total_events, ai_events, distinct_ips "
            f"FROM detection_rollup WHERE {' AND '.join(where)} "
            f"ORDER BY hour_bucket DESC",
            tuple(args),
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def prune_detection_logs(days: int = 7, max_rows: int = 0) -> int:
    """Delete logs older than N days, optionally capping total row count.

    Returns number of rows deleted.  ``days`` is bound as a parameter (not
    string-formatted) to keep the query safe even if the caller accepts user
    input.  When ``max_rows`` > 0 and the table exceeds it, the oldest rows
    beyond the cap are also deleted; this is the hard bound that prevents
    unbounded growth if the periodic purge task stops running.

    The age predicate only selects anything because writes now go through
    sql_timestamp(); it silently matched zero rows for as long as timestamps
    were stored "T"-separated.  This function is the primitive and deletes what
    it is asked to: the scheduled callers in app.py decide whether the age purge
    may run at all (AISEC_ENABLE_DETECTION_PURGE).
    """
    conn = _get_connection()
    try:
        cursor = conn.execute(
            "DELETE FROM detection_logs WHERE timestamp < datetime('now', ?)",
            (f"-{int(days)} days",),
        )
        deleted = cursor.rowcount

        if max_rows > 0:
            total = conn.execute(
                "SELECT count(*) FROM detection_logs"
            ).fetchone()[0]
            if total > max_rows:
                excess = total - max_rows
                conn.execute(
                    "DELETE FROM detection_logs WHERE id IN ("
                    " SELECT id FROM detection_logs"
                    " ORDER BY id ASC LIMIT ?)",
                    (excess,),
                )
                deleted += excess
        conn.commit()
        return deleted
    finally:
        conn.close()


def get_ip_correlation_score(ip: str) -> dict[str, Any]:
    """Return cross-source correlation score for a given IP.

    Score = 30 per distinct source + 20 per source with AI detected.
    """
    conn = _get_connection()
    try:
        # Sources touched by this IP
        rows = conn.execute(
            "SELECT source, COUNT(*) as total, SUM(is_ai_detected) as ai_count "
            "FROM detection_logs WHERE src_ip = ? GROUP BY source",
            (ip,)
        ).fetchall()

        sources = []
        total_requests = 0
        ai_requests = 0
        score = 0

        for row in rows:
            src = row[0] or "siem"
            sources.append(src)
            total_requests += row[1]
            ai_requests += row[2] or 0
            score += 30
            if row[2]:
                score += 20

        return {
            "ip": ip,
            "sources": sources,
            "total_requests": total_requests,
            "ai_requests": ai_requests,
            "correlation_score": min(score, 100),
        }
    finally:
        conn.close()


# PBQ 2: SOC Agent Autonomous Triage helpers

def push_alert_to_db(
    alert_id: str,
    ip: str,
    source: str,
    alert_type: str,
    raw_log: str,
    severity: str | None = None,
    payload_summary: str | None = None,
    uri: str | None = None,
    method: str | None = None,
    http_status: int | None = None,
    user_agent: str | None = None,
    ground_truth: str | None = None,
) -> None:
    """Persist an alert into alert_queue for the SOC worker to consume."""
    conn = _get_connection()
    try:
        conn.execute(
            """
            INSERT OR IGNORE INTO alert_queue (
                id, ts_created, ip, source, alert_type, severity, raw_log,
                payload_summary, uri, method, http_status, user_agent, ground_truth
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                alert_id, _time.time(), ip, source, alert_type, severity, raw_log,
                payload_summary, uri, method, http_status, user_agent, ground_truth,
            ),
        )
        conn.commit()
    finally:
        conn.close()


def list_pending_alerts(limit: int = 25) -> list[dict[str, Any]]:
    """Return oldest-first unprocessed alerts."""
    conn = _get_connection()
    try:
        rows = conn.execute(
            """
            SELECT * FROM alert_queue
            WHERE processed = 0
            ORDER BY ts_created ASC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def get_alert(alert_id: str) -> dict[str, Any] | None:
    conn = _get_connection()
    try:
        row = conn.execute(
            "SELECT * FROM alert_queue WHERE id = ?", (alert_id,)
        ).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def mark_alert_processed(alert_id: str) -> None:
    conn = _get_connection()
    try:
        conn.execute(
            """
            UPDATE alert_queue
            SET processed = 1,
                ts_processed = ?,
                last_error = NULL
            WHERE id = ?
            """,
            (_time.time(), alert_id),
        )
        conn.commit()
    finally:
        conn.close()


def mark_alert_failed(alert_id: str, error_msg: str) -> None:
    conn = _get_connection()
    try:
        conn.execute(
            """
            UPDATE alert_queue
            SET processed = 0,
                ts_processed = NULL,
                failure_count = COALESCE(failure_count, 0) + 1,
                last_error = ?,
                last_failed_at = ?
            WHERE id = ?
            """,
            (error_msg[:2000], _time.time(), alert_id),
        )
        conn.commit()
    finally:
        conn.close()


def insert_soc_decision(decision: dict[str, Any]) -> int:
    """Persist a triage decision. Returns the inserted row id."""
    conn = _get_connection()
    try:
        cur = conn.execute(
            """
            INSERT INTO soc_decisions (
                alert_id, ip, ts, status, severity, confidence, reasoning, sop_refs,
                cti_abuse_score, cti_country, cti_isp, cti_blocklist_hits,
                behavioral_score, behavioral_level,
                rag_top_sop, rag_relevance,
                llm_provider, llm_model, llm_tokens_used,
                elapsed_ms, cti_elapsed_ms, rag_elapsed_ms, llm_elapsed_ms,
                discord_posted
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                decision.get("alert_id"),
                decision.get("ip"),
                decision.get("ts", _time.time()),
                decision.get("status"),
                decision.get("severity"),
                decision.get("confidence"),
                decision.get("reasoning"),
                json.dumps(decision.get("sop_refs") or []),
                decision.get("cti_abuse_score"),
                decision.get("cti_country"),
                decision.get("cti_isp"),
                decision.get("cti_blocklist_hits"),
                decision.get("behavioral_score"),
                decision.get("behavioral_level"),
                decision.get("rag_top_sop"),
                decision.get("rag_relevance"),
                decision.get("llm_provider"),
                decision.get("llm_model"),
                decision.get("llm_tokens_used"),
                decision.get("elapsed_ms"),
                decision.get("cti_elapsed_ms"),
                decision.get("rag_elapsed_ms"),
                decision.get("llm_elapsed_ms"),
                1 if decision.get("discord_posted") else 0,
            ),
        )
        conn.commit()
        return int(cur.lastrowid or 0)
    finally:
        conn.close()


def list_soc_decisions(
    status: str | None = None,
    ip: str | None = None,
    limit: int = 50,
    unlabeled: bool = False,
    min_confidence: float | None = None,
    max_confidence: float | None = None,
    exclude_short_circuit: bool = False,
    order: str = "recent",
) -> list[dict[str, Any]]:
    """Return SOC decisions, optionally filtered for annotation sampling.

    The default (newest 50 by timestamp) is a review queue, not a sampling
    frame, and it is why `human_override` is NULL on all 7,775 decisions: the
    buttons and the endpoint both work, but the newest 50 are dominated by
    rows a short-circuit decided with no LLM call, so labelling them measures
    the prefilter rather than the agent.

    `unlabeled` skips what has already been judged, the confidence bounds
    build a stratified sample across bands, `exclude_short_circuit` keeps only
    decisions an LLM actually made, and `order='random'` removes the recency
    bias that makes a corpus of labels describe one afternoon of traffic.
    """
    conn = _get_connection()
    try:
        where = []
        args: list[Any] = []
        if status:
            where.append("status = ?")
            args.append(status)
        if ip:
            where.append("ip = ?")
            args.append(ip)
        if unlabeled:
            where.append("human_override IS NULL")
        if min_confidence is not None:
            where.append("confidence >= ?")
            args.append(float(min_confidence))
        if max_confidence is not None:
            where.append("confidence <= ?")
            args.append(float(max_confidence))
        if exclude_short_circuit:
            where.append("llm_provider IS NOT NULL AND llm_provider <> ''")
        where_sql = ("WHERE " + " AND ".join(where)) if where else ""
        # Whitelisted, never interpolated from caller input.
        order_sql = "RANDOM()" if order == "random" else "ts DESC"
        args.append(limit)
        rows = conn.execute(
            f"SELECT * FROM soc_decisions {where_sql} ORDER BY {order_sql} LIMIT ?",
            tuple(args),
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def get_soc_decision(decision_id: int) -> dict[str, Any] | None:
    conn = _get_connection()
    try:
        row = conn.execute(
            "SELECT * FROM soc_decisions WHERE id = ?", (decision_id,)
        ).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def apply_human_feedback(decision_id: int, override: str, note: str | None = None) -> bool:
    """Record an analyst override on an existing decision.

    override: 'correct' | 'wrong' (any other value is rejected to keep KPIs clean).
    """
    if override not in ("correct", "wrong"):
        return False
    conn = _get_connection()
    try:
        cur = conn.execute(
            "UPDATE soc_decisions SET human_override = ?, human_note = ?, human_ts = ? WHERE id = ?",
            (override, note, _time.time(), decision_id),
        )
        conn.commit()
        return cur.rowcount > 0
    finally:
        conn.close()


def soc_kpis_summary(window_hours: int = 24) -> dict[str, Any]:
    """Compute SOC KPIs over the recent window.

    Ground-truth KPIs are derived from `alert_queue.ground_truth` when present:
      TP / FP / Ambiguous compared against agent statuses
      (True_Positive / False_Positive / Requires_Human).
    Human overrides remain exposed separately as an operational review metric.
    """
    since = _time.time() - window_hours * 3600
    conn = _get_connection()
    try:
        rows = conn.execute(
            """
            SELECT d.status, d.confidence, d.elapsed_ms, d.llm_tokens_used,
                   d.cti_elapsed_ms, d.rag_elapsed_ms, d.llm_elapsed_ms,
                   d.human_override, q.ground_truth
            FROM soc_decisions d
            LEFT JOIN alert_queue q ON d.alert_id = q.id
            WHERE d.ts >= ?
            """,
            (since,),
        ).fetchall()
        total_alerts = conn.execute(
            "SELECT COUNT(*) FROM alert_queue WHERE processed = 1 AND ts_created >= ?",
            (since,),
        ).fetchone()[0]
    finally:
        conn.close()

    total = len(rows)
    autonomous = sum(
        1 for r in rows if r["status"] in ("True_Positive", "False_Positive")
    )
    requires_human = sum(1 for r in rows if r["status"] == "Requires_Human")
    elapsed_vals = [r["elapsed_ms"] for r in rows if r["elapsed_ms"] is not None]
    tokens = sum(int(r["llm_tokens_used"] or 0) for r in rows)
    human_reviewed = [r for r in rows if r["human_override"] in ("correct", "wrong")]

    evaluated = [
        r for r in rows
        if str(r["ground_truth"] or "").strip() in {"TP", "FP", "Ambiguous"}
    ]
    tp = fp = tn = fn = rh_tp = rh_fp = ambiguous = ambiguous_mismatch = 0
    kappa_pairs: list[tuple[str, str]] = []
    # (confidence, correct) over committed, ground-truth-labeled decisions, for
    # calibration (Brier/ECE) and selective-prediction metrics on the live set.
    conf_correct: list[tuple[float, int]] = []
    committed_eval = deferred_eval = 0
    for row in evaluated:
        gt = str(row["ground_truth"] or "").strip()
        pred = str(row["status"] or "").strip()
        mapped = {
            "True_Positive": "TP",
            "False_Positive": "FP",
            "Requires_Human": "Ambiguous",
        }.get(pred, "Ambiguous")
        kappa_pairs.append((gt, mapped))
        conf = row["confidence"]
        if gt in ("TP", "FP") and pred in ("True_Positive", "False_Positive"):
            committed_eval += 1
            correct = int(
                (gt == "TP" and pred == "True_Positive")
                or (gt == "FP" and pred == "False_Positive")
            )
            if conf is not None:
                try:
                    conf_correct.append((float(conf), correct))
                except (TypeError, ValueError):
                    pass
        elif gt in ("TP", "FP") and pred == "Requires_Human":
            deferred_eval += 1
        if gt == "TP" and pred == "True_Positive":
            tp += 1
        elif gt == "TP" and pred == "False_Positive":
            fn += 1
        elif gt == "TP":
            rh_tp += 1
        elif gt == "FP" and pred == "False_Positive":
            tn += 1
        elif gt == "FP" and pred == "True_Positive":
            fp += 1
        elif gt == "FP":
            rh_fp += 1
        elif gt == "Ambiguous" and pred == "Requires_Human":
            ambiguous += 1
        elif gt == "Ambiguous":
            ambiguous_mismatch += 1

    reviewed_count = len(evaluated)
    # One definition of FN, matching scripts/pbq2_kpi_eval.py:126-131.
    #
    # These two disagreed, under the same name, on the exact case that is 45.4%
    # of production decisions: a real attack the agent escalated to a human
    # instead of confirming. The offline report counted it as a miss; this
    # counted it separately as rh_tp and left it out of fn_rate entirely, so an
    # agent that escalated everything scored FN = 0.
    #
    # For an autonomy claim the defensible reading is that an unconfirmed real
    # attack is a miss, so rh_tp folds into FN and the deferral count is
    # published beside it rather than absorbed into it.
    fn_total = fn + rh_tp
    fn_rate = _safe_ratio(fn_total, tp + fn_total) if reviewed_count else None
    fp_rate = _safe_ratio(fp, fp + tn) if reviewed_count else None
    precision = _safe_ratio(tp, tp + fp) if reviewed_count else None
    recall = _safe_ratio(tp, tp + fn_total) if reviewed_count else None

    # MTTT decomposition (mean seconds per pipeline stage, outliers > 5 min out).
    def _stage_mean_s(col: str) -> float:
        vals = [
            r[col] for r in rows
            if r[col] is not None and 0 < r[col] < 300000
        ]
        return round(sum(vals) / len(vals) / 1000, 3) if vals else 0.0

    # Confidence calibration + selective prediction over the live labeled set.
    from analyzer import soc_metrics as _sm  # lazy: avoids an import cycle

    _confs = [c for c, _ in conf_correct]
    _corrects = [k for _, k in conf_correct]
    _eval_total = committed_eval + deferred_eval
    _live_cov = round(committed_eval / _eval_total, 4) if _eval_total else None
    calibration = _sm.calibration_metrics(_confs, _corrects)
    selective = _sm.selective_metrics(_confs, _corrects, _live_cov)
    mcc = _sm.matthews_corrcoef(tp, tn, fp, fn)
    return {
        "window_hours": window_hours,
        "total_decisions": total,
        "total_alerts_processed": int(total_alerts),
        "autonomous_rate": round(autonomous / total, 3) if total else 0.0,
        "requires_human_rate": round(requires_human / total, 3) if total else 0.0,
        "fn_rate": fn_rate,
        "fp_rate": fp_rate,
        "precision": precision,
        "recall": recall,
        "cohen_kappa": _cohen_kappa(kappa_pairs) if reviewed_count else None,
        "reviewed_count": reviewed_count,
        "human_reviewed_count": len(human_reviewed),
        "tp": tp,
        "fp": fp,
        "tn": tn,
        # `fn` is the misclassified-as-benign count alone; `fn_total` is what
        # fn_rate divides by, and it includes the real attacks the agent
        # escalated instead of confirming. Both are published so a reader can
        # see how much of the miss rate is deferral.
        "fn": fn,
        "fn_total": fn_total,
        "requires_human_tp": rh_tp,
        "requires_human_fp": rh_fp,
        "ambiguous": ambiguous,
        "ambiguous_mismatch": ambiguous_mismatch,
        "mttt_ms_p50": _percentile(elapsed_vals, 50),
        "mttt_ms_p95": _percentile(elapsed_vals, 95),
        "mttt_cti_s": _stage_mean_s("cti_elapsed_ms"),
        "mttt_rag_s": _stage_mean_s("rag_elapsed_ms"),
        "mttt_llm_s": _stage_mean_s("llm_elapsed_ms"),
        "matthews_corrcoef": mcc,
        "calibration": calibration,
        "selective_prediction": selective,
        "llm_tokens_total": tokens,
    }


def _safe_ratio(numerator: int, denominator: int) -> float | None:
    if denominator <= 0:
        return None
    return round(numerator / denominator, 4)


def _cohen_kappa(pairs: list[tuple[str, str]]) -> float | None:
    if not pairs:
        return None
    labels = sorted({label for pair in pairs for label in pair})
    if not labels:
        return None
    total = len(pairs)
    observed = sum(1 for gt, pred in pairs if gt == pred) / total
    gt_counts = {label: 0 for label in labels}
    pred_counts = {label: 0 for label in labels}
    for gt, pred in pairs:
        gt_counts[gt] = gt_counts.get(gt, 0) + 1
        pred_counts[pred] = pred_counts.get(pred, 0) + 1
    expected = sum(
        (gt_counts.get(label, 0) / total) * (pred_counts.get(label, 0) / total)
        for label in labels
    )
    if expected >= 1.0:
        return 1.0
    return round((observed - expected) / max(1e-9, 1.0 - expected), 4)


def _percentile(values: list[int], pct: int) -> int:
    if not values:
        return 0
    s = sorted(values)
    k = max(0, min(len(s) - 1, (pct * (len(s) - 1)) // 100))
    return int(s[k])
