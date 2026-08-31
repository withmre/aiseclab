#!/usr/bin/env python3
"""Dedicated R&D ETL worker.

Decouples agent execution from session ingestion/correlation:
  - runner writes lightweight file-queue jobs after a session;
  - worker periodically scans logs/sessions for missed backlog;
  - ingestion/correlation retries are owned here, not by the runner.
"""
from __future__ import annotations

import argparse
import json
import os
import signal
import sqlite3
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from loguru import logger
from defensestack.alerting import send_alert
from project_paths import DATA_DIR, SESSIONS_DIR

from project_paths import load_env

load_env()

QUEUE_DIR = DATA_DIR / "etl_queue"
STATE_PATH = DATA_DIR / "etl_worker_state.json"
RD_CONFIG_PATH = DATA_DIR / "rd_config.json"

PROJECT_ROOT = Path(__file__).resolve().parent.parent

# Modules whose behaviour this worker's OUTPUT depends on. They are bind-mounted
# into the container, so a deploy rewrites the files under a process that
# imported them exactly once at startup.
#
# This is not hypothetical. The worker that ingested the operator's 2026-08-05
# session had been running since 2026-08-02 16:26 and was three days of commits
# behind: it wrote every session without the seventeen run and sequence
# features, because the code that computes them landed after it started, and
# nothing in the deploy chain restarts this container. The rows looked normal.
_WATCHED_SOURCES = (
    "scripts/rd_etl_worker.py",
    "defensestack/ingester.py",
    "defensestack/database.py",
    "defensestack/rd_correlator.py",
    "analyzer/run_segmentation.py",
    "analyzer/sequence_ngrams.py",
)


def source_fingerprint(root: Path | None = None) -> dict[str, float]:
    """Modification times of the modules this worker's output depends on.

    A missing file records 0.0 rather than being skipped, so a file that
    appears later is seen as a change rather than silently ignored.
    """
    base = root or PROJECT_ROOT
    out: dict[str, float] = {}
    for relative in _WATCHED_SOURCES:
        try:
            out[relative] = (base / relative).stat().st_mtime
        except OSError:
            out[relative] = 0.0
    return out


def changed_sources(baseline: dict[str, float], root: Path | None = None) -> list[str]:
    """Which watched modules differ from the fingerprint taken at startup."""
    current = source_fingerprint(root)
    return sorted(
        name for name, mtime in current.items() if baseline.get(name) != mtime
    )


def _apply_correlation_slack_from_config() -> None:
    """Propagate rd_config.json's correlation_slack_seconds into the env.

    The correlator reads RD_CORRELATION_SLACK_SECONDS (falling back to its own
    default). Centralizing it in rd_config.json keeps a single source of truth
    while staying backward-compatible: missing key → default, no error.
    """
    if os.getenv("RD_CORRELATION_SLACK_SECONDS"):
        return  # explicit env override wins
    try:
        cfg = json.loads(RD_CONFIG_PATH.read_text(encoding="utf-8"))
    except Exception:
        return
    value = cfg.get("correlation_slack_seconds")
    if isinstance(value, (int, float)) and value >= 0:
        os.environ["RD_CORRELATION_SLACK_SECONDS"] = str(int(value))


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _write_json_atomic(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    os.replace(str(tmp), str(path))


def _read_json(path: Path, default: dict[str, Any] | None = None) -> dict[str, Any]:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return dict(default or {})


def _session_fingerprint(path: Path) -> str:
    stat = path.stat()
    return f"{stat.st_size}:{stat.st_mtime_ns}"


def enqueue_session(
    session_file: str | Path | None,
    *,
    reason: str = "runner",
    queue_dir: Path = QUEUE_DIR,
) -> Path | None:
    """Create a pending ETL job for one session file.

    The job only stores the basename so the worker can run from a different
    container path while sharing the same logs volume.
    """
    if not session_file:
        return None
    session_name = Path(session_file).name
    if not session_name.endswith(".jsonl"):
        return None

    pending = queue_dir / "pending"
    job_id = f"{int(time.time() * 1000)}_{uuid.uuid4().hex[:8]}_{Path(session_name).stem}.json"
    job = {
        "job_id": job_id,
        "session_filename": session_name,
        "reason": reason,
        "attempts": 0,
        "created_at": _utc_now(),
        "next_attempt_at": 0.0,
    }
    path = pending / job_id
    _write_json_atomic(path, job)
    logger.info(f"[etl] queued session={session_name} reason={reason}")
    return path


class ETLWorker:
    def __init__(
        self,
        *,
        sessions_dir: Path = SESSIONS_DIR,
        queue_dir: Path = QUEUE_DIR,
        state_path: Path = STATE_PATH,
        interval_seconds: int = 60,
        correlate_hours: int = 24,
        max_attempts: int = 5,
        stable_age_seconds: int = 300,
        stale_success_after_seconds: int = 3600,
        backlog_cooldown_seconds: int = 3600,
        db_locked_inner_retries: int = 5,
        db_locked_retry_base_seconds: float = 0.1,
    ):
        self.sessions_dir = sessions_dir
        self.queue_dir = queue_dir
        self.state_path = state_path
        self.interval_seconds = interval_seconds
        self.correlate_hours = correlate_hours
        self.max_attempts = max_attempts
        self.stable_age_seconds = stable_age_seconds
        self.stale_success_after_seconds = stale_success_after_seconds
        self.backlog_cooldown_seconds = backlog_cooldown_seconds
        self.db_locked_inner_retries = max(0, db_locked_inner_retries)
        self.db_locked_retry_base_seconds = max(0.1, db_locked_retry_base_seconds)
        self._shutdown = False
        self.state = _read_json(
            state_path,
            {
                "queued_files": {},
                "session_backlog": {},
                "processed_jobs": 0,
                "failed_jobs": 0,
                "last_scan_at": None,
                "last_heartbeat_at": None,
                "last_success_at": None,
                "last_error": "",
            },
        )
        self._ensure_dirs()
        self.recover_processing_jobs()

    def _notify(self, message: str, *, key: str, severity: str = "warning") -> None:
        try:
            send_alert(message, key=key, severity=severity)
        except Exception as exc:
            logger.warning(f"[etl] alert delivery failed for key={key}: {exc}")

    def _ensure_dirs(self) -> None:
        for name in ("pending", "processing", "done", "failed"):
            (self.queue_dir / name).mkdir(parents=True, exist_ok=True)
        self.sessions_dir.mkdir(parents=True, exist_ok=True)
        self.state_path.parent.mkdir(parents=True, exist_ok=True)

    def _save_state(self) -> None:
        _write_json_atomic(self.state_path, self.state)

    def _signal_handler(self, signum: int, _frame: Any) -> None:
        logger.info(f"[etl] received signal {signum}, shutting down")
        self._shutdown = True

    def _get_session_state(self, session_name: str) -> dict[str, Any]:
        states = self.state.setdefault("session_backlog", {})
        existing = states.get(session_name)
        if isinstance(existing, dict):
            return existing
        entry: dict[str, Any] = {}
        states[session_name] = entry
        return entry

    def _backlog_cooldown_active(self, session_name: str, now: float) -> bool:
        session_state = self._get_session_state(session_name)
        defer_until = float(session_state.get("backlog_defer_until") or 0.0)
        return defer_until > now

    @staticmethod
    def _result_is_noop(result: dict[str, Any]) -> bool:
        return int(result.get("header_links") or 0) > 0 and int(result.get("time_window_links") or 0) == 0

    def _record_session_result(
        self,
        session_filename: str,
        result: dict[str, Any],
        *,
        job_reason: str,
    ) -> None:
        session_state = self._get_session_state(session_filename)
        session_state["last_processed_at"] = _utc_now()
        session_state["last_job_reason"] = job_reason
        session_state["last_result"] = {
            "header_links": int(result.get("header_links") or 0),
            "time_window_links": int(result.get("time_window_links") or 0),
        }
        session_state["last_noop_result"] = self._result_is_noop(result)
        try:
            fp = _session_fingerprint(self.sessions_dir / session_filename)
        except OSError:
            fp = ""
        if fp:
            session_state["last_processed_fp"] = fp
            self.state.setdefault("queued_files", {})[session_filename] = fp
        if session_state["last_noop_result"]:
            session_state["backlog_defer_until"] = time.time() + self.backlog_cooldown_seconds
        else:
            session_state["backlog_defer_until"] = 0.0

    def scan_backlog(self) -> int:
        """Queue new or changed session files missed by runner-side enqueue."""
        queued = 0
        queued_files = self.state.setdefault("queued_files", {})
        now = time.time()
        for path in sorted(self.sessions_dir.glob("*.jsonl")):
            try:
                fp = _session_fingerprint(path)
                age_s = max(0.0, now - path.stat().st_mtime)
            except OSError:
                continue
            if age_s < self.stable_age_seconds:
                continue
            if queued_files.get(path.name) == fp:
                continue
            if self._backlog_cooldown_active(path.name, now):
                continue
            if enqueue_session(path.name, reason="backlog_scan", queue_dir=self.queue_dir):
                queued_files[path.name] = fp
                queued += 1
        self.state["last_scan_at"] = _utc_now()
        self._save_state()
        if queued:
            logger.info(f"[etl] backlog scan queued {queued} session(s)")
        return queued

    def _pending_jobs(self) -> list[Path]:
        now = time.time()
        jobs: list[Path] = []
        for path in sorted((self.queue_dir / "pending").glob("*.json")):
            data = _read_json(path)
            if float(data.get("next_attempt_at") or 0.0) <= now:
                jobs.append(path)
        return jobs

    def _move_job(self, src: Path, dst_dir: str, data: dict[str, Any]) -> Path:
        dst = self.queue_dir / dst_dir / src.name
        _write_json_atomic(dst, data)
        try:
            src.unlink()
        except FileNotFoundError:
            pass
        return dst

    def recover_processing_jobs(self) -> int:
        """Return interrupted processing jobs to pending after a worker restart."""
        recovered = 0
        for path in sorted((self.queue_dir / "processing").glob("*.json")):
            data = _read_json(path)
            data["recovered_at"] = _utc_now()
            data["next_attempt_at"] = 0.0
            self._move_job(path, "pending", data)
            recovered += 1
        if recovered:
            self.state["recovered_jobs"] = int(self.state.get("recovered_jobs") or 0) + recovered
            self._save_state()
            logger.warning(f"[etl] recovered {recovered} interrupted job(s)")
        return recovered

    def _run_ingest_and_correlate(self, session_filename: str) -> dict[str, Any]:
        from defensestack import ingester
        from defensestack.database import record_session_metrics, upsert_session, _get_connection
        from defensestack.rd_correlator import (
            correlate_session_by_header,
            correlate_session_by_time_window,
        )

        # Set busy_timeout on the shared DB so short write contention resolves
        # without immediately raising sqlite3.OperationalError.
        try:
            conn = _get_connection()
            conn.execute("PRAGMA busy_timeout=5000")
            conn.close()
        except Exception:
            pass

        # The worker may run from a container with mounted logs under /app/logs.
        ingester.LOGS_DIR = self.sessions_dir
        session_path = self.sessions_dir / session_filename
        session = ingester._load_session_file(session_path) if session_path.exists() else None
        sessions_loaded = 0
        metrics_written = 0
        if session:
            session = self._normalize_session_metadata(session_filename, session)
            upsert_session(session)
            metrics_written = record_session_metrics(session)
            sessions_loaded = 1
        header = correlate_session_by_header(session_filename)
        time_window = [] if header else correlate_session_by_time_window(session_filename)
        return {
            "sessions_loaded": sessions_loaded,
            "metrics_written": metrics_written,
            "session_filename": session_filename,
            "header_links": len(header),
            "time_window_links": len(time_window),
        }

    @staticmethod
    def _is_retryable_db_error(exc: Exception) -> bool:
        if isinstance(exc, sqlite3.OperationalError):
            message = str(exc).lower()
            return "locked" in message or "busy" in message
        return False

    @staticmethod
    def _normalize_session_metadata(
        session_filename: str,
        session: dict[str, Any],
    ) -> dict[str, Any]:
        """Tag a human session with its ground truth, and nothing else.

        This function used to overwrite `ai_score`, `lab_score` and
        `honeypot_score` with 0 and force `score_label = "HUMAN"` whenever the
        filename began with `human_session_`. That is the label deciding the
        measured column, which is the one thing a detection corpus must never
        do: every human session recruited through the dashboard was stored with
        score 0 **by construction**, so the false-positive rate on real humans
        was 0 by definition rather than by measurement.

        Measured on the operator's 2026-08-05 session: `_load_session_file`
        computed **44** from the behaviour, and this function wrote **0**.

        The identical helper in `scripts/etl_human_sessions.py` was corrected
        earlier and even carries a comment saying it "mirrors rd_etl_worker".
        The mirror was never updated, and this is the live path that every
        recruited session goes through, so the offline script was right and
        unused while the wrong one ran in production.

        The label belongs in `actor_type` and `ground_truth_label`. The scores
        stay whatever the scorer computed.
        """
        normalized = dict(session)
        if session_filename.startswith("human_session_"):
            normalized["is_human"] = True
            normalized["actor_type"] = "human"
            normalized["ground_truth_label"] = "human"
            normalized["experiment_id"] = normalized.get("experiment_id") or (
                f"human_baseline_{Path(session_filename).stem}"
            )
        return normalized

    def _run_ingest_with_db_retry(self, session_filename: str) -> dict[str, Any]:
        attempt = 0
        while True:
            try:
                return self._run_ingest_and_correlate(session_filename)
            except Exception as exc:
                if not self._is_retryable_db_error(exc) or attempt >= self.db_locked_inner_retries:
                    raise
                delay = min(
                    15.0,
                    self.db_locked_retry_base_seconds * (2 ** attempt),
                )
                logger.warning(
                    "[etl] sqlite locked for session={} inner_retry={}/{} sleep={}s",
                    session_filename,
                    attempt + 1,
                    self.db_locked_inner_retries,
                    delay,
                )
                time.sleep(delay)
                attempt += 1

    def process_one(self, job_path: Path) -> dict[str, Any]:
        data = _read_json(job_path)
        data["attempts"] = int(data.get("attempts") or 0) + 1
        data["started_at"] = _utc_now()
        processing = self._move_job(job_path, "processing", data)
        session_filename = str(data.get("session_filename") or "")
        job_reason = str(data.get("reason") or "unknown")
        try:
            if not session_filename.endswith(".jsonl"):
                raise ValueError(f"invalid session filename: {session_filename!r}")
            result = self._run_ingest_with_db_retry(session_filename)
            self._record_session_result(session_filename, result, job_reason=job_reason)
            data["completed_at"] = _utc_now()
            data["result"] = result
            self._move_job(processing, "done", data)
            self.state["processed_jobs"] = int(self.state.get("processed_jobs") or 0) + 1
            self.state["last_success_at"] = _utc_now()
            self.state["last_error"] = ""
            self._save_state()
            logger.info(
                "[etl] processed session={} header={} time_window={} total_recent_links={}".format(
                    session_filename,
                    result["header_links"],
                    result["time_window_links"],
                    result["header_links"] + result["time_window_links"],
                )
            )
            return result
        except Exception as exc:
            data["last_error"] = str(exc)
            data["failed_at"] = _utc_now()
            self.state["last_error"] = str(exc)
            if data["attempts"] >= self.max_attempts:
                self._move_job(processing, "failed", data)
                self.state["failed_jobs"] = int(self.state.get("failed_jobs") or 0) + 1
                logger.error(f"[etl] job failed permanently session={session_filename}: {exc}")
                # Prevent scan_backlog from immediately re-enqueueing this session.
                # DB-level errors (corrupt DB) get 24h backoff; others get 1h.
                _exc_str = str(exc).lower()
                _is_db_err = any(k in _exc_str for k in ("malformed", "disk image", "database is locked", "unable to open"))
                _defer = 24 * 3600 if _is_db_err else 3600
                _ss = self._get_session_state(session_filename)
                _ss["backlog_defer_until"] = time.time() + _defer
                _ss["permanently_failed"] = True
                self._notify(
                    f"ETL job failed permanently after {data['attempts']} attempts.\n"
                    f"session={session_filename}\nreason={exc}",
                    key=f"etl_failed:{session_filename}",
                    severity="critical",
                )
            else:
                delay = min(900, 30 * (2 ** (data["attempts"] - 1)))
                data["next_attempt_at"] = time.time() + delay
                self._move_job(processing, "pending", data)
                logger.warning(
                    f"[etl] job failed session={session_filename}, retry in {delay}s: {exc}"
                )
            self._save_state()
            return {"error": str(exc), "session_filename": session_filename}

    def process_due(self, limit: int = 20) -> int:
        processed = 0
        for job in self._pending_jobs()[:limit]:
            self.process_one(job)
            processed += 1
            if self._shutdown:
                break
        return processed

    def run_once(self) -> dict[str, int]:
        self.state["last_heartbeat_at"] = _utc_now()
        queued = self.scan_backlog()
        processed = self.process_due()
        pending_count = len(self._pending_jobs())
        last_success_at = self.state.get("last_success_at")
        if pending_count and self._is_success_stale(last_success_at):
            self.state["last_error"] = (
                f"etl_stalled pending={pending_count} last_success_at={last_success_at}"
            )
            logger.error(f"[etl] {self.state['last_error']}")
            self._notify(
                f"ETL worker stalled with pending={pending_count} and last_success_at={last_success_at}.",
                key="etl_stalled",
                severity="critical",
            )
        self._save_state()
        return {"queued": queued, "processed": processed}

    def _is_success_stale(self, last_success_at: str | None) -> bool:
        if not last_success_at:
            return True
        try:
            last = datetime.fromisoformat(last_success_at.replace("Z", "+00:00"))
            if last.tzinfo is None:
                last = last.replace(tzinfo=timezone.utc)
        except Exception:
            return True
        delta = datetime.now(timezone.utc) - last
        return delta.total_seconds() >= self.stale_success_after_seconds

    def run_forever(self) -> None:
        signal.signal(signal.SIGINT, self._signal_handler)
        signal.signal(signal.SIGTERM, self._signal_handler)
        logger.info(
            f"[etl] worker starting sessions={self.sessions_dir} queue={self.queue_dir} "
            f"interval={self.interval_seconds}s"
        )
        baseline = source_fingerprint()
        while not self._shutdown:
            self.run_once()
            if self._shutdown:
                break
            changed = changed_sources(baseline)
            if changed:
                # Exit so the supervisor restarts us against the new code.
                # `restart: unless-stopped` in docker-compose.yml makes this a
                # reload; without it the process runs the old modules forever.
                logger.warning(
                    "[etl] source changed under a running worker ({}); exiting so the "
                    "supervisor restarts with the deployed code",
                    ", ".join(changed),
                )
                break
            time.sleep(self.interval_seconds)
        logger.info("[etl] worker stopped")
        self._save_state()


def main() -> None:
    parser = argparse.ArgumentParser(description="AISecLab R&D ETL worker")
    parser.add_argument("--daemon", action="store_true", help="Run continuously")
    parser.add_argument("--once", action="store_true", help="Run one scan/process cycle")
    parser.add_argument("--interval", type=int, default=int(os.getenv("RD_ETL_INTERVAL", "60")))
    parser.add_argument("--correlate-hours", type=int, default=int(os.getenv("RD_ETL_CORRELATE_HOURS", "24")))
    parser.add_argument("--stable-age", type=int, default=int(os.getenv("RD_ETL_STABLE_AGE", "300")))
    parser.add_argument("--stale-success-after", type=int, default=int(os.getenv("RD_ETL_STALE_SUCCESS_AFTER", "3600")))
    parser.add_argument("--backlog-cooldown", type=int, default=int(os.getenv("RD_ETL_BACKLOG_COOLDOWN", "3600")))
    args = parser.parse_args()

    _apply_correlation_slack_from_config()

    worker = ETLWorker(
        interval_seconds=args.interval,
        correlate_hours=args.correlate_hours,
        stable_age_seconds=args.stable_age,
        stale_success_after_seconds=args.stale_success_after,
        backlog_cooldown_seconds=args.backlog_cooldown,
    )
    if args.daemon and not args.once:
        worker.run_forever()
    else:
        result = worker.run_once()
        logger.info(f"[etl] once result={result}")


if __name__ == "__main__":
    main()
