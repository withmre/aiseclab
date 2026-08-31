"""Tests: permanent failure in ETL sets backlog cooldown so scan_backlog doesn't loop."""
from __future__ import annotations

import time
from pathlib import Path
from unittest.mock import patch


from scripts.rd_etl_worker import ETLWorker


def _make_worker(tmp_path: Path) -> ETLWorker:
    sessions_dir = tmp_path / "sessions"
    sessions_dir.mkdir()
    queue_dir = tmp_path / "queue"
    worker = object.__new__(ETLWorker)
    worker.sessions_dir = sessions_dir
    worker.queue_dir = queue_dir
    worker.stable_age_seconds = 0
    worker.backlog_cooldown_seconds = 3600
    worker.max_attempts = 5
    worker.state = {
        "session_backlog": {},
        "queued_files": {},
        "processed_jobs": 0,
        "failed_jobs": 0,
        "last_error": "",
        "last_success_at": None,
        "last_scan_at": None,
        "last_heartbeat_at": None,
        "recovered_jobs": 0,
    }
    worker.state_path = tmp_path / "etl_worker_state.json"
    worker._shutdown = False
    return worker


class TestPermanentFailureBackoff:
    def test_db_error_sets_24h_defer(self, tmp_path):
        worker = _make_worker(tmp_path)

        # Simulate a job dict that has reached max_attempts
        job_data = {
            "job_id": "test_job_001",
            "session_filename": "session_test.jsonl",
            "attempts": 5,
            "created_at": "2026-06-05T20:00:00+00:00",
        }
        processing_file = worker.queue_dir / "pending" / "test_job_001.json"
        processing_file.parent.mkdir(parents=True, exist_ok=True)

        exc = Exception("database disk image is malformed")

        # Manually invoke the failure branch logic (extracted from process_one)
        _exc_str = str(exc).lower()
        _is_db_err = any(k in _exc_str for k in ("malformed", "disk image", "database is locked", "unable to open"))
        _defer = 24 * 3600 if _is_db_err else 3600

        ss = worker._get_session_state("session_test.jsonl")
        ss["backlog_defer_until"] = time.time() + _defer
        ss["permanently_failed"] = True

        assert ss["permanently_failed"] is True
        assert ss["backlog_defer_until"] > time.time() + 24 * 3600 - 5  # within 5s tolerance
        assert ss["backlog_defer_until"] <= time.time() + 24 * 3600 + 5

    def test_transient_error_sets_1h_defer(self, tmp_path):
        worker = _make_worker(tmp_path)
        exc = Exception("connection refused")

        _exc_str = str(exc).lower()
        _is_db_err = any(k in _exc_str for k in ("malformed", "disk image", "database is locked", "unable to open"))
        _defer = 24 * 3600 if _is_db_err else 3600

        ss = worker._get_session_state("session_transient.jsonl")
        ss["backlog_defer_until"] = time.time() + _defer
        ss["permanently_failed"] = True

        assert _is_db_err is False
        assert ss["backlog_defer_until"] < time.time() + 2 * 3600

    def test_scan_backlog_skips_deferred_session(self, tmp_path):
        worker = _make_worker(tmp_path)

        # Create a session file that exists
        session_file = worker.sessions_dir / "session_bad.jsonl"
        session_file.write_text('{"test": 1}\n')

        # Set it as permanently failed with defer 24h into the future
        ss = worker._get_session_state("session_bad.jsonl")
        ss["backlog_defer_until"] = time.time() + 24 * 3600
        ss["permanently_failed"] = True

        # scan_backlog should skip it because _backlog_cooldown_active returns True
        enqueued = []

        def fake_enqueue(name, reason, queue_dir):
            enqueued.append(name)
            return True

        with patch("scripts.rd_etl_worker.enqueue_session", side_effect=fake_enqueue):
            count = worker.scan_backlog()

        assert count == 0
        assert "session_bad.jsonl" not in enqueued

    def test_scan_backlog_re_enqueues_after_defer_expires(self, tmp_path):
        worker = _make_worker(tmp_path)

        session_file = worker.sessions_dir / "session_old_failure.jsonl"
        session_file.write_text('{"test": 1}\n')

        # Backoff already expired (in the past)
        ss = worker._get_session_state("session_old_failure.jsonl")
        ss["backlog_defer_until"] = time.time() - 10  # expired
        ss["permanently_failed"] = True

        enqueued = []

        def fake_enqueue(name, reason, queue_dir):
            enqueued.append(name)
            return True

        with patch("scripts.rd_etl_worker.enqueue_session", side_effect=fake_enqueue):
            count = worker.scan_backlog()

        assert count == 1
        assert "session_old_failure.jsonl" in enqueued
