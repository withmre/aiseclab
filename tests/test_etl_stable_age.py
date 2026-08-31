"""Tests: ETL stable_age_seconds default=300 and scan_backlog mtime skipping."""
from __future__ import annotations

import time
from pathlib import Path
from unittest.mock import patch


from scripts.rd_etl_worker import ETLWorker


def _make_worker(tmp_path: Path, stable_age: int = 300) -> ETLWorker:
    sessions_dir = tmp_path / "sessions"
    sessions_dir.mkdir()
    worker = object.__new__(ETLWorker)
    worker.sessions_dir = sessions_dir
    worker.queue_dir = tmp_path / "queue"
    worker.state_path = tmp_path / "state.json"
    worker.stable_age_seconds = stable_age
    worker.backlog_cooldown_seconds = 3600
    worker.state = {"session_backlog": {}, "queued_files": {}}
    return worker


class TestDefaultStableAge:
    def test_default_stable_age_is_300(self, tmp_path):
        """ETLWorker constructor default must be 300s (not 120s)."""
        import inspect
        sig = inspect.signature(ETLWorker.__init__)
        default = sig.parameters["stable_age_seconds"].default
        assert default == 300, f"Expected 300, got {default}"

    def test_cli_default_is_300(self):
        """The argparse --stable-age default must be 300 (via RD_ETL_STABLE_AGE env var default)."""
        import inspect
        import scripts.rd_etl_worker as etl_mod
        src = inspect.getsource(etl_mod)
        assert '"300"' in src or "'300'" in src, \
            "CLI --stable-age default should reference '300'"


class TestScanBacklogMtimeSkip:
    def test_recent_file_skipped(self, tmp_path):
        """Session file modified < stable_age_seconds ago must be skipped."""
        worker = _make_worker(tmp_path, stable_age=300)

        session = worker.sessions_dir / "session_new.jsonl"
        session.write_text('{"test":1}\n')
        # mtime is now (just created) → age < 300s → should be skipped

        enqueued = []

        def fake_enqueue(name, reason, queue_dir):
            enqueued.append(name)
            return True

        with patch("scripts.rd_etl_worker.enqueue_session", side_effect=fake_enqueue):
            count = worker.scan_backlog()

        assert count == 0
        assert "session_new.jsonl" not in enqueued

    def test_old_file_processed(self, tmp_path):
        """Session file with mtime > stable_age_seconds ago must be enqueued."""
        worker = _make_worker(tmp_path, stable_age=5)  # 5s threshold for test speed

        session = worker.sessions_dir / "session_old.jsonl"
        session.write_text('{"test":1}\n')

        # Backdate mtime by 10 seconds
        old_time = time.time() - 10
        import os
        os.utime(str(session), (old_time, old_time))

        enqueued = []

        def fake_enqueue(name, reason, queue_dir):
            enqueued.append(name)
            return True

        with patch("scripts.rd_etl_worker.enqueue_session", side_effect=fake_enqueue):
            count = worker.scan_backlog()

        assert count == 1
        assert "session_old.jsonl" in enqueued

    def test_300s_threshold_gates_large_active_sessions(self, tmp_path):
        """With 300s threshold, a session modified 120s ago (old threshold) is still skipped."""
        worker = _make_worker(tmp_path, stable_age=300)

        session = worker.sessions_dir / "session_active.jsonl"
        session.write_text('{"test":1}\n' * 100)

        # Set mtime to 120s ago (would have passed old 120s threshold)
        t = time.time() - 120
        import os
        os.utime(str(session), (t, t))

        enqueued = []

        def fake_enqueue(name, reason, queue_dir):
            enqueued.append(name)
            return True

        with patch("scripts.rd_etl_worker.enqueue_session", side_effect=fake_enqueue):
            count = worker.scan_backlog()

        assert count == 0, "Session modified 120s ago must still be skipped with 300s threshold"
