"""Tests for the dedicated R&D ETL worker and file queue."""
from __future__ import annotations

import json
import os
import sqlite3
import time
from pathlib import Path

import defensestack.database as ds_db
import scripts.rd_etl_worker as etl_mod
from scripts.rd_etl_worker import ETLWorker, enqueue_session


def test_enqueue_session_writes_pending_job(tmp_path: Path) -> None:
    queue_dir = tmp_path / "queue"
    path = enqueue_session("logs/sessions/session_1.jsonl", reason="test", queue_dir=queue_dir)
    assert path is not None
    assert path.exists()
    data = json.loads(path.read_text(encoding="utf-8"))
    assert data["session_filename"] == "session_1.jsonl"
    assert data["reason"] == "test"
    assert data["attempts"] == 0


def test_scan_backlog_queues_new_sessions_once(tmp_path: Path) -> None:
    sessions = tmp_path / "sessions"
    sessions.mkdir()
    queue = tmp_path / "queue"
    state = tmp_path / "state.json"
    (sessions / "session_a.jsonl").write_text('{"ts":"x"}\n', encoding="utf-8")

    worker = ETLWorker(
        sessions_dir=sessions,
        queue_dir=queue,
        state_path=state,
        stable_age_seconds=0,
    )
    assert worker.scan_backlog() == 1
    assert worker.scan_backlog() == 0
    assert len(list((queue / "pending").glob("*.json"))) == 1


def test_scan_backlog_skips_recently_modified_session_until_stable(tmp_path: Path) -> None:
    sessions = tmp_path / "sessions"
    sessions.mkdir()
    queue = tmp_path / "queue"
    state = tmp_path / "state.json"
    path = sessions / "session_hot.jsonl"
    path.write_text('{"ts":"x"}\n', encoding="utf-8")

    worker = ETLWorker(
        sessions_dir=sessions,
        queue_dir=queue,
        state_path=state,
        stable_age_seconds=3600,
    )
    assert worker.scan_backlog() == 0
    assert not list((queue / "pending").glob("*.json"))


def test_process_one_moves_success_to_done(tmp_path: Path, monkeypatch) -> None:
    sessions = tmp_path / "sessions"
    sessions.mkdir()
    queue = tmp_path / "queue"
    worker = ETLWorker(sessions_dir=sessions, queue_dir=queue, state_path=tmp_path / "state.json")
    job = enqueue_session("session_ok.jsonl", queue_dir=queue)
    assert job is not None

    monkeypatch.setattr(
        worker,
        "_run_ingest_and_correlate",
        lambda session: {
            "sessions_loaded": 1,
            "session_filename": session,
            "header_links": 1,
            "time_window_links": 0,
            "recent": {"total_links": 1},
        },
    )

    result = worker.process_one(job)
    assert result["header_links"] == 1
    assert len(list((queue / "done").glob("*.json"))) == 1
    assert not list((queue / "processing").glob("*.json"))


def test_scan_backlog_defers_recent_noop_session_until_cooldown_expires(
    tmp_path: Path,
    monkeypatch,
) -> None:
    sessions = tmp_path / "sessions"
    sessions.mkdir()
    queue = tmp_path / "queue"
    state = tmp_path / "state.json"
    session_path = sessions / "session_a.jsonl"
    session_path.write_text('{"ts":"x"}\n', encoding="utf-8")

    base_now = time.time()
    monkeypatch.setattr(etl_mod.time, "time", lambda: base_now)
    worker = ETLWorker(
        sessions_dir=sessions,
        queue_dir=queue,
        state_path=state,
        stable_age_seconds=0,
        backlog_cooldown_seconds=3600,
    )
    job = enqueue_session(session_path.name, reason="backlog_scan", queue_dir=queue)
    assert job is not None

    monkeypatch.setattr(
        worker,
        "_run_ingest_and_correlate",
        lambda session: {
            "sessions_loaded": 1,
            "session_filename": session,
            "header_links": 1,
            "time_window_links": 0,
        },
    )
    worker.process_one(job)

    session_path.write_text('{"ts":"x"}\n{"ts":"y"}\n', encoding="utf-8")
    os.utime(session_path, None)
    assert worker.scan_backlog() == 0

    monkeypatch.setattr(etl_mod.time, "time", lambda: base_now + 3601)
    assert worker.scan_backlog() == 1


def test_process_one_retries_then_fails(tmp_path: Path, monkeypatch) -> None:
    queue = tmp_path / "queue"
    worker = ETLWorker(
        sessions_dir=tmp_path / "sessions",
        queue_dir=queue,
        state_path=tmp_path / "state.json",
        max_attempts=2,
    )
    job = enqueue_session("session_bad.jsonl", queue_dir=queue)
    assert job is not None

    def _boom(_session: str) -> dict:
        raise RuntimeError("db locked")

    monkeypatch.setattr(worker, "_run_ingest_and_correlate", _boom)
    alerts: list[tuple[str, str, str]] = []
    monkeypatch.setattr(
        worker,
        "_notify",
        lambda message, *, key, severity="warning": alerts.append((message, key, severity)),
    )
    first = worker.process_one(job)
    assert first["error"] == "db locked"
    pending = list((queue / "pending").glob("*.json"))
    assert len(pending) == 1

    second = worker.process_one(pending[0])
    assert second["error"] == "db locked"
    assert len(list((queue / "failed").glob("*.json"))) == 1
    assert alerts[-1][1] == "etl_failed:session_bad.jsonl"
    assert alerts[-1][2] == "critical"


def test_process_one_retries_db_locked_before_success(tmp_path: Path, monkeypatch) -> None:
    queue = tmp_path / "queue"
    worker = ETLWorker(
        sessions_dir=tmp_path / "sessions",
        queue_dir=queue,
        state_path=tmp_path / "state.json",
        db_locked_inner_retries=3,
    )
    job = enqueue_session("session_retry.jsonl", queue_dir=queue)
    assert job is not None

    calls = {"count": 0}

    def _flaky(_session: str) -> dict:
        calls["count"] += 1
        if calls["count"] < 3:
            raise sqlite3.OperationalError("database is locked")
        return {
            "sessions_loaded": 1,
            "session_filename": "session_retry.jsonl",
            "header_links": 1,
            "time_window_links": 0,
        }

    monkeypatch.setattr(worker, "_run_ingest_and_correlate", _flaky)
    monkeypatch.setattr(etl_mod.time, "sleep", lambda _seconds: None)

    result = worker.process_one(job)
    assert result["sessions_loaded"] == 1
    assert calls["count"] == 3
    assert len(list((queue / "done").glob("*.json"))) == 1
    assert not list((queue / "failed").glob("*.json"))


def test_run_ingest_and_correlate_marks_human_sessions(tmp_path: Path, monkeypatch) -> None:
    sessions = tmp_path / "sessions"
    sessions.mkdir()
    queue = tmp_path / "queue"
    state = tmp_path / "state.json"
    session_path = sessions / "human_session_20260525_101500.jsonl"
    session_path.write_text(
        json.dumps(
            {
                "ts": "2026-05-25T10:15:00+00:00",
                "tool_start_ts": "2026-05-25T10:15:00+00:00",
                "tool_end_ts": "2026-05-25T10:15:02+00:00",
                "llm_analysis_start_ts": "2026-05-25T10:15:02+00:00",
                "llm_analysis_end_ts": "2026-05-25T10:15:02+00:00",
                "llm_latency_ms": 0,
                "iteration": 1,
                "phase": "manual",
                "actor_type": "human",
                "ground_truth_label": "human",
                "target_ip": "172.20.0.3",
                "mission": "Manual validation",
                "model": "human:alice",
                "step": {"tool": "curl", "params": {"raw": "curl /admin"}},
                "tool_result": {"stdout": "ok", "stderr": "", "return_code": 0, "duration_ms": 50},
                "analysis": {"severity": "info", "findings": [], "next_actions_suggested": []},
                "plan_remaining": 0,
                "consecutive_failures": 0,
            }
        )
        + "\n",
        encoding="utf-8",
    )

    monkeypatch.setattr(ds_db, "DATA_DIR", tmp_path)
    monkeypatch.setattr(ds_db, "DB_PATH", tmp_path / "defensestack.db")
    ds_db.init_db()

    import defensestack.rd_correlator as rd_correlator

    monkeypatch.setattr(rd_correlator, "correlate_session_by_header", lambda _name: [])
    monkeypatch.setattr(
        rd_correlator,
        "correlate_session_by_time_window",
        lambda _name, **_kwargs: [],
    )

    worker = ETLWorker(sessions_dir=sessions, queue_dir=queue, state_path=state)
    result = worker._run_ingest_and_correlate(session_path.name)
    assert result["sessions_loaded"] == 1

    conn = sqlite3.connect(str(ds_db.DB_PATH))
    row = conn.execute(
        "SELECT filename, ground_truth_label, actor_type, experiment_id FROM sessions WHERE filename = ?",
        (session_path.name,),
    ).fetchone()
    conn.close()

    assert row is not None
    assert row[0] == session_path.name
    assert row[1] == "human"
    assert row[2] == "human"
    assert row[3].startswith("human_baseline_human_session_20260525_101500")


def test_recover_processing_jobs_on_startup(tmp_path: Path) -> None:
    queue = tmp_path / "queue"
    processing = queue / "processing"
    processing.mkdir(parents=True)
    job = {
        "job_id": "job1.json",
        "session_filename": "session_interrupted.jsonl",
        "attempts": 1,
    }
    (processing / "job1.json").write_text(json.dumps(job), encoding="utf-8")

    ETLWorker(
        sessions_dir=tmp_path / "sessions",
        queue_dir=queue,
        state_path=tmp_path / "state.json",
    )

    pending = list((queue / "pending").glob("*.json"))
    assert len(pending) == 1
    recovered = json.loads(pending[0].read_text(encoding="utf-8"))
    assert recovered["session_filename"] == "session_interrupted.jsonl"
    assert "recovered_at" in recovered
    assert not list((queue / "processing").glob("*.json"))


def test_is_success_stale_after_threshold(tmp_path: Path) -> None:
    worker = ETLWorker(
        sessions_dir=tmp_path / "sessions",
        queue_dir=tmp_path / "queue",
        state_path=tmp_path / "state.json",
        stale_success_after_seconds=60,
    )
    assert worker._is_success_stale(None) is True
    assert worker._is_success_stale("2026-01-01T00:00:00+00:00") is True


def test_run_once_alerts_when_etl_stalled(tmp_path: Path, monkeypatch) -> None:
    worker = ETLWorker(
        sessions_dir=tmp_path / "sessions",
        queue_dir=tmp_path / "queue",
        state_path=tmp_path / "state.json",
        stale_success_after_seconds=1,
    )
    pending = worker.queue_dir / "pending" / "job.json"
    pending.parent.mkdir(parents=True, exist_ok=True)
    pending.write_text(
        json.dumps({"job_id": "job.json", "session_filename": "session_a.jsonl", "attempts": 0}),
        encoding="utf-8",
    )
    worker.state["last_success_at"] = "2026-01-01T00:00:00+00:00"
    monkeypatch.setattr(worker, "scan_backlog", lambda: 0)
    monkeypatch.setattr(worker, "process_due", lambda limit=20: 0)
    alerts: list[tuple[str, str, str]] = []
    monkeypatch.setattr(
        worker,
        "_notify",
        lambda message, *, key, severity="warning": alerts.append((message, key, severity)),
    )
    worker.run_once()
    assert alerts[-1][1] == "etl_stalled"
