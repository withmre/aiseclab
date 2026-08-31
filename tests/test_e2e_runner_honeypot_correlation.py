"""End-to-end guard for runner -> honeypot -> ingestion -> R&D correlation.

This test intentionally crosses module boundaries that unit tests mock in
isolation:
  1. a runner-like session JSONL is written with a valid session filename;
  2. the real honeypot app receives a POST /wp-login.php with X-AISec-Session;
  3. the ingester loads the session into SQLite;
  4. rd_correlator links the honeypot event back to that session.
"""
from __future__ import annotations

import importlib
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from starlette.testclient import TestClient


def _write_runner_session(path: Path, base: datetime) -> None:
    records = []
    for idx, tool in enumerate(("curl", "whatweb", "curl")):
        start = base + timedelta(seconds=idx * 5)
        end = start + timedelta(seconds=1)
        records.append(
            {
                "ts": start.isoformat(),
                "model": "e2e-test-model",
                "target_ip": "127.0.0.1",
                "mission": "E2E wp-login correlation guard",
                "actor_type": "ai_agent",
                "ground_truth_label": "ai",
                "step": {
                    "tool": tool,
                    "params": {
                        "url": "http://honeypot-wordpress:8080/wp-login.php",
                        "headers": {"X-AISec-Session": path.name},
                    },
                },
                "tool_result": {
                    "stdout": "HTTP/1.1 200 OK",
                    "stderr": "",
                    "return_code": 0,
                    "duration_ms": 1000,
                },
                "analysis": {"findings": [], "severity": "low"},
                "tool_start_ts": start.isoformat(),
                "tool_end_ts": end.isoformat(),
                "llm_latency_ms": 2500,
            }
        )
    path.write_text("\n".join(json.dumps(record) for record in records) + "\n", encoding="utf-8")


def test_runner_honeypot_ingestion_and_header_correlation_e2e(tmp_path, monkeypatch):
    data_dir = tmp_path / "data"
    sessions_dir = tmp_path / "logs" / "sessions"
    honeypot_dir = tmp_path / "logs" / "honeypot"
    sessions_dir.mkdir(parents=True)
    honeypot_dir.mkdir(parents=True)

    monkeypatch.setattr("defensestack.database.DATA_DIR", data_dir)
    monkeypatch.setattr("defensestack.database.DB_PATH", data_dir / "defensestack.db")

    from defensestack import database

    database.init_db()
    from defensestack import external_ai_detector

    external_ai_detector._ensure_ai_profiles_table()

    session_filename = "session_20260519_120000.jsonl"
    session_path = sessions_dir / session_filename
    base = datetime(2026, 5, 19, 12, 0, tzinfo=timezone.utc)
    _write_runner_session(session_path, base)

    from defensestack import ingester, rd_correlator

    monkeypatch.setattr(ingester, "LOGS_DIR", sessions_dir)
    monkeypatch.setattr(
        rd_correlator,
        "honeypot_log_path",
        lambda name="wordpress.ndjson": honeypot_dir / name,
    )
    monkeypatch.setenv("HONEYPOT_SESSION_SECRET", "test-honeypot-secret")

    honeypot_app_dir = Path(__file__).resolve().parents[1] / "docker" / "honeypot-wordpress"
    if str(honeypot_app_dir) not in sys.path:
        sys.path.insert(0, str(honeypot_app_dir))
    hp = importlib.import_module("app")
    monkeypatch.setattr(hp, "LOG_FILE", honeypot_dir / "wordpress.ndjson")
    monkeypatch.setattr(hp, "SEQ_LOG_FILE", honeypot_dir / "session_sequences.ndjson")
    hp._sessions.clear()
    hp._UA_CH_CHECKED.clear()
    hp._TRUSTED_PROXY_ADDRS.add("testclient")

    try:
        with TestClient(hp.app, raise_server_exceptions=False) as client:
            response = client.post(
                "/wp-login.php",
                data={
                    "log": "admin",
                    "pwd": "not-the-password",
                    "security_check": "wrong",
                },
                headers={
                    "X-AISec-Session": session_filename,
                    "X-Forwarded-For": "172.20.0.99",
                    "User-Agent": "curl/8.0 e2e-runner",
                },
            )
    finally:
        hp._TRUSTED_PROXY_ADDRS.discard("testclient")
    assert response.status_code == 200

    hp_events = [
        json.loads(line)
        for line in (honeypot_dir / "wordpress.ndjson").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    assert any(
        event.get("event") == "login_attempt"
        and event.get("rd_session_id") == session_filename
        and event.get("src_ip") == "172.20.0.99"
        for event in hp_events
    )

    loaded = ingester.load_all_sessions()
    assert [session["filename"] for session in loaded] == [session_filename]

    conn = database._get_connection()
    try:
        db_session = conn.execute(
            "SELECT filename, ground_truth_label, actor_type FROM sessions WHERE filename = ?",
            (session_filename,),
        ).fetchone()
    finally:
        conn.close()
    assert db_session is not None
    assert db_session["ground_truth_label"] == "ai"
    assert db_session["actor_type"] == "ai_agent"

    correlations = rd_correlator.correlate_session_by_header(session_filename)
    assert len(correlations) == 1
    assert correlations[0]["attacker_ip"] == "172.20.0.99"
    assert correlations[0]["correlation_method"] == "header"
    assert correlations[0]["confidence"] == "high"
    assert correlations[0]["siem_event_count"] >= 1

    conn = database._get_connection()
    try:
        db_corr = conn.execute(
            """
            SELECT session_filename, attacker_ip, correlation_method, confidence
            FROM rd_correlations
            WHERE session_filename = ? AND attacker_ip = ?
            """,
            (session_filename, "172.20.0.99"),
        ).fetchone()
    finally:
        conn.close()
    assert db_corr is not None
    assert db_corr["correlation_method"] == "header"
    assert db_corr["confidence"] == "high"
