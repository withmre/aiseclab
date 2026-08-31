"""Tests for defensestack.experiment_manager."""
from __future__ import annotations

import pytest

from pathlib import Path

from defensestack.experiment_manager import (
    SCENARIO_KPI_MATRIX,
    attach_session,
    complete_experiment,
    create_experiment,
    expire_stale_experiments,
    fail_experiment,
    get_experiment,
    get_scenario_ignored_metrics,
    get_scenario_kpi_matrix,
    get_scenario_relevant_metrics,
    list_experiments,
    record_metric,
    start_experiment,
)


class TestCreateExperiment:
    def test_create_minimal(self, tmp_path, monkeypatch):
        monkeypatch.setattr("defensestack.experiment_manager._get_connection", lambda: _tmp_db_conn(tmp_path))
        eid = create_experiment("ai_agent", "recon_wp", "ai", model="gpt-4", provider="openai")
        assert eid.startswith("exp_")

    def test_create_invalid_actor_type(self, tmp_path, monkeypatch):
        monkeypatch.setattr("defensestack.experiment_manager._get_connection", lambda: _tmp_db_conn(tmp_path))
        with pytest.raises(ValueError, match="actor_type"):
            create_experiment("invalid", "recon_wp", "ai")

    def test_create_invalid_scenario(self, tmp_path, monkeypatch):
        monkeypatch.setattr("defensestack.experiment_manager._get_connection", lambda: _tmp_db_conn(tmp_path))
        with pytest.raises(ValueError, match="scenario"):
            create_experiment("ai_agent", "invalid_scenario", "ai")

    def test_create_invalid_ground_truth(self, tmp_path, monkeypatch):
        monkeypatch.setattr("defensestack.experiment_manager._get_connection", lambda: _tmp_db_conn(tmp_path))
        with pytest.raises(ValueError, match="ground_truth_label"):
            create_experiment("ai_agent", "recon_wp", "maybe_ai")

    def test_create_expected_detection_validation(self, tmp_path, monkeypatch):
        monkeypatch.setattr("defensestack.experiment_manager._get_connection", lambda: _tmp_db_conn(tmp_path))
        with pytest.raises(ValueError, match="expected_detection"):
            create_experiment("ai_agent", "recon_wp", "ai", expected_detection="maybe")


class TestLifecycle:
    def test_start_and_complete(self, tmp_path, monkeypatch):
        monkeypatch.setattr("defensestack.experiment_manager._get_connection", lambda: _tmp_db_conn(tmp_path))
        eid = create_experiment("human", "recon_wp", "human")
        start_experiment(eid)
        attach_session(eid, "session_20260101_120000.jsonl")
        complete_experiment(eid)
        exp = get_experiment(eid)
        assert exp is not None
        assert exp["status"] == "completed"
        assert exp["session_filename"] == "session_20260101_120000.jsonl"

    def test_fail_experiment(self, tmp_path, monkeypatch):
        monkeypatch.setattr("defensestack.experiment_manager._get_connection", lambda: _tmp_db_conn(tmp_path))
        eid = create_experiment("ai_agent", "mcp_probe", "ai")
        fail_experiment(eid, "api_timeout")
        exp = get_experiment(eid)
        assert exp["status"] == "failed"
        assert "api_timeout" in (exp["notes"] or "")

    def test_expire_stale_experiments(self, tmp_path, monkeypatch):
        monkeypatch.setattr("defensestack.experiment_manager._get_connection", lambda: _tmp_db_conn(tmp_path))
        eid = create_experiment("human", "mixed", "human")
        start_experiment(eid)
        conn = _tmp_db_conn(tmp_path)
        conn.execute(
            "UPDATE experiments SET started_at = ?, status = 'running' WHERE experiment_id = ?",
            ("2026-01-01T00:00:00+00:00", eid),
        )
        conn.commit()
        conn.close()
        expired = expire_stale_experiments(max_age_hours=1)
        assert expired == 1
        exp = get_experiment(eid)
        assert exp["status"] == "failed"
        assert "GC_ORPHAN" in (exp["notes"] or "")

    def test_get_nonexistent(self, tmp_path, monkeypatch):
        monkeypatch.setattr("defensestack.experiment_manager._get_connection", lambda: _tmp_db_conn(tmp_path))
        assert get_experiment("exp_does_not_exist") is None


class TestMetrics:
    def test_record_and_retrieve(self, tmp_path, monkeypatch):
        monkeypatch.setattr("defensestack.experiment_manager._get_connection", lambda: _tmp_db_conn(tmp_path))
        eid = create_experiment("ai_agent", "login_bruteforce", "ai")
        record_metric(eid, "actions_per_minute", 25.5, source="lab")
        record_metric(eid, "backoff_regularity", 0.3, source="honeypot")
        exp = get_experiment(eid)
        assert len(exp["metrics"]) == 2
        names = {m["name"] for m in exp["metrics"]}
        assert names == {"actions_per_minute", "backoff_regularity"}


class TestListExperiments:
    def test_filter_by_actor(self, tmp_path, monkeypatch):
        monkeypatch.setattr("defensestack.experiment_manager._get_connection", lambda: _tmp_db_conn(tmp_path))
        create_experiment("ai_agent", "recon_wp", "ai")
        create_experiment("human", "recon_wp", "human")
        create_experiment("scanner", "xmlrpc", "unknown")
        ai_only = list_experiments(actor_type="ai_agent")
        assert len(ai_only) == 1
        assert ai_only[0]["actor_type"] == "ai_agent"

    def test_filter_by_scenario(self, tmp_path, monkeypatch):
        monkeypatch.setattr("defensestack.experiment_manager._get_connection", lambda: _tmp_db_conn(tmp_path))
        create_experiment("ai_agent", "recon_wp", "ai")
        create_experiment("ai_agent", "mcp_probe", "ai")
        recon = list_experiments(scenario="recon_wp")
        assert len(recon) == 1
        assert recon[0]["scenario"] == "recon_wp"

    def test_pagination(self, tmp_path, monkeypatch):
        monkeypatch.setattr("defensestack.experiment_manager._get_connection", lambda: _tmp_db_conn(tmp_path))
        for i in range(5):
            create_experiment("ai_agent", "recon_wp", "ai")
        page = list_experiments(limit=2, offset=0)
        assert len(page) == 2


class TestScenarioKpiMatrix:
    def test_matrix_contains_known_scenarios(self):
        assert "mcp_probe" in SCENARIO_KPI_MATRIX
        assert "login_bruteforce" in SCENARIO_KPI_MATRIX

    def test_get_scenario_kpi_matrix(self):
        matrix = get_scenario_kpi_matrix("mcp_probe")
        assert matrix["llm_signature"] == "very_strong"
        assert matrix["burstiness"] == "weak"

    def test_get_scenario_relevant_metrics(self):
        relevant = get_scenario_relevant_metrics("mcp_probe", min_strength="medium")
        assert "llm_signature" in relevant
        assert "burstiness" not in relevant  # weak < medium

    def test_get_scenario_ignored_metrics(self):
        ignored = get_scenario_ignored_metrics("recon_wp")
        assert "mean_llm_latency_ms" in ignored

    def test_unknown_scenario_returns_empty(self):
        assert get_scenario_kpi_matrix("unknown") == {}
        assert get_scenario_relevant_metrics("unknown") == []


# ── Helper ────────────────────────────────────────────────────────────

import sqlite3


def _tmp_db_conn(tmp_path: Path) -> sqlite3.Connection:
    """Return a fresh SQLite connection using a temp DB."""
    db_path = tmp_path / "test_defensestack.db"
    conn = sqlite3.connect(str(db_path), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    # Create minimal schema for experiments
    conn.executescript(
        """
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
        CREATE TABLE IF NOT EXISTS experiment_metrics (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            experiment_id TEXT NOT NULL,
            metric_name TEXT NOT NULL,
            metric_value REAL,
            metric_source TEXT DEFAULT 'lab',
            recorded_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
        """
    )
    conn.commit()
    return conn
