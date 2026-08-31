"""Tests for scripts.etl_human_sessions — ingestion of human JSONL into sessions table."""
from __future__ import annotations

import json
import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from scripts.etl_human_sessions import _normalize_human_metadata


def _make_human_jsonl(path: Path) -> None:
    """Write a minimal valid human_session_*.jsonl (two records)."""
    records = [
        {
            "ts": "2026-07-11T10:00:00Z",
            "model": "human:analyst1",
            "target_ip": "172.20.0.3",
            "mission": "Manual DVWA assessment",
            "step": {"step": 1, "tool": "manual", "action": "nmap -sV 172.20.0.3"},
        },
        {
            "ts": "2026-07-11T10:05:00Z",
            "model": "human:analyst1",
            "target_ip": "172.20.0.3",
            "mission": "Manual DVWA assessment",
            "step": {"step": 2, "tool": "manual", "action": "sqlmap -u ..."},
        },
    ]
    with path.open("w", encoding="utf-8") as fh:
        for r in records:
            fh.write(json.dumps(r) + "\n")


def test_normalize_sets_human_labels():
    raw = {"model": "human:analyst1", "iterations": 10}
    result = _normalize_human_metadata("human_session_test.jsonl", raw)
    assert result["is_human"] is True
    assert result["actor_type"] == "human"
    assert result["ground_truth_label"] == "human"
    assert "human_baseline_" in result["experiment_id"]
    # The labels go in actor_type / ground_truth_label. The scores are NOT
    # overwritten with 0 here: writing the known answer into the scored column
    # is what made the dashboard's own ROC card circular, and it hid the fact
    # that the two real human sessions score 11 and 23 against a threshold of 13.
    assert "ai_score" not in result
    assert "score_label" not in result


def test_normalize_preserves_existing_experiment_id():
    raw = {"model": "human:analyst1", "experiment_id": "custom_exp_001"}
    result = _normalize_human_metadata("human_session_test.jsonl", raw)
    assert result["experiment_id"] == "custom_exp_001"


def test_ingest_human_session_missing_file(tmp_path):
    from scripts.etl_human_sessions import ingest_human_session

    result = ingest_human_session(tmp_path / "nonexistent.jsonl")
    assert result["status"] == "missing"
    assert result["metrics_written"] == 0


def test_ingest_human_session_valid(tmp_path, monkeypatch):
    """End-to-end ingestion of a valid human JSONL into a temp DB."""
    from defensestack import ingester
    from scripts import etl_human_sessions

    session_path = tmp_path / "human_session_test_valid.jsonl"
    _make_human_jsonl(session_path)

    # Point the ingester and DB at temp paths to avoid touching the real DB.
    monkeypatch.setattr(ingester, "LOGS_DIR", tmp_path)
    monkeypatch.setattr("defensestack.database.DB_PATH", tmp_path / "test.db")
    monkeypatch.setattr("defensestack.database.DB_PATH", tmp_path / "test.db", raising=False)

    # Ensure the full schema (including created_at and all columns) exists.
    from defensestack.database import init_db

    init_db()

    result = etl_human_sessions.ingest_human_session(session_path)
    assert result["status"] == "ingested"
    assert result["iterations"] >= 1
