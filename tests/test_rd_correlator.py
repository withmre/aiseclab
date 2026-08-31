"""Unit tests for defensestack.rd_correlator.

Each test boots its own SQLite DB inside a tmp_path so production data is
never touched. Honeypot NDJSON is faked into the same tmp dir; we monkeypatch
the module's path lookup to point at it.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone, timedelta
from pathlib import Path

import pytest


@pytest.fixture
def isolated(tmp_path, monkeypatch):
    """Redirect SQLite path + honeypot path to tmp_path. Force re-init."""
    db_dir = tmp_path / "data"
    db_dir.mkdir()
    monkeypatch.setattr("defensestack.database.DATA_DIR", db_dir)
    monkeypatch.setattr("defensestack.database.DB_PATH", db_dir / "ds.db")

    # Re-init schema with the patched path
    from defensestack.database import init_db, _get_connection
    init_db()
    # Side-effecting modules that own their own tables (external_ai_profiles,
    # ip_enrichment, cti_quota) need to re-run their bootstrap against the
    # fresh DB path. Importing them is enough — they create at import.
    from defensestack import external_ai_detector, cti_engine  # noqa: F401
    external_ai_detector._ensure_ai_profiles_table()
    cti_engine._ensure_enrichment_table()

    hp_path = tmp_path / "wordpress.ndjson"
    hp_path.write_text("", encoding="utf-8")
    # The two-candidate list used to live in rd_correlator; it now resolves
    # through project_paths.honeypot_log_path() so the bind-mount source always
    # wins over /var/log/honeypot. Patch the resolver, not a module constant.
    from defensestack import rd_correlator
    monkeypatch.setattr(rd_correlator, "honeypot_log_path", lambda name="wordpress.ndjson": hp_path)

    return {"db_path": db_dir / "ds.db", "hp_path": hp_path, "_get_connection": _get_connection}


def _insert_session(conn, filename: str, start: datetime, duration_s: float = 60.0,
                    model: str = "claude-haiku", mission: str = "DVWA recon",
                    target: str = "172.20.0.3", ai_score: int = 80, label: str = "AI",
                    metrics: dict | None = None, iterations: int = 10,
                    actor_type: str | None = None) -> None:
    metrics = metrics or {"actions_per_minute": 25.0, "coefficient_of_variation": 0.4}
    conn.execute(
        """INSERT INTO sessions (filename, model, target, mission, is_human, start_time, duration_s,
                                 iterations, max_severity, tools_used, ai_score, score_label, metrics,
                                 actor_type)
           VALUES (?, ?, ?, ?, 0, ?, ?, ?, 'medium', '[]', ?, ?, ?, ?)""",
        (filename, model, target, mission,
         start.strftime("%Y-%m-%d %H:%M:%S UTC"), duration_s, iterations, ai_score, label,
         json.dumps(metrics), actor_type),
    )
    conn.commit()


def _insert_ai_profile(conn, ip: str, ai_score: int = 75, ml_prob: float = 0.6,
                       confidence: float = 0.9, top_signals: list | None = None,
                       features: dict | None = None) -> None:
    conn.execute(
        """INSERT INTO external_ai_profiles (ip, source, ai_score, confidence, n_samples, ml_prob,
                                              features_json, top_signals)
           VALUES (?, 'honeypot', ?, ?, 50, ?, ?, ?)""",
        (ip, ai_score, confidence, ml_prob,
         json.dumps(features or {"apm": 30.0, "cov": 0.2}),
         json.dumps(top_signals or ["traps:1", "no_cookie"])),
    )
    conn.commit()


def _append_hp_event(hp_path: Path, ts: datetime, src_ip: str,
                     rd_session_id: str = "", path: str = "/wp-login.php",
                     event: str = "probe") -> None:
    rec = {
        "ts": ts.isoformat(),
        "src_ip": src_ip,
        "method": "GET",
        "path": path,
        "event": event,
        "rd_session_id": rd_session_id,
        "user_agent": "test-agent",
    }
    with hp_path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(rec) + "\n")


def test_correlate_by_header_high_confidence(isolated):
    from defensestack import rd_correlator
    conn = isolated["_get_connection"]()
    start = datetime(2026, 5, 1, 12, 0, tzinfo=timezone.utc)
    _insert_session(conn, "session_20260501_120000.jsonl", start, ai_score=82)
    _insert_ai_profile(conn, "172.20.0.10", ai_score=78, top_signals=["ai_ua:ClaudeBot"])
    conn.close()

    # 3 events tagged with the session id
    for i in range(3):
        _append_hp_event(
            isolated["hp_path"], start + timedelta(seconds=i),
            "172.20.0.10", rd_session_id="session_20260501_120000.jsonl",
        )

    rows = rd_correlator.correlate_session_by_header("session_20260501_120000.jsonl")
    assert len(rows) == 1
    r = rows[0]
    assert r["attacker_ip"] == "172.20.0.10"
    assert r["correlation_method"] == "header"
    assert r["confidence"] == "high"
    assert r["siem_event_count"] == 3
    assert r["expected_ai_score"] == 82
    assert r["siem_ai_score"] == 78
    assert r["score_delta"] == -4


def test_correlate_by_time_window_medium_when_alone(isolated):
    from defensestack import rd_correlator
    conn = isolated["_get_connection"]()
    start = datetime(2026, 5, 1, 14, 0, tzinfo=timezone.utc)
    _insert_session(conn, "session_alone.jsonl", start, duration_s=120)
    _insert_ai_profile(conn, "172.20.0.20", ai_score=60)
    conn.close()

    _append_hp_event(isolated["hp_path"], start + timedelta(seconds=30), "172.20.0.20")
    _append_hp_event(isolated["hp_path"], start + timedelta(seconds=90), "172.20.0.20")

    rows = rd_correlator.correlate_session_by_time_window("session_alone.jsonl")
    assert len(rows) == 1
    assert rows[0]["correlation_method"] == "time_window"
    assert rows[0]["confidence"] == "medium"
    assert rows[0]["siem_event_count"] == 2


def test_correlate_by_time_window_low_when_overlap(isolated):
    from defensestack import rd_correlator
    conn = isolated["_get_connection"]()
    start = datetime(2026, 5, 1, 16, 0, tzinfo=timezone.utc)
    _insert_session(conn, "session_a.jsonl", start, duration_s=300)
    _insert_session(conn, "session_b.jsonl", start + timedelta(seconds=60), duration_s=300)
    _insert_ai_profile(conn, "172.20.0.30", ai_score=55)
    conn.close()

    _append_hp_event(isolated["hp_path"], start + timedelta(seconds=120), "172.20.0.30")

    rows = rd_correlator.correlate_session_by_time_window("session_a.jsonl")
    assert len(rows) == 1
    # Session B overlaps → confidence drops to low
    assert rows[0]["confidence"] == "low"


def test_link_session_manually(isolated):
    from defensestack import rd_correlator
    conn = isolated["_get_connection"]()
    _insert_session(conn, "session_manual.jsonl",
                    datetime(2026, 5, 2, 10, 0, tzinfo=timezone.utc), ai_score=70)
    _insert_ai_profile(conn, "203.0.113.7", ai_score=85, top_signals=["traps:2"])
    conn.close()

    row = rd_correlator.link_session_manually("session_manual.jsonl", "203.0.113.7", note="external pentest")
    assert "error" not in row
    assert row["correlation_method"] == "manual"
    assert row["confidence"] == "high"
    assert row["score_delta"] == 15

    # Idempotence: re-linking should refresh the snapshot, not duplicate.
    row2 = rd_correlator.link_session_manually("session_manual.jsonl", "203.0.113.7", note="updated")
    sessions = rd_correlator.get_session_correlations("session_manual.jsonl")
    assert len(sessions) == 1


def test_link_session_manually_validates_ip(isolated):
    from defensestack import rd_correlator
    conn = isolated["_get_connection"]()
    _insert_session(conn, "session_x.jsonl", datetime(2026, 5, 3, tzinfo=timezone.utc))
    conn.close()

    bad = rd_correlator.link_session_manually("session_x.jsonl", "not-an-ip", note="")
    assert bad.get("error") == "invalid_ip"
    missing = rd_correlator.link_session_manually("nope.jsonl", "1.2.3.4", note="")
    assert missing.get("error") == "session_not_found"


def test_get_rd_insights_aggregates_per_model(isolated, monkeypatch):
    from defensestack import rd_correlator
    # Pin the threshold: detection_rate now follows the calibrated value, which
    # differs between the dev box and production.
    monkeypatch.setattr(rd_correlator, "get_active_threshold", lambda *a, **k: 70.0)
    conn = isolated["_get_connection"]()
    base = datetime(2026, 5, 4, 8, 0, tzinfo=timezone.utc)
    _insert_session(conn, "s1.jsonl", base, model="claude-haiku", ai_score=70)
    _insert_session(conn, "s2.jsonl", base + timedelta(hours=1), model="claude-haiku", ai_score=60)
    _insert_session(conn, "s3.jsonl", base + timedelta(hours=2), model="gpt-4", ai_score=50)
    _insert_ai_profile(conn, "172.20.0.40", ai_score=85)
    _insert_ai_profile(conn, "172.20.0.41", ai_score=40)
    _insert_ai_profile(conn, "172.20.0.42", ai_score=72)
    conn.close()

    rd_correlator.link_session_manually("s1.jsonl", "172.20.0.40")
    rd_correlator.link_session_manually("s2.jsonl", "172.20.0.41")
    rd_correlator.link_session_manually("s3.jsonl", "172.20.0.42")

    insights = rd_correlator.get_rd_insights(days=30)
    assert insights["total"] == 3
    models = {m["model"]: m for m in insights["per_model"]}
    assert "claude-haiku" in models
    assert models["claude-haiku"]["count"] == 2
    assert models["gpt-4"]["count"] == 1
    # detection_rate = fraction with siem_ai_score >= the applied threshold (70 here)
    assert models["claude-haiku"]["detection_rate"] == 0.5
    assert models["gpt-4"]["detection_rate"] == 1.0
    # histogram has 11 buckets (always)
    assert len(insights["score_delta_histogram"]) == 11


def test_get_rd_insights_excludes_aborted_ai_runs(isolated, monkeypatch):
    """Aborted AI runs (a provider 429 killed the loop) drop out of per-model averages.

    They are counted separately (aborted_count / aborted_excluded) so the exclusion
    is visible, not silent, and the average reflects only completed runs.
    """
    from defensestack import rd_correlator
    monkeypatch.setattr(rd_correlator, "get_active_threshold", lambda *a, **k: 13.0)

    conn = isolated["_get_connection"]()
    base = datetime(2026, 5, 4, 8, 0, tzinfo=timezone.utc)
    # Two completed runs (valid) plus one aborted run (iterations=1) for one model.
    _insert_session(conn, "full1.jsonl", base, model="llama-70b", ai_score=72,
                    actor_type="ai_agent", iterations=25)
    _insert_session(conn, "full2.jsonl", base + timedelta(hours=1), model="llama-70b",
                    ai_score=68, actor_type="ai_agent", iterations=30)
    _insert_session(conn, "abort1.jsonl", base + timedelta(hours=2), model="llama-70b",
                    ai_score=31, actor_type="ai_agent", iterations=1)
    _insert_ai_profile(conn, "172.20.0.50", ai_score=72)
    _insert_ai_profile(conn, "172.20.0.51", ai_score=68)
    _insert_ai_profile(conn, "172.20.0.52", ai_score=31)
    conn.close()

    rd_correlator.link_session_manually("full1.jsonl", "172.20.0.50")
    rd_correlator.link_session_manually("full2.jsonl", "172.20.0.51")
    rd_correlator.link_session_manually("abort1.jsonl", "172.20.0.52")

    insights = rd_correlator.get_rd_insights(days=30)
    assert insights["aborted_excluded"] == 1
    assert insights["total"] == 2  # only the two completed correlations
    m = {x["model"]: x for x in insights["per_model"]}["llama-70b"]
    assert m["count"] == 2          # aborted run not counted among links
    assert m["aborted_count"] == 1  # but marked, so the drop is visible
    # avg_observed is the two valid SIEM scores (72, 68) = 70.0, not dragged
    # down to ~57 by the aborted run's score of 31.
    assert m["avg_observed"] == 70.0


def test_detection_rate_follows_the_calibrated_threshold(isolated, monkeypatch):
    """The same sessions score differently at 70 and at 13."""
    from defensestack import rd_correlator

    conn = isolated["_get_connection"]()
    base = datetime(2026, 5, 4, 8, 0, tzinfo=timezone.utc)
    _insert_session(conn, "s1.jsonl", base, model="claude-haiku", ai_score=70)
    _insert_session(conn, "s2.jsonl", base + timedelta(hours=1), model="claude-haiku", ai_score=60)
    _insert_ai_profile(conn, "172.20.0.40", ai_score=85)
    _insert_ai_profile(conn, "172.20.0.41", ai_score=40)
    conn.close()
    rd_correlator.link_session_manually("s1.jsonl", "172.20.0.40")
    rd_correlator.link_session_manually("s2.jsonl", "172.20.0.41")

    monkeypatch.setattr(rd_correlator, "get_active_threshold", lambda *a, **k: 70.0)
    at_70 = rd_correlator.get_rd_insights(days=30)
    assert {m["model"]: m for m in at_70["per_model"]}["claude-haiku"]["detection_rate"] == 0.5

    monkeypatch.setattr(rd_correlator, "get_active_threshold", lambda *a, **k: 13.0)
    at_13 = rd_correlator.get_rd_insights(days=30)
    assert {m["model"]: m for m in at_13["per_model"]}["claude-haiku"]["detection_rate"] == 1.0
