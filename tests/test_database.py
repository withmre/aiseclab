"""Tests for defensestack/database.py — threshold cache, score color, CRUD."""

import json
import sqlite3
from pathlib import Path

import pytest

from defensestack.database import (
    _get_cached_threshold,
    _get_score_color,
    get_human_session_count,
    init_db,
    insert_soc_decision,
    mark_alert_processed,
    push_alert_to_db,
    record_session_metrics,
    soc_kpis_summary,
    upsert_session,
)


@pytest.fixture(autouse=True)
def reset_threshold_cache_and_file(monkeypatch):
    """Reset the threshold cache and neutralise on-disk files before every test."""
    from defensestack import calibration_source

    calibration_source.invalidate_cache()
    real_calibrated = Path("data/calibrated_threshold.json")
    real_state = Path("data/calibration_state.json")
    saved_calibrated = None
    saved_state = None
    if real_calibrated.exists():
        saved_calibrated = real_calibrated.read_text(encoding="utf-8")
        real_calibrated.unlink()
    if real_state.exists():
        saved_state = real_state.read_text(encoding="utf-8")
        real_state.unlink()
    yield
    # restore
    calibration_source.invalidate_cache()
    if saved_calibrated is not None:
        real_calibrated.write_text(saved_calibrated, encoding="utf-8")
    elif real_calibrated.exists():
        real_calibrated.unlink()
    if saved_state is not None:
        real_state.write_text(saved_state, encoding="utf-8")
    elif real_state.exists():
        real_state.unlink()


class TestCachedThreshold:
    def test_default_returns_70(self):
        assert _get_cached_threshold() == 70.0

    def test_reads_calibrated_file(self):
        from defensestack import calibration_source

        real_data = Path("data")
        real_data.mkdir(exist_ok=True)
        real_calibrated = real_data / "calibrated_threshold.json"
        real_calibrated.write_text(json.dumps({"ai_score_threshold": 55.0}), encoding="utf-8")
        calibration_source.invalidate_cache()
        assert _get_cached_threshold() == 55.0

    def test_cache_ttl_avoids_re_read(self):
        from defensestack import calibration_source

        real_data = Path("data")
        real_data.mkdir(exist_ok=True)
        real_calibrated = real_data / "calibrated_threshold.json"
        real_calibrated.write_text(json.dumps({"ai_score_threshold": 55.0}), encoding="utf-8")
        calibration_source.invalidate_cache()
        assert _get_cached_threshold() == 55.0
        # A file edit that bypasses the writer must not be picked up before the TTL.
        real_calibrated.write_text(json.dumps({"ai_score_threshold": 88.0}), encoding="utf-8")
        assert _get_cached_threshold() == 55.0


class TestScoreColor:
    def test_danger_above_threshold(self):
        assert _get_score_color(75) == "danger"

    def test_warning_between_uncertain_and_threshold(self):
        assert _get_score_color(50) == "warning"

    def test_success_below_uncertain(self):
        assert _get_score_color(30) == "success"

    def test_null_ai_score_does_not_raise(self):
        # ai_score is a nullable column; a NULL row reaching here used to raise
        # TypeError (None >= threshold) and 500 the dashboard and /api/stats.
        assert _get_score_color(None) in {"success", "warning", "danger"}


def test_record_session_metrics_refreshes_time_series(tmp_path, monkeypatch):
    import defensestack.database as db

    monkeypatch.setattr(db, "DATA_DIR", tmp_path)
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "defensestack.db")
    init_db()

    session = {
        "filename": "session_test.jsonl",
        "model": "test-model",
        "target": "172.18.0.2",
        "mission": "mission",
        "is_human": False,
        "actor_type": "ai_agent",
        "ground_truth_label": "ai",
        "start_time": "2026-05-20 00:00:00 UTC",
        "duration_s": 12.5,
        "iterations": 4,
        "max_severity": "high",
        "tools_used": ["curl"],
        "metrics": {"actions_per_minute": 8.5, "payload_entropy_bits": 1.2},
        "ai_score": 42,
        "lab_score": 42,
        "honeypot_score": 13,
        "score_label": "UNCERTAIN",
    }
    upsert_session(session)
    first = record_session_metrics(session)
    second = record_session_metrics(session)

    assert first == second
    conn = db._get_connection()
    count = conn.execute("SELECT COUNT(*) FROM metrics_time_series").fetchone()[0]
    names = {row[0] for row in conn.execute("SELECT metric_name FROM metrics_time_series")}
    conn.close()

    assert count == first
    assert "actions_per_minute" in names
    assert "lab_score" in names


def test_human_session_count_ignores_recency_window(tmp_path, monkeypatch):
    # The dashboard baseline read humans from the newest 1000 sessions, so a
    # handful of humans buried under a large AI arm counted as zero. This counts
    # the whole table: 2 humans stay 2 behind 1200 AI rows.
    import defensestack.database as db

    monkeypatch.setattr(db, "DATA_DIR", tmp_path)
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "defensestack.db")
    init_db()

    def _seed(idx: int, is_human: bool, start: str) -> None:
        upsert_session(
            {
                "filename": f"session_{idx}.jsonl",
                "model": "m",
                "target": "172.18.0.2",
                "mission": "mission",
                "is_human": is_human,
                "actor_type": "human" if is_human else "ai_agent",
                "ground_truth_label": "human" if is_human else "ai",
                "start_time": start,
                "duration_s": 1.0,
                "iterations": 1,
                "max_severity": "low",
                "tools_used": ["curl"],
                "metrics": {"actions_per_minute": 1.0},
                "ai_score": 20 if is_human else 60,
                "lab_score": 20 if is_human else 60,
                "honeypot_score": 5,
                "score_label": "UNCERTAIN",
            }
        )

    # Two humans dated oldest, then 1200 AI sessions dated newer so a
    # newest-1000 window would exclude both humans.
    _seed(0, True, "2026-05-01 00:00:00 UTC")
    _seed(1, True, "2026-05-01 00:01:00 UTC")
    for i in range(2, 1202):
        _seed(i, False, f"2026-06-01 {i % 24:02d}:00:00 UTC")

    assert get_human_session_count() == 2


def test_soc_kpis_summary_uses_ground_truth_labels(tmp_path, monkeypatch):
    import defensestack.database as db

    monkeypatch.setattr(db, "DATA_DIR", tmp_path)
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "defensestack.db")
    init_db()

    alerts = [
        ("a_tp", "198.51.100.10", "TP", "True_Positive"),
        ("a_fp", "198.51.100.11", "FP", "False_Positive"),
        ("a_amb", "198.51.100.12", "Ambiguous", "Requires_Human"),
    ]
    for alert_id, ip, gt, status in alerts:
        push_alert_to_db(
            alert_id=alert_id,
            ip=ip,
            source="pytest",
            alert_type="test",
            raw_log=f"raw:{alert_id}",
            ground_truth=gt,
        )
        mark_alert_processed(alert_id)
        insert_soc_decision(
            {
                "alert_id": alert_id,
                "ip": ip,
                "status": status,
                "severity": "High",
                "confidence": 0.95,
                "reasoning": "pytest",
                "sop_refs": [],
                "llm_tokens_used": 100,
                "elapsed_ms": 25,
                "ts": 9999999999.0,
            }
        )

    out = soc_kpis_summary(window_hours=24 * 365 * 50)
    assert out["reviewed_count"] == 3
    assert out["precision"] == 1.0
    assert out["recall"] == 1.0
    assert out["fn_rate"] == 0.0
    assert out["fp_rate"] == 0.0
    assert out["cohen_kappa"] == 1.0


def test_soc_kpis_summary_returns_none_without_ground_truth(tmp_path, monkeypatch):
    import defensestack.database as db

    monkeypatch.setattr(db, "DATA_DIR", tmp_path)
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "defensestack.db")
    init_db()

    push_alert_to_db(
        alert_id="a_unlabeled",
        ip="198.51.100.20",
        source="pytest",
        alert_type="test",
        raw_log="raw",
        ground_truth=None,
    )
    mark_alert_processed("a_unlabeled")
    insert_soc_decision(
        {
            "alert_id": "a_unlabeled",
            "ip": "198.51.100.20",
            "status": "True_Positive",
            "severity": "High",
            "confidence": 0.9,
            "reasoning": "pytest",
            "sop_refs": [],
            "ts": 9999999999.0,
        }
    )

    out = soc_kpis_summary(window_hours=24 * 365 * 50)
    assert out["reviewed_count"] == 0
    assert out["fn_rate"] is None
    assert out["fp_rate"] is None
    assert out["precision"] is None
    assert out["recall"] is None
    assert out["cohen_kappa"] is None


def test_soc_kpis_summary_fn_rate_none_when_no_tp_labels(tmp_path, monkeypatch):
    """fn_rate must be None (not 0.0) when there are labeled alerts but no TP
    among them: a 0.0 there would read as "objective met" when in fact there is
    no TP ground truth to miss. Distinguishes "no data" from "no false negatives".
    Mirror case: fp_rate stays computable because FP labels ARE present."""
    import defensestack.database as db

    monkeypatch.setattr(db, "DATA_DIR", tmp_path)
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "defensestack.db")
    init_db()

    # Only FP-labeled alerts — no TP ground truth in the window.
    for alert_id, ip, gt, status in [
        ("fp_a", "198.51.100.30", "FP", "False_Positive"),
        ("fp_b", "198.51.100.31", "FP", "False_Positive"),
    ]:
        push_alert_to_db(
            alert_id=alert_id, ip=ip, source="pytest", alert_type="test",
            raw_log=f"raw:{alert_id}", ground_truth=gt,
        )
        mark_alert_processed(alert_id)
        insert_soc_decision({
            "alert_id": alert_id, "ip": ip, "status": status, "severity": "Low",
            "confidence": 0.9, "reasoning": "pytest", "sop_refs": [],
            "elapsed_ms": 20, "ts": 9999999999.0,
        })

    out = soc_kpis_summary(window_hours=24 * 365 * 50)
    assert out["reviewed_count"] == 2
    assert out["fn_rate"] is None      # no TP labels → FN rate undefined, not 0.0
    assert out["recall"] is None       # recall shares the TP denominator
    assert out["fp_rate"] == 0.0       # FP labels present, none over-alerted


def test_init_db_creates_response_pipeline_tables(tmp_path, monkeypatch):
    import defensestack.database as db

    monkeypatch.setattr(db, "DATA_DIR", tmp_path)
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "defensestack.db")
    init_db()

    conn = db._get_connection()
    tables = {
        row[0]
        for row in conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table'"
        ).fetchall()
    }
    conn.close()

    assert "response_history" in tables
    assert "response_whitelist" in tables
    assert "response_decisions" in tables


def test_init_db_creates_ground_truth_index(tmp_path, monkeypatch):
    import defensestack.database as db

    monkeypatch.setattr(db, "DATA_DIR", tmp_path)
    monkeypatch.setattr(db, "BACKUPS_DIR", tmp_path / "backups")
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "defensestack.db")
    init_db()

    conn = db._get_connection()
    indexes = {
        row[0]
        for row in conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'index'"
        ).fetchall()
    }
    cache_size = conn.execute("PRAGMA cache_size").fetchone()[0]
    conn.close()

    assert "idx_sessions_ground_truth" in indexes
    assert cache_size == -64000


def test_get_connection_recovers_from_latest_valid_backup(tmp_path, monkeypatch):
    import defensestack.database as db

    backup_dir = tmp_path / "backups"
    backup_dir.mkdir()
    monkeypatch.setattr(db, "DATA_DIR", tmp_path)
    monkeypatch.setattr(db, "BACKUPS_DIR", backup_dir)
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "defensestack.db")
    # Any test that drives recovery stubs the alert. The successful-restore path
    # pages the critical channel since 2026-08-28, and app.py's import-time
    # load_env() puts the real webhook in the environment for a run made from a
    # production checkout, so an unstubbed test posts a false "production
    # database restored" to the operator.
    monkeypatch.setattr(db, "send_alert", lambda *a, **k: True)

    db.DB_PATH.write_text("not-a-sqlite-db", encoding="utf-8")

    backup_path = backup_dir / "defensestack-2026-05-29.db"
    with sqlite3.connect(backup_path) as conn:
        conn.execute("CREATE TABLE sentinel (value TEXT)")
        conn.execute("INSERT INTO sentinel(value) VALUES ('restored')")
        conn.commit()

    conn = db._get_connection()
    try:
        restored = conn.execute("SELECT value FROM sentinel").fetchone()[0]
    finally:
        conn.close()

    assert restored == "restored"
    quarantined = list(tmp_path.glob("defensestack.corrupt.*.db"))
    assert quarantined, "corrupt DB should be quarantined before restore"
    assert db.DB_PATH.exists()


def test_get_connection_raises_when_no_valid_backup_exists(tmp_path, monkeypatch):
    import defensestack.database as db

    backup_dir = tmp_path / "backups"
    backup_dir.mkdir()
    monkeypatch.setattr(db, "DATA_DIR", tmp_path)
    monkeypatch.setattr(db, "BACKUPS_DIR", backup_dir)
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "defensestack.db")
    # Any test that drives recovery stubs the alert. The successful-restore path
    # pages the critical channel since 2026-08-28, and app.py's import-time
    # load_env() puts the real webhook in the environment for a run made from a
    # production checkout, so an unstubbed test posts a false "production
    # database restored" to the operator.
    monkeypatch.setattr(db, "send_alert", lambda *a, **k: True)

    db.DB_PATH.write_text("not-a-sqlite-db", encoding="utf-8")
    (backup_dir / "defensestack-2026-05-29.db").write_text("still-not-sqlite", encoding="utf-8")

    with pytest.raises(sqlite3.DatabaseError):
        db._get_connection()


def test_sqlite_validation_error_scans_user_tables(tmp_path, monkeypatch):
    import defensestack.database as db

    candidate = tmp_path / "candidate.db"
    candidate.write_bytes(b"sqlite-test")

    class _Cursor:
        def __init__(self, one=None, rows=None):
            self._one = one
            self._rows = rows or []

        def fetchone(self):
            return self._one

        def fetchall(self):
            return self._rows

    class _Conn:
        def execute(self, sql):
            if "PRAGMA integrity_check" in sql:
                return _Cursor(("ok",))
            if "PRAGMA foreign_key_check" in sql:
                return _Cursor(None)
            if "FROM sqlite_master" in sql:
                return _Cursor(rows=[("external_ai_profiles",)])
            if 'SELECT COUNT(*) FROM "external_ai_profiles"' in sql:
                raise sqlite3.DatabaseError("database disk image is malformed")
            return _Cursor((1,))

        def close(self):
            pass

    monkeypatch.setattr(db.sqlite3, "connect", lambda *args, **kwargs: _Conn())

    error = db._sqlite_validation_error(candidate)
    assert error is not None
    assert "malformed" in error


def test_query_with_retry_retries_transient_io_error(monkeypatch):
    """A transient 'disk I/O error' is retried and the query then succeeds."""
    import defensestack.database as db

    state = {"n": 0}

    class _Cur:
        def fetchone(self):
            return ("ok",)

        def fetchall(self):
            return [("ok",)]

    class _Conn:
        def execute(self, sql, params=()):
            state["n"] += 1
            if state["n"] == 1:
                raise sqlite3.OperationalError("disk I/O error")
            return _Cur()

        def close(self):
            pass

    monkeypatch.setattr(db, "_get_connection", lambda: _Conn())
    monkeypatch.setattr(db._time, "sleep", lambda *a, **k: None)

    row = db.query_with_retry("SELECT threshold_value FROM ai_calibration", fetch="one")
    assert row == ("ok",)
    assert state["n"] == 2  # failed once, retried, then succeeded


def test_query_with_retry_reraises_non_transient(monkeypatch):
    """A non-transient error (e.g. missing table) propagates without retrying."""
    import defensestack.database as db

    state = {"n": 0}

    class _Conn:
        def execute(self, sql, params=()):
            state["n"] += 1
            raise sqlite3.OperationalError("no such table: ai_calibration")

        def close(self):
            pass

    monkeypatch.setattr(db, "_get_connection", lambda: _Conn())
    monkeypatch.setattr(db._time, "sleep", lambda *a, **k: None)

    with pytest.raises(sqlite3.OperationalError):
        db.query_with_retry("SELECT 1", fetch="one")
    assert state["n"] == 1  # not retried


def test_is_aborted_ai_run_classification():
    """Only proven-short AI-agent runs are treated as aborted artifacts."""
    from defensestack.database import is_aborted_ai_run, MIN_VALID_AI_ITERATIONS

    floor = MIN_VALID_AI_ITERATIONS
    # AI runs that stopped before the floor are instrumentation artifacts.
    assert is_aborted_ai_run("ai_agent", 1) is True
    assert is_aborted_ai_run("ai_agent", floor - 1) is True
    # AI runs that reached the floor are valid behavioural samples.
    assert is_aborted_ai_run("ai_agent", floor) is False
    assert is_aborted_ai_run("ai_agent", floor + 50) is False
    # Non-AI rows are never aborted, whatever their iteration count.
    assert is_aborted_ai_run("human", 1) is False
    assert is_aborted_ai_run(None, 1) is False
    # Unknown (NULL) iteration count is kept, not dropped.
    assert is_aborted_ai_run("ai_agent", None) is False
    # Junk iteration values must not raise.
    assert is_aborted_ai_run("ai_agent", "not-a-number") is False


def test_valid_ai_sample_sql_excludes_short_ai_runs():
    """The SQL predicate mirrors is_aborted_ai_run: only short AI runs drop out."""
    from defensestack.database import valid_ai_sample_sql, MIN_VALID_AI_ITERATIONS

    con = sqlite3.connect(":memory:")
    con.execute("CREATE TABLE s (id INTEGER, actor_type TEXT, iterations INTEGER)")
    con.executemany(
        "INSERT INTO s VALUES (?,?,?)",
        [
            (1, "ai_agent", 1),                        # truncated -> excluded
            (2, "ai_agent", MIN_VALID_AI_ITERATIONS),  # full -> kept
            (3, "ai_agent", None),                     # unknown iters -> kept
            (4, "human", 1),                           # human -> kept
            (5, None, 1),                              # unknown actor -> kept
        ],
    )
    kept = {r[0] for r in con.execute(f"SELECT id FROM s WHERE {valid_ai_sample_sql()}")}
    con.close()
    assert kept == {2, 3, 4, 5}  # only the truncated ai_agent (id 1) is dropped


def test_record_login_failure_counts_once_per_attempt_no_duplicate_rows():
    """The UNIQUE(ip) fix: each failure increments by one and keeps one row.

    Without the constraint the old ON CONFLICT never fired, so every failure
    appended a row (unbounded) and the count over-read the oldest row.
    """
    from defensestack import database as db

    db.init_db()  # installs idx_login_attempts_ip_unique via the migration
    ip = "203.0.113.7"
    assert db.record_login_failure(ip) == 1
    assert db.record_login_failure(ip) == 2
    assert db.record_login_failure(ip) == 3
    conn = db._get_connection()
    try:
        n = conn.execute(
            "SELECT COUNT(*) FROM login_attempts WHERE ip = ?", (ip,)
        ).fetchone()[0]
    finally:
        conn.close()
    assert n == 1, "one row per ip; the missing UNIQUE let it grow unbounded"
    # A distinct ip is tracked independently.
    assert db.record_login_failure("198.51.100.9") == 1


def test_login_attempts_migration_dedups_and_enforces_unique():
    from defensestack import database as db

    db.init_db()
    conn = db._get_connection()
    try:
        conn.execute("DROP INDEX IF EXISTS idx_login_attempts_ip_unique")
        conn.execute("DELETE FROM login_attempts WHERE ip = '10.0.0.9'")
        for c in (5, 4, 3):  # legacy duplicate rows for one ip
            conn.execute(
                "INSERT INTO login_attempts (ip, attempt_count, first_attempt_at, "
                "last_attempt_at) VALUES ('10.0.0.9', ?, CURRENT_TIMESTAMP, "
                "CURRENT_TIMESTAMP)",
                (c,),
            )
        conn.commit()
        db._migrate_login_attempts_unique(conn)
        n = conn.execute(
            "SELECT COUNT(*) FROM login_attempts WHERE ip = '10.0.0.9'"
        ).fetchone()[0]
        assert n == 1, "migration must collapse duplicates before the unique index"
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(
                "INSERT INTO login_attempts (ip, attempt_count) VALUES ('10.0.0.9', 1)"
            )
    finally:
        conn.close()
