"""Time-window predicates must stay able to use the timestamp index.

`sql_timestamp` normalises every detection_logs timestamp on the single write
path so that a plain string comparison is chronological. Its docstring states
the reason: a read-side `datetime(timestamp) >= ...` costs the index. Four call
sites had drifted back to the wrapped form, and the attack map paid for it by
converting 501,724 rows per refresh to return 420 groups.

These tests pin the effect, not the SQL text. A source assertion would pin the
shape of today's query and have to be chased by every future rewrite; a query
plan is what the database actually does.
"""
import sqlite3

import pytest

from defensestack import ops_monitor
from defensestack.database import DB_PATH, init_db, sql_timestamp


TABLES = ("detection_logs", "ip_enrichment")


@pytest.fixture
def scratch_db(tmp_path, monkeypatch):
    """An isolated database carrying production's schema for those two tables.

    The DDL is copied out of the real schema rather than retyped, so this can
    never drift from what `init_db` builds. A hand-written CREATE TABLE here
    would let the indexes diverge and the plan assertions below would then be
    proving something about the test, not about production.
    """
    # `ip_enrichment` belongs to the CTI engine, not to init_db, so both have
    # to run before the schema can be copied.
    from defensestack.cti_engine import _ensure_enrichment_table

    init_db()
    _ensure_enrichment_table()
    src = sqlite3.connect(str(DB_PATH))
    ddl = [
        row[0]
        for row in src.execute(
            "SELECT sql FROM sqlite_master WHERE tbl_name IN (?, ?) AND sql IS NOT NULL",
            TABLES,
        )
    ]
    src.close()

    path = tmp_path / "windows.db"
    conn = sqlite3.connect(str(path))
    for statement in ddl:
        conn.execute(statement)
    conn.commit()
    conn.close()

    def _connect():
        opened = sqlite3.connect(str(path))
        opened.row_factory = sqlite3.Row
        return opened

    monkeypatch.setattr(ops_monitor, "_get_connection", _connect)
    return path


def _seed(path, rows):
    """rows: (ip, hours_ago, lat, lon). One detection_log and one enrichment."""
    conn = sqlite3.connect(str(path))
    for ip, hours_ago, lat, lon in rows:
        conn.execute(
            "INSERT INTO detection_logs (timestamp, src_ip, method, path, source, ai_score) "
            f"VALUES (datetime('now', '-{hours_ago} hours'), ?, 'GET', '/', 'siem', 50)",
            (ip,),
        )
        conn.execute(
            "INSERT OR REPLACE INTO ip_enrichment (ip, country, lat, lon) VALUES (?, 'FR', ?, ?)",
            (ip, lat, lon),
        )
    conn.commit()
    conn.close()


class _Recorder:
    """Connection proxy that records the SQL a function actually runs."""

    def __init__(self, real, sink):
        self._real = real
        self._sink = sink

    def execute(self, sql, params=()):
        self._sink.append((sql, list(params)))
        return self._real.execute(sql, params)

    def __getattr__(self, name):
        return getattr(self._real, name)


def test_map_window_predicate_can_use_the_timestamp_index(scratch_db, monkeypatch):
    """The planner must reach a timestamp range, not scan and convert."""
    _seed(scratch_db, [("203.0.113.7", 1, 48.85, 2.35), ("203.0.113.8", 30, 51.5, -0.12)])

    captured: list[tuple[str, list]] = []
    real_connect = ops_monitor._get_connection
    monkeypatch.setattr(
        ops_monitor, "_get_connection", lambda: _Recorder(real_connect(), captured)
    )
    ops_monitor.get_attack_map_points(window_hours=24, limit=10)

    conn = sqlite3.connect(str(scratch_db))
    windowed = [(sql, params) for sql, params in captured if "detection_logs" in sql]
    assert windowed, "get_attack_map_points ran no query against detection_logs"

    ranged = 0
    for sql, params in windowed:
        plan = " | ".join(
            str(row[3]) for row in conn.execute("EXPLAIN QUERY PLAN " + sql, params)
        )
        # A wrapped column forces `SEARCH ... (src_ip>?)` or a full scan; only
        # the bare comparison lets SQLite seek with `timestamp>?`.
        assert "SCAN detection_logs" not in plan, f"full scan of detection_logs: {plan}"
        if "timestamp>" in plan:
            ranged += 1
    conn.close()
    assert ranged, "no query reached a timestamp range on the index"


def test_window_boundary_still_excludes_older_events(scratch_db):
    """Swapping the predicate must not quietly widen the window."""
    _seed(
        scratch_db,
        [
            ("203.0.113.10", 1, 48.85, 2.35),    # inside 24h
            ("203.0.113.11", 23, 48.85, 2.36),   # inside, close to the edge
            ("203.0.113.12", 25, 48.85, 2.37),   # outside
            ("203.0.113.13", 400, 48.85, 2.38),  # far outside
        ],
    )
    data = ops_monitor.get_attack_map_points(window_hours=24, limit=50)
    ips = {point["ip"] for point in data["points"]}
    assert ips == {"203.0.113.10", "203.0.113.11"}


def test_map_reports_the_window_it_could_actually_cover(scratch_db):
    """Asking for a week over two days of retention must say two days."""
    _seed(scratch_db, [("203.0.113.20", 2, 48.85, 2.35), ("203.0.113.21", 40, 48.85, 2.36)])

    data = ops_monitor.get_attack_map_points(window_hours=168, limit=50)
    assert data["window_hours"] == 168
    assert 39.5 <= data["covered_hours"] <= 41.0


def test_coverage_never_exceeds_the_requested_window(scratch_db):
    """Older rows than the request must not inflate the reported coverage."""
    _seed(scratch_db, [("203.0.113.30", 1, 48.85, 2.35), ("203.0.113.31", 300, 48.85, 2.36)])

    data = ops_monitor.get_attack_map_points(window_hours=24, limit=50)
    assert data["covered_hours"] <= 24


def test_coverage_is_zero_when_the_window_holds_nothing(scratch_db):
    data = ops_monitor.get_attack_map_points(window_hours=168, limit=50)
    assert data["points"] == []
    assert data["covered_hours"] == 0.0


def test_event_feed_orders_on_the_timestamp_index(scratch_db, monkeypatch):
    """The feed's ORDER BY must ride idx_detection_logs_ts, not wrap the column.

    `ORDER BY datetime(timestamp)` forces a full temp-b-tree sort of the whole
    retained window on every poll; the bare column lets the index supply the
    order. This is the same anti-pattern the map query is guarded against, and
    the feed had drifted back to the wrapped form.
    """
    _seed(scratch_db, [("203.0.113.7", 1, 48.85, 2.35), ("203.0.113.8", 30, 51.5, -0.12)])

    captured: list[tuple[str, list]] = []
    real_connect = ops_monitor._get_connection
    monkeypatch.setattr(
        ops_monitor, "_get_connection", lambda: _Recorder(real_connect(), captured)
    )
    ops_monitor.get_attack_event_feed(limit=50, hours=24)

    conn = sqlite3.connect(str(scratch_db))
    windowed = [(sql, params) for sql, params in captured if "detection_logs" in sql]
    assert windowed, "get_attack_event_feed ran no query against detection_logs"
    for sql, params in windowed:
        assert "ORDER BY datetime(" not in sql, (
            "feed wraps the ordered column in datetime(), defeating the index"
        )
        plan = " | ".join(
            str(row[3]) for row in conn.execute("EXPLAIN QUERY PLAN " + sql, params)
        )
        assert "SCAN detection_logs" not in plan, f"full scan of detection_logs: {plan}"
        # The full-sort form is `USE TEMP B-TREE FOR ORDER BY`; with the index
        # supplying the timestamp order only the id tiebreak may need a partial
        # sort (`... FOR LAST TERM` / `... FOR RIGHT PART OF ORDER BY`).
        assert "USE TEMP B-TREE FOR ORDER BY" not in plan, (
            f"feed sorts the whole window instead of using the index: {plan}"
        )
    conn.close()


def test_stored_timestamps_stay_comparable_as_plain_strings(scratch_db):
    """The predicate swap rests on this: normalise on write, compare on read.

    An aware, T-separated, non-UTC input must land in storage in a form whose
    lexicographic order is chronological, otherwise a bare `>=` would silently
    drift from `datetime(...)`.
    """
    normalised = sql_timestamp("2026-08-14T16:30:00+02:00")
    assert normalised == "2026-08-14 14:30:00+00:00"

    conn = sqlite3.connect(str(scratch_db))
    for value in ("2026-08-14 13:59:59+00:00", normalised, "2026-08-14 14:30:01+00:00"):
        conn.execute(
            "INSERT INTO detection_logs (timestamp, src_ip, method, path, source) "
            "VALUES (?, '203.0.113.40', 'GET', '/', 'siem')",
            (value,),
        )
    conn.commit()
    lexical = [
        row[0]
        for row in conn.execute(
            "SELECT timestamp FROM detection_logs WHERE timestamp >= ? ORDER BY timestamp",
            ("2026-08-14 14:00:00",),
        )
    ]
    chronological = [
        row[0]
        for row in conn.execute(
            "SELECT timestamp FROM detection_logs WHERE datetime(timestamp) >= datetime(?) "
            "ORDER BY timestamp",
            ("2026-08-14 14:00:00",),
        )
    ]
    conn.close()
    assert lexical == chronological == [normalised, "2026-08-14 14:30:01+00:00"]
