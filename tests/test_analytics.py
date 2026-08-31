"""Tests for the DuckDB analytical layer (scripts/analytics.py).

DuckDB is an optional dependency, deliberately kept out of requirements.txt so
the hash-pinned production lock is untouched, so every test here skips when it
is absent. That includes the VPS pre-deploy gate: this module must never be able
to redden a deploy.

See docs/rd_ia/05_Recherche_Scientifique/Plan_Action_PBQ1_Post_Recherche_2026-08-02.md
(items 85 to 102).
"""
from __future__ import annotations

import json
import sqlite3

import pytest

duckdb = pytest.importorskip("duckdb")

from scripts import analytics  # noqa: E402


def _write_honeypot(path, events):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        "\n".join(json.dumps(event) for event in events) + "\n", encoding="utf-8"
    )


def _event(ts, ip="10.0.0.1", tool="dirb", path="/x", verified=False):
    return {
        "ts": ts,
        "src_ip": ip,
        "path": path,
        "method": "GET",
        "user_agent": "ua",
        "tool_fingerprint": tool,
        "rd_session_id": "",
        "human_verified": verified,
    }


@pytest.fixture()
def honeypot_con(tmp_path, monkeypatch):
    """A connection over a synthetic honeypot log, no SQLite attached."""
    log = tmp_path / "honeypot" / "wordpress.ndjson"
    monkeypatch.setattr(analytics, "HONEYPOT_LOG", log)
    monkeypatch.setattr(analytics, "PORT_MONITOR_LOG", tmp_path / "absent.ndjson")
    monkeypatch.setattr(analytics, "SESSIONS_DIR", tmp_path / "absent_sessions")
    return log


class TestSourceRegistration:
    def test_missing_sources_are_reported_not_fatal(self, tmp_path, monkeypatch):
        """A dev box has no honeypot log. That must degrade, not crash."""
        monkeypatch.setattr(analytics, "HONEYPOT_LOG", tmp_path / "nope.ndjson")
        monkeypatch.setattr(analytics, "PORT_MONITOR_LOG", tmp_path / "nope2.ndjson")
        monkeypatch.setattr(analytics, "SESSIONS_DIR", tmp_path / "nope_dir")
        monkeypatch.setattr(analytics, "SQLITE_DB", tmp_path / "nope.db")
        con = duckdb.connect(database=":memory:")
        status = analytics.register_sources(con)
        assert all("missing" in state for state in status.values())

    def test_honeypot_view_reads_the_log(self, honeypot_con):
        _write_honeypot(honeypot_con, [_event("2026-08-02T13:00:00+00:00")] * 3)
        con = analytics.connect(attach_sqlite=False)
        assert con.execute("SELECT count(*) FROM honeypot").fetchone()[0] == 3

    def test_malformed_lines_do_not_abort_the_scan(self, honeypot_con):
        """A truncated last line is normal in an append-only log under rotation."""
        honeypot_con.parent.mkdir(parents=True, exist_ok=True)
        honeypot_con.write_text(
            json.dumps(_event("2026-08-02T13:00:00+00:00")) + "\n{ broken\n",
            encoding="utf-8",
        )
        con = analytics.connect(attach_sqlite=False)
        assert con.execute("SELECT count(*) FROM honeypot").fetchone()[0] >= 1

    def test_registering_twice_is_idempotent(self, tmp_path, monkeypatch):
        """connect() registers, and --list used to register again on top."""
        db = tmp_path / "siem.db"
        sqlite3.connect(db).close()
        monkeypatch.setattr(analytics, "SQLITE_DB", db)
        monkeypatch.setattr(analytics, "HONEYPOT_LOG", tmp_path / "nope.ndjson")
        monkeypatch.setattr(analytics, "PORT_MONITOR_LOG", tmp_path / "nope2.ndjson")
        monkeypatch.setattr(analytics, "SESSIONS_DIR", tmp_path / "nope_dir")
        con = duckdb.connect(database=":memory:")
        analytics.register_sources(con)
        status = analytics.register_sources(con)
        assert "ok" in status["siem (sqlite)"]


class TestSqliteIsReadOnly:
    """The single most important guard in this module.

    An analytics query holding a write lock on the production database is how
    the pre-deploy pytest gate flakes on "database is locked", and this project
    has already lost a database once.
    """

    @pytest.fixture()
    def attached(self, tmp_path, monkeypatch):
        db = tmp_path / "siem.db"
        conn = sqlite3.connect(db)
        conn.execute("CREATE TABLE sessions (id INTEGER, lab_score REAL)")
        conn.execute("INSERT INTO sessions VALUES (1, 50.0)")
        conn.commit()
        conn.close()
        monkeypatch.setattr(analytics, "SQLITE_DB", db)
        monkeypatch.setattr(analytics, "HONEYPOT_LOG", tmp_path / "nope.ndjson")
        monkeypatch.setattr(analytics, "PORT_MONITOR_LOG", tmp_path / "nope2.ndjson")
        monkeypatch.setattr(analytics, "SESSIONS_DIR", tmp_path / "nope_dir")
        con = duckdb.connect(database=":memory:")
        status = analytics.register_sources(con)
        if "ok" not in status.get("siem (sqlite)", ""):
            pytest.skip(f"sqlite extension unavailable: {status.get('siem (sqlite)')}")
        return con

    def test_reads_work(self, attached):
        assert attached.execute("SELECT lab_score FROM siem.sessions").fetchone()[0] == 50.0

    def test_insert_is_refused(self, attached):
        with pytest.raises(Exception):
            attached.execute("INSERT INTO siem.sessions VALUES (2, 99.0)")

    def test_update_is_refused(self, attached):
        with pytest.raises(Exception):
            attached.execute("UPDATE siem.sessions SET lab_score = 1")

    def test_drop_is_refused(self, attached):
        with pytest.raises(Exception):
            attached.execute("DROP TABLE siem.sessions")


class TestToolRunSegmentation:
    """Segmentation is what the inter-run features are built on (plan items 27-31)."""

    def test_contiguous_same_tool_events_collapse_into_one_run(self, honeypot_con):
        _write_honeypot(
            honeypot_con,
            [
                _event("2026-08-02T13:00:00+00:00", tool="dirb"),
                _event("2026-08-02T13:00:01+00:00", tool="dirb"),
                _event("2026-08-02T13:00:02+00:00", tool="dirb"),
            ],
        )
        con = analytics.connect(attach_sqlite=False)
        _, rows = analytics.run_query("tool_runs", con)
        assert len(rows) == 1
        assert rows[0][3] == 3, "three events must fold into one run of three"

    def test_a_tool_change_opens_a_new_run(self, honeypot_con):
        _write_honeypot(
            honeypot_con,
            [
                _event("2026-08-02T13:00:00+00:00", tool="dirb"),
                _event("2026-08-02T13:00:01+00:00", tool="dirb"),
                _event("2026-08-02T13:05:00+00:00", tool="nmap"),
                _event("2026-08-02T13:10:00+00:00", tool="dirb"),
            ],
        )
        con = analytics.connect(attach_sqlite=False)
        _, rows = analytics.run_query("tool_runs", con)
        assert [row[2] for row in rows] == ["dirb", "nmap", "dirb"]
        assert [row[3] for row in rows] == [2, 1, 1]

    def test_runs_are_scoped_per_source_ip(self, honeypot_con):
        _write_honeypot(
            honeypot_con,
            [
                _event("2026-08-02T13:00:00+00:00", ip="10.0.0.1", tool="dirb"),
                _event("2026-08-02T13:00:01+00:00", ip="10.0.0.2", tool="dirb"),
            ],
        )
        con = analytics.connect(attach_sqlite=False)
        _, rows = analytics.run_query("tool_runs", con)
        assert len(rows) == 2, "two IPs must never share a run"

    def test_unparseable_timestamps_are_dropped_not_crashed(self, honeypot_con):
        _write_honeypot(
            honeypot_con,
            [
                _event("not-a-timestamp", tool="dirb"),
                _event("2026-08-02T13:00:00+00:00", tool="dirb"),
            ],
        )
        con = analytics.connect(attach_sqlite=False)
        _, rows = analytics.run_query("tool_runs", con)
        assert len(rows) == 1


class TestInterRunGaps:
    def test_gap_is_measured_between_runs_not_within_them(self, honeypot_con):
        """The operator's think-time lives between dirb and nmap, not inside dirb.

        This is the whole reframing: within a run the cadence is the tool's, so a
        mean over the raw stream measures dirb, not the person driving it.
        """
        _write_honeypot(
            honeypot_con,
            [
                _event("2026-08-02T13:00:00+00:00", tool="dirb"),
                _event("2026-08-02T13:00:01+00:00", tool="dirb"),
                _event("2026-08-02T13:01:01+00:00", tool="nmap"),
            ],
        )
        con = analytics.connect(attach_sqlite=False)
        _, rows = analytics.run_query("inter_run_gaps", con)
        assert len(rows) == 1
        # dirb ends at 13:00:01, nmap starts at 13:01:01: a 60 s decision gap.
        assert rows[0][3] == 60_000

    def test_single_run_session_yields_no_gap(self, honeypot_con):
        """A human running one tool has no inter-run signal at all.

        Documented as structurally indistinguishable; the query must return
        nothing rather than inventing a gap.
        """
        _write_honeypot(
            honeypot_con,
            [
                _event("2026-08-02T13:00:00+00:00", tool="dirb"),
                _event("2026-08-02T13:00:01+00:00", tool="dirb"),
            ],
        )
        con = analytics.connect(attach_sqlite=False)
        _, rows = analytics.run_query("inter_run_gaps", con)
        assert rows == []


class TestTrackingCoverage:
    def test_reports_the_tagged_fraction(self, honeypot_con):
        """Reproduces the 1.4% tracking gap in miniature."""
        events = [_event("2026-08-02T13:00:00+00:00", verified=True)]
        events += [_event("2026-08-02T13:00:01+00:00", verified=False)] * 99
        _write_honeypot(honeypot_con, events)
        con = analytics.connect(attach_sqlite=False)
        _, rows = analytics.run_query("human_tracking_coverage", con)
        assert rows[0][1] == 1 and rows[0][2] == 99
        assert rows[0][4] == pytest.approx(1.0, abs=0.01)


class TestQueryLibrary:
    def test_every_query_is_documented(self):
        for name, meta in analytics.QUERIES.items():
            assert meta["doc"].strip(), f"{name} has no doc"
            assert meta["sql"].strip(), f"{name} has no sql"

    def test_every_query_parses(self, honeypot_con):
        """Catches a typo in a query nobody ran this cycle."""
        _write_honeypot(honeypot_con, [_event("2026-08-02T13:00:00+00:00")])
        con = analytics.connect(attach_sqlite=False)
        for name in analytics.QUERIES:
            if name == "sessions_overview":
                continue  # needs the sessions view, absent in this fixture
            analytics.run_query(name, con)

    def test_unknown_query_names_are_rejected(self, honeypot_con):
        _write_honeypot(honeypot_con, [_event("2026-08-02T13:00:00+00:00")])
        con = analytics.connect(attach_sqlite=False)
        with pytest.raises(KeyError):
            analytics.run_query("no_such_query", con)


class TestCli:
    def test_list_runs_without_a_query(self, capsys, honeypot_con):
        _write_honeypot(honeypot_con, [_event("2026-08-02T13:00:00+00:00")])
        assert analytics.main(["--list", "--no-sqlite"]) == 0
        assert "tool_runs" in capsys.readouterr().out

    def test_explain_prints_sql_without_touching_a_source(self, capsys):
        assert analytics.main(["tool_runs", "--explain"]) == 0
        assert "FROM honeypot" in capsys.readouterr().out

    def test_unknown_query_exits_nonzero(self, capsys):
        assert analytics.main(["nope"]) == 2
