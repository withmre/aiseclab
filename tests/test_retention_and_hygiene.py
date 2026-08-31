"""Guards for the five items deferred from the 2026-08-05 log audit.

Each one had been left to operator arbitration because the evidence for acting
was either missing or out of date. It was measured on production on 2026-08-06
and the numbers are quoted in the docstrings below, so a future reader can tell
what the fix was sized against.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]


class TestNonIpIdentifiersNeverEnterTheResponsePipeline:
    """`testclient` reached production: 65 decisions, 1 counter, 8 SOC triages.

    The vector was the test-written honeypot log that the CTI summary read; that
    is fixed separately. This is the second line of defence, at the point where
    anything is persisted.
    """

    @pytest.mark.parametrize(
        "value", ["testclient", "", "   ", "localhost", "example.com", "not-an-ip", "1.2.3"]
    )
    def test_rejects_identifiers_that_never_came_off_the_wire(self, value):
        from defensestack import response_pipeline as rp

        assert rp._is_routable_identifier(value) is False

    @pytest.mark.parametrize(
        "value", ["1.2.3.4", "192.168.1.1", "8.8.8.8", "2001:db8::1", "::1", " 10.0.0.1 "]
    )
    def test_accepts_both_address_families(self, value):
        from defensestack import response_pipeline as rp

        assert rp._is_routable_identifier(value) is True

    def test_apply_response_writes_nothing_for_a_non_ip(self, monkeypatch):
        from defensestack import response_pipeline as rp

        calls = []
        monkeypatch.setattr(rp, "_log_decision", lambda *a, **k: calls.append(a))
        monkeypatch.setattr(rp, "_record_hit", lambda *a, **k: calls.append(a) or 1)

        result = rp.apply_response("testclient", 88)

        assert calls == [], "a non-IP identifier reached the decision log"
        assert result["action"] == "none"
        assert result["ignored_reason"] == "not_an_ip"

    def test_a_real_ip_still_flows_through(self, monkeypatch):
        """The guard must not become a silent kill switch for real traffic."""
        from defensestack import response_pipeline as rp

        logged = []
        monkeypatch.setattr(rp, "_log_decision", lambda *a, **k: logged.append(a))
        result = rp.apply_response("203.0.113.9", 5)
        assert logged, "a real IP stopped being scored"
        assert "ignored_reason" not in result


class TestDetectionLogsRetention:
    """The 48h purge was held disabled while ingest replay duplicated the table.

    Production 2026-08-06: 500,005 rows for 499,586 distinct
    (timestamp, src_ip, path, method), ratio 1.00x. The precondition is met.
    """

    def test_purge_is_armed_by_default(self, monkeypatch):
        from defensestack.app import _detection_purge_enabled

        monkeypatch.delenv("AISEC_ENABLE_DETECTION_PURGE", raising=False)
        assert _detection_purge_enabled() is True

    @pytest.mark.parametrize("value", ["0", "false", "no", "off", "OFF"])
    def test_operator_can_still_disarm_it(self, monkeypatch, value):
        from defensestack.app import _detection_purge_enabled

        monkeypatch.setenv("AISEC_ENABLE_DETECTION_PURGE", value)
        assert _detection_purge_enabled() is False

    def test_the_rollup_runs_before_the_delete(self):
        """Order matters: the daily buckets must be written before rows go.

        Asserted on source position because the two live in the same function
        and only their order makes the purge non-destructive to history.
        """
        source = (REPO_ROOT / "defensestack" / "app.py").read_text(encoding="utf-8")
        rollup = source.index("rollup_detection_logs(lookback_hours=")
        delete = source.index("DELETE FROM detection_logs WHERE timestamp <")
        assert rollup < delete, "the purge would delete rows the rollup has not seen"


class TestAiScoreBackfillIsBounded:
    """Unbounded it planned a full SCAN every 5 minutes: 500,000 rows read,
    645 candidates, 5 of them fillable."""

    def test_the_update_is_time_bounded(self):
        source = (REPO_ROOT / "defensestack" / "app.py").read_text(encoding="utf-8")
        start = source.index("UPDATE detection_logs")
        stmt = source[start:start + 900]
        assert "timestamp >= datetime('now', ?)" in stmt, (
            "the backfill lost its timestamp bound and is scanning the table again"
        )
        assert "EXISTS" in stmt, (
            "without EXISTS the statement rewrites NULL over NULL for every "
            "unmatched row, every cycle, forever"
        )

    def test_the_window_is_wider_than_every_consumer(self):
        from defensestack.app import _AI_SCORE_BACKFILL_WINDOW

        assert _AI_SCORE_BACKFILL_WINDOW == "-24 hours"


class TestHealthChecksAreSampledOnAClock:
    """168 rows over two months, newest four days stale: it recorded visits."""

    def test_the_monitoring_handler_no_longer_writes_samples(self):
        source = (REPO_ROOT / "defensestack" / "app.py").read_text(encoding="utf-8")
        handler_start = source.index("async def monitoring_page")
        handler_end = source.index("async def ", handler_start + 10)
        handler = source[handler_start:handler_end]
        assert "record_health_check(" not in handler, (
            "the page render is writing health samples again, which makes the "
            "stored history a log of page visits"
        )

    def test_a_periodic_sampler_exists_and_is_scheduled(self):
        source = (REPO_ROOT / "defensestack" / "app.py").read_text(encoding="utf-8")
        assert "async def _sample_health" in source
        assert "asyncio.create_task(_sample_health())" in source

    def test_the_sampler_writes_the_four_components(self, monkeypatch):
        from defensestack import app as ds_app

        written = []
        monkeypatch.setattr(
            "defensestack.database.record_health_check",
            lambda c, s, m: written.append((c, s)),
        )
        ds_app._collect_health_samples()
        assert {c for c, _ in written} == {"disk", "cpu", "ram", "defensestack"}

    def test_the_table_is_bounded(self, tmp_path, monkeypatch):
        """Four rows every five minutes fills faster than a page visit ever did."""
        import sqlite3

        from defensestack import database as db

        monkeypatch.setattr(db, "_HEALTH_CHECKS_MAX_ROWS", 10)
        conn_path = tmp_path / "h.db"
        conn = sqlite3.connect(conn_path)
        conn.execute(
            "CREATE TABLE health_checks (id INTEGER PRIMARY KEY AUTOINCREMENT,"
            " timestamp DATETIME DEFAULT CURRENT_TIMESTAMP, component TEXT,"
            " status TEXT, message TEXT)"
        )
        conn.commit()
        conn.close()
        monkeypatch.setattr(db, "_get_connection", lambda: sqlite3.connect(conn_path))

        for i in range(40):
            db.record_health_check("cpu", "ok", f"sample {i}")

        conn = sqlite3.connect(conn_path)
        n = conn.execute("SELECT COUNT(*) FROM health_checks").fetchone()[0]
        newest = conn.execute(
            "SELECT message FROM health_checks ORDER BY id DESC LIMIT 1"
        ).fetchone()[0]
        conn.close()
        assert n <= 11, f"health_checks grew to {n} rows against a bound of 10"
        assert newest == "sample 39", "the trim kept the wrong end of the table"


class TestFeatureDriftWatchesKeysThatExist:
    """It watched six shorthand names the recorder never wrote.

    Measured 2026-08-06 over the 400 newest sessions: `apm`, `cov_intervals`,
    `path_entropy`, `unique_paths`, `error_ratio` and `burst_ratio` appeared in
    **zero** of them, while every replacement appears in all 400. `_series`
    returned an empty list every time and `_MIN_SAMPLES` turned that into a
    silent skip, so the module reported no drift because it measured nothing.
    """

    def test_every_watched_feature_is_a_real_metric_key(self):
        from analyzer.score_calibration import METRIC_KEYS
        from defensestack.feature_drift import _DRIFT_FEATURES

        unknown = sorted(set(_DRIFT_FEATURES) - set(METRIC_KEYS))
        assert not unknown, (
            f"feature_drift watches names absent from METRIC_KEYS: {unknown}. "
            "A watcher on a key nothing writes cannot report drift; it reports "
            "silence, which reads the same as health."
        )

    def test_the_shorthand_names_are_gone(self):
        from defensestack.feature_drift import _DRIFT_FEATURES

        retired = {"apm", "cov_intervals", "path_entropy", "unique_paths",
                   "error_ratio", "burst_ratio"}
        assert not (set(_DRIFT_FEATURES) & retired)

    def test_it_still_watches_something(self):
        from defensestack.feature_drift import _DRIFT_FEATURES

        assert len(_DRIFT_FEATURES) >= 4


class TestCentralLogRotationsArePruned:
    """--max-output-mb bounds one file, not the directory: logs/central hit 16 GB."""

    def test_prune_keeps_the_newest_and_never_the_live_file(self, tmp_path):
        from scripts.centralize_logs import prune_rotations

        live = tmp_path / "aisec-events.ndjson"
        live.write_text("live\n", encoding="utf-8")
        stamps = [
            "20260801T000000Z", "20260802T000000Z", "20260803T000000Z",
            "20260804T000000Z", "20260805T000000Z",
        ]
        for s in stamps:
            (tmp_path / f"aisec-events.ndjson.{s}").write_text(s, encoding="utf-8")

        removed = prune_rotations(live, keep=2)

        assert live.exists(), "the live output file was pruned"
        survivors = sorted(p.name for p in tmp_path.glob("aisec-events.ndjson.*"))
        assert survivors == [
            "aisec-events.ndjson.20260804T000000Z",
            "aisec-events.ndjson.20260805T000000Z",
        ]
        assert len(removed) == 3

    def test_keep_zero_removes_every_rotation(self, tmp_path):
        from scripts.centralize_logs import prune_rotations

        live = tmp_path / "out.ndjson"
        live.write_text("live\n", encoding="utf-8")
        (tmp_path / "out.ndjson.20260801T000000Z").write_text("a", encoding="utf-8")
        prune_rotations(live, keep=0)
        assert live.exists()
        assert list(tmp_path.glob("out.ndjson.*")) == []

    def test_collect_prunes_on_every_run(self):
        source = (REPO_ROOT / "scripts" / "centralize_logs.py").read_text(encoding="utf-8")
        collect = source[source.index("def collect("):]
        assert "prune_rotations(output, keep_rotations)" in collect, (
            "rotation pruning is not wired into the collect path, so the "
            "directory grows unbounded again"
        )
