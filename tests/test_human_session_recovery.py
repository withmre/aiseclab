"""A recruited pentester must be able to reach the target, and their session
must survive them walking away.

Three defects sat between the project and its first real human session, and all
three are silent: nothing logs an error, nothing turns red, the corpus simply
stays empty and every downstream report says there are no human sessions.

1. The bootstrap URL handed to the pentester carried port 18080, which the
   honeypot container publishes on loopback only. It resolves from the box and
   from nowhere else.
2. The backfill from honeypot events fired in exactly one place, the close
   endpoint, and only when the operator reached it with zero recorded actions.
3. The importer read the live log alone, so a session that outlived a rotation
   lost its evidence entirely rather than partially.
"""
from __future__ import annotations

import gzip
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from analyzer.human_session_logger import (
    close_session,
    honeypot_log_sources,
    import_honeypot_session,
    recover_open_human_sessions,
)
from defensestack.app import _build_human_bootstrap_url, _default_honeypot_public_port


SESSION_NAME = "human_session_20260801_120000.jsonl"


def _event(session_name: str, path: str, ts: str) -> str:
    return json.dumps(
        {
            "ts": ts,
            "rd_session_id": session_name,
            "human_verified": True,
            "method": "GET",
            "path": path,
            "query": "",
            "event": "request",
            "status_code": 200,
            "src_ip": "203.0.113.9",
        }
    )


def _untagged_event(path: str, ts: str, src_ip: str, tool_fp: str = "") -> str:
    """A request that carried no aisec_human token, i.e. a CLI tool (dirb, nmap)
    the honeypot logged as ordinary traffic."""
    return json.dumps(
        {
            "ts": ts,
            "rd_session_id": "",
            "human_verified": False,
            "method": "GET",
            "path": path,
            "query": "",
            "event": "request",
            "status_code": 404,
            "src_ip": src_ip,
            "user_agent": "Mozilla/4.0 (compatible; MSIE 6.0)",
            "tool_fingerprint": tool_fp,
        }
    )


class TestBootstrapUrlIsReachable:
    """Port 18080 is bound to 127.0.0.1 on production. Verified from outside:
    port 80 answers 200, port 18080 does not answer at all."""

    def test_a_public_ip_gets_no_explicit_port(self, monkeypatch):
        monkeypatch.delenv("AISEC_HONEYPOT_PUBLIC_PORT", raising=False)
        assert _default_honeypot_public_port("93.184.216.34") is None

    def test_the_bootstrap_url_points_at_the_public_front_door(self, monkeypatch):
        monkeypatch.delenv("AISEC_HONEYPOT_PUBLIC_PORT", raising=False)
        url = _build_human_bootstrap_url("93.184.216.34", "tok3n")

        assert url.startswith("http://93.184.216.34/wp-login.php?")
        # The exact string that made every recruited pentester time out.
        assert ":18080" not in url

    def test_container_and_loopback_names_keep_the_internal_port(self, monkeypatch):
        monkeypatch.delenv("AISEC_HONEYPOT_PUBLIC_PORT", raising=False)
        for host in ("localhost", "honeypot-wordpress", "127.0.0.1", "172.20.0.3"):
            assert _default_honeypot_public_port(host) == "8080"

    def test_an_explicit_override_still_wins(self, monkeypatch):
        monkeypatch.setenv("AISEC_HONEYPOT_PUBLIC_PORT", "9999")
        assert _build_human_bootstrap_url("93.184.216.34", "t").startswith(
            "http://93.184.216.34:9999/"
        )

    def test_an_operator_supplied_port_is_never_overridden(self, monkeypatch):
        monkeypatch.delenv("AISEC_HONEYPOT_PUBLIC_PORT", raising=False)
        url = _build_human_bootstrap_url("93.184.216.34:8443", "t")
        assert url.startswith("http://93.184.216.34:8443/")


class TestRotationAwareImport:
    def test_rotations_are_read_oldest_first_with_the_live_log_last(self, tmp_path):
        live = tmp_path / "wordpress.ndjson"
        live.write_text("live\n", encoding="utf-8")
        old = tmp_path / "wordpress.1780925698.ndjson.1"
        old.write_text("old\n", encoding="utf-8")
        newer = tmp_path / "wordpress.1781023434.ndjson.1"
        newer.write_text("newer\n", encoding="utf-8")
        import os
        os.utime(old, (1_000_000, 1_000_000))
        os.utime(newer, (2_000_000, 2_000_000))

        sources = honeypot_log_sources(live)

        assert sources == [old, newer, live]

    def test_archives_older_than_the_session_are_not_parsed(self, tmp_path):
        """Bounding the scan is what keeps a recovery pass off gigabytes of
        July archives when looking for a session started this afternoon."""
        live = tmp_path / "wordpress.ndjson"
        live.write_text("", encoding="utf-8")
        ancient = tmp_path / "wordpress.1770000000.ndjson.1"
        ancient.write_text("", encoding="utf-8")
        import os
        os.utime(ancient, (1_000_000, 1_000_000))

        sources = honeypot_log_sources(live, since=datetime.now(timezone.utc))

        assert sources == [live]

    def test_a_session_that_outlived_a_rotation_is_still_recovered(self, tmp_path, monkeypatch):
        monkeypatch.setattr(
            "analyzer.human_session_logger.SESSIONS_DIR", tmp_path / "sessions"
        )
        live = tmp_path / "wordpress.ndjson"
        rotated = tmp_path / "wordpress.1781023434.ndjson.1"
        rotated.write_text(
            _event(SESSION_NAME, "/wp-login.php", "2026-08-01T12:00:01+00:00") + "\n",
            encoding="utf-8",
        )
        live.write_text(
            _event(SESSION_NAME, "/wp-admin/", "2026-08-01T12:05:00+00:00") + "\n",
            encoding="utf-8",
        )

        result = import_honeypot_session(
            SESSION_NAME,
            honeypot_log=live,
            target_ip="93.184.216.34",
            mission="baseline",
        )

        # Reading only the live log would have found one of these two.
        assert result["imported_actions"] == 2

    def test_a_gzipped_rotation_is_read(self, tmp_path, monkeypatch):
        monkeypatch.setattr(
            "analyzer.human_session_logger.SESSIONS_DIR", tmp_path / "sessions"
        )
        live = tmp_path / "wordpress.ndjson"
        live.write_text("", encoding="utf-8")
        archive = tmp_path / "wordpress.1781023434.ndjson.2.gz"
        with gzip.open(archive, "wt", encoding="utf-8") as fh:
            fh.write(_event(SESSION_NAME, "/xmlrpc.php", "2026-08-01T11:00:00+00:00") + "\n")

        result = import_honeypot_session(
            SESSION_NAME, honeypot_log=live, target_ip="1.2.3.4", mission="m"
        )

        assert result["imported_actions"] == 1

    def test_a_corrupt_archive_does_not_abort_the_others(self, tmp_path, monkeypatch):
        """A truncated .gz at the tail of a rotation set must not discard the
        good events already read from the files before it."""
        monkeypatch.setattr(
            "analyzer.human_session_logger.SESSIONS_DIR", tmp_path / "sessions"
        )
        live = tmp_path / "wordpress.ndjson"
        live.write_text(
            _event(SESSION_NAME, "/ok", "2026-08-01T12:00:00+00:00") + "\n", encoding="utf-8"
        )
        broken = tmp_path / "wordpress.1781023434.ndjson.1.gz"
        broken.write_bytes(b"\x1f\x8b\x08\x00 not actually gzip")

        result = import_honeypot_session(
            SESSION_NAME, honeypot_log=live, target_ip="1.2.3.4", mission="m"
        )

        assert result["imported_actions"] == 1

    def test_events_from_another_session_are_ignored(self, tmp_path, monkeypatch):
        """The substring pre-filter must not widen what matches."""
        monkeypatch.setattr(
            "analyzer.human_session_logger.SESSIONS_DIR", tmp_path / "sessions"
        )
        live = tmp_path / "wordpress.ndjson"
        live.write_text(
            _event("human_session_20260801_999999.jsonl", "/x", "2026-08-01T12:00:00+00:00")
            + "\n"
            + _event(SESSION_NAME, "/y", "2026-08-01T12:00:01+00:00")
            + "\n",
            encoding="utf-8",
        )

        result = import_honeypot_session(
            SESSION_NAME, honeypot_log=live, target_ip="1.2.3.4", mission="m"
        )

        assert result["imported_actions"] == 1

    def test_unverified_events_are_still_excluded(self, tmp_path, monkeypatch):
        monkeypatch.setattr(
            "analyzer.human_session_logger.SESSIONS_DIR", tmp_path / "sessions"
        )
        live = tmp_path / "wordpress.ndjson"
        payload = json.loads(_event(SESSION_NAME, "/z", "2026-08-01T12:00:00+00:00"))
        payload["human_verified"] = False
        live.write_text(json.dumps(payload) + "\n", encoding="utf-8")

        result = import_honeypot_session(
            SESSION_NAME, honeypot_log=live, target_ip="1.2.3.4", mission="m"
        )

        assert result["imported_actions"] == 0


class TestRecoveryWithoutAnExplicitClose:
    """The failure this exists to prevent: five zero-byte session files on
    production while their evidence sits in the honeypot log."""

    @pytest.fixture()
    def sessions_dir(self, tmp_path, monkeypatch):
        directory = tmp_path / "sessions"
        directory.mkdir()
        monkeypatch.setattr("analyzer.human_session_logger.SESSIONS_DIR", directory)
        return directory

    def _running_experiment(self, **overrides):
        base = {
            "experiment_id": "human_baseline_20260801_120000",
            "session_filename": SESSION_NAME,
            "target_ip": "93.184.216.34",
            "mission": "baseline",
            "model": "human:alex",
            "status": "running",
            "started_at": "2026-08-01 11:59:00",
        }
        base.update(overrides)
        return base

    def test_an_abandoned_session_is_backfilled(self, tmp_path, sessions_dir, monkeypatch):
        (sessions_dir / SESSION_NAME).write_text("", encoding="utf-8")
        live = tmp_path / "wordpress.ndjson"
        live.write_text(
            _event(SESSION_NAME, "/wp-login.php", "2026-08-01T12:00:01+00:00") + "\n"
            + _event(SESSION_NAME, "/wp-admin/", "2026-08-01T12:00:09+00:00") + "\n",
            encoding="utf-8",
        )
        monkeypatch.setattr(
            "defensestack.experiment_manager.list_experiments",
            lambda **kwargs: [self._running_experiment()],
        )

        report = recover_open_human_sessions(live)

        assert report["scanned"] == 1
        assert report["recovered"][0]["imported_actions"] == 2
        assert close_session(sessions_dir / SESSION_NAME)["action_count"] == 2

    def test_a_second_pass_does_not_duplicate_the_actions(
        self, tmp_path, sessions_dir, monkeypatch
    ):
        """append_session_action has no key to deduplicate on, so a repeated
        import would double every action in the corpus."""
        (sessions_dir / SESSION_NAME).write_text("", encoding="utf-8")
        live = tmp_path / "wordpress.ndjson"
        live.write_text(
            _event(SESSION_NAME, "/wp-login.php", "2026-08-01T12:00:01+00:00") + "\n",
            encoding="utf-8",
        )
        monkeypatch.setattr(
            "defensestack.experiment_manager.list_experiments",
            lambda **kwargs: [self._running_experiment()],
        )

        recover_open_human_sessions(live)
        second = recover_open_human_sessions(live)

        assert second["recovered"] == []
        assert close_session(sessions_dir / SESSION_NAME)["action_count"] == 1

    def test_a_session_the_operator_is_recording_by_hand_is_left_alone(
        self, tmp_path, sessions_dir, monkeypatch
    ):
        (sessions_dir / SESSION_NAME).write_text(
            json.dumps({"ts": "2026-08-01T12:00:00+00:00", "iteration": 1}) + "\n",
            encoding="utf-8",
        )
        live = tmp_path / "wordpress.ndjson"
        live.write_text(
            _event(SESSION_NAME, "/wp-login.php", "2026-08-01T12:00:01+00:00") + "\n",
            encoding="utf-8",
        )
        monkeypatch.setattr(
            "defensestack.experiment_manager.list_experiments",
            lambda **kwargs: [self._running_experiment()],
        )

        report = recover_open_human_sessions(live)

        assert report["recovered"] == []
        assert close_session(sessions_dir / SESSION_NAME)["action_count"] == 1

    def test_a_malformed_session_filename_is_refused(self, tmp_path, sessions_dir, monkeypatch):
        """The name reaches _resolve_session_path, so a traversal attempt in an
        experiment row must not decide where a file gets written."""
        live = tmp_path / "wordpress.ndjson"
        live.write_text("", encoding="utf-8")
        monkeypatch.setattr(
            "defensestack.experiment_manager.list_experiments",
            lambda **kwargs: [self._running_experiment(session_filename="../../etc/passwd")],
        )

        report = recover_open_human_sessions(live)

        assert report == {"scanned": 0, "recovered": []}

    def test_an_experiment_with_no_usable_timestamp_still_bounds_the_scan(
        self, tmp_path, sessions_dir, monkeypatch
    ):
        """Unbounded, honeypot_log_sources returns the whole rotation set: 130
        files and 6.5 GB on production, re-read every 15 minutes."""
        (sessions_dir / SESSION_NAME).write_text("", encoding="utf-8")
        live = tmp_path / "wordpress.ndjson"
        live.write_text("", encoding="utf-8")
        ancient = tmp_path / "wordpress.1770000000.ndjson.1"
        ancient.write_text("", encoding="utf-8")
        import os
        os.utime(ancient, (1_000_000, 1_000_000))

        seen: list[Path] = []
        real_sources = honeypot_log_sources

        def _spy(primary, since=None):
            result = real_sources(primary, since)
            seen.extend(result)
            return result

        monkeypatch.setattr("analyzer.human_session_logger.honeypot_log_sources", _spy)
        monkeypatch.setattr(
            "defensestack.experiment_manager.list_experiments",
            lambda **kwargs: [
                self._running_experiment(started_at=None, created_at=None)
            ],
        )

        recover_open_human_sessions(live)

        assert ancient not in seen
        assert live in seen

    def test_a_database_failure_is_not_fatal(self, tmp_path, monkeypatch):
        """This runs on a 15-minute timer inside the single uvicorn worker."""
        def _boom(**kwargs):
            raise RuntimeError("database is locked")

        monkeypatch.setattr("defensestack.experiment_manager.list_experiments", _boom)

        assert recover_open_human_sessions(tmp_path / "wordpress.ndjson") == {
            "scanned": 0,
            "recovered": [],
        }


class TestSameIpToolAttribution:
    """A pentester's dirb / nmap never carry the aisec_human token, so token-only
    backfill captures the browser and drops the tools. The importer attributes
    untagged traffic from a token-proven IP inside the session window."""

    @staticmethod
    def _patch_sessions(tmp_path, monkeypatch) -> Path:
        directory = tmp_path / "sessions"
        monkeypatch.setattr("analyzer.human_session_logger.SESSIONS_DIR", directory)
        return directory

    def test_untagged_tool_traffic_from_the_same_ip_is_attributed(self, tmp_path, monkeypatch):
        self._patch_sessions(tmp_path, monkeypatch)
        live = tmp_path / "wordpress.ndjson"
        live.write_text(
            _event(SESSION_NAME, "/wp-login.php", "2026-08-01T12:00:00+00:00") + "\n"
            + _untagged_event("/_admin", "2026-08-01T12:01:00+00:00", "203.0.113.9") + "\n"
            + _untagged_event("/_backup", "2026-08-01T12:01:01+00:00", "203.0.113.9") + "\n",
            encoding="utf-8",
        )
        result = import_honeypot_session(
            SESSION_NAME, honeypot_log=live, target_ip="t", mission="m"
        )
        assert result["imported_actions"] == 3   # 1 browser + 2 dirb-style
        assert result["same_ip_events"] == 2

    def test_same_ip_traffic_outside_the_window_is_not_attributed(self, tmp_path, monkeypatch):
        self._patch_sessions(tmp_path, monkeypatch)
        live = tmp_path / "wordpress.ndjson"
        live.write_text(
            _event(SESSION_NAME, "/wp-login.php", "2026-08-01T12:00:00+00:00") + "\n"
            # two hours later, well past the 15-minute margin
            + _untagged_event("/_late", "2026-08-01T14:00:00+00:00", "203.0.113.9") + "\n",
            encoding="utf-8",
        )
        result = import_honeypot_session(
            SESSION_NAME, honeypot_log=live, target_ip="t", mission="m"
        )
        assert result["imported_actions"] == 1
        assert result["same_ip_events"] == 0

    def test_untagged_traffic_from_a_different_ip_is_not_attributed(self, tmp_path, monkeypatch):
        """The shared-egress guard: only IPs that presented the token count."""
        self._patch_sessions(tmp_path, monkeypatch)
        live = tmp_path / "wordpress.ndjson"
        live.write_text(
            _event(SESSION_NAME, "/wp-login.php", "2026-08-01T12:00:00+00:00") + "\n"
            + _untagged_event("/_x", "2026-08-01T12:01:00+00:00", "198.51.100.7") + "\n",
            encoding="utf-8",
        )
        result = import_honeypot_session(
            SESSION_NAME, honeypot_log=live, target_ip="t", mission="m"
        )
        assert result["imported_actions"] == 1
        assert result["same_ip_events"] == 0

    def test_another_sessions_verified_event_on_the_same_ip_is_left_alone(self, tmp_path, monkeypatch):
        """A second human session's token event sharing the IP and window must
        stay with its own session, not be double-attributed here."""
        self._patch_sessions(tmp_path, monkeypatch)
        live = tmp_path / "wordpress.ndjson"
        live.write_text(
            _event(SESSION_NAME, "/wp-login.php", "2026-08-01T12:00:00+00:00") + "\n"
            + _event("human_session_20260801_120500.jsonl", "/other", "2026-08-01T12:01:00+00:00") + "\n",
            encoding="utf-8",
        )
        result = import_honeypot_session(
            SESSION_NAME, honeypot_log=live, target_ip="t", mission="m"
        )
        assert result["imported_actions"] == 1
        assert result["same_ip_events"] == 0

    def test_include_same_ip_false_restores_token_only(self, tmp_path, monkeypatch):
        self._patch_sessions(tmp_path, monkeypatch)
        live = tmp_path / "wordpress.ndjson"
        live.write_text(
            _event(SESSION_NAME, "/wp-login.php", "2026-08-01T12:00:00+00:00") + "\n"
            + _untagged_event("/_a", "2026-08-01T12:01:00+00:00", "203.0.113.9") + "\n",
            encoding="utf-8",
        )
        result = import_honeypot_session(
            SESSION_NAME, honeypot_log=live, target_ip="t", mission="m", include_same_ip=False
        )
        assert result["imported_actions"] == 1
        assert result["same_ip_events"] == 0

    def test_tool_events_keep_their_fingerprint_not_manual(self, tmp_path, monkeypatch):
        directory = self._patch_sessions(tmp_path, monkeypatch)
        live = tmp_path / "wordpress.ndjson"
        live.write_text(
            _event(SESSION_NAME, "/wp-login.php", "2026-08-01T12:00:00+00:00") + "\n"
            + _untagged_event("/scan", "2026-08-01T12:01:00+00:00", "203.0.113.9", tool_fp="Nmap") + "\n",
            encoding="utf-8",
        )
        import_honeypot_session(SESSION_NAME, honeypot_log=live, target_ip="t", mission="m")
        actions = [
            json.loads(line)
            for line in (directory / SESSION_NAME).read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        tools = {a["step"]["tool"] for a in actions}
        assert "manual" in tools   # the browser
        assert "Nmap" in tools     # the tool keeps its honeypot fingerprint
