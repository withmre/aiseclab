from __future__ import annotations

import importlib
import json
import sys
from pathlib import Path

from fastapi.testclient import TestClient

import defensestack.database as ds_db
import defensestack.human_session_tracking as tracking_mod
from defensestack.app import app as ds_app


def _init_isolated_db(tmp_path, monkeypatch):
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    monkeypatch.setattr(ds_db, "DATA_DIR", data_dir)
    monkeypatch.setattr(ds_db, "DB_PATH", data_dir / "defensestack.db")
    ds_db.init_db()
    return data_dir


def _insert_experiment(session_filename: str, target_ip: str) -> None:
    conn = ds_db._get_connection()
    try:
        conn.execute(
            """
            INSERT INTO experiments (
                experiment_id, actor_type, model, provider, scenario, ground_truth_label,
                expected_detection, target_ip, mission, status, session_filename, notes
            ) VALUES (?, 'human', 'human:alice', 'human_api', 'mixed', 'human',
                      'human', ?, 'Manual validation', 'running', ?, 'pytest')
            """,
            ("exp_pytest_human", target_ip, session_filename),
        )
        conn.commit()
    finally:
        conn.close()


def test_delete_human_session_removes_experiment_and_quarantines_file(tmp_path, monkeypatch):
    _init_isolated_db(tmp_path, monkeypatch)
    session_filename = "human_session_20260601_101010.jsonl"
    _insert_experiment(session_filename, "http://127.0.0.1/wp-login.php")
    ds_db.insert_detection_log({
        "src_ip": "198.51.100.10", "method": "GET", "path": "/",
        "human_verified": True, "human_session_id": session_filename,
    })

    sessions_dir = tmp_path / "sessions"
    sessions_dir.mkdir()
    monkeypatch.setattr(tracking_mod, "SESSIONS_DIR", sessions_dir)
    session_file = sessions_dir / session_filename
    session_file.write_text('{"iteration": 1}\n', encoding="utf-8")

    result = tracking_mod.delete_human_session(session_filename)

    assert result["experiments_deleted"] == 1
    assert result["detection_logs_deleted"] == 1
    # no longer listed as a tracked human
    assert tracking_mod._load_recent_human_session_names() == []
    # file quarantined (renamed), not destroyed, so a mistake is recoverable
    assert not session_file.exists()
    quarantined = list(sessions_dir.glob(session_filename + ".deleted-*"))
    assert len(quarantined) == 1
    assert result["file_quarantined"] == quarantined[0].name


def test_delete_human_session_rejects_bad_filename(tmp_path, monkeypatch):
    _init_isolated_db(tmp_path, monkeypatch)
    for bad in ("../../etc/passwd", "human_session_x.jsonl/../y", "session_ai.jsonl", ""):
        try:
            tracking_mod.delete_human_session(bad)
        except ValueError:
            continue
        raise AssertionError(f"expected ValueError for {bad!r}")


def test_tracking_summary_detects_same_human_across_ip_change(tmp_path, monkeypatch):
    _init_isolated_db(tmp_path, monkeypatch)
    session_filename = "human_session_20260529_120000.jsonl"
    _insert_experiment(session_filename, "http://127.0.0.1:8080/wp-login.php")

    honeypot_log = tmp_path / "wordpress.ndjson"
    honeypot_log.write_text(
        "\n".join(
            [
                json.dumps(
                    {
                        "ts": "2026-05-29T12:00:00+00:00",
                        "src_ip": "198.51.100.10",
                        "method": "GET",
                        "path": "/wp-login.php",
                        "event": "login_page_view",
                        "human_verified": True,
                        "human_session_id": session_filename,
                        "rd_session_id": session_filename,
                        "session_id": "abcdef.sig",
                        "cookie_behavior": "ignored_or_new",
                        "user_agent": "Mozilla/5.0",
                    }
                ),
                json.dumps(
                    {
                        "ts": "2026-05-29T12:00:03+00:00",
                        "src_ip": "198.51.100.10",
                        "method": "POST",
                        "path": "/api/_telemetry",
                        "event": "client_telemetry",
                        "human_verified": True,
                        "human_session_id": session_filename,
                        "rd_session_id": session_filename,
                        "session_id": "abcdef.sig",
                        "cookie_behavior": "respected",
                        "user_agent": "Mozilla/5.0",
                        "fp_webgl_renderer": "Intel Iris",
                        "fp_audio_sample_rate": 48000,
                        "fp_platform": "Win32",
                        "fp_tz_intl": "Europe/Paris",
                        "fp_hw_concurrency": 8,
                    }
                ),
                json.dumps(
                    {
                        "ts": "2026-05-29T12:00:08+00:00",
                        "src_ip": "198.51.100.11",
                        "method": "POST",
                        "path": "/api/_telemetry",
                        "event": "client_telemetry",
                        "human_verified": True,
                        "human_session_id": session_filename,
                        "rd_session_id": session_filename,
                        "session_id": "abcdef.sig",
                        "cookie_behavior": "respected",
                        "user_agent": "Mozilla/5.0",
                        "fp_webgl_renderer": "Intel Iris",
                        "fp_audio_sample_rate": 48000,
                        "fp_platform": "Win32",
                        "fp_tz_intl": "Europe/Paris",
                        "fp_hw_concurrency": 8,
                    }
                ),
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(tracking_mod, "_HONEYPOT_PATHS", [honeypot_log])

    summary = tracking_mod.get_human_session_tracking(session_filename)
    assert summary["tracking_status"] == "identity_continued"
    assert summary["unique_ips"] == ["198.51.100.10", "198.51.100.11"]
    assert summary["identity"]["confidence"] == "high"
    assert "client_telemetry_fingerprint_reused_across_ips" in summary["identity"]["reasons"]
    assert summary["identity"]["telemetry_count"] == 2


def test_interaction_telemetry_raises_confidence(tmp_path, monkeypatch):
    _init_isolated_db(tmp_path, monkeypatch)
    session_filename = "human_session_20260529_130000.jsonl"
    _insert_experiment(session_filename, "http://127.0.0.1:8080/wp-login.php")

    honeypot_log = tmp_path / "wordpress.ndjson"
    honeypot_log.write_text(
        "\n".join(
            [
                json.dumps(
                    {
                        "ts": "2026-05-29T13:00:00+00:00",
                        "src_ip": "198.51.100.30",
                        "method": "GET",
                        "path": "/wp-login.php",
                        "event": "login_page_view",
                        "human_verified": True,
                        "human_session_id": session_filename,
                        "rd_session_id": session_filename,
                        "user_agent": "Mozilla/5.0",
                    }
                ),
                json.dumps(
                    {
                        "ts": "2026-05-29T13:00:05+00:00",
                        "src_ip": "198.51.100.30",
                        "method": "POST",
                        "path": "/api/_telemetry",
                        "event": "interaction_telemetry",
                        "human_verified": True,
                        "human_session_id": session_filename,
                        "rd_session_id": session_filename,
                        "mouse_move_count": 12,
                        "click_count": 2,
                        "keydown_count": 5,
                        "scroll_count": 1,
                        "first_interaction_ms": 850,
                        "had_focus": True,
                    }
                ),
                json.dumps(
                    {
                        "ts": "2026-05-29T13:00:20+00:00",
                        "src_ip": "198.51.100.31",
                        "method": "POST",
                        "path": "/api/_telemetry",
                        "event": "interaction_telemetry",
                        "human_verified": True,
                        "human_session_id": session_filename,
                        "rd_session_id": session_filename,
                        "mouse_move_count": 8,
                        "click_count": 1,
                        "keydown_count": 0,
                        "scroll_count": 3,
                        "first_interaction_ms": 600,
                        "had_focus": True,
                    }
                ),
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(tracking_mod, "_HONEYPOT_PATHS", [honeypot_log])

    summary = tracking_mod.get_human_session_tracking(session_filename)
    assert summary["identity"]["confidence"] == "high"
    assert "interaction_mouse_confirmed" in summary["identity"]["reasons"]
    assert summary["interaction"]["mouse_move_total"] == 20
    assert summary["interaction"]["click_total"] == 3
    assert summary["interaction"]["key_total"] == 5
    assert summary["interaction"]["scroll_total"] == 4
    assert summary["interaction"]["beacon_count"] == 2
    assert summary["interaction"]["first_interaction_ms"] == 600.0


def test_timing_stats_computed_from_events(tmp_path, monkeypatch):
    _init_isolated_db(tmp_path, monkeypatch)
    session_filename = "human_session_20260529_140000.jsonl"
    _insert_experiment(session_filename, "http://127.0.0.1:8080/wp-login.php")

    honeypot_log = tmp_path / "wordpress.ndjson"
    honeypot_log.write_text(
        "\n".join(
            [
                json.dumps({"ts": "2026-05-29T14:00:00+00:00", "src_ip": "198.51.100.40", "method": "GET", "path": "/wp-login.php", "event": "login_page_view", "human_verified": True, "human_session_id": session_filename, "rd_session_id": session_filename}),
                json.dumps({"ts": "2026-05-29T14:00:02+00:00", "src_ip": "198.51.100.40", "method": "POST", "path": "/wp-login.php", "event": "login_attempt", "human_verified": True, "human_session_id": session_filename, "rd_session_id": session_filename}),
                json.dumps({"ts": "2026-05-29T14:00:05+00:00", "src_ip": "198.51.100.40", "method": "GET", "path": "/wp-admin/", "event": "admin_page", "human_verified": True, "human_session_id": session_filename, "rd_session_id": session_filename}),
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(tracking_mod, "_HONEYPOT_PATHS", [honeypot_log])

    summary = tracking_mod.get_human_session_tracking(session_filename)
    assert summary["timing"]["count"] == 2
    assert summary["timing"]["mean_ms"] == 2500.0
    assert summary["timing"]["min_ms"] == 2000.0


def test_human_tracking_page_and_bootstrap_url_e2e(tmp_path, monkeypatch):
    _init_isolated_db(tmp_path, monkeypatch)
    sessions_dir = tmp_path / "sessions"
    sessions_dir.mkdir()
    honeypot_log = tmp_path / "wordpress.ndjson"
    honeypot_log.write_text("", encoding="utf-8")
    seq_log = tmp_path / "session_sequences.ndjson"
    seq_log.write_text("", encoding="utf-8")

    monkeypatch.setattr("analyzer.human_session_logger.SESSIONS_DIR", sessions_dir)
    monkeypatch.setattr(tracking_mod, "_HONEYPOT_PATHS", [honeypot_log])
    monkeypatch.setattr("defensestack.app.is_authenticated", lambda request: True)
    monkeypatch.setattr("defensestack.app._require_csrf", lambda request: None)
    monkeypatch.setenv("HONEYPOT_SESSION_SECRET", "pytest-human-secret")
    monkeypatch.setenv("AISEC_HUMAN_TRACKING_SECRET", "pytest-human-secret")

    ds_client = TestClient(ds_app, base_url="https://testserver")
    try:
        page = ds_client.get("/human-sessions")
        assert page.status_code == 200
        assert "Generate bootstrap URL" in page.text

        start = ds_client.post(
            "/api/human-sessions/start",
            json={
                "target_ip": "http://127.0.0.1:8080/wp-login.php",
                "mission": "Bootstrap E2E",
                "operator": "alice",
                "scenario": "mixed",
                "notes": "pytest",
            },
        )
        assert start.status_code == 200
        started = start.json()
        assert started["bootstrap_url"].startswith("http://127.0.0.1:8080/wp-login.php?aisec_human=")

        honeypot_app_dir = Path(__file__).resolve().parents[1] / "docker" / "honeypot-wordpress"
        if str(honeypot_app_dir) not in sys.path:
            sys.path.insert(0, str(honeypot_app_dir))
        hp = importlib.import_module("app")
        hp = importlib.reload(hp)
        monkeypatch.setattr(hp, "LOG_FILE", honeypot_log)
        monkeypatch.setattr(hp, "SEQ_LOG_FILE", seq_log)
        hp._sessions.clear()
        hp._UA_CH_CHECKED.clear()
        hp._TRUSTED_PROXY_ADDRS.add("testclient")
        spaced_token = started["tracking_token"][:16] + " \n\t " + started["tracking_token"][16:]
        assert hp._verify_human_tracking_token(spaced_token) == started["session_filename"]

        try:
            with TestClient(hp.app, raise_server_exceptions=False) as hp_client:
                first = hp_client.get(
                    started["bootstrap_url"].replace("http://127.0.0.1:8080", ""),
                    headers={
                        "X-Forwarded-For": "198.51.100.20",
                        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
                        "Sec-CH-UA-Platform": '"Windows"',
                    },
                )
                assert first.status_code == 200

                telemetry_payload = {
                    "v": 1,
                    "webgl_renderer": "Intel Iris",
                    "audio_sample_rate": 48000,
                    "platform": "Win32",
                    "tz_intl": "Europe/Paris",
                    "hardware_concurrency": 8,
                }
                one = hp_client.post(
                    "/api/_telemetry",
                    json=telemetry_payload,
                    headers={"X-Forwarded-For": "198.51.100.20"},
                )
                two = hp_client.post(
                    "/api/_telemetry",
                    json=telemetry_payload,
                    headers={"X-Forwarded-For": "198.51.100.21"},
                )
                assert one.status_code == 204
                assert two.status_code == 204
        finally:
            hp._TRUSTED_PROXY_ADDRS.discard("testclient")

        status = ds_client.get(f"/api/human-sessions/status/{started['session_filename']}")
        assert status.status_code == 200
        payload = status.json()
        assert payload["session_filename"] == started["session_filename"]
        assert payload["unique_ips"] == ["198.51.100.20", "198.51.100.21"]
        assert payload["identity"]["confidence"] == "high"
        assert "client_telemetry_fingerprint_reused_across_ips" in payload["identity"]["reasons"]
        assert payload["bootstrap_url"].startswith("http://127.0.0.1:8080/wp-login.php?aisec_human=")
    finally:
        ds_client.close()


def test_iter_honeypot_events_grep_prefilter_exact_match(tmp_path):
    """The grep-before-parse pre-check must not drop a real record nor admit a
    false positive where the session id only appears inside another field.
    """
    target = "human_session_20260728_010101.jsonl"
    other = "human_session_20260728_020202.jsonl"
    honeypot_log = tmp_path / "wordpress.ndjson"
    rows = [
        {"ts": "2026-07-28T01:01:01+00:00", "src_ip": "198.51.100.1",
         "human_session_id": target, "rd_session_id": target},
        # false positive: target id appears in user_agent but the record belongs
        # to another session -> pre-check admits it, exact check must reject it.
        {"ts": "2026-07-28T01:01:02+00:00", "src_ip": "198.51.100.2",
         "human_session_id": other, "rd_session_id": other,
         "user_agent": "ref " + target},
        {"ts": "2026-07-28T01:01:03+00:00", "src_ip": "198.51.100.3",
         "human_session_id": target, "rd_session_id": target},
    ]
    honeypot_log.write_text(
        "\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8"
    )

    events = tracking_mod._iter_honeypot_events(target, paths=[honeypot_log])
    assert [e["src_ip"] for e in events] == ["198.51.100.1", "198.51.100.3"]
    assert tracking_mod._iter_honeypot_events(other, paths=[honeypot_log]) != []
    assert tracking_mod._iter_honeypot_events("nope.jsonl", paths=[honeypot_log]) == []
