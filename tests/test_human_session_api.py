from __future__ import annotations

import json
from pathlib import Path

from fastapi.testclient import TestClient

from defensestack.app import (
    _build_human_bootstrap_url,
    _make_human_tracking_token,
    _verify_human_tracking_token,
    app,
)


client = TestClient(app, base_url="https://testserver")


def teardown_module(module):
    client.close()


def test_human_bootstrap_url_normalizes_bare_host_and_whitespace():
    token = _make_human_tracking_token("human_session_pytest.jsonl")

    bootstrap_url = _build_human_bootstrap_url(" http:// 93.184.216.34 ", token)

    # This used to assert :18080, which pinned the defect rather than the
    # behaviour: the honeypot container publishes that port on loopback only,
    # so the URL resolved from the box and from nowhere else. Public traffic
    # arrives through Caddy on :80, which is the default port and therefore
    # absent from the URL.
    assert bootstrap_url.startswith("http://93.184.216.34/wp-login.php?aisec_human=")
    assert ":18080" not in bootstrap_url
    assert " " not in bootstrap_url
    assert _verify_human_tracking_token(token[:12] + " \n\t " + token[12:]) == "human_session_pytest.jsonl"


def test_human_bootstrap_url_keeps_internal_hosts_on_8080():
    token = _make_human_tracking_token("human_session_internal.jsonl")

    bootstrap_url = _build_human_bootstrap_url("172.20.0.3", token)

    assert bootstrap_url.startswith("http://172.20.0.3:8080/wp-login.php?aisec_human=")


def test_human_session_start_requires_csrf(monkeypatch):
    monkeypatch.setattr("defensestack.app.is_authenticated", lambda request: True)
    response = client.post(
        "/api/human-sessions/start",
        json={"target_ip": "172.20.0.3", "mission": "Manual validation"},
    )
    assert response.status_code == 403
    assert response.json()["detail"] == "Invalid or missing CSRF token"


def test_human_session_delete_requires_csrf(monkeypatch):
    monkeypatch.setattr("defensestack.app.is_authenticated", lambda request: True)
    response = client.post(
        "/api/human-sessions/delete",
        json={"session_filename": "human_session_pytest.jsonl"},
    )
    assert response.status_code == 403
    assert response.json()["detail"] == "Invalid or missing CSRF token"


def test_human_session_delete_calls_backend(monkeypatch):
    monkeypatch.setattr("defensestack.app.is_authenticated", lambda request: True)
    monkeypatch.setattr("defensestack.app._require_csrf", lambda request: None)
    captured = {}

    def _fake_delete(session_filename):
        captured["name"] = session_filename
        return {"session_filename": session_filename, "experiments_deleted": 1,
                "detection_logs_deleted": 3, "file_quarantined": session_filename + ".deleted-x"}

    monkeypatch.setattr("defensestack.app.delete_human_session", _fake_delete)
    response = client.post(
        "/api/human-sessions/delete",
        json={"session_filename": "human_session_20260601_101010.jsonl"},
    )
    assert response.status_code == 200
    data = response.json()
    assert data["deleted"] is True
    assert data["detection_logs_deleted"] == 3
    assert captured["name"] == "human_session_20260601_101010.jsonl"


def test_human_session_delete_rejects_bad_filename(monkeypatch):
    monkeypatch.setattr("defensestack.app.is_authenticated", lambda request: True)
    monkeypatch.setattr("defensestack.app._require_csrf", lambda request: None)
    # Real backend runs: the filename guard raises ValueError before any DB or
    # filesystem access, so this never touches the shared DB.
    response = client.post(
        "/api/human-sessions/delete",
        json={"session_filename": "../../etc/passwd"},
    )
    assert response.status_code == 400


def test_human_session_start_action_close_roundtrip(monkeypatch, tmp_path):
    monkeypatch.setattr("defensestack.app.is_authenticated", lambda request: True)
    monkeypatch.setattr("defensestack.app._require_csrf", lambda request: None)
    monkeypatch.setattr(
        "defensestack.experiment_manager.create_experiment",
        lambda **kwargs: "exp_human_1",
    )
    monkeypatch.setattr(
        "defensestack.experiment_manager.start_experiment",
        lambda *args, **kwargs: None,
    )
    monkeypatch.setattr(
        "defensestack.experiment_manager.attach_session",
        lambda *args, **kwargs: None,
    )
    monkeypatch.setattr(
        "defensestack.experiment_manager.complete_experiment",
        lambda *args, **kwargs: None,
    )
    monkeypatch.setattr(
        "scripts.rd_etl_worker.enqueue_session",
        lambda *args, **kwargs: Path(tmp_path / "queued.json"),
    )
    monkeypatch.setattr("analyzer.human_session_logger.SESSIONS_DIR", tmp_path)

    start = client.post(
        "/api/human-sessions/start",
        json={"target_ip": "172.20.0.3", "mission": "Burp validation", "operator": "alice"},
    )
    assert start.status_code == 200
    started = start.json()
    assert started["experiment_id"] == "exp_human_1"
    assert started["tracking_cookie_name"] == "aisec_human"
    assert started["tracking_query_param"] == "aisec_human"
    assert started["tracking_token"]
    assert started["bootstrap_url"].startswith("http://172.20.0.3:8080/wp-login.php?aisec_human=")

    action = client.post(
        "/api/human-sessions/action",
        json={
            "session_filename": started["session_filename"],
            "experiment_id": started["experiment_id"],
            "target_ip": "172.20.0.3",
            "mission": "Burp validation",
            "action": "Replay request",
            "tool": "manual",
            "stdout": "HTTP 200",
            "http_status": 200,
            "response_fingerprint": "fp123",
            "kb_snapshot": {"paths": ["/admin"]},
        },
    )
    assert action.status_code == 200
    assert action.json()["iteration"] == 1

    close = client.post(
        "/api/human-sessions/close",
        json={
            "session_filename": started["session_filename"],
            "experiment_id": started["experiment_id"],
            "enqueue_etl": True,
        },
    )
    assert close.status_code == 200
    payload = close.json()
    assert payload["action_count"] == 1
    assert payload["queued_job"] == "queued.json"


def test_human_session_close_backfills_from_honeypot(monkeypatch, tmp_path):
    monkeypatch.setattr("defensestack.app.is_authenticated", lambda request: True)
    monkeypatch.setattr("defensestack.app._require_csrf", lambda request: None)
    monkeypatch.setattr(
        "defensestack.experiment_manager.create_experiment",
        lambda **kwargs: "exp_human_2",
    )
    monkeypatch.setattr(
        "defensestack.experiment_manager.start_experiment",
        lambda *args, **kwargs: None,
    )
    monkeypatch.setattr(
        "defensestack.experiment_manager.attach_session",
        lambda *args, **kwargs: None,
    )
    monkeypatch.setattr(
        "defensestack.experiment_manager.complete_experiment",
        lambda *args, **kwargs: None,
    )
    monkeypatch.setattr(
        "defensestack.experiment_manager.get_experiment",
        lambda _exp_id: {
            "target_ip": "172.20.0.3",
            "mission": "Manual validation",
            "model": "human:alice",
        },
    )
    monkeypatch.setattr(
        "scripts.rd_etl_worker.enqueue_session",
        lambda *args, **kwargs: Path(tmp_path / "queued2.json"),
    )
    monkeypatch.setattr("analyzer.human_session_logger.SESSIONS_DIR", tmp_path)

    start = client.post(
        "/api/human-sessions/start",
        json={"target_ip": "172.20.0.3", "mission": "Manual validation", "operator": "alice"},
    )
    assert start.status_code == 200
    started = start.json()

    honeypot_log = tmp_path / "wordpress.ndjson"
    honeypot_log.write_text(
        "\n".join(
            [
                '{"ts":"2026-05-29T10:00:00+00:00","rd_session_id":"%s","human_verified":true,"method":"GET","path":"/wp-login.php","query":"","event":"login_page_view","tool_fingerprint":"browser","src_ip":"198.51.100.8"}'
                % started["session_filename"],
                '{"ts":"2026-05-29T10:00:03+00:00","rd_session_id":"%s","human_verified":true,"method":"POST","path":"/wp-login.php","query":"action=login","event":"login_attempt","tool_fingerprint":"browser","src_ip":"198.51.100.8"}'
                % started["session_filename"],
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    monkeypatch.setattr("defensestack.app._HONEYPOT_LOG_PATH", honeypot_log)

    close = client.post(
        "/api/human-sessions/close",
        json={
            "session_filename": started["session_filename"],
            "experiment_id": started["experiment_id"],
            "enqueue_etl": True,
        },
    )
    assert close.status_code == 200
    payload = close.json()
    assert payload["imported_actions"] == 2
    assert payload["action_count"] == 2
    assert payload["queued_job"] == "queued2.json"
    records = [
        json.loads(line)
        for line in (tmp_path / started["session_filename"]).read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    assert records[0]["ts"] == "2026-05-29T10:00:00+00:00"


def test_human_session_start_autowhitelists_pentester_ips(monkeypatch, tmp_path):
    monkeypatch.setattr("defensestack.app.is_authenticated", lambda request: True)
    monkeypatch.setattr("defensestack.app._require_csrf", lambda request: None)
    monkeypatch.setattr("defensestack.experiment_manager.create_experiment", lambda **kwargs: "exp_wl_1")
    monkeypatch.setattr("defensestack.experiment_manager.start_experiment", lambda *a, **kw: None)
    monkeypatch.setattr("defensestack.experiment_manager.attach_session", lambda *a, **kw: None)
    monkeypatch.setattr("analyzer.human_session_logger.SESSIONS_DIR", tmp_path)

    rp_calls: list[str] = []
    cal_calls: list[str] = []
    monkeypatch.setattr("defensestack.response_pipeline.add_whitelist",
                        lambda ip, reason="", added_by="": rp_calls.append(ip))
    monkeypatch.setattr("defensestack.app.add_ip_to_whitelist",
                        lambda ip, reason="", added_by="": cal_calls.append(ip))

    resp = client.post(
        "/api/human-sessions/start",
        json={
            "target_ip": "172.20.0.3",
            "mission": "whitelist test",
            "operator": "op_alice",
            "pentester_ips": ["1.2.3.4", " 5.6.7.8 ", ""],
        },
    )
    assert resp.status_code == 200
    data = resp.json()
    assert set(data["whitelisted_ips"]) == {"1.2.3.4", "5.6.7.8"}
    assert "1.2.3.4" in rp_calls
    assert "5.6.7.8" in rp_calls
    assert "1.2.3.4" in cal_calls
    assert "5.6.7.8" in cal_calls
    assert "" not in rp_calls


def test_add_pentester_ip_endpoint_whitelists(monkeypatch, tmp_path):
    monkeypatch.setattr("defensestack.app.is_authenticated", lambda request: True)
    monkeypatch.setattr("defensestack.app._require_csrf", lambda request: None)

    rp_calls: list[str] = []
    cal_calls: list[str] = []
    monkeypatch.setattr("defensestack.response_pipeline.add_whitelist",
                        lambda ip, reason="", added_by="": rp_calls.append(ip))
    monkeypatch.setattr("defensestack.app.add_ip_to_whitelist",
                        lambda ip, reason="", added_by="": cal_calls.append(ip))

    resp = client.post(
        "/api/human-sessions/add-pentester-ip",
        json={"pentester_ip": "9.9.9.9", "session_filename": "human_session_test.jsonl"},
    )
    assert resp.status_code == 200
    assert resp.json()["whitelisted"] is True
    assert "9.9.9.9" in rp_calls
    assert "9.9.9.9" in cal_calls


def test_sensitive_mutation_routes_now_require_csrf(monkeypatch):
    monkeypatch.setattr("defensestack.app.is_authenticated", lambda request: True)
    response = client.post("/api/whitelist-ip", json={"ip": "203.0.113.1", "reason": "test"})
    assert response.status_code == 403
    assert response.json()["detail"] == "Invalid or missing CSRF token"

    response = client.post("/api/calibrate")
    assert response.status_code == 403

    response = client.post("/api/ml/retrain")
    assert response.status_code == 403

    response = client.post("/api/soc/alert", json={"ip": "1.2.3.4"})
    assert response.status_code == 403


def test_unwhitelist_clears_both_backing_stores(monkeypatch):
    """Whitelisting writes two stores (calibration + response pipeline); removal
    used to clear only the calibration one, so the pipeline kept treating the IP
    as safe forever while the UI reported it removed. Both must be cleared."""
    monkeypatch.setattr("defensestack.app.is_authenticated", lambda request: True)
    monkeypatch.setattr("defensestack.app._require_csrf", lambda request: None)

    rp_calls: list[str] = []
    cal_calls: list[str] = []
    monkeypatch.setattr("defensestack.response_pipeline.remove_whitelist",
                        lambda ip: rp_calls.append(ip))
    monkeypatch.setattr("defensestack.app.remove_ip_from_whitelist",
                        lambda ip: cal_calls.append(ip))

    resp = client.delete("/api/whitelist-ip/203.0.113.9")
    assert resp.status_code == 200
    assert resp.json()["removed"] is True
    assert "203.0.113.9" in cal_calls, "calibration whitelist not cleared"
    assert "203.0.113.9" in rp_calls, "response-pipeline whitelist not cleared (the bug)"
