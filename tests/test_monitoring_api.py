from __future__ import annotations

import re

from fastapi.testclient import TestClient

from defensestack.app import app

client = TestClient(app, base_url="https://testserver")


def teardown_module(module):
    client.close()


def _login(monkeypatch):
    monkeypatch.setattr("defensestack.app.verify_password", lambda p: True)
    monkeypatch.setattr("defensestack.app._mem_is_rate_limited", lambda ip: False)
    monkeypatch.setattr("defensestack.app.is_login_blocked", lambda ip: False)
    page = client.get("/login", follow_redirects=False)
    if page.status_code == 302:
        return
    token = re.search(r'name="csrf_token" value="([^"]+)"', page.text)
    assert token
    resp = client.post(
        "/login",
        data={"username": "admin", "password": "x", "csrf_token": token.group(1)},
        follow_redirects=False,
    )
    assert resp.status_code == 302


def test_api_monitoring_snapshot_includes_runtime_sections(monkeypatch):
    _login(monkeypatch)
    monkeypatch.setattr(
        "defensestack.app._ops_monitor.get_service_health_snapshot",
        lambda: {
            "available": True,
            "checked_at": "2026-06-25T10:00:00+00:00",
            "summary": "All good",
            "issues": [],
            "services": [],
            "honeypot_log": {"exists": True, "path": "/tmp/wordpress.ndjson"},
        },
    )
    monkeypatch.setattr(
        "defensestack.app._ops_monitor.get_ingestion_snapshot",
        lambda: {
            "sources": [{"source": "siem", "count": 10, "last_seen": "2026-06-25T10:00:00+00:00"}],
            "honeypot_events": 2,
            "honeypot_last_seen": "2026-06-25T10:00:00+00:00",
            "honeypot_log_exists": True,
            "honeypot_log_path": "/tmp/wordpress.ndjson",
            "honeypot_log_age_seconds": 9,
        },
    )

    resp = client.get("/api/monitoring/snapshot")

    assert resp.status_code == 200
    payload = resp.json()
    assert payload["service_health"]["summary"] == "All good"
    assert payload["ingestion"]["honeypot_events"] == 2


def test_monitoring_page_loads_new_sections(monkeypatch):
    _login(monkeypatch)
    monkeypatch.setattr(
        "defensestack.app._ops_monitor.get_service_health_snapshot",
        lambda: {
            "available": True,
            "checked_at": "2026-06-25T10:00:00+00:00",
            "summary": "All good",
            "issues": [],
            "services": [],
            "honeypot_log": {"exists": True, "path": "/tmp/wordpress.ndjson"},
        },
    )
    monkeypatch.setattr(
        "defensestack.app._ops_monitor.get_ingestion_snapshot",
        lambda: {
            "sources": [],
            "honeypot_events": 0,
            "honeypot_last_seen": None,
            "honeypot_log_exists": True,
            "honeypot_log_path": "/tmp/wordpress.ndjson",
            "honeypot_log_age_seconds": 9,
        },
    )
    monkeypatch.setattr(
        "defensestack.app._ops_monitor.get_attack_map_points",
        lambda hours, limit, source: {"points": [], "countries": [], "window_hours": hours},
    )
    monkeypatch.setattr(
        "defensestack.app._ops_monitor.get_attack_event_feed",
        lambda limit, q, source, hours, after_id: {"events": [], "limit": limit, "after_id": after_id, "latest_id": after_id},
    )
    monkeypatch.setattr(
        "defensestack.app._ops_monitor.get_runtime_log_feed",
        lambda limit, q, source: {"events": [], "count": 0, "available_sources": ["siem"]},
    )

    resp = client.get("/monitoring")

    assert resp.status_code == 200
    assert "Attack Atlas" in resp.text
    assert "Event Explorer" in resp.text
    assert "Runtime logs" in resp.text
    # The redesigned map ships its overlay furniture and the severity legend.
    assert 'id="map-stats"' in resp.text
    assert 'id="map-legend"' in resp.text
    assert 'id="map-fit"' in resp.text


def test_attack_map_payload_carries_active_threshold(monkeypatch):
    """The map colours severity against the live decision threshold, so the
    payload must expose it. A regression here silently reverts the colouring to
    a fixed 40/70 scale that paints almost every flagged source clean."""
    from defensestack import ops_monitor

    monkeypatch.setattr(ops_monitor, "read_active_threshold", lambda *a, **k: 13.0)
    payload = ops_monitor.get_attack_map_points(window_hours=24, limit=5, source=None)
    assert payload["ai_threshold"] == 13.0
    assert "points" in payload and "countries" in payload


def test_attack_map_threshold_defaults_when_source_unavailable(monkeypatch):
    from defensestack import ops_monitor

    def _boom(*args, **kwargs):
        raise RuntimeError("calibration unreadable")

    monkeypatch.setattr(ops_monitor, "read_active_threshold", _boom)
    payload = ops_monitor.get_attack_map_points(window_hours=24, limit=5, source=None)
    assert payload["ai_threshold"] == 70.0


def test_api_monitoring_events_returns_searchable_feed(monkeypatch):
    _login(monkeypatch)
    monkeypatch.setattr(
        "defensestack.app._ops_monitor.get_attack_event_feed",
        lambda limit, q, source, hours, after_id: {
            "events": [
                {
                    "id": 44,
                    "timestamp": "2026-06-25T10:00:00+00:00",
                    "src_ip": "203.0.113.9",
                    "method": "GET",
                    "path": "/wp-login.php",
                    "query": "",
                    "user_agent": "curl/8.0",
                    "source": "honeypot",
                    "recon_pattern": "user_enumeration",
                    "ai_tag": "probe",
                    "ai_score": 74,
                    "is_ai_detected": 1,
                }
            ],
            "limit": limit,
            "after_id": after_id,
            "latest_id": 44,
        },
    )

    resp = client.get("/api/monitoring/events?q=wp-login&source=honeypot&hours=24")

    assert resp.status_code == 200
    payload = resp.json()
    assert payload["events"][0]["path"] == "/wp-login.php"
    assert payload["events"][0]["source"] == "honeypot"


def test_api_monitoring_runtime_logs_returns_filtered_lines(monkeypatch):
    _login(monkeypatch)
    monkeypatch.setattr(
        "defensestack.app._ops_monitor.get_runtime_log_feed",
        lambda limit, q, source: {
            "events": [
                {
                    "source": "siem",
                    "file": "defensestack.log",
                    "timestamp": "2026-06-25 12:00:00",
                    "level": "ERROR",
                    "message": "Docker container(s) not running: aisec-honeypot-wp.",
                }
            ],
            "count": 1,
            "available_sources": ["siem", "frontend", "honeypot"],
        },
    )

    resp = client.get("/api/monitoring/runtime-logs?source=siem&q=honeypot")

    assert resp.status_code == 200
    payload = resp.json()
    assert payload["count"] == 1
    assert "aisec-honeypot-wp" in payload["events"][0]["message"]
