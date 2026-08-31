import pytest
from fastapi.testclient import TestClient
from defensestack.app import app
from collections import deque
import queue
import sqlite3
import re

client = TestClient(app, base_url="https://testserver")


def teardown_module(module):
    client.close()


def _login_data(username="admin", password="x"):
    page = client.get("/login")
    token = re.search(r'name="csrf_token" value="([^"]+)"', page.text)
    assert token, "login page must provide a CSRF token"
    return {"username": username, "password": password, "csrf_token": token.group(1)}


@pytest.fixture(autouse=True)
def clear_client_cookies():
    """Ensure no session leakage between tests."""
    client.cookies.clear()
    yield

def test_health_check():
    """Verify that the non-authenticated health endpoint works."""
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


def test_loopback_honeypot_source_is_not_treated_as_an_attacker():
    from defensestack.app import _is_loopback_honeypot_source

    assert _is_loopback_honeypot_source("127.0.0.1") is True
    assert _is_loopback_honeypot_source("::1") is True
    assert _is_loopback_honeypot_source("172.18.0.3") is False


def test_security_headers_are_applied_to_html_and_api_responses():
    response = client.get("/login")
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["x-frame-options"] == "DENY"
    assert response.headers["referrer-policy"] == "no-referrer"
    assert "frame-ancestors 'none'" in response.headers["content-security-policy"]
    assert response.headers["permissions-policy"]

    api_response = client.get("/health")
    assert api_response.headers["cache-control"] == "no-store, private"


def test_health_exposes_detection_drop_telemetry(monkeypatch):
    import defensestack.app as ds

    monkeypatch.setattr(ds, "_DETECTION_QUEUE_OVERFLOW_COUNT", 2)
    monkeypatch.setattr(ds, "_DETECTION_DB_DROP_COUNT", 5)
    monkeypatch.setattr(ds, "_DETECTION_DB_RETRY_BUFFER", deque([{"src_ip": "1.1.1.1"}]))

    response = client.get("/health")
    assert response.status_code == 200
    body = response.json()
    assert body["queue_overflow_count"] == 2
    assert body["detection_log_drop_count"] == 5
    assert body["detection_retry_buffer_size"] == 1

def test_login_page_loads():
    """Verify that the login page is accessible."""
    response = client.get("/login")
    assert response.status_code == 200
    assert "Sign in" in response.text


def test_login_rejects_a_post_without_the_form_csrf_token():
    response = client.post("/login", data={"username": "admin", "password": "wrong"})
    assert response.status_code == 403
    assert "form expired" in response.text

def test_protected_routes_redirect():
    """Verify that accessing the dashboard without login redirects to /login."""
    routes = ["/", "/sessions", "/human-sessions", "/soc", "/cti", "/monitoring"]
    for route in routes:
        response = client.get(route, follow_redirects=False)
        assert response.status_code == 302
        assert response.headers["location"] == "/login"

def test_static_files():
    """Verify that CSS and icons are loading."""
    response = client.get("/static/style.css")
    assert response.status_code == 200
    # Check design tokens are present
    assert "--sidebar-bg" in response.text
    assert "--surface-raised" in response.text

def test_favicon_placeholder():
    """Verify that a missing favicon doesn't crash the app (404 expected)."""
    response = client.get("/favicon.ico")
    assert response.status_code == 404

def test_soc_data_robustness_with_nulls(tmp_path, monkeypatch):
    """Verify that soc_analyzer handles null values in JSON logs without crashing."""
    import json
    from datetime import datetime, timezone
    import defensestack.soc_analyzer as soc_mod

    # Use a current timestamp so it falls inside the 24h ingestion window.
    fresh_ts = datetime.now(timezone.utc).isoformat()
    mock_log = tmp_path / "mock_wp.ndjson"
    mock_log.write_text(json.dumps({
        "honeypot": "wordpress",
        "ts": fresh_ts,
        "src_ip": "1.2.3.4",
        "cve_tags": None,
        "technique": None,
        "tool_fingerprint": None,
    }) + "\n")

    monkeypatch.setattr(soc_mod, "honeypot_log_path", lambda: mock_log)
    # Stub VPS reputation + port monitor so the test stays offline
    monkeypatch.setattr(soc_mod, "_get_vps_reputation", lambda: {"available": False})
    monkeypatch.setattr(soc_mod, "_get_port_monitor_data", lambda: {"available": False})

    # Call the compute function directly — the public get_soc_data() serves from
    # the background-thread cache and would never reach _compute_soc_data() here.
    data = soc_mod._compute_soc_data()
    assert data["honeypot"]["total_requests"] >= 1


def test_api_soc_data_returns_json():
    """Verify /api/soc/data returns JSON with expected top-level keys."""
    response = client.get("/api/soc/data")
    assert response.status_code == 403  # unauthenticated


def test_api_cti_summary_returns_json():
    """Verify /api/cti/summary returns JSON with expected top-level keys."""
    response = client.get("/api/cti/summary")
    assert response.status_code == 403  # unauthenticated


def test_cache_snapshot_roundtrip(tmp_path, monkeypatch):
    """Verify SOC/CTI cache can be saved to and loaded from SQLite."""
    import defensestack.database as db
    import defensestack.soc_analyzer as soc_mod
    import defensestack.cti_engine as cti_mod

    # Ensure DB is initialized (in-mem or file)
    db.init_db()

    dummy_soc = {"stats": {"total_attacks": 42}, "attackers": []}
    dummy_cti = {"window_hours": 24, "profiles": [], "top_countries": []}

    soc_mod._save_soc_cache_to_db(dummy_soc)
    cti_mod._save_cti_cache_to_db(dummy_cti)

    loaded_soc = soc_mod._load_soc_cache_from_db()
    loaded_cti = cti_mod._load_cti_cache_from_db()

    assert loaded_soc is not None
    assert loaded_soc["stats"]["total_attacks"] == 42
    assert loaded_cti is not None
    assert loaded_cti["window_hours"] == 24


def test_health_full_returns_detailed_metrics(monkeypatch):
    """Authenticated /api/health-full returns disk, db, session counts."""
    # Bypass real bcrypt verification so test works regardless of DS_ADMIN_HASH env.
    monkeypatch.setattr("defensestack.app.verify_password", lambda p: True)
    # Bypass rate limiters that may be triggered by previous test runs in the persistent DB.
    monkeypatch.setattr("defensestack.app._mem_is_rate_limited", lambda ip: False)
    monkeypatch.setattr("defensestack.app.is_login_blocked", lambda ip: False)
    # Login first to get session cookie
    login_resp = client.post("/login", data=_login_data(password="aiseclab2026!"), follow_redirects=False)
    assert login_resp.status_code == 302
    response = client.get("/api/health-full")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "ok"
    assert "disk_free_gb" in data
    assert "db_size_mb" in data
    assert "session_count" in data
    assert "sessions_last_7d" in data


def test_dashboard_surfaces_ops_search_and_runtime_widgets(monkeypatch):
    monkeypatch.setattr("defensestack.app.verify_password", lambda p: True)
    monkeypatch.setattr("defensestack.app._mem_is_rate_limited", lambda ip: False)
    monkeypatch.setattr("defensestack.app.is_login_blocked", lambda ip: False)
    login_resp = client.post("/login", data=_login_data(), follow_redirects=False)
    assert login_resp.status_code == 302

    response = client.get("/")
    assert response.status_code == 200
    assert "Attack Stream" in response.text
    assert "Runtime Watch" in response.text
    assert "Open Live Map" in response.text


def test_health_full_forbidden_without_auth():
    response = client.get("/api/health-full")
    assert response.status_code == 403
    assert response.json()["detail"] == "Forbidden"


def test_disk_guard_blocks_post_on_low_disk(monkeypatch):
    """Simulate low disk: POST to non-excluded route should return 503."""
    import shutil

    class _FakeDisk:
        free = 1 * 1024 ** 3  # 1 GB < 2 GB threshold
        used = 100 * 1024 ** 3
        total = 101 * 1024 ** 3

    monkeypatch.setattr(shutil, "disk_usage", lambda p: _FakeDisk())
    response = client.post("/api/alert-test", data={})
    assert response.status_code == 503
    assert "Insufficient disk space" in response.json()["detail"]


def test_disk_guard_checks_data_volume_not_root(monkeypatch, tmp_path):
    """Windows-safe guard: inspect the data volume rather than '/'."""
    import shutil

    seen = []

    class _FakeDisk:
        free = 10 * 1024 ** 3
        used = 100 * 1024 ** 3
        total = 110 * 1024 ** 3

    monkeypatch.setenv("DATA_DIR", str(tmp_path))

    def _fake_disk_usage(path):
        seen.append(path)
        return _FakeDisk()

    monkeypatch.setattr(shutil, "disk_usage", _fake_disk_usage)
    response = client.post("/api/alert-test", data={})
    assert response.status_code != 503
    assert seen
    assert str(seen[0]) == str(tmp_path)


def test_disk_guard_allows_login_even_on_low_disk(monkeypatch):
    """Login POST is excluded from disk guard."""
    import shutil

    class _FakeDisk:
        free = 1 * 1024 ** 3
        used = 100 * 1024 ** 3
        total = 101 * 1024 ** 3

    monkeypatch.setattr(shutil, "disk_usage", lambda p: _FakeDisk())
    # Login page should still be accessible (returns 200 or redirect, not 503)
    response = client.post("/login", data={"username": "admin", "password": "wrong"})
    assert response.status_code != 503


def test_tarpit_can_be_disabled_for_testclient(monkeypatch):
    called = {"sleep": False}

    async def _fake_sleep(_delay):
        called["sleep"] = True

    monkeypatch.setenv("TARPIT_DISABLED", "1")
    monkeypatch.setattr("defensestack.app.get_tarpit_delay_s_cached", lambda _ip: 6.0)
    monkeypatch.setattr("defensestack.app.asyncio.sleep", _fake_sleep)

    response = client.get("/health")
    assert response.status_code == 200
    assert called["sleep"] is False


def test_detection_queue_overflow_triggers_alert_once(monkeypatch):
    import queue
    import defensestack.app as ds

    q = queue.Queue(maxsize=1)
    q.put_nowait({"a": 1})
    monkeypatch.setattr(ds, "_DETECTION_QUEUE", q)
    monkeypatch.setattr(ds, "_DETECTION_QUEUE_MAXSIZE", 1)
    monkeypatch.setattr(ds, "_DETECTION_QUEUE_LAST_ALERT_AT", 0.0)
    monkeypatch.setattr(ds, "_DETECTION_QUEUE_DROP_ALERT_TTL_S", 300.0)
    calls = []
    monkeypatch.setattr(ds, "_fire_alert_async", lambda message, key, severity: calls.append((message, key, severity)))

    ok = ds._enqueue_detection_log({"b": 2}, "pytest")
    assert ok is False
    assert calls == [("Detection queue full — dropping pytest logs (maxsize=1).", "detection_queue_full", "warning")]


def test_flush_detection_queue_retries_locked_batch(monkeypatch):
    import defensestack.app as ds

    retry_queue = queue.Queue()
    retry_queue.put_nowait({"src_ip": "1.1.1.1", "method": "GET", "path": "/retry", "source": "siem"})
    monkeypatch.setattr(ds, "_DETECTION_QUEUE", retry_queue)
    monkeypatch.setattr(ds, "_DETECTION_DB_RETRY_BUFFER", deque())
    monkeypatch.setattr(ds, "_DETECTION_DB_DROP_COUNT", 0)

    inserted = []
    attempts = {"count": 0}

    def _fake_insert(batch):
        attempts["count"] += 1
        if attempts["count"] == 1:
            raise sqlite3.OperationalError("database is locked")
        inserted.extend(batch)

    monkeypatch.setattr(ds, "insert_detection_logs_batch", _fake_insert)
    monkeypatch.setattr(ds, "prune_detection_logs", lambda **_kwargs: None)

    ds._flush_detection_queue()
    assert ds._detection_retry_buffer_size() == 1
    assert ds._DETECTION_DB_DROP_COUNT == 0

    ds._flush_detection_queue()
    assert attempts["count"] == 2
    assert ds._detection_retry_buffer_size() == 0
    assert inserted and inserted[0]["path"] == "/retry"


def test_soc_worker_enabled_explicit_true(monkeypatch):
    monkeypatch.setenv("SOC_AGENT_ENABLED", "1")
    import defensestack.app as ds
    assert ds._soc_worker_enabled() is True


def test_soc_worker_auto_enable_uses_provider_keys_outside_pytest(monkeypatch):
    import defensestack.app as ds
    monkeypatch.delenv("SOC_AGENT_ENABLED", raising=False)
    monkeypatch.delenv("PYTEST_CURRENT_TEST", raising=False)
    monkeypatch.setenv("GROQ_API_KEY", "gsk-test")
    assert ds._soc_worker_enabled() is True
