"""Tests for the AI Attacker control page and its API surface."""

import re

import pytest
from fastapi.testclient import TestClient

from defensestack.app import app

client = TestClient(app, base_url="https://testserver")


def teardown_module(module):
    client.close()


def _login_data():
    page = client.get("/login")
    token = re.search(r'name="csrf_token" value="([^"]+)"', page.text)
    assert token
    return {"username": "admin", "password": "x", "csrf_token": token.group(1)}


@pytest.fixture(autouse=True)
def clear_client_cookies():
    client.cookies.clear()
    yield


def _login(monkeypatch):
    monkeypatch.setattr("defensestack.app.verify_password", lambda p: True)
    monkeypatch.setattr("defensestack.app._mem_is_rate_limited", lambda ip: False)
    monkeypatch.setattr("defensestack.app.is_login_blocked", lambda ip: False)
    resp = client.post("/login", data=_login_data(), follow_redirects=False)
    assert resp.status_code == 302


def _csrf():
    """The session CSRF token, read from the authed page meta tag."""
    page = client.get("/attacker")
    m = re.search(r'name="csrf-token" content="([^"]+)"', page.text)
    assert m
    return m.group(1)


def test_attacker_page_requires_auth():
    r = client.get("/attacker", follow_redirects=False)
    assert r.status_code == 302
    assert r.headers["location"] == "/login"


def test_attacker_page_loads(monkeypatch):
    _login(monkeypatch)
    r = client.get("/attacker")
    assert r.status_code == 200
    # Wired into the sidebar nav.
    assert 'href="/attacker"' in r.text
    assert "AI Attacker" in r.text


def test_api_status_requires_auth():
    assert client.get("/api/attacker/status").status_code == 403


def test_api_status_shape(monkeypatch):
    _login(monkeypatch)
    r = client.get("/api/attacker/status")
    assert r.status_code == 200
    d = r.json()
    for section in ("config", "providers", "state", "insights"):
        assert section in d
    assert "daemon_status" in d["state"]


def test_api_status_days_bounds(monkeypatch):
    _login(monkeypatch)
    assert client.get("/api/attacker/status?days=1").status_code == 200
    assert client.get("/api/attacker/status?days=365").status_code == 200
    assert client.get("/api/attacker/status?days=0").status_code == 422
    assert client.get("/api/attacker/status?days=400").status_code == 422


def test_api_config_requires_auth():
    assert client.get("/api/attacker/config").status_code == 403


def test_api_config_get(monkeypatch):
    _login(monkeypatch)
    r = client.get("/api/attacker/config")
    assert r.status_code == 200
    assert isinstance(r.json(), dict)


def test_api_config_post_requires_auth():
    assert client.post("/api/attacker/config", json={"paused": True}).status_code == 403


def test_api_config_post_requires_csrf(monkeypatch):
    _login(monkeypatch)
    r = client.post("/api/attacker/config", json={"paused": True})
    assert r.status_code == 403


def test_api_config_post_validates(monkeypatch, tmp_path):
    _login(monkeypatch)
    # Isolate the config file: the POST must never touch the real rd_config.json,
    # which the live attacker daemon reads on the VPS.
    import defensestack.attacker_config as ac

    cfgfile = tmp_path / "rd_config.json"
    cfgfile.write_text('{"providers": [], "cooldown_seconds": 300}', encoding="utf-8")
    monkeypatch.setattr(ac, "RD_CONFIG_PATH", cfgfile)

    token = _csrf()
    r = client.post(
        "/api/attacker/config",
        json={"cooldown_seconds": 5, "max_budget_usd": -1, "temperature": 9, "bogus_key": 1},
        headers={"X-CSRF-Token": token},
    )
    assert r.status_code == 200
    d = r.json()
    assert d["ok"] is True
    assert d["config"]["cooldown_seconds"] == 30   # clamped up
    assert d["config"]["max_budget_usd"] == 0.0     # clamped up
    assert d["config"]["temperature"] == 2.0        # clamped down
    assert any(x["key"] == "bogus_key" for x in d["rejected"])
