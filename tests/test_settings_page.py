"""Tests for the Settings page and its API surface."""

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
    page = client.get("/settings")
    m = re.search(r'name="csrf-token" content="([^"]+)"', page.text)
    assert m
    return m.group(1)


def test_settings_page_requires_auth():
    r = client.get("/settings", follow_redirects=False)
    assert r.status_code == 302
    assert r.headers["location"] == "/login"


def test_settings_page_loads(monkeypatch):
    _login(monkeypatch)
    r = client.get("/settings")
    assert r.status_code == 200
    assert 'href="/settings"' in r.text  # wired into the nav
    assert "AI Provider Keys" in r.text


def test_api_settings_requires_auth():
    assert client.get("/api/settings").status_code == 403


def test_api_settings_shape_and_no_secret_leak(monkeypatch, tmp_path):
    monkeypatch.setenv("AISEC_ENV_FILE", str(tmp_path / "test.env"))
    monkeypatch.setenv("GROQ_API_KEY", "gsk_do_not_leak_me_1234")
    _login(monkeypatch)
    r = client.get("/api/settings")
    assert r.status_code == 200
    d = r.json()
    assert "sections" in d and isinstance(d["sections"], list)
    # The raw secret value must never appear in the JSON response.
    assert "gsk_do_not_leak_me_1234" not in r.text
    groq = None
    for sec in d["sections"]:
        for f in sec["fields"]:
            if f["key"] == "GROQ_API_KEY":
                groq = f
    assert groq is not None and groq["set"] is True and "value" not in groq


def test_api_settings_post_requires_auth():
    assert client.post("/api/settings", json={"LOG_LEVEL": "INFO"}).status_code == 403


def test_api_settings_post_requires_csrf(monkeypatch):
    _login(monkeypatch)
    r = client.post("/api/settings", json={"LOG_LEVEL": "INFO"})
    assert r.status_code == 403


def test_api_settings_post_validates(monkeypatch, tmp_path):
    monkeypatch.setenv("AISEC_ENV_FILE", str(tmp_path / "test.env"))
    _login(monkeypatch)
    token = _csrf()
    r = client.post(
        "/api/settings",
        json={"AISEC_BLOCK_THRESHOLD": 999, "LOG_LEVEL": "INFO", "DS_ADMIN_HASH": "x"},
        headers={"X-CSRF-Token": token},
    )
    assert r.status_code == 200
    d = r.json()
    assert d["ok"] is True
    assert "AISEC_BLOCK_THRESHOLD" in d["applied"]
    assert "LOG_LEVEL" in d["applied"]
    assert any(x["key"] == "DS_ADMIN_HASH" for x in d["rejected"])  # infra key blocked
    assert "AISEC_BLOCK_THRESHOLD" in d["restart_required"]


def test_settings_page_has_restart_banner(monkeypatch):
    _login(monkeypatch)
    r = client.get("/settings")
    assert r.status_code == 200
    assert 'id="set-restart-banner"' in r.text
    assert "showRestartBanner" in r.text  # wired to the save response


def test_api_test_webhook_requires_auth():
    assert client.post("/api/settings/test-webhook").status_code == 403


def test_api_test_webhook_no_webhook_configured(monkeypatch, tmp_path):
    monkeypatch.setenv("AISEC_ENV_FILE", str(tmp_path / "test.env"))
    for k in ("DISCORD_WEBHOOK_URL", "DISCORD_WEBHOOK_URL_INFO", "SLACK_WEBHOOK_URL"):
        monkeypatch.delenv(k, raising=False)
    _login(monkeypatch)
    token = _csrf()
    r = client.post(
        "/api/settings/test-webhook",
        json={"severity": "info"},
        headers={"X-CSRF-Token": token},
    )
    assert r.status_code == 200
    assert r.json()["sent"] is False
