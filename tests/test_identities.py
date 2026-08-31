"""Tests for the Identities page and its correlation API."""

import re

import pytest
from fastapi.testclient import TestClient
from defensestack.app import app

client = TestClient(app, base_url="https://testserver")

_FR = {"Accept-Language": "fr-FR,fr;q=0.9"}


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


def test_identities_page_requires_auth():
    response = client.get("/identities", follow_redirects=False)
    assert response.status_code == 302
    assert response.headers["location"] == "/login"


def test_identities_page_loads(monkeypatch):
    _login(monkeypatch)
    response = client.get("/identities")
    assert response.status_code == 200
    # Page-specific literal (not just the shared nav label).
    assert "Correlated identities" in response.text
    assert "How identities are linked" in response.text
    # The page is wired into the sidebar nav.
    assert 'href="/identities"' in response.text
    assert 'lang="en"' in response.text
    # Detail panel redesign: fact strip + fingerprint box, and each member IP
    # links out to its CTI profile.
    assert "id-facts" in response.text
    assert "id-fp-v" in response.text
    assert "/cti/attacker/" in response.text


def test_identities_page_stays_english_for_a_french_browser(monkeypatch):
    """The interface is English-only; Accept-Language must not change it."""
    _login(monkeypatch)
    response = client.get("/identities", headers=_FR)
    assert response.status_code == 200
    assert 'lang="en"' in response.text
    assert "Actors correlated across IPs" in response.text


def test_api_identities_requires_auth():
    response = client.get("/api/identities")
    assert response.status_code == 403


def test_api_identities_payload_shape(monkeypatch):
    _login(monkeypatch)
    response = client.get("/api/identities")
    assert response.status_code == 200
    data = response.json()
    assert isinstance(data.get("summary"), dict)
    assert isinstance(data.get("identities"), list)
    for key in ("total_identities", "multi_ip_identities",
                "tracked_ips", "high_confidence"):
        assert key in data["summary"]


def test_api_identities_bounds(monkeypatch):
    _login(monkeypatch)
    assert client.get("/api/identities?min_ips=1&limit=1").status_code == 200
    assert client.get("/api/identities?min_ips=0").status_code == 422
    assert client.get("/api/identities?limit=0").status_code == 422
    assert client.get("/api/identities?limit=1001").status_code == 422


def test_api_identity_detail_not_found(monkeypatch):
    _login(monkeypatch)
    response = client.get("/api/identities/id_does_not_exist")
    assert response.status_code == 404


def test_api_identities_rebuild_requires_auth():
    response = client.post("/api/identities/rebuild")
    assert response.status_code == 403
