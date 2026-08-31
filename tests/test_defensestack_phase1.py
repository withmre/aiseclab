"""
Phase 1 tests for the DefenseStack SIEM:
  - TDMRep response headers (`tdm-reservation`, `tdm-policy`) on every response
  - `Accept-CH` opt-in header advertised on every response
  - `/llms.txt` served with No-Training/No-Inference directives
  - `/.well-known/tdmrep.json` machine-readable rights reservation
"""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from defensestack.app import app

client = TestClient(app, base_url="https://testserver")


def teardown_module(module):
    client.close()


@pytest.fixture(autouse=True)
def clear_client_cookies():
    client.cookies.clear()
    yield


def test_defensestack_tdmrep_headers_on_login():
    resp = client.get("/login")
    assert resp.status_code == 200
    assert resp.headers.get("tdm-reservation") == "1"
    assert resp.headers.get("tdm-policy", "")


def test_defensestack_accept_ch_on_login():
    resp = client.get("/login")
    accept_ch = resp.headers.get("accept-ch", "")
    assert "Sec-CH-UA-Platform" in accept_ch
    assert "Sec-CH-UA-Model" in accept_ch


def test_defensestack_llms_txt_served():
    resp = client.get("/llms.txt")
    assert resp.status_code == 200
    assert "No-Training" in resp.text
    assert "No-Inference" in resp.text


def test_defensestack_tdmrep_well_known_served():
    resp = client.get("/.well-known/tdmrep.json")
    assert resp.status_code == 200
    body = resp.json()
    assert body["tdm-reservation"] == 1
    assert body["tdm-policy"]


def test_defensestack_tdmrep_headers_on_health():
    """Stealth headers must reach unauthenticated endpoints too."""
    resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.headers.get("tdm-reservation") == "1"
