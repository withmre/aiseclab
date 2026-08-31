"""Tests for the Research Highlights page and its aggregation endpoint."""

import json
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


def test_research_page_requires_auth():
    response = client.get("/research", follow_redirects=False)
    assert response.status_code == 302
    assert response.headers["location"] == "/login"


def test_research_page_loads(monkeypatch):
    _login(monkeypatch)
    response = client.get("/research")
    assert response.status_code == 200
    assert "Research Highlights" in response.text
    # The page is wired into the sidebar nav.
    assert 'href="/research"' in response.text


def test_api_research_requires_auth():
    response = client.get("/api/research")
    assert response.status_code == 403


def test_api_research_payload_shape(monkeypatch):
    """The endpoint always returns 200 with the three sections, even when a
    data source is missing: each block is isolated behind its own try/except."""
    _login(monkeypatch)
    response = client.get("/api/research")
    assert response.status_code == 200
    data = response.json()
    assert "generated_at" in data
    for section in ("scale", "pbq1", "pbq2"):
        assert section in data
        assert isinstance(data[section], dict)
    # availability flags are always present so the frontend can branch safely.
    assert "available" in data["pbq1"]
    assert "available" in data["pbq2"]


def test_api_research_carries_the_negative_class_provenance(monkeypatch, tmp_path):
    """A calibration the pipeline refused to act on must not reach the page as
    a finished result.

    This is the shape production actually produced on 2026-08-01: 6,405 AI
    sessions against 20 synthetic seeds and no real human session at all. The
    run wrote no candidate threshold and said so in the report's own note, and
    the endpoint dropped both the note and the negative-class split, so the
    page published AUC 1.0 under the label "statistically meaningful".
    """
    (tmp_path / "calibration_report.json").write_text(
        json.dumps(
            {
                "meta": {
                    "sample_count": 6425,
                    "min_samples_required": 30,
                    "ai_sessions": 6405,
                    "human_sessions": 20,
                },
                "metric_ranking_by_auc": [],
                "composite_heuristic_roc": {
                    "auc": 1.0,
                    "auc_ci95": {"lo": 0.9999, "hi": 1.0, "degenerate": True, "n_neg": 20},
                    "negatives": {"real": 0, "synthetic": 20},
                    "note": "negative class is 20 synthetic seed(s) against 0 real "
                    "human session(s); no candidate threshold written",
                },
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr("defensestack.app.DATA_DIR", tmp_path)
    _login(monkeypatch)

    p1 = client.get("/api/research").json()["pbq1"]

    assert p1["negatives"] == {"real": 0, "synthetic": 20}
    assert "synthetic" in (p1["composite_note"] or "")
    # 6,425 samples clears a floor of 30 several times over, and the corpus
    # still has no negative class. Sample count alone never earns the word.
    assert p1["meaningful"] is False


def test_api_research_calls_a_real_negative_class_meaningful(monkeypatch, tmp_path):
    """The guard must not fire on a corpus that has actual human sessions."""
    (tmp_path / "calibration_report.json").write_text(
        json.dumps(
            {
                "meta": {
                    "sample_count": 100,
                    "min_samples_required": 30,
                    "ai_sessions": 70,
                    "human_sessions": 30,
                },
                "metric_ranking_by_auc": [],
                "composite_heuristic_roc": {
                    "auc": 0.91,
                    "negatives": {"real": 30, "synthetic": 0},
                },
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr("defensestack.app.DATA_DIR", tmp_path)
    _login(monkeypatch)

    p1 = client.get("/api/research").json()["pbq1"]

    assert p1["meaningful"] is True
    assert p1["negatives"] == {"real": 30, "synthetic": 0}


def test_api_research_window_bounds(monkeypatch):
    """window_hours is validated (1..720)."""
    _login(monkeypatch)
    assert client.get("/api/research?window_hours=1").status_code == 200
    assert client.get("/api/research?window_hours=720").status_code == 200
    assert client.get("/api/research?window_hours=0").status_code == 422
    assert client.get("/api/research?window_hours=1000").status_code == 422
