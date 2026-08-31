"""The behaviour comparator must not invent evidence when it has no control arm.

Production ran for months with a baseline arm that matched zero rows. The
fallback query required an empty `ai_tag`, but the honeypot writes a
trap-variant tag on every row it emits, so the arm was always empty. The
finding generator then divided by a substituted 1, which turns every
`tagged > baseline * k` test into `tagged > 0`, and it emitted the same two
findings at confidence 0.686 and 0.95 on 537 consecutive cycles.

That would be a reporting artifact on its own. It is not, because
POST /api/detection/apply-suggestions reads the same file, keeps every finding
above 0.7 confidence, and subtracts from the operator-approved detection
threshold. The fabrication had a write path to the one number the whole project
is calibrated on.
"""
from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient

from defensestack import app as app_module
from defensestack.app import (
    _BASELINE_NONE,
    _BASELINE_UNATTRIBUTED,
    _BASELINE_VERIFIED_HUMAN,
    _BEHAVIOR_BASELINE_MIN_SAMPLES,
    app,
)
from defensestack.database import _get_connection, init_db
from project_paths import DATA_DIR


def _seed(rows: list[tuple[int, int, int, int]]) -> None:
    """rows: (is_ai_detected, human_verified, recon_score, count)."""
    init_db()
    conn = _get_connection()
    try:
        conn.execute("DELETE FROM detection_logs")
        for is_ai, human, recon, count in rows:
            for i in range(count):
                conn.execute(
                    "INSERT INTO detection_logs"
                    " (timestamp, src_ip, method, path, ai_tag, is_ai_detected,"
                    "  human_verified, recon_score, is_burst, duration_ms)"
                    " VALUES (datetime('now','-1 hours'), ?, 'GET', ?, ?, ?, ?, ?, 0, 5.0)",
                    (f"10.0.0.{i % 8}", f"/p{i % 12}", "home_visit", is_ai, human, recon),
                )
        conn.commit()
    finally:
        conn.close()


def test_the_fallback_arm_matches_rows_the_honeypot_actually_writes():
    """The regression. Every honeypot row carries an ai_tag, so an arm keyed on
    an empty tag can never match one, and the comparator had no denominator."""
    _seed([(1, 0, 20, 40), (0, 0, 0, 50)])

    snapshot = app_module._collect_behavior_snapshot()

    assert snapshot["baseline_kind"] == _BASELINE_UNATTRIBUTED
    assert snapshot["baseline"]["total"] == 50


def test_verified_human_traffic_wins_over_the_fallback():
    _seed([(1, 0, 20, 40), (0, 0, 0, 50), (0, 1, 0, 35)])

    snapshot = app_module._collect_behavior_snapshot()

    assert snapshot["baseline_kind"] == _BASELINE_VERIFIED_HUMAN
    assert snapshot["baseline"]["total"] == 35


def test_an_empty_window_is_reported_as_no_baseline():
    _seed([(1, 0, 20, 40)])

    snapshot = app_module._collect_behavior_snapshot()

    assert snapshot["baseline_kind"] == _BASELINE_NONE


@pytest.mark.asyncio
async def test_no_findings_are_emitted_below_the_sample_floor(monkeypatch):
    """A ratio against 3 requests is noise wearing a confidence score."""
    written: dict = {}
    monkeypatch.setattr(app_module, "_write_behavior_report", written.update)
    monkeypatch.setattr(
        app_module,
        "_collect_behavior_snapshot",
        lambda: {
            "traffic_stats": None,
            "rows": {"total": 500, "avg_duration": 1.0, "unique_ips": 4,
                     "unique_paths": 90, "burst_count": 400, "total_recon_score": 9000},
            "verified_human_count": 0,
            "baseline": {"total": _BEHAVIOR_BASELINE_MIN_SAMPLES - 1, "avg_duration": 1.0,
                         "unique_ips": 1, "unique_paths": 1, "burst_count": 0,
                         "total_recon_score": 0},
            "baseline_kind": _BASELINE_UNATTRIBUTED,
            "top_paths": [],
            "hourly": [],
        },
    )

    await _run_one_cycle(monkeypatch)

    assert written["findings"] == []
    assert written["baseline_sessions"]["sufficient"] is False


@pytest.mark.asyncio
async def test_findings_are_emitted_once_the_baseline_is_real(monkeypatch):
    written: dict = {}
    monkeypatch.setattr(app_module, "_write_behavior_report", written.update)
    monkeypatch.setattr(
        app_module,
        "_collect_behavior_snapshot",
        lambda: {
            "traffic_stats": None,
            "rows": {"total": 500, "avg_duration": 1.0, "unique_ips": 4,
                     "unique_paths": 90, "burst_count": 400, "total_recon_score": 9000},
            "verified_human_count": 200,
            "baseline": {"total": 200, "avg_duration": 1.0, "unique_ips": 20,
                         "unique_paths": 4, "burst_count": 2, "total_recon_score": 20},
            "baseline_kind": _BASELINE_VERIFIED_HUMAN,
            "top_paths": [],
            "hourly": [],
        },
    )

    await _run_one_cycle(monkeypatch)

    metrics = {f["metric"] for f in written["findings"]}
    assert metrics == {"burst_rate", "path_diversity", "recon_intensity"}
    assert written["baseline_sessions"]["sufficient"] is True
    assert written["baseline_sessions"]["kind"] == _BASELINE_VERIFIED_HUMAN


@pytest.mark.asyncio
async def test_the_findings_are_english(monkeypatch):
    """The app is English-only; these strings shipped in French and are the text
    an operator reads before moving the threshold."""
    written: dict = {}
    monkeypatch.setattr(app_module, "_write_behavior_report", written.update)
    monkeypatch.setattr(
        app_module,
        "_collect_behavior_snapshot",
        lambda: {
            "traffic_stats": None,
            "rows": {"total": 500, "avg_duration": 1.0, "unique_ips": 4,
                     "unique_paths": 90, "burst_count": 400, "total_recon_score": 9000},
            "verified_human_count": 200,
            "baseline": {"total": 200, "avg_duration": 1.0, "unique_ips": 20,
                         "unique_paths": 4, "burst_count": 2, "total_recon_score": 20},
            "baseline_kind": _BASELINE_VERIFIED_HUMAN,
            "top_paths": [],
            "hourly": [],
        },
    )

    await _run_one_cycle(monkeypatch)

    blob = json.dumps(written["findings"], ensure_ascii=False).lower()
    for french in ("rafales", "sessions ia", "poids burst", "scoring au", "renforcer"):
        assert french not in blob, french


async def _run_one_cycle(monkeypatch) -> None:
    """Drive _analyze_behavior_patterns through exactly one iteration."""
    import asyncio

    calls = {"n": 0}

    async def _sleep(_seconds):
        calls["n"] += 1
        if calls["n"] >= 2:
            raise asyncio.CancelledError

    monkeypatch.setattr(app_module.asyncio, "sleep", _sleep)
    with pytest.raises(asyncio.CancelledError):
        await app_module._analyze_behavior_patterns()


def _write_report(payload: dict) -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    (DATA_DIR / "behavior_analysis.json").write_text(
        json.dumps(payload), encoding="utf-8"
    )


@pytest.fixture()
def authed_client(monkeypatch):
    monkeypatch.setattr(app_module, "is_authenticated", lambda request: True)
    monkeypatch.setattr(app_module, "_require_csrf", lambda request: None)
    return TestClient(app)


def test_apply_suggestions_refuses_an_insufficient_baseline(authed_client, monkeypatch):
    moved = []
    monkeypatch.setattr(app_module, "set_active_threshold",
                        lambda *a, **k: moved.append(a))
    _write_report({
        "findings": [{"metric": "recon_intensity", "confidence": 0.95}],
        "baseline_sessions": {"total_requests": 0, "sufficient": False,
                              "kind": _BASELINE_NONE},
    })

    response = authed_client.post("/api/detection/apply-suggestions")

    assert response.status_code == 409
    assert not moved


def test_apply_suggestions_refuses_a_non_human_baseline(authed_client, monkeypatch):
    """Traffic the detector failed to attribute is internet noise, not a human
    pentester. Tuning the PBQ1 threshold against it measures the sensor."""
    moved = []
    monkeypatch.setattr(app_module, "set_active_threshold",
                        lambda *a, **k: moved.append(a))
    _write_report({
        "findings": [{"metric": "recon_intensity", "confidence": 0.95}],
        "baseline_sessions": {"total_requests": 500, "sufficient": True,
                              "kind": _BASELINE_UNATTRIBUTED},
    })

    response = authed_client.post("/api/detection/apply-suggestions")

    assert response.status_code == 409
    assert not moved


def test_apply_suggestions_fails_closed_on_a_report_without_the_guard(authed_client, monkeypatch):
    """The report already on disk in production was written by the fabricating
    code and carries neither key. Treating that as acceptable is the bug."""
    moved = []
    monkeypatch.setattr(app_module, "set_active_threshold",
                        lambda *a, **k: moved.append(a))
    _write_report({"findings": [{"metric": "recon_intensity", "confidence": 0.95}]})

    response = authed_client.post("/api/detection/apply-suggestions")

    assert response.status_code == 409
    assert not moved


def test_apply_suggestions_still_works_on_a_real_human_baseline(authed_client, monkeypatch):
    moved = []
    monkeypatch.setattr(app_module, "set_active_threshold",
                        lambda *a, **k: moved.append(k.get("reason")))
    monkeypatch.setattr(app_module, "get_active_threshold", lambda *_a, **_k: 13.0)
    _write_report({
        "findings": [{"metric": "recon_intensity", "confidence": 0.95}],
        "baseline_sessions": {"total_requests": 500, "sufficient": True,
                              "kind": _BASELINE_VERIFIED_HUMAN},
    })

    response = authed_client.post("/api/detection/apply-suggestions")

    assert response.status_code == 200
    assert response.json()["new_threshold"] == 10.0
    assert moved
