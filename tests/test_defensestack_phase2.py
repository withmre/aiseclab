"""
Phase 2 tests for the DefenseStack SIEM:
  - /static/fp.js served and identical in spirit to the honeypot copy
  - POST /api/_telemetry → 204 (empty, normal, anomalous payloads)
  - Anomalous payload enqueues a detection_logs row with source='client_fp'
  - /login HTML loads fp.js with `defer`
  - Per-IP rate limiting
"""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

import defensestack.app as ds
from defensestack.app import app

client = TestClient(app, base_url="https://testserver")


def teardown_module(module):
    client.close()


@pytest.fixture(autouse=True)
def clear_state():
    client.cookies.clear()
    ds._telemetry_last_seen_ds.clear()
    yield
    ds._telemetry_last_seen_ds.clear()


def test_defensestack_fp_js_served():
    resp = client.get("/static/fp.js")
    assert resp.status_code == 200
    assert "javascript" in resp.headers.get("content-type", "").lower()
    body = resp.text
    for marker in ("navigator.webdriver", "AudioContext", "sendBeacon", "prototype_lies"):
        assert marker in body


def test_defensestack_login_loads_fp_js():
    resp = client.get("/login")
    assert resp.status_code == 200
    assert '<script src="/static/fp.js"' in resp.text
    assert "defer" in resp.text


def test_defensestack_telemetry_empty_body_returns_204():
    resp = client.post("/api/_telemetry")
    assert resp.status_code == 204


def test_defensestack_telemetry_normal_payload_no_enqueue(monkeypatch):
    seen: list[dict] = []
    def fake_put(item):
        seen.append(item)
    monkeypatch.setattr(ds._DETECTION_QUEUE, "put_nowait", fake_put)

    payload = {
        "v": 1,
        "webdriver": False,
        "ua": "Mozilla/5.0 Chrome/121.0.0.0",
        "platform": "Win32",
        "chrome_present": True,
        "chrome_runtime_present": True,
        "audio_sample_rate": 48000,
        "canvas_hash_1": "x", "canvas_hash_2": "x",
        "device_memory": 8,
        "webgl_renderer": "ANGLE (NVIDIA)",
        "missing_apis": [],
        "prototype_lies": [],
    }
    resp = client.post("/api/_telemetry", json=payload)
    assert resp.status_code == 204
    assert seen == []


def test_defensestack_telemetry_anomalous_payload_enqueues_client_fp(monkeypatch):
    seen: list[dict] = []
    def fake_put(item):
        seen.append(item)
    monkeypatch.setattr(ds._DETECTION_QUEUE, "put_nowait", fake_put)

    payload = {
        "v": 1,
        "webdriver": True,
        "cdc_leak": True,
        "webgl_renderer": "Google SwiftShader",
        "audio_sample_rate": 24000,
    }
    resp = client.post("/api/_telemetry", json=payload)
    assert resp.status_code == 204
    assert len(seen) == 1
    row = seen[0]
    assert row["source"] == "client_fp"
    assert row["is_ai_detected"] == 1
    assert row["ai_fingerprint"] == "client_fp_anomaly"
    for expected in ("webdriver_present", "chromedriver_leak", "swiftshader_gpu", "audio_24k_headless"):
        assert expected in row["ai_tag"], f"missing {expected} in ai_tag={row['ai_tag']}"


def test_defensestack_telemetry_rate_limited(monkeypatch):
    seen: list[dict] = []
    monkeypatch.setattr(ds._DETECTION_QUEUE, "put_nowait", lambda item: seen.append(item))
    payload = {"v": 1, "webdriver": True}
    client.post("/api/_telemetry", json=payload)
    client.post("/api/_telemetry", json=payload)
    assert len(seen) == 1


def test_defensestack_score_helper_matches_honeypot_logic():
    """Sanity: the SIEM-side scorer and the honeypot scorer agree on trap names."""
    payload = {
        "ua": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/121.0.0.0 Safari/537.36",
        "webdriver": True,
        "cdc_leak": True,
        "playwright_leak": True,
        "chrome_present": True,
        "chrome_runtime_present": False,
        "webgl_renderer": "Mesa Off-screen",
        "audio_sample_rate": 24000,
        "canvas_hash_1": "a", "canvas_hash_2": "b",
        "prototype_lies": ["userAgent"],
        "device_memory": 3,
        "platform": "Linux x86_64",
        "missing_apis": ["Notification", "RTCPeerConnection", "mediaDevices"],
        "iframe_webdriver": True,
    }
    traps = ds._score_client_fingerprint_ds(payload)
    expected = {
        "webdriver_present", "iframe_webdriver_leak", "chromedriver_leak",
        "playwright_leak", "chrome_object_empty", "swiftshader_gpu",
        "audio_24k_headless", "canvas_spoof", "prototype_lie",
        "device_memory_fake", "platform_mismatch", "headless_apis_missing",
    }
    assert set(traps) == expected


def test_defensestack_score_browser_layer_traps():
    """Phase-3 parity (platform_empty, webgl_absent) plus the new browser-layer
    traps (cpu cores, viewport geometry) fire on the SIEM-side scorer."""
    payload = {
        "ua": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/121.0.0.0 Safari/537.36",
        "platform": "",
        "webgl_renderer": "", "webgl_vendor": "",
        "hardware_concurrency": 0,
        "outer_w": 800, "outer_h": 600, "inner_w": 1200, "inner_h": 600,
    }
    traps = set(ds._score_client_fingerprint_ds(payload))
    assert traps == {"platform_empty", "webgl_absent", "cpu_cores_zero", "viewport_impossible"}


def test_defensestack_score_ua_data_platform_mismatch():
    """userAgentData.platform disagreeing with navigator.platform is scored."""
    payload = {
        "ua": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/121.0.0.0 Safari/537.36",
        "platform": "Win32",
        "user_agent_data_platform": "Linux",
    }
    traps = set(ds._score_client_fingerprint_ds(payload))
    assert traps == {"ua_data_platform_mismatch"}


def test_defensestack_score_clean_browser_no_traps():
    """A coherent desktop-Chrome fingerprint trips none of the new checks."""
    payload = {
        "ua": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/121.0.0.0 Safari/537.36",
        "platform": "Win32",
        "user_agent_data_platform": "Windows",
        "webgl_renderer": "ANGLE (NVIDIA GeForce RTX 3080)", "webgl_vendor": "Google Inc.",
        "hardware_concurrency": 16,
        "outer_w": 1920, "outer_h": 1080, "inner_w": 1920, "inner_h": 960,
    }
    assert ds._score_client_fingerprint_ds(payload) == []
