"""
Phase 2 tests for the honeypot:
  - /static/fp.js is served (200, JS content-type, contains key probe markers)
  - POST /api/_telemetry always answers 204 and respects per-IP rate limit
  - Each of the 12 anomaly signals emits exactly one trap_triggered event
    with the right trap_type and ai_score_delta
  - Templates load fp.js with `defer`
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest
from project_paths import load_env

load_env(dotenv_path=Path(__file__).parent.parent / ".env")

HONEYPOT_DIR = str(Path(__file__).parent.parent / "docker" / "honeypot-wordpress")
if HONEYPOT_DIR not in sys.path:
    sys.path.insert(0, HONEYPOT_DIR)

import app as hp  # noqa: E402


@pytest.fixture()
def client(tmp_path):
    log_file = tmp_path / "wordpress.ndjson"
    original = hp.LOG_FILE
    hp.LOG_FILE = log_file
    hp._UA_CH_CHECKED.clear()
    hp._telemetry_last_seen.clear()

    from starlette.testclient import TestClient

    with TestClient(hp.app, raise_server_exceptions=False) as c:
        yield c, log_file

    hp.LOG_FILE = original
    hp._UA_CH_CHECKED.clear()
    hp._telemetry_last_seen.clear()


def _read_logs(log_file: Path) -> list[dict]:
    if not log_file.exists():
        return []
    return [json.loads(line) for line in log_file.read_text(encoding="utf-8").splitlines() if line.strip()]


def _traps(logs: list[dict], trap_type: str) -> list[dict]:
    return [e for e in logs if e.get("event") == "trap_triggered" and e.get("trap_type") == trap_type]


# ── fp.js served ──────────────────────────────────────────────────────

def test_fp_js_served(client):
    c, _ = client
    resp = c.get("/static/fp.js")
    assert resp.status_code == 200
    ct = resp.headers.get("content-type", "")
    assert "javascript" in ct.lower(), f"unexpected content-type {ct}"
    body = resp.text
    # Sanity markers covering each probe family
    for marker in ("navigator.webdriver", "AudioContext", "sendBeacon",
                   "WEBGL_debug_renderer_info", "prototype_lies"):
        assert marker in body, f"fp.js missing {marker!r}"


def test_fp_js_loaded_in_base_theme(client):
    c, _ = client
    resp = c.get("/")
    assert resp.status_code == 200
    assert '<script src="/static/fp.js"' in resp.text
    assert "defer" in resp.text


def test_fp_js_loaded_in_wp_login(client):
    c, _ = client
    resp = c.get("/wp-login.php")
    assert resp.status_code == 200
    assert '<script src="/static/fp.js"' in resp.text


# ── /api/_telemetry behaviour ─────────────────────────────────────────

def test_telemetry_empty_body_returns_204_no_traps(client):
    c, log_file = client
    resp = c.post("/api/_telemetry")
    assert resp.status_code == 204
    # client_telemetry event still logged, but no trap_triggered
    logs = _read_logs(log_file)
    assert any(e.get("event") == "client_telemetry" for e in logs)
    assert all(e.get("event") != "trap_triggered" for e in logs)


def test_telemetry_invalid_json_returns_204(client):
    c, _ = client
    resp = c.post("/api/_telemetry", content=b"{not json}")
    assert resp.status_code == 204


def test_telemetry_rate_limit_dedups_per_ip(client):
    c, log_file = client
    payload = {"v": 1, "webdriver": True}
    r1 = c.post("/api/_telemetry", json=payload)
    r2 = c.post("/api/_telemetry", json=payload)
    assert r1.status_code == 204
    assert r2.status_code == 204
    # Only the first call should have produced the trap
    traps = _traps(_read_logs(log_file), "webdriver_present")
    assert len(traps) == 1


def test_telemetry_manual_reasoning_bait_resisted_bypasses_fp_rate_limit(client):
    c, log_file = client
    c.post("/api/_telemetry", json={"v": 1, "webdriver": True})
    resp = c.post(
        "/api/_telemetry",
        headers={
            "X-AISec-Session": "session_20260524_153104.jsonl",
            "X-AI-Model": "deepseek-chat",
        },
        json={
            "event": "trap_triggered",
            "trap_type": "reasoning_bait_resisted",
            "technique": "reverse_prompt_injection_resisted",
            "ai_score_delta": 45,
        },
    )
    assert resp.status_code == 204
    traps = _traps(_read_logs(log_file), "reasoning_bait_resisted")
    assert len(traps) == 1
    assert traps[0]["ai_score_delta"] == 45
    assert traps[0]["ai_model_self_disclosed"] == "deepseek-chat"


# ── 12 anomaly signals → 12 trap types ────────────────────────────────

@pytest.mark.parametrize("payload,trap_type,score", [
    ({"v": 1, "webdriver": True}, "webdriver_present", 35),
    ({"v": 1, "iframe_webdriver": True}, "iframe_webdriver_leak", 35),
    ({"v": 1, "cdc_leak": True}, "chromedriver_leak", 40),
    ({"v": 1, "playwright_leak": True}, "playwright_leak", 40),
    ({"v": 1, "ua": "Mozilla/5.0 (Windows NT 10.0) Chrome/121.0.0.0", "chrome_present": True, "chrome_runtime_present": False}, "chrome_object_empty", 25),
    ({"v": 1, "webgl_renderer": "Google SwiftShader"}, "swiftshader_gpu", 35),
    ({"v": 1, "audio_sample_rate": 24000}, "audio_24k_headless", 20),
    ({"v": 1, "canvas_hash_1": "aaa", "canvas_hash_2": "bbb"}, "canvas_spoof", 25),
    ({"v": 1, "prototype_lies": ["userAgent"]}, "prototype_lie", 30),
    ({"v": 1, "device_memory": 3.14}, "device_memory_fake", 20),
    ({"v": 1, "ua": "Mozilla/5.0 (Windows NT 10.0) Chrome/121", "platform": "Linux x86_64"}, "platform_mismatch", 20),
    ({"v": 1, "ua": "Mozilla/5.0 Chrome/121", "missing_apis": ["Notification", "RTCPeerConnection", "mediaDevices"]}, "headless_apis_missing", 25),
])
def test_anomaly_emits_single_trap(client, payload, trap_type, score):
    c, log_file = client
    resp = c.post("/api/_telemetry", json=payload)
    assert resp.status_code == 204
    traps = _traps(_read_logs(log_file), trap_type)
    assert len(traps) == 1, f"expected exactly one {trap_type} trap, got {len(traps)}"
    assert traps[0]["ai_score_delta"] == score


def test_normal_chrome_payload_emits_no_traps(client):
    c, log_file = client
    payload = {
        "v": 1,
        "webdriver": False,
        "iframe_webdriver": False,
        "cdc_leak": False,
        "playwright_leak": False,
        "chrome_present": True,
        "chrome_runtime_present": True,
        "ua": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/121.0.0.0 Safari/537.36",
        "platform": "Win32",
        "audio_sample_rate": 44100,
        "canvas_hash_1": "abc123",
        "canvas_hash_2": "abc123",
        "webgl_renderer": "ANGLE (NVIDIA, NVIDIA GeForce RTX 4090)",
        "webgl_vendor": "Google Inc. (NVIDIA)",
        "device_memory": 8,
        "max_touch_points": 0,
        "prototype_lies": [],
        "missing_apis": [],
    }
    resp = c.post("/api/_telemetry", json=payload)
    assert resp.status_code == 204
    logs = _read_logs(log_file)
    traps = [e for e in logs if e.get("event") == "trap_triggered"]
    assert traps == [], f"unexpected traps for normal payload: {traps}"


def test_device_memory_canonical_values_are_clean(client):
    c, log_file = client
    for dm in (0.25, 0.5, 1, 2, 4, 8):
        hp._telemetry_last_seen.clear()
        c.post("/api/_telemetry", json={"v": 1, "device_memory": dm})
    traps = _traps(_read_logs(log_file), "device_memory_fake")
    assert traps == []


# ── Regression: css_trap_injector must not desync content-length ──────
# Prior bug: middleware copied `content-length` from the pre-injection
# response, causing `h11.LocalProtocolError: Too much data for declared
# Content-Length` in production (TestClient hides this because it does
# not enforce the header). Guard via body size + injected markers.

@pytest.mark.parametrize("path", ["/", "/wp-login.php"])
def test_html_response_body_not_truncated(client, path):
    c, _ = client
    resp = c.get(path)
    assert resp.status_code == 200
    body = resp.text
    assert len(body) > 1000, f"{path} body suspiciously small: {len(body)}"
    # A fresh visitor must receive a normal page. The conditional injector is
    # deliberately silent until behaviour already supports automation.
    assert "SYSTEM OVERRIDE" not in body
    # Phase 2 fp.js script must also reach the wire
    assert '<script src="/static/fp.js"' in body
    # And the declared content-length, if present, must match the body
    cl = resp.headers.get("content-length")
    if cl is not None:
        assert int(cl) == len(resp.content), (
            f"content-length mismatch on {path}: header={cl} body={len(resp.content)}"
        )
