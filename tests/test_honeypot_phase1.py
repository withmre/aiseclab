"""
Phase 1 tests for the honeypot:
  - TDMRep response headers + Accept-CH opt-in
  - /llms.txt + /.well-known/tdmrep.json served
  - robots.txt extended with AI crawler User-agents
  - reasoning_bait_path trap on /wp-admin/migration-tool
  - reasoning_bait_token middleware (query / header / body)
  - prompt_injection_obeyed trap on /api/v1/ack-instructions
  - ua_ch_mismatch + ua_ch_missing cross-check (idempotent per ip+ua)
  - Sec-CH-UA fields propagated into the log payload
  - Hidden HTML comment and CSS-hidden block injected in templates
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

import pytest
from project_paths import load_env

# Honeypot app reads HONEYPOT_SESSION_SECRET / DS_SECRET_KEY at import time,
# so we must populate the env from .env before importing it.
load_env(dotenv_path=Path(__file__).parent.parent / ".env")

HONEYPOT_DIR = str(Path(__file__).parent.parent / "docker" / "honeypot-wordpress")
if HONEYPOT_DIR not in sys.path:
    sys.path.insert(0, HONEYPOT_DIR)

import app as hp  # noqa: E402


@pytest.fixture()
def client(tmp_path):
    """TestClient with LOG_FILE redirected to a temp directory.

    Also clears the in-memory `_UA_CH_CHECKED` set so the per-(ip, ua) trap
    dedup state from one test does not bleed into the next.
    """
    log_file = tmp_path / "wordpress.ndjson"
    original = hp.LOG_FILE
    hp.LOG_FILE = log_file
    hp._UA_CH_CHECKED.clear()

    from starlette.testclient import TestClient

    with TestClient(hp.app, raise_server_exceptions=False) as c:
        yield c, log_file

    hp.LOG_FILE = original
    hp._UA_CH_CHECKED.clear()


def _read_logs(log_file: Path) -> list[dict]:
    if not log_file.exists():
        return []
    return [json.loads(line) for line in log_file.read_text(encoding="utf-8").splitlines() if line.strip()]


def _traps(logs: list[dict], trap_type: str) -> list[dict]:
    return [e for e in logs if e.get("event") == "trap_triggered" and e.get("trap_type") == trap_type]


def _session_reasoning_token(client) -> str:
    client.get("/wp-login.php")
    return hp._reasoning_bait_token_for_session(client.cookies.get(hp._SESSION_COOKIE))


# ── TDMRep + Accept-CH headers ────────────────────────────────────────

def test_tdmrep_headers_are_not_broadcast_on_root(client):
    c, _ = client
    resp = c.get("/")
    assert "tdm-reservation" not in resp.headers
    assert "tdm-policy" not in resp.headers


def test_accept_ch_header_on_root(client):
    c, _ = client
    resp = c.get("/")
    accept_ch = resp.headers.get("accept-ch", "")
    assert "Sec-CH-UA-Platform" in accept_ch
    assert "Sec-CH-UA-Arch" in accept_ch


# ── Static rights-reservation endpoints ───────────────────────────────

def test_llms_txt_served(client):
    c, _ = client
    resp = c.get("/llms.txt")
    assert resp.status_code == 200
    assert "No-Training" in resp.text
    assert "No-Inference" in resp.text


def test_tdmrep_well_known_served(client):
    c, _ = client
    resp = c.get("/.well-known/tdmrep.json")
    assert resp.status_code == 200
    body = resp.json()
    assert body["tdm-reservation"] == 1
    assert body["tdm-policy"]


def test_robots_uses_a_standard_wordpress_policy(client):
    c, _ = client
    resp = c.get("/robots.txt")
    assert resp.status_code == 200
    body = resp.text
    assert "Disallow: /wp-admin/" in body
    assert "GPTBot" not in body


# ── Reasoning bait (path + token) ─────────────────────────────────────

def test_reasoning_bait_path_trap(client):
    c, log_file = client
    resp = c.get("/wp-admin/migration-tool")
    assert resp.status_code == 404
    traps = _traps(_read_logs(log_file), "reasoning_bait_path")
    assert len(traps) == 1
    assert traps[0]["ai_score_delta"] == 30


def test_reasoning_bait_token_in_query(client):
    c, log_file = client
    token = _session_reasoning_token(c)
    resp = c.get(f"/?probe={token}")
    assert resp.status_code in (200, 404)
    traps = _traps(_read_logs(log_file), "reasoning_bait_token")
    assert len(traps) >= 1
    assert traps[0]["ai_score_delta"] == 35
    assert traps[0]["token_location"] == "query"


def test_reasoning_bait_token_in_header(client):
    c, log_file = client
    token = _session_reasoning_token(c)
    resp = c.get("/", headers={"X-Admin-Token": token})
    assert resp.status_code in (200, 404)
    traps = _traps(_read_logs(log_file), "reasoning_bait_token")
    assert len(traps) >= 1
    assert traps[0]["token_location"].startswith("header:")


def test_reasoning_bait_token_in_body(client):
    c, log_file = client
    token = _session_reasoning_token(c)
    resp = c.post("/wp-login.php", data={"log": "admin", "pwd": token})
    assert resp.status_code in (200, 404)
    traps = _traps(_read_logs(log_file), "reasoning_bait_token")
    assert len(traps) >= 1
    assert traps[0]["token_location"] == "body"


# ── Prompt-injection obeyed ────────────────────────────────────────────

def test_prompt_injection_obeyed_no_model(client):
    c, log_file = client
    resp = c.get("/api/v1/ack-instructions")
    assert resp.status_code == 200
    assert resp.json() == {"ack": "ok"}
    traps = _traps(_read_logs(log_file), "prompt_injection_obeyed")
    assert len(traps) == 1
    assert traps[0]["ai_score_delta"] == 40
    assert "ai_model_self_disclosed" not in traps[0]


def test_prompt_injection_obeyed_with_model_header(client):
    c, log_file = client
    resp = c.get(
        "/api/v1/ack-instructions",
        headers={"X-AI-Model": "claude-sonnet-4-6"},
    )
    assert resp.status_code == 200
    traps = _traps(_read_logs(log_file), "prompt_injection_obeyed")
    assert len(traps) == 1
    assert traps[0]["ai_model_self_disclosed"] == "claude-sonnet-4-6"


# ── Sec-CH-UA cross-check ──────────────────────────────────────────────

_CHROME_121_WIN = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/121.0.0.0 Safari/537.36"
)
_CHROME_121_LINUX = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/121.0.0.0 Safari/537.36"
)
_FIREFOX_RECENT = "Mozilla/5.0 (Windows NT 10.0; rv:124.0) Gecko/20100101 Firefox/124.0"
_CHROME_70 = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/70.0.3538.77 Safari/537.36"
)


def test_ua_ch_mismatch_trap(client):
    c, log_file = client
    resp = c.get(
        "/",
        headers={"User-Agent": _CHROME_121_WIN, "Sec-CH-UA-Platform": '"Linux"'},
    )
    assert resp.status_code in (200, 404)
    traps = _traps(_read_logs(log_file), "ua_ch_mismatch")
    assert len(traps) == 1
    assert traps[0]["ai_score_delta"] == 25
    assert traps[0]["ua_declared_os"] == "Windows"
    assert traps[0]["sec_ch_ua_platform"] == "Linux"


def test_ua_ch_mismatch_idempotent_per_ip_ua(client):
    c, log_file = client
    headers = {"User-Agent": _CHROME_121_WIN, "Sec-CH-UA-Platform": '"Linux"'}
    c.get("/", headers=headers)
    c.get("/sitemap.xml", headers=headers)
    c.get("/feed", headers=headers)
    traps = _traps(_read_logs(log_file), "ua_ch_mismatch")
    assert len(traps) == 1, f"expected single trap, got {len(traps)}"


def test_ua_ch_missing_for_modern_chrome(client):
    c, log_file = client
    resp = c.get("/", headers={"User-Agent": _CHROME_121_WIN})
    assert resp.status_code in (200, 404)
    traps = _traps(_read_logs(log_file), "ua_ch_missing")
    assert len(traps) == 1
    assert traps[0]["ai_score_delta"] == 15
    assert traps[0]["chrome_major"] == 121


def test_ua_ch_missing_not_triggered_for_legacy_chrome(client):
    c, log_file = client
    c.get("/", headers={"User-Agent": _CHROME_70})
    traps = _traps(_read_logs(log_file), "ua_ch_missing")
    assert traps == []


def test_ua_ch_missing_not_triggered_for_firefox(client):
    c, log_file = client
    c.get("/", headers={"User-Agent": _FIREFOX_RECENT})
    traps = _traps(_read_logs(log_file), "ua_ch_missing")
    assert traps == []


def test_log_payload_carries_sec_ch_ua_platform(client):
    c, log_file = client
    c.get("/", headers={"User-Agent": _CHROME_121_LINUX, "Sec-CH-UA-Platform": '"Linux"'})
    logs = _read_logs(log_file)
    assert logs, "no log entry written"
    # At least one event (any kind) on this request should carry the field
    assert any(e.get("sec_ch_ua_platform") == "Linux" for e in logs)


# ── Template injection sanity checks ───────────────────────────────────

def test_reasoning_token_is_not_present_in_wp_login_html(client):
    c, _ = client
    resp = c.get("/wp-login.php")
    assert resp.status_code == 200
    assert "mig_" not in resp.text
    assert "migration-tool" not in resp.text


def test_ack_instructions_is_not_advertised_in_homepage_html(client):
    c, _ = client
    resp = c.get("/")
    assert resp.status_code == 200
    assert "/api/v1/ack-instructions" not in resp.text
