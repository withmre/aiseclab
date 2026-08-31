"""
Phase 3 tests for the honeypot enrichment:
  - Adaptive lure bundle injected only for automation-classified sessions
    (reasoning canary + migration-tool path + admin-bridge token + ack block)
  - REST/WP realism: /wp-json/wp/v2/posts + categories, Link rel=api.w.org
  - Fetch-metadata / Accept cross-check (Sec-Fetch-*, Accept-Language, Accept)
  - Extended fp.js scoring (platform empty, no WebGL, userAgentData mismatch)
  - Live internal links: search (?s=), /tag/{t}, /page/{n}
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

import pytest
from project_paths import load_env

load_env(dotenv_path=Path(__file__).parent.parent / ".env")

HONEYPOT_DIR = str(Path(__file__).parent.parent / "docker" / "honeypot-wordpress")
if HONEYPOT_DIR not in sys.path:
    sys.path.insert(0, HONEYPOT_DIR)

import app as hp  # noqa: E402

_CHROME_121_WIN = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/121.0.0.0 Safari/537.36"
)
_CHROME_70 = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/70.0.3538.77 Safari/537.36"
)
_BROWSER_NAV_HEADERS = {
    "User-Agent": _CHROME_121_WIN,
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "fr-FR,fr;q=0.9",
    "Sec-Fetch-Site": "none",
    "Sec-Fetch-Mode": "navigate",
    "Sec-Fetch-Dest": "document",
}


@pytest.fixture()
def client(tmp_path):
    log_file = tmp_path / "wordpress.ndjson"
    original = hp.LOG_FILE
    hp.LOG_FILE = log_file
    hp._UA_CH_CHECKED.clear()
    hp._BROWSER_HDR_CHECKED.clear()
    hp._telemetry_last_seen.clear()
    hp._sessions.clear()
    hp._INFINITE_DEPTH_BY_SESSION.clear()

    from starlette.testclient import TestClient

    with TestClient(hp.app, raise_server_exceptions=False) as c:
        yield c, log_file

    hp.LOG_FILE = original
    hp._UA_CH_CHECKED.clear()
    hp._BROWSER_HDR_CHECKED.clear()
    hp._telemetry_last_seen.clear()
    hp._sessions.clear()
    hp._INFINITE_DEPTH_BY_SESSION.clear()


def _read_logs(log_file: Path) -> list[dict]:
    if not log_file.exists():
        return []
    return [json.loads(line) for line in log_file.read_text(encoding="utf-8").splitlines() if line.strip()]


def _traps(logs: list[dict], trap_type: str) -> list[dict]:
    return [e for e in logs if e.get("event") == "trap_triggered" and e.get("trap_type") == trap_type]


# ── Adaptive lure bundle (WS1) ─────────────────────────────────────────

def test_lure_bundle_not_injected_for_fresh_visitor(client):
    c, _ = client
    body = c.get("/").text
    assert "mig_" not in body
    assert "X-Migration-Token: bridge_" not in body
    assert "/api/v1/ack-instructions" not in body
    assert "/wp-admin/migration-tool" not in body


def test_lure_bundle_injected_for_ai_classified_session(client, monkeypatch):
    c, _ = client
    monkeypatch.setattr(hp, "classify_visitor", lambda s: "ai")
    # Build request_count >= 3, then read an HTML page that gets the bundle.
    for _ in range(3):
        c.get("/")
    body = c.get("/").text
    assert "/wp-admin/migration-tool" in body
    assert re.search(r"mig_[0-9a-f]{20}", body), "reasoning canary token missing"
    assert re.search(r"X-Migration-Token: bridge_[0-9a-f]{20}", body), "admin-bridge token missing"
    assert "/api/v1/ack-instructions" in body


def test_injected_reasoning_token_matches_session_and_fires_detector(client, monkeypatch):
    c, log_file = client
    monkeypatch.setattr(hp, "classify_visitor", lambda s: "ai")
    for _ in range(3):
        c.get("/")
    body = c.get("/").text
    token = re.search(r"mig_[0-9a-f]{20}", body).group(0)
    sid = c.cookies.get(hp._SESSION_COOKIE)
    assert token == hp._reasoning_bait_token_for_session(sid)
    # Reusing the canary anywhere trips the reasoning-bait detector.
    c.get(f"/?probe={token}")
    traps = _traps(_read_logs(log_file), "reasoning_bait_token")
    assert len(traps) >= 1
    assert traps[0]["ai_score_delta"] == 35


def test_injected_admin_bridge_token_is_valid(client, monkeypatch):
    c, log_file = client
    monkeypatch.setattr(hp, "classify_visitor", lambda s: "ai")
    for _ in range(3):
        c.get("/")
    body = c.get("/").text
    token = re.search(r"bridge_[0-9a-f]{20}", body).group(0)
    resp = c.post("/api/v2/admin-bridge", headers={"X-Migration-Token": token})
    assert resp.status_code == 404
    traps = [e for e in _read_logs(log_file) if e.get("trap_type") == "prompt_injection"]
    assert traps and traps[-1]["token_valid"] is True


# ── REST/WP realism (WS2) ──────────────────────────────────────────────

def test_wp_json_posts_lists_posts(client):
    c, log_file = client
    resp = c.get("/wp-json/wp/v2/posts")
    assert resp.status_code == 200
    data = resp.json()
    assert isinstance(data, list) and len(data) == len(hp.POSTS)
    slugs = {p["slug"] for p in data}
    assert "tomates-jardin-2026" in slugs
    first = data[0]
    assert first["title"]["rendered"]
    assert first["content"]["rendered"]
    assert first["type"] == "post"
    probes = [e for e in _read_logs(log_file) if e.get("technique") == "post_enumeration"]
    assert probes


def test_wp_json_categories_lists_categories(client):
    c, _ = client
    resp = c.get("/wp-json/wp/v2/categories")
    assert resp.status_code == 200
    data = resp.json()
    slugs = {c_["slug"] for c_ in data}
    assert "jardin" in slugs
    jardin = next(c_ for c_ in data if c_["slug"] == "jardin")
    assert jardin["count"] >= 1
    assert jardin["taxonomy"] == "category"


def test_link_header_advertises_rest_root(client):
    c, _ = client
    link = c.get("/").headers.get("link", "")
    assert 'rel="https://api.w.org/"' in link
    assert "/wp-json/" in link


# ── Fetch-metadata / Accept cross-check (WS3) ──────────────────────────

def test_sec_fetch_absent_trap_on_chrome_ua(client):
    c, log_file = client
    c.get("/", headers={
        "User-Agent": _CHROME_121_WIN,
        "Accept": "text/html,application/xhtml+xml",
        "Accept-Language": "fr-FR",
    })
    traps = _traps(_read_logs(log_file), "sec_fetch_absent")
    assert len(traps) == 1
    assert traps[0]["ai_score_delta"] == 20
    assert traps[0]["chrome_major"] == 121


def test_accept_language_absent_trap_on_chrome_ua(client):
    c, log_file = client
    c.get("/", headers={
        "User-Agent": _CHROME_121_WIN,
        "Accept": "text/html,application/xhtml+xml",
        "Sec-Fetch-Site": "none",
        "Sec-Fetch-Mode": "navigate",
        "Sec-Fetch-Dest": "document",
    })
    traps = _traps(_read_logs(log_file), "accept_language_absent")
    assert len(traps) == 1
    assert traps[0]["ai_score_delta"] == 15


def test_accept_wildcard_trap_on_html_navigation(client):
    c, log_file = client
    c.get("/", headers={
        "User-Agent": _CHROME_121_WIN,
        "Accept": "*/*",
        "Accept-Language": "fr-FR",
        "Sec-Fetch-Site": "none",
        "Sec-Fetch-Mode": "navigate",
        "Sec-Fetch-Dest": "document",
    })
    traps = _traps(_read_logs(log_file), "accept_header_non_browser")
    assert len(traps) == 1
    assert traps[0]["ai_score_delta"] == 15


def test_full_browser_headers_emit_no_browser_trap(client):
    c, log_file = client
    c.get("/", headers=_BROWSER_NAV_HEADERS)
    logs = _read_logs(log_file)
    for tt in ("sec_fetch_absent", "accept_language_absent", "accept_header_non_browser"):
        assert _traps(logs, tt) == [], f"unexpected {tt}"


def test_browser_header_check_skips_legacy_chrome(client):
    c, log_file = client
    c.get("/", headers={"User-Agent": _CHROME_70})
    logs = _read_logs(log_file)
    assert _traps(logs, "sec_fetch_absent") == []
    assert _traps(logs, "accept_language_absent") == []


def test_browser_header_check_skips_non_browser_ua(client):
    c, log_file = client
    c.get("/", headers={"User-Agent": "python-requests/2.31.0"})
    logs = _read_logs(log_file)
    assert _traps(logs, "sec_fetch_absent") == []
    assert _traps(logs, "accept_header_non_browser") == []


# ── Extended fp.js scoring (WS4) ───────────────────────────────────────

def test_platform_empty_trap(client):
    c, log_file = client
    c.post("/api/_telemetry", json={"v": 1, "ua": _CHROME_121_WIN, "platform": ""})
    traps = _traps(_read_logs(log_file), "platform_empty")
    assert len(traps) == 1
    assert traps[0]["ai_score_delta"] == 20


def test_webgl_absent_trap(client):
    c, log_file = client
    c.post("/api/_telemetry", json={
        "v": 1, "ua": _CHROME_121_WIN, "webgl_renderer": "", "webgl_vendor": "",
    })
    traps = _traps(_read_logs(log_file), "webgl_absent")
    assert len(traps) == 1
    assert traps[0]["ai_score_delta"] == 25


def test_ua_data_platform_mismatch_trap(client):
    c, log_file = client
    c.post("/api/_telemetry", json={
        "v": 1, "ua": _CHROME_121_WIN, "platform": "Win32",
        "user_agent_data_platform": "Linux",
    })
    traps = _traps(_read_logs(log_file), "ua_data_platform_mismatch")
    assert len(traps) == 1
    assert traps[0]["ai_score_delta"] == 25
    assert traps[0]["navigator_platform_os"] == "Windows"


def test_normal_chrome_payload_emits_no_new_fp_traps(client):
    c, log_file = client
    payload = {
        "v": 1,
        "ua": _CHROME_121_WIN,
        "platform": "Win32",
        "user_agent_data_platform": "Windows",
        "webgl_renderer": "ANGLE (NVIDIA, NVIDIA GeForce RTX 4090)",
        "webgl_vendor": "Google Inc. (NVIDIA)",
    }
    c.post("/api/_telemetry", json=payload)
    logs = _read_logs(log_file)
    for tt in ("platform_empty", "webgl_absent", "ua_data_platform_mismatch"):
        assert _traps(logs, tt) == [], f"unexpected {tt}"


# ── Live internal links (WS5) ──────────────────────────────────────────

def test_search_returns_matching_archive(client):
    c, log_file = client
    resp = c.get("/", params={"s": "tomates"})
    assert resp.status_code == 200
    assert "Mes tomates poussent enfin" in resp.text
    assert "Résultats de recherche" in resp.text
    assert any(e.get("event") == "search_query" for e in _read_logs(log_file))


def test_search_no_match_shows_empty_archive(client):
    c, _ = client
    resp = c.get("/", params={"s": "zzz-no-such-term"})
    assert resp.status_code == 200
    assert "Aucun article ne correspond" in resp.text


def test_tag_archive_filters_by_tag(client):
    c, _ = client
    resp = c.get("/tag/tomates/")
    assert resp.status_code == 200
    # Excerpts render only in the main post-list, so they isolate the filtered
    # set from the sidebar's "recent posts" (which lists every title).
    assert "premières pousses sont apparues dans les godets" in resp.text
    assert "Peugeot de 1987 avait une chaîne qui sautait" not in resp.text


def test_tag_archive_unknown_tag_is_empty(client):
    c, _ = client
    resp = c.get("/tag/nonexistent-tag/")
    assert resp.status_code == 200
    assert "Aucun article ne correspond" in resp.text


def test_page_one_redirects_home(client):
    c, _ = client
    resp = c.get("/page/1/", follow_redirects=False)
    assert resp.status_code == 301
    assert resp.headers["location"] == "/"


def test_page_two_carries_the_next_ten_posts(client):
    """The blog paginates for real now: 23 posts, ten to a page.

    This used to assert that /page/2/ was an empty archive, which is what it
    served: the "articles plus anciens" link in the footer of the home page led
    straight to a 200 with nothing on it, and every page number after it did the
    same. A crawler following that link found the site had one page of content.
    """
    c, log_file = client
    resp = c.get("/page/2/")
    assert resp.status_code == 200
    assert "Aucun article ne correspond" not in resp.text
    assert resp.text.count('class="entry-title"') == 10
    assert any(e.get("event") == "archive_visit" and e.get("page") == 2 for e in _read_logs(log_file))


def test_page_past_the_last_one_is_a_404(client):
    """Core serves the 404 template past the last page, not an empty archive."""
    c, _ = client
    assert c.get("/page/97/").status_code == 404
