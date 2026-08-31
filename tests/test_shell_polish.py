"""Guards for the shell polish batch: JS i18n bridge, favicon, description,
login theme, dashboard empty state, SOC analyst verdict, build identity.

These are small features that are easy to silently undo during a redesign, and
each one had a concrete defect behind it.
"""

import re

import pytest
from fastapi.testclient import TestClient

from defensestack.app import app
from project_paths import PROJECT_ROOT

client = TestClient(app, base_url="https://testserver")
TEMPLATES = PROJECT_ROOT / "defensestack" / "templates"


def teardown_module(module):
    client.close()


def _read(name: str) -> str:
    return (TEMPLATES / name).read_text(encoding="utf-8")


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
    assert client.post("/login", data=_login_data(), follow_redirects=False).status_code == 302


# ── JS interface-string bridge ──

def test_js_i18n_bridge_declared_before_content_scripts():
    """window.t must exist in <head>: content-block scripts are parsed before
    the scripts at the end of <body>, which is what made an earlier build's
    window.escapeHtml undefined inside a page script."""
    base = _read("base.html")
    head = base.split("</head>")[0]
    assert "window.t = function" in head
    # The shared HTML escaper had the exact bug this test guards against, so it
    # now lives in <head> too: a page render function can never see it undefined.
    assert "window.escapeHtml = function" in head


def test_no_translation_catalogue_is_shipped():
    """The interface is English-only, so no page carries a catalogue payload."""
    base = _read("base.html")
    assert "DS_I18N" not in base
    assert "i18n_catalog_json" not in base
    assert not (PROJECT_ROOT / "defensestack" / "locales").exists()


def test_pages_stay_english_for_a_french_browser(monkeypatch):
    _login(monkeypatch)
    r = client.get("/soc", headers={"Accept-Language": "fr-FR,fr;q=0.9"})
    assert r.status_code == 200
    assert 'lang="en"' in r.text
    assert "Your verdict" in r.text


# ── favicon + description ──

def test_both_shells_have_favicon_and_description():
    for shell in ("base.html", "login.html"):
        markup = _read(shell)
        assert '/static/favicon.svg' in markup, shell
        assert 'name="description"' in markup, shell
        assert 'href="data:,"' not in markup, shell


def test_favicon_asset_exists_and_is_svg():
    asset = PROJECT_ROOT / "defensestack" / "static" / "favicon.svg"
    assert asset.exists()
    body = asset.read_text(encoding="utf-8")
    assert body.lstrip().startswith("<svg")


# ── login follows the stored theme ──

def test_login_does_not_hardcode_a_theme_on_body():
    login = _read("login.html")
    assert '<body class="theme-dark">' not in login
    head = login.split("</head>")[0]
    assert "ds-theme" in head  # restored before the first paint


# ── dashboard empty state ──

def test_dashboard_empty_state_replaces_hidden_card():
    dashboard = _read("dashboard.html")
    assert "stream-empty-state" in dashboard
    assert "No events in this window" in dashboard
    css = (PROJECT_ROOT / "defensestack" / "static" / "style.css").read_text(encoding="utf-8")
    # The whole card must no longer be display:none when empty.
    assert ".dashboard-command-grid.is-event-empty .stream-card { display: none; }" not in css
    assert ".dashboard-command-grid.is-event-empty .stream-card .stream-empty-state" in css


# ── SOC analyst verdict ──

def test_soc_page_exposes_verdict_controls(monkeypatch):
    _login(monkeypatch)
    r = client.get("/soc")
    assert r.status_code == 200
    assert "soc-verdict" in r.text
    assert "/api/soc/feedback/" in r.text


def test_soc_feedback_requires_auth():
    assert client.post("/api/soc/feedback/1", json={"override": "correct"}).status_code == 403


def test_soc_feedback_requires_csrf(monkeypatch):
    _login(monkeypatch)
    assert client.post("/api/soc/feedback/1", json={"override": "correct"}).status_code == 403


def test_soc_feedback_persists_human_override(monkeypatch):
    """The whole point of the verdict button: a valid POST must actually write
    human_override, which is what PBQ2's FN rate and kappa are computed from."""
    from defensestack import database as db

    conn = db._get_connection()
    try:
        cur = conn.execute(
            "INSERT INTO soc_decisions (alert_id, ip, ts, status, severity, confidence) "
            "VALUES ('verdict-e2e', '203.0.113.77', strftime('%s','now'), "
            "'True_Positive', 'High', 0.9)"
        )
        conn.commit()
        decision_id = cur.lastrowid
    finally:
        conn.close()

    _login(monkeypatch)
    page = client.get("/soc")
    token = re.search(r'name="csrf-token" content="([^"]+)"', page.text).group(1)
    r = client.post(
        f"/api/soc/feedback/{decision_id}",
        json={"override": "wrong", "note": "operator disagreed"},
        headers={"X-CSRF-Token": token},
    )
    assert r.status_code == 200 and r.json().get("ok") is True

    conn = db._get_connection()
    try:
        row = conn.execute(
            "SELECT human_override, human_note, human_ts FROM soc_decisions WHERE id = ?",
            (decision_id,),
        ).fetchone()
    finally:
        conn.close()
    assert row["human_override"] == "wrong"
    assert row["human_note"] == "operator disagreed"
    assert row["human_ts"] is not None


def test_soc_feedback_rejects_bad_override(monkeypatch):
    _login(monkeypatch)
    page = client.get("/soc")
    token = re.search(r'name="csrf-token" content="([^"]+)"', page.text).group(1)
    r = client.post(
        "/api/soc/feedback/999999",
        json={"override": "banana"},
        headers={"X-CSRF-Token": token},
    )
    assert r.status_code == 400


# ── build identity ──

def test_build_info_shape():
    from defensestack.build_info import BUILD_INFO, build_commit, build_summary
    assert set(BUILD_INFO) == {"commit", "branch", "committed_at"}
    assert isinstance(build_commit(), str) and build_commit()
    assert build_commit() in build_summary()


def test_public_health_does_not_leak_build():
    """The unauthenticated probe body stays free of identifying strings."""
    r = client.get("/health")
    assert r.status_code == 200
    assert "build" not in r.json()


def test_health_full_reports_build(monkeypatch):
    _login(monkeypatch)
    r = client.get("/api/health-full")
    assert r.status_code == 200
    assert "commit" in r.json().get("build", {})


# ── no dead JS element references ──

def test_no_js_writes_to_elements_that_do_not_exist():
    """Every getElementById target must exist in the rendered page.

    The design refonte removed a hero section but left the JS that fed it, so the
    dashboard fetched /api/monitoring/snapshot every 60s and threw the whole
    response away. Dead writes are invisible until someone reads the code and
    assumes the metric is displayed.

    This parses the *rendered* DOM, not the template source: a KPI id can be a
    literal `id="x"` attribute or supplied to the shared `_ui.html` `tile()`
    macro as `id='x'`, and only rendering resolves both (and the extended shell)
    to real attributes. A source scan silently misses a macro-supplied id.
    """
    import defensestack.app as app_module

    routes = {
        "dashboard.html": "/", "soc.html": "/soc", "settings.html": "/settings",
        "research.html": "/research", "attacker.html": "/attacker",
        "identities.html": "/identities", "cti.html": "/cti",
        "monitoring.html": "/monitoring",
    }
    # base.html ids arrive via the rendered shell; kept as a belt-and-suspenders
    # allowlist so a shell-provided id can never read as a dead write.
    shared = {"toast-container", "sidebar", "sidebar-toggle", "theme-switcher",
              "live-clock", "sidebar-hamburger", "sidebar-overlay"}
    original = app_module.is_authenticated
    app_module.is_authenticated = lambda request: True
    try:
        offenders = {}
        for name, route in routes.items():
            markup = client.get(route).text
            declared = set(re.findall(r'id="([^"]+)"', markup))
            referenced = set(re.findall(r"getElementById\(['\"]([^'\"]+)['\"]\)", markup))
            missing = {r for r in referenced if r not in declared and r not in shared}
            if missing:
                offenders[name] = sorted(missing)
    finally:
        app_module.is_authenticated = original
    assert not offenders, f"JS writes to non-existent ids: {offenders}"


def test_dashboard_does_not_fetch_the_discarded_snapshot():
    dashboard = _read("dashboard.html")
    assert "/api/monitoring/snapshot" not in dashboard
    # The endpoint itself stays: the Monitoring page renders it for real.
    assert "/api/monitoring/snapshot" in _read("monitoring.html")


# ── research hero carries the sample size ──

def test_research_hero_shows_per_class_n():
    research = _read("research.html")
    assert 'id="hero-auc-n"' in research
    assert "imbalance" in research
