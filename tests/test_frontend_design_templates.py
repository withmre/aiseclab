from pathlib import Path

from jinja2 import Environment


ROOT = Path(__file__).resolve().parents[1]
TEMPLATES = ROOT / "defensestack" / "templates"
STYLE = ROOT / "defensestack" / "static" / "style.css"


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def test_refactored_templates_are_valid_jinja() -> None:
    env = Environment()
    for name in (
        "base.html",
        "_ui.html",
        "login.html",
        "dashboard.html",
        "sessions.html",
        "human_sessions.html",
        "cti.html",
        "attacker_detail.html",
        "monitoring.html",
        "detection.html",
        "rd.html",
        "session_detail.html",
        "soc.html",
        "research.html",
        "identities.html",
        "attacker.html",
        "settings.html",
    ):
        env.parse(_read(TEMPLATES / name))


def test_frontend_design_primitives_are_present() -> None:
    css = _read(STYLE)
    assert ".layout-grid-main" in css
    assert ".chart-grid" in css
    assert ".section-nav" in css
    assert "@media (max-width: 1180px)" in css
    assert "@media (max-width: 900px)" in css
    assert "@media (max-width: 640px)" in css
    assert ".nav-collapsed .main-wrapper" in css


def test_theme_shell_offers_dark_and_light_only() -> None:
    css = _read(STYLE)
    base = _read(TEMPLATES / "base.html")
    assert "Libre Franklin" in css
    assert "--surface-raised" in css
    assert ".metric-tiles" in css
    assert "theme-switcher" in base
    assert "data-theme=\"modern\"" in base
    assert "data-theme=\"dark\"" in base
    # The cyber theme was removed; only dark (default) + light remain.
    assert "data-theme=\"cyber\"" not in base
    assert ".theme-cyber" not in css


def test_shell_assets_are_self_hosted() -> None:
    """A third-party stylesheet blocks the first paint and a webfont fetched
    over the network paints the page in a fallback face first. Both used to
    make the dashboard flash a different design on every load."""
    css = _read(STYLE)
    vendor = ROOT / "defensestack" / "static" / "vendor"
    for shell in ("base.html", "login.html"):
        markup = _read(TEMPLATES / shell)
        assert "fonts.googleapis.com" not in markup
        assert "fonts.gstatic.com" not in markup
        assert "cdnjs.cloudflare.com" not in markup
        assert "/static/vendor/fontawesome/css/all.min.css" in markup
        assert 'rel="preload" as="font"' in markup
    assert "fonts.googleapis.com" not in css
    assert "@font-face" in css
    for asset in (
        "fonts/libre-franklin-var-latin.woff2",
        "fonts/ibm-plex-mono-400-latin.woff2",
        "fontawesome/css/all.min.css",
        "fontawesome/webfonts/fa-solid-900.woff2",
    ):
        assert (vendor / asset).is_file(), asset


def test_shell_state_is_restored_before_first_paint() -> None:
    """The theme and the collapsed rail are restored in <head> on <html>. Doing
    it from the end-of-body script painted the default shell first, so the
    layout jumped once the script ran."""
    base = _read(TEMPLATES / "base.html")
    head = base.split("</head>", 1)[0]
    assert "nav-collapsed" in head
    assert "ds-theme" in head
    assert "documentElement" in head


def test_sidebar_collapse_animates_on_one_timeline() -> None:
    """The chevron rotation had no transition and the labels used display:none,
    so the arrow snapped and the labels vanished while the panel was still
    sliding. Every moving property now shares --dur-slow / --ease."""
    css = _read(STYLE)
    toggle = css.split(".sidebar-toggle {", 1)[1].split("}", 1)[0]
    assert "transform var(--dur-slow) var(--ease)" in toggle
    collapsed = css.split(".nav-collapsed .sidebar {", 1)[1].split("/* Main + header */", 1)[0]
    assert "display: none" not in collapsed
    assert "max-width: 0" in collapsed


def test_shared_shell_bootstraps_csrf_and_safe_rendering() -> None:
    base = _read(TEMPLATES / "base.html")
    assert 'name="csrf-token"' in base
    assert "X-CSRF-Token" in base
    assert "window.escapeHtml" in base
    assert "window.fetch = function" in base


def test_dynamic_cti_and_detection_values_are_escaped_before_html_rendering() -> None:
    cti = _read(TEMPLATES / "cti.html")
    detection = _read(TEMPLATES / "detection.html")
    assert "escapeHtml(" in cti
    assert "encodeURIComponent(ip)" in cti
    assert 'rel="noopener"' in cti
    assert "window.escapeHtml(log.path || '')" in detection
    assert "js-ip-detail" in detection
    assert "onclick=\"showIpDetail" not in detection


def test_dashboard_has_front_only_charts_and_clear_hierarchy() -> None:
    dashboard = _read(TEMPLATES / "dashboard.html")
    assert "kpi-strip dashboard-kpis" in dashboard
    assert "analyst-hero" not in dashboard
    assert "page-intent" not in dashboard
    assert "dashboard-command-grid" in dashboard
    assert "dashboard-analytics" in dashboard
    assert "dashboard-workbench" in dashboard
    assert "dashboard-event-search" in dashboard
    assert "dashboard-runtime-search" in dashboard
    assert "dash-score-trend" in dashboard
    assert "dash-class-mix" in dashboard
    assert "fetch('/api/sessions?limit=500')" in dashboard
    assert "fetch('/api/monitoring/events?limit=10" not in dashboard  # URL is built dynamically
    # The dashboard used to poll /api/monitoring/snapshot every 60s to fill a
    # hero section the redesign had already removed, so the whole response was
    # discarded. The endpoint still serves the Monitoring page; the dashboard
    # must not call it. See test_shell_polish.test_no_js_writes_to_elements...
    assert "fetch('/api/monitoring/snapshot')" not in dashboard
    assert "is-event-empty" in dashboard


def test_soc_and_rd_use_local_navigation_instead_of_long_single_page() -> None:
    soc = _read(TEMPLATES / "soc.html")
    rd = _read(TEMPLATES / "rd.html")
    assert 'data-soc-tab="overview"' in soc
    assert 'data-soc-panel="response" hidden' in soc
    assert 'data-soc-panel="auth" hidden' in soc
    assert 'id="soc-priority-list"' in soc
    assert 'data-rd-tab="analysis"' in rd
    assert 'data-rd-panel="raw" hidden' in rd


def test_sessions_table_has_responsive_toolbar_and_scroll_wrapper() -> None:
    sessions = _read(TEMPLATES / "sessions.html")
    ui = _read(TEMPLATES / "_ui.html")
    assert "toolbar-card" in sessions
    assert "compact-table" in sessions
    # The scroll wrapper moved into the shared _ui.html table_scroll() macro, so
    # the page selects it and the macro emits the wrapper class it used to inline.
    assert "ui.table_scroll" in sessions
    assert "table-wrap" in ui


def test_si_em_operational_pages_use_shared_shell_primitives() -> None:
    login = _read(TEMPLATES / "login.html")
    human = _read(TEMPLATES / "human_sessions.html")
    cti = _read(TEMPLATES / "cti.html")
    attacker = _read(TEMPLATES / "attacker_detail.html")
    detection = _read(TEMPLATES / "detection.html")
    monitoring = _read(TEMPLATES / "monitoring.html")
    session_detail = _read(TEMPLATES / "session_detail.html")
    css = _read(STYLE)

    assert "login-page-shell" in login
    assert "login-panel" in login
    assert "login-panel-points" not in login
    assert "page-shell-compact" in human
    assert "metric-tiles" in human
    assert "page-intent" not in human
    assert "toolbar-card" in cti
    assert "page-intent" not in cti
    assert "detail-chip-grid" in attacker
    assert "page-intent" not in attacker
    # Correlated-identity card: cross-IP actor block linking sibling CTI sheets.
    assert "Correlated Identity" in attacker
    assert "/cti/attacker/" in attacker
    assert ".id-facts" in css
    assert ".id-fp-v" in css
    assert "page-intent" not in detection
    assert "page-intent" not in session_detail
    assert "detail-grid-2" in session_detail
    assert ".metric-tiles" in css
    assert ".detail-grid-2" in css
    assert ".detail-chip-grid" in css
    assert ".login-panel" in css
    assert 'name="csrf_token"' in login
    assert "login-security-note" in login
    assert ".page-intent" not in css
    assert ".analyst-hero" not in css
    assert ".table-footer-bar" in css
    assert ".surface-note" in css
    assert 'class="ops-shell' in monitoring
    # The 663-line private stylesheet that re-implemented the design system
    # under ops-* names is gone; the page uses the shared primitives now.
    assert "<style>" not in monitoring
    assert "data-card" in monitoring and "metric-tiles" in monitoring


def test_dashboard_injects_a_numeric_threshold_constant() -> None:
    """The dashboard JS reads the threshold from a server-injected constant.

    If `stats.applied_threshold` ever goes missing, Jinja renders
    `var APPLIED_THRESHOLD = ;` and the whole script block dies silently.
    """
    import re

    from fastapi.testclient import TestClient

    import defensestack.app as app_module

    original = app_module.is_authenticated
    app_module.is_authenticated = lambda request: True
    try:
        client = TestClient(app_module.app, base_url="https://testserver")
        html = client.get("/").text
    finally:
        app_module.is_authenticated = original

    match = re.search(r"var APPLIED_THRESHOLD = ([^;]*);", html)
    assert match, "APPLIED_THRESHOLD constant missing from the dashboard"
    assert float(match.group(1)) > 0


# The refonte fixed three reveal tables that were toggled with style.display
# while carrying class="hidden" (display:none !important), so they could never
# show. These pin the classList reveal and forbid the regression.
def test_session_detail_correlation_table_reveals_via_classlist() -> None:
    sd = _read(TEMPLATES / "session_detail.html")
    assert '<table id="rd-corr-table" class="hidden">' in sd
    assert ".style.display" not in sd


def test_attacker_detail_tables_reveal_via_classlist() -> None:
    ad = _read(TEMPLATES / "attacker_detail.html")
    assert '<table id="ja4-table" class="hidden">' in ad
    assert '<table id="rd-link-table" class="hidden">' in ad
    assert ".style.display" not in ad


# The SOC honeypot tab shows its structure (zeros) on an empty DB rather than
# rendering a blank page, so the inner section is not hard-hidden.
def test_soc_honeypot_section_is_not_hard_hidden() -> None:
    soc = _read(TEMPLATES / "soc.html")
    assert '<div id="soc-honeypot-section">' in soc
    assert 'id="soc-honeypot-section" class="hidden"' not in soc


# The PBQ1 operating strip ships hidden and is toggled by data, so an empty
# response does not leave a bare hairline-topped strip closing the card.
def test_research_operating_strip_is_hidden_when_empty() -> None:
    research = _read(TEMPLATES / "research.html")
    assert 'id="pbq1-operating" hidden' in research
    assert "host.hidden = true" in research
    assert "host.hidden = false" in research


# [] is truthy in JS, so the insights sections key off length and an all-empty
# payload falls through to the canonical empty state instead of a blank card.
def test_detection_insights_guard_on_length_not_truthiness() -> None:
    detection = _read(TEMPLATES / "detection.html")
    assert "Object.keys(data.tagged_sessions).length > 0" in detection
    assert "findings.length > 0" in detection
    assert "insightPaths.length > 0" in detection
    assert "if (!html)" in detection
