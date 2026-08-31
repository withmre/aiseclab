"""The honeypot must be recognisable as WordPress, or no scanner ever runs.

The operator ran wpscan against it on 2026-08-05 and it stopped after five
requests: `GET /`, `GET /`, `HEAD /`, `GET /4c01330.html` (its random 404
probe), `HEAD /wp-content/`. That is wpscan's detection preamble, not a scan.
It never enumerated anything because `target.wordpress?` returned false.

Three independent causes, each sufficient on its own:

  - the homepage body contained ZERO occurrences of `wp-content`, because the
    theme enqueued a single `/static/theme.css`. The `<meta name="generator">`
    tag was present, but wpscan reads that for the VERSION, after detection has
    already passed;
  - `HEAD` returned 404 on every route, because FastAPI's APIRoute takes
    `methods` verbatim and never adds HEAD the way Starlette's Route does, so
    HEAD fell through to catch_all. Steps 3 and 5 of the trace above;
  - `/wp-content/` returned the site's own 404, where a real WordPress behind
    Apache with `Options -Indexes` returns 403.

A fourth finding is not about scanners at all: `GET /openapi.json` served
34,870 bytes of FastAPI schema naming all 65 routes, `bait_*`, `env_leak`,
`cve_2021_41773` and `infinite_tree` included. A map of the deception, on a
path in every wordlist, on a route registered too early to be logged.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

HONEYPOT_DIR = Path(__file__).resolve().parent.parent / "docker" / "honeypot-wordpress"


@pytest.fixture(scope="module")
def client(tmp_path_factory):
    os.environ.setdefault("HONEYPOT_SESSION_SECRET", "0" * 32)
    os.environ.setdefault("HP_SITE_DOMAIN", "example.test")
    sys.path.insert(0, str(HONEYPOT_DIR))
    from fastapi.testclient import TestClient

    import app as honeypot

    # Redirect the log, exactly as tests/test_honeypot.py does.
    #
    # This fixture did not, and the honeypot writes to an absolute
    # /var/log/honeypot path. The pre-deploy gate runs on the production host as
    # the user that owns that directory, so every gate run appended real-looking
    # probe lines, from src_ip "testclient", to a live honeypot log directory.
    # 88 of them were sitting there when this was found.
    tmp = tmp_path_factory.mktemp("honeypot-logs")
    original_log, original_seq = honeypot.LOG_FILE, honeypot.SEQ_LOG_FILE
    honeypot.LOG_FILE = tmp / "wordpress.ndjson"
    honeypot.SEQ_LOG_FILE = tmp / "session_sequences.ndjson"
    try:
        with TestClient(honeypot.app) as test_client:
            yield test_client
    finally:
        honeypot.LOG_FILE, honeypot.SEQ_LOG_FILE = original_log, original_seq


class TestTheSchemaIsNotServed:
    def test_openapi_json_is_gone(self, client):
        """It listed every route by name, traps included."""
        assert client.get("/openapi.json").status_code == 404

    def test_the_docs_uis_stay_gone(self, client):
        assert client.get("/docs").status_code == 404
        assert client.get("/redoc").status_code == 404

    def test_no_trap_name_is_reachable_through_a_schema(self, client):
        """Belt and braces: whatever a future FastAPI upgrade renames, the
        operationIds of the baits must not be discoverable over HTTP."""
        for path in ("/openapi.json", "/openapi.yaml", "/docs", "/redoc"):
            body = client.get(path).text.lower()
            for leak in ("bait_", "infinite_tree", "cve_2021", "private_backup"):
                assert leak not in body, f"{path} leaks {leak}"


class TestHeadIsAnsweredLikeGet:
    """RFC 9110 section 9.3.2, and the two requests wpscan gave up on."""

    @pytest.mark.parametrize("path", ["/", "/wp-login.php", "/readme.html",
                                      "/feed/", "/robots.txt", "/sitemap.xml",
                                      "/wp-json/"])
    def test_head_matches_get(self, client, path):
        assert client.head(path).status_code == client.get(path).status_code

    def test_head_on_an_unknown_path_is_still_404(self, client):
        """The fix must not turn the 404 handler into a 200 machine: wpscan
        calibrates on a random path and a site that answers everything is as
        useless to it as one that answers nothing."""
        assert client.head("/4c01330.html").status_code == 404

    def test_the_method_is_not_rewritten_on_the_way_in(self, client):
        """A HEAD-to-GET middleware would have fixed the status code and
        destroyed the tool fingerprint: "HEADs before GETting" is a live PBQ1
        feature and `method` is a required log field."""
        source = (HONEYPOT_DIR / "app.py").read_text(encoding="utf-8")
        assert 'scope["method"] = "GET"' not in source
        assert "scope['method'] = 'GET'" not in source


class TestTheHomepageLooksLikeWordPress:
    def test_the_body_carries_wp_content_urls(self, client):
        """The single check wpscan's detector actually performs."""
        assert client.get("/").text.count("wp-content") >= 3

    def test_the_body_carries_wp_includes_urls(self, client):
        assert client.get("/").text.count("wp-includes") >= 2

    def test_the_generator_tag_survives(self, client):
        """Not sufficient for detection, but it is what reports the version
        once detection passes."""
        assert 'content="WordPress 6.4.3"' in client.get("/").text


class TestTheAssetSurfaceResolves:
    @pytest.mark.parametrize("path", [
        "/wp-content/themes/carnets-du-quotidien/style.css",
        "/wp-includes/css/dist/block-library/style.min.css",
        "/wp-includes/js/jquery/jquery.min.js",
        "/wp-includes/js/jquery/jquery.js",
        "/wp-includes/js/wp-embed.min.js",
        "/wp-content/plugins/contact-form-7/includes/css/styles.css",
        "/wp-content/plugins/revslider/public/assets/css/rs6.css",
    ])
    def test_every_enqueued_url_resolves(self, client, path):
        """A head full of 404s is worse than the single stylesheet it replaced."""
        assert client.get(path).status_code == 200

    def test_the_theme_stylesheet_carries_a_theme_header(self, client):
        """wpscan's main-theme finder reads `Theme Name:` and `Version:`."""
        body = client.get("/wp-content/themes/carnets-du-quotidien/style.css").text
        assert "Theme Name:" in body
        assert "Version:" in body

    @pytest.mark.parametrize("slug,version", [("contact-form-7", "5.7.6"),
                                              ("revslider", "6.2.22")])
    def test_plugin_readmes_carry_a_stable_tag(self, client, slug, version):
        """`Stable tag` is the line the plugin-version finder reads."""
        body = client.get(f"/wp-content/plugins/{slug}/readme.txt").text
        assert f"Stable tag: {version}" in body


class TestDirectoriesAreForbiddenNotAbsent:
    @pytest.mark.parametrize("path", ["/wp-content/", "/wp-content/plugins/",
                                      "/wp-content/themes/", "/wp-content/uploads/",
                                      "/wp-includes/"])
    def test_a_real_directory_returns_403(self, client, path):
        assert client.get(path).status_code == 403

    def test_head_on_a_directory_returns_403_too(self, client):
        """wpscan's fifth request, and the one it judged on."""
        assert client.head("/wp-content/").status_code == 403

    def test_an_unknown_plugin_slug_is_still_absent(self, client):
        """A blanket 403 under the prefix would report every plugin in the
        world as installed, which is an instant honeypot tell."""
        assert client.get("/wp-content/plugins/definitely-not-installed/").status_code == 404

    def test_the_existing_revslider_lure_still_answers(self, client):
        """It was reachable while all its parent directories 404'd, which no
        filesystem-backed server can do. The parents are 403 now; the lure must
        not have been lost in the change."""
        assert client.get("/wp-content/plugins/revslider/release_log.txt").status_code == 200


class TestTheSubresourceSkipListCoversTheNewPrefix:
    def test_wp_includes_is_skipped_for_referer_accounting(self):
        """`referer_chain_absent` fires at exactly three referer-less internal
        navigations. The theme now pulls jquery and wp-embed from /wp-includes/,
        so without this a browser trips a trap by loading the page."""
        source = (HONEYPOT_DIR / "app.py").read_text(encoding="utf-8")
        assert 'not path_str.startswith("/wp-includes/")' in source
