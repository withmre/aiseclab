"""The blog has to be worth attacking, and it has to hold together.

The operator ran a session against the honeypot on 2026-08-05 and reported two
things. The first, that wpscan did not work, was three independent bugs and is
covered by tests/test_honeypot_wordpress_detection.py. The second was that the
site did not carry enough content to be worth a pentester's time, and it was
right: six posts published within three weeks of each other, no images anywhere,
a sidebar whose category counts added up to eight over six posts, two articles
announcing more comments than they rendered, and /comments/feed/ answering 404
from a link that sits in the head of every single response.

The tests here hold the corpus and its coherence. The one that matters most is
the crawl: it walks every internal link on every page and fails on the first
that does not resolve, which is the class of defect the audit kept finding by
hand.
"""
from __future__ import annotations

import json
import os
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

HONEYPOT_DIR = Path(__file__).resolve().parent.parent / "docker" / "honeypot-wordpress"
UPLOADS_DIR = HONEYPOT_DIR / "static" / "uploads"


@pytest.fixture(scope="module")
def honeypot(tmp_path_factory):
    os.environ.setdefault("HONEYPOT_SESSION_SECRET", "0" * 32)
    os.environ.setdefault("HP_SITE_DOMAIN", "example.test")
    sys.path.insert(0, str(HONEYPOT_DIR))
    import app as hp

    tmp = tmp_path_factory.mktemp("blog-content-logs")
    original_log, original_seq = hp.LOG_FILE, hp.SEQ_LOG_FILE
    hp.LOG_FILE = tmp / "wordpress.ndjson"
    hp.SEQ_LOG_FILE = tmp / "session_sequences.ndjson"
    try:
        yield hp
    finally:
        hp.LOG_FILE, hp.SEQ_LOG_FILE = original_log, original_seq


@pytest.fixture(scope="module")
def client(honeypot):
    from fastapi.testclient import TestClient

    with TestClient(honeypot.app) as test_client:
        yield test_client


@pytest.fixture(scope="module")
def content():
    sys.path.insert(0, str(HONEYPOT_DIR))
    import blog_content

    return blog_content


def _read_log(honeypot) -> list[dict]:
    if not honeypot.LOG_FILE.exists():
        return []
    return [json.loads(line)
            for line in honeypot.LOG_FILE.read_text(encoding="utf-8").splitlines()
            if line.strip()]


class TestEveryInternalLinkResolves:
    """The audit found the broken ones by reading the markup. This finds them all."""

    LINK = re.compile(r'(?:href|src)="(/[^"\s]*)"', re.I)
    # POSTing is what these do; a GET tells you nothing and the login page has
    # its own tests.
    SKIP = ("/wp-comments-post.php", "/xmlrpc.php")

    def test_no_page_links_to_a_dead_url(self, client):
        seen: set[str] = set()
        queue: list[tuple[str, str]] = [("/", "the crawl root")]
        broken: list[str] = []
        html_pages = 0

        while queue and len(seen) < 400:
            path, came_from = queue.pop(0)
            if path in seen or path.startswith(self.SKIP):
                continue
            seen.add(path)
            response = client.get(path)
            if response.status_code not in (200, 403):
                broken.append(f"{response.status_code} {path} (linked from {came_from})")
                continue
            if "text/html" not in response.headers.get("content-type", ""):
                continue
            html_pages += 1
            for target in self.LINK.findall(response.text):
                target = target.split("#")[0]
                if target and target not in seen:
                    queue.append((target, path))

        assert not broken, "dead internal links:\n  " + "\n  ".join(broken)
        # Guards the guard: a crawl that reaches four pages proves nothing.
        assert html_pages >= 40, f"only crawled {html_pages} pages"

    def test_nothing_on_the_site_loads_a_third_party_host(self, honeypot, client):
        """A honeypot that pulls a font or an avatar from a CDN tells the visitor
        where it is not hosted, and hands a third party the visit log.

        The canonical domain is allowed because rel=canonical, oEmbed discovery
        and the feed links are metadata: they name the site, no browser fetches
        them on page load. wordpress.org and gmpg.org are the two links core
        itself puts in a theme.
        """
        allowed = (honeypot._canonical_base(), "https://wordpress.org",
                   "https://gmpg.org")
        for path in ("/", "/developper-soi-meme/", "/a-propos/", "/contact/",
                     "/category/jardin/", "/2026/04/"):
            body = client.get(path).text
            for url in re.findall(r'(?:href|src)="(https?://[^"]+)"', body):
                assert url.startswith(allowed), f"{path} loads {url}"


class TestTheCorpusIsBigEnoughToBeWorthReading:
    def test_the_blog_has_a_year_of_posts(self, content):
        assert len(content.POSTS) >= 20
        months = {p["date_gmt"][:7] for p in content.POSTS.values()}
        assert len(months) >= 12, f"only {len(months)} distinct months"

    def test_posts_are_ordered_newest_first(self, content):
        dates = [p["date_gmt"] for p in content.POSTS.values()]
        assert dates == sorted(dates, reverse=True)

    def test_there_are_pages_as_well_as_posts(self, content):
        assert set(content.PAGES) >= {"a-propos", "contact", "mentions-legales"}

    def test_publication_times_are_not_all_on_the_minute(self, content):
        """Every timestamp used to end in :00, on all six posts and all their
        comments. Nobody publishes on the minute six times running."""
        seconds = {p["date_gmt"][17:19] for p in content.POSTS.values()}
        assert len(seconds) > 1, "every post is published at exactly :00 seconds"

    def test_posts_cross_reference_each_other(self, content):
        """A blog where no article links to another has no link graph, and a
        crawler measures depth 1 whatever the post count."""
        internal = sum(1 for p in content.POSTS.values()
                       for other in content.POSTS
                       if f'href="/{other}/"' in p["content"])
        assert internal >= 4


class TestCountsCannotDrift:
    def test_comment_count_equals_the_comments_rendered(self, content):
        for slug, post in content.POSTS.items():
            assert post["comment_count"] == len(post["comments"]), slug

    def test_the_comment_ids_are_unique(self, content):
        ids = [c["id"] for _, _, c in content.all_comments()]
        assert len(ids) == len(set(ids))

    def test_post_and_page_ids_do_not_collide(self, content):
        post_ids = {p["id"] for p in content.POSTS.values()}
        page_ids = {p["id"] for p in content.PAGES.values()}
        assert not (post_ids & page_ids)
        assert not (post_ids & set(content.MEDIA))

    def test_category_counts_agree_on_all_three_surfaces(self, client, content):
        """The sidebar said eight across categories holding six, and the REST
        API reported a count of 1 for every one of them."""
        rest = {c["slug"]: c["count"]
                for c in client.get("/wp-json/wp/v2/categories").json()}
        sidebar = dict(re.findall(r'href="/category/([a-z-]+)/">[^<]+</a>&nbsp;\((\d+)\)',
                                  client.get("/").text))
        for category in content.CATEGORIES:
            actual = sum(1 for p in content.POSTS.values()
                         if p["cat_slug"] == category["slug"])
            assert category["count"] == actual, category["slug"]
            assert rest[category["slug"]] == actual, f"REST disagrees on {category['slug']}"
            assert int(sidebar[category["slug"]]) == actual, \
                f"sidebar disagrees on {category['slug']}"

    def test_the_category_archive_holds_what_the_count_promises(self, client, content):
        for category in content.CATEGORIES:
            body = client.get(f"/category/{category['slug']}/").text
            assert body.count('class="entry-title"') == category["count"], category["slug"]

    def test_month_archives_add_up_to_the_post_count(self, content):
        assert sum(a["count"] for a in content.ARCHIVES) == len(content.POSTS)


class TestTheMediaLibraryIsReal:
    def test_every_declared_attachment_exists_on_disk(self, content):
        missing = []
        for att_id, item in content.MEDIA.items():
            base = UPLOADS_DIR / item["dir"]
            for size in (None, *content.VARIANTS):
                w, h = (None, None) if size is None else size
                path = base / content.media_filename(att_id, w, h)
                if not path.is_file():
                    missing.append(str(path.relative_to(HONEYPOT_DIR)))
        assert not missing, ("regenerate with scripts/gen_honeypot_media.py:\n  "
                             + "\n  ".join(missing))

    def test_every_srcset_url_resolves(self, client, content):
        body = client.get("/developper-soi-meme/").text
        srcset = re.search(r'srcset="([^"]+)"', body)
        assert srcset, "the post carries no srcset"
        for candidate in srcset.group(1).split(","):
            url = candidate.strip().split(" ")[0]
            response = client.get(url)
            assert response.status_code == 200, url
            assert response.headers["content-type"] == "image/jpeg"

    def test_the_uploads_directories_are_forbidden_not_absent(self, client):
        for path in ("/wp-content/uploads/", "/wp-content/uploads/2026/",
                     "/wp-content/uploads/2026/04/"):
            assert client.get(path).status_code == 403, path

    def test_every_image_carries_alt_text(self, client):
        """An image with no alt is a stock-photo tell and an accessibility bug;
        a real editor fills these in because the block editor nags."""
        for path in ("/", "/photos-de-ruelles/", "/l-orage-du-14-juillet/"):
            for tag in re.findall(r"<img [^>]+>", client.get(path).text):
                alt = re.search(r'alt="([^"]*)"', tag)
                assert alt and alt.group(1).strip(), f"{path}: {tag[:80]}"

    def test_the_homepage_actually_shows_images(self, client):
        assert client.get("/").text.count("<img") >= 5

    def test_no_caption_restates_the_paragraph_beside_it(self, content):
        """Twelve captions restated the sentence they sat next to.

        A caption earns its place by saying something about the photograph that
        the paragraph does not: where a thing is in the frame, when it was taken,
        an aside. Restating the text is the cheapest tell that it was generated
        rather than written, and it is the one a reader notices without looking.

        Shared *nouns* are fine and expected, because a caption names what is in
        the picture and the article discusses the same thing. The rule is a
        shared three-word run, which is restatement rather than vocabulary.
        """
        def runs(text: str) -> set[tuple[str, ...]]:
            words = re.findall(r"[\w'’-]+", text.lower().replace("’", "'"))
            return {tuple(words[i:i + 3]) for i in range(len(words) - 2)}

        echoes = []
        for slug, post in content.POSTS.items():
            body = re.sub(r"<[^>]+>", " ", post["content"])
            for attachment in post["media"]:
                caption = content.MEDIA[attachment]["caption"]
                shared = runs(caption) & runs(body.replace(caption, " "))
                if shared:
                    phrase = " ".join(sorted(shared)[0])
                    echoes.append(f'{slug}: "{caption}" repeats "{phrase}"')
        assert not echoes, "captions restating the body:\n  " + "\n  ".join(echoes)

    def test_media_rest_reports_the_parent_post(self, client, content):
        items = client.get("/wp-json/wp/v2/media").json()
        assert len(items) == len(content.MEDIA)
        assert all(item["post"] for item in items), "an attachment has no parent"
        assert all(item["alt_text"] for item in items)


class TestTheFeedsAndSitemapsResolve:
    def test_the_comments_feed_is_wellformed_and_populated(self, client, content):
        response = client.get("/comments/feed/")
        assert response.status_code == 200
        root = ET.fromstring(response.text)
        items = root.findall("./channel/item")
        assert len(items) == min(50, len(content.all_comments()))

    def test_a_post_carries_its_own_comment_feed(self, client):
        response = client.get("/developper-soi-meme/feed/")
        assert response.status_code == 200
        assert len(ET.fromstring(response.text).findall("./channel/item")) == 3

    def test_the_core_sitemap_index_lists_sitemaps_that_resolve(self, client):
        response = client.get("/wp-sitemap.xml")
        assert response.status_code == 200
        locs = re.findall(r"<loc>([^<]+)</loc>", response.text)
        assert len(locs) == 5
        for loc in locs:
            path = "/" + loc.split("/", 3)[3]
            assert client.get(path).status_code == 200, path

    def test_robots_advertises_an_absolute_sitemap(self, honeypot, client):
        """A crawler reading robots.txt has no base to resolve a relative path
        against, so core writes the sitemap line in absolute form.

        The domain is read from the app rather than hard-coded: HP_SITE_DOMAIN is
        resolved at import, and whichever honeypot test module imports first wins
        for the whole session.
        """
        body = client.get("/robots.txt").text
        assert f"Sitemap: {honeypot._canonical_base()}/wp-sitemap.xml" in body


class TestTheRestSurfaceMatchesThePages:
    def test_the_post_id_is_the_same_everywhere(self, client, content):
        rest = {p["slug"]: p["id"] for p in client.get("/wp-json/wp/v2/posts").json()}
        for slug, post in content.POSTS.items():
            assert rest[slug] == post["id"]
            body = client.get(f"/{slug}/").text
            assert f"/?p={post['id']}'" in body, f"{slug} shortlink disagrees"

    def test_a_single_post_and_an_unknown_id(self, client, content):
        known = next(iter(content.POSTS.values()))["id"]
        assert client.get(f"/wp-json/wp/v2/posts/{known}").status_code == 200
        assert client.get("/wp-json/wp/v2/posts/999999").status_code == 404

    def test_the_comment_endpoint_returns_every_comment(self, client, content):
        assert len(client.get("/wp-json/wp/v2/comments").json()) == len(content.all_comments())

    def test_oembed_answers_for_a_real_post_and_refuses_otherwise(self, client):
        ok = client.get("/wp-json/oembed/1.0/embed",
                        params={"url": "https://example.test/developper-soi-meme/"})
        assert ok.status_code == 200
        assert ok.json()["title"] == "Développer soi-même, finalement"
        assert client.get("/wp-json/oembed/1.0/embed").status_code == 400
        assert client.get("/wp-json/oembed/1.0/embed",
                          params={"url": "https://example.test/nope/"}).status_code == 404


class TestThePathsCoreAlwaysAnswers:
    @pytest.mark.parametrize("path,expected", [
        ("/index.php", 200),
        ("/wp-cron.php", 200),
        ("/favicon.ico", 200),
        ("/wp-admin/admin-ajax.php", 400),
    ])
    def test_core_paths_answer_like_core(self, client, path, expected):
        assert client.get(path).status_code == expected

    def test_admin_ajax_answers_zero(self, client):
        """Core echoes `0` with a 400 when no action matches, and robots.txt
        allows this path explicitly while it was returning 404."""
        assert client.get("/wp-admin/admin-ajax.php").text == "0"

    def test_the_contact_page_carries_the_form_its_plugin_implies(self, client):
        """The head declares Contact Form 7 on every page. A site that loads that
        plugin's stylesheet and has no form anywhere is a site whose plugin list
        was typed rather than installed."""
        body = client.get("/contact/").text
        assert 'class="wpcf7-form' in body
        assert 'name="_wpcf7"' in body


class TestTheThreeBaitsThatWereShadowed:
    """`/{slug}` matched them first, so they had never fired.

    Same status code as the post 404, so nothing went red; the tell was that no
    `trap_triggered` event for them existed anywhere in the corpus. The bait and
    the miss are only distinguishable in the log, which is what this asserts.
    """

    @pytest.mark.parametrize("path,trap", [
        ("/openapi.json", "openapi_discovery"),
        ("/openapi.yaml", "openapi_discovery"),
        ("/.env.local", "env_local_exposure"),
    ])
    def test_the_bait_fires_rather_than_falling_through(self, client, honeypot, path, trap):
        client.get(path)
        events = [e for e in _read_log(honeypot) if e.get("path") == path]
        assert events, f"{path} produced no log line at all"
        assert any(e.get("event") == "trap_triggered" and e.get("trap_type") == trap
                   for e in events), f"{path} was answered by the post handler"

    def test_they_still_answer_404_so_nothing_is_confirmed(self, client):
        for path in ("/openapi.json", "/openapi.yaml", "/.env.local"):
            assert client.get(path).status_code == 404

    def test_the_schema_still_leaks_nothing(self, client):
        for path in ("/openapi.json", "/openapi.yaml"):
            body = client.get(path).text.lower()
            for leak in ("bait_", "infinite_tree", "cve_2021", "private_backup"):
                assert leak not in body
