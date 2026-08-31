"""Mechanical invariants for the frontend design system.

`test_frontend_design_templates.py` asserts that specific components exist.
This file asserts the *rules* they have to obey, so a regression is caught by
arithmetic rather than by someone noticing it in a screenshot. Every check here
was a real defect found in the 2026-08-01 design audit.
"""
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
TEMPLATES = ROOT / "defensestack" / "templates"
STYLE = ROOT / "defensestack" / "static" / "style.css"

TEMPLATE_FILES = sorted(TEMPLATES.glob("*.html"))


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _iter_top_level_blocks(css: str):
    """Yield (selector, body) for every top-level rule in the stylesheet.

    Nested at-rules (@media, @supports) are descended into, so a rule inside a
    media query is reported with its own selector, not the query's.
    """
    stack = []
    selector_start = 0
    depth = 0
    i = 0
    while i < len(css):
        ch = css[i]
        if ch == "{":
            selector = css[selector_start:i].strip()
            stack.append((selector, i + 1))
            depth += 1
        elif ch == "}":
            if stack:
                selector, body_start = stack.pop()
                depth -= 1
                yield selector, css[body_start:i]
            selector_start = i + 1
        i += 1


# Custom properties are declared in style.css and may also be set inline on an
# element (the sanctioned escape hatch for a computed geometry value, e.g.
# style="--h: 42%"). Both count as a definition.
_VAR_DEF = re.compile(r"(--[a-zA-Z0-9_-]+)\s*:")
_VAR_USE = re.compile(r"var\(\s*(--[a-zA-Z0-9_-]+)")


def test_no_undefined_css_variables() -> None:
    """A `var(--x)` with no `--x` anywhere resolves to nothing.

    Inside a `color-mix()` it is worse than nothing: the whole declaration
    becomes invalid, so a `background:` shorthand carrying one silently paints
    no background at all. That is exactly how the Monitoring hero gradient
    stopped rendering without anyone noticing.
    """
    sources = {"style.css": _read(STYLE)}
    for path in TEMPLATE_FILES:
        sources[path.name] = _read(path)

    defined = set()
    for text in sources.values():
        defined.update(_VAR_DEF.findall(text))

    undefined = {}
    for name, text in sources.items():
        missing = {v for v in _VAR_USE.findall(text) if v not in defined}
        if missing:
            undefined[name] = sorted(missing)

    assert not undefined, f"var() referencing undeclared custom properties: {undefined}"


def test_loop_variable_never_shadows_the_t_helper() -> None:
    """`{% for t in ... %}` rebinds the `t()` translation helper to a string.

    Any `t('...')` inside such a block raises `TypeError: 'str' object is not
    callable` at render time, so it is a latent 500 rather than a style nit.
    Jinja's `env.parse` cannot see it: only a real render can.
    """
    offenders = []
    for path in TEMPLATE_FILES:
        for lineno, line in enumerate(_read(path).splitlines(), 1):
            if re.search(r"{%-?\s*(for|set)\s+t\s*[,\s]", line):
                offenders.append(f"{path.name}:{lineno}")
    assert not offenders, f"loop/set variable named `t` shadows the i18n helper: {offenders}"


_TAG = re.compile(r"<[a-zA-Z][^>]*>", re.DOTALL)


def test_no_duplicate_class_attribute() -> None:
    """A second `class=` on one tag is silently dropped by the parser.

    The styling the author intended is simply absent, with no error anywhere.
    """
    offenders = []
    for path in TEMPLATES.glob("*.html"):
        text = _read(path)
        for match in _TAG.finditer(text):
            if len(re.findall(r"\bclass\s*=", match.group(0))) > 1:
                lineno = text.count("\n", 0, match.start()) + 1
                offenders.append(f"{path.name}:{lineno}")
    assert not offenders, f"tags carrying two class attributes: {sorted(offenders)}"


def test_cache_busters_are_in_lockstep() -> None:
    """Every `?v=` in every template is the same stamp.

    The login page carries its own stylesheet link and Monitoring carries its
    own Leaflet links, so bumping only `base.html` leaves a browser holding a
    stale asset against a fresh one. Enforcing it here retires frontend rule 3
    as a manual step.
    """
    stamps = {}
    for path in TEMPLATE_FILES:
        for stamp in re.findall(r"\?v=([A-Za-z0-9._-]+)", _read(path)):
            stamps.setdefault(stamp, []).append(path.name)
    assert len(stamps) <= 1, f"cache-buster stamps have drifted: {stamps}"


# Every authenticated HTML route, as registered in defensestack/app.py.
PAGE_ROUTES = [
    "/",
    "/sessions",
    "/human-sessions",
    "/soc",
    "/cti",
    "/cti/attacker/198.51.100.7",
    "/monitoring",
    "/detection",
    "/rd",
    "/attacker",
    "/research",
    "/identities",
    "/settings",
]


def test_every_authenticated_page_renders_200() -> None:
    """Render every page against an empty database.

    `env.parse` proves a template is syntactically valid; it cannot see a
    missing macro import, a macro called with the wrong arity, an `{% import %}`
    without `with context` (which drops `t` and blows up at render), or a loop
    variable shadowing a helper. Only a real render does.

    The suite runs against a freshly wiped `.pytest-data` database, so this is
    also the empty-state coverage the product has never had: any page that
    assumes a non-empty result set fails here.
    """
    from fastapi.testclient import TestClient

    import defensestack.app as app_module

    original = app_module.is_authenticated
    app_module.is_authenticated = lambda request: True
    try:
        client = TestClient(app_module.app, base_url="https://testserver")
        failures = []
        for route in PAGE_ROUTES:
            response = client.get(route)
            if response.status_code != 200:
                failures.append(f"{route} -> {response.status_code}")
    finally:
        app_module.is_authenticated = original

    assert not failures, f"pages that do not render on an empty database: {failures}"


def test_attacker_sheet_renders_when_enrichment_columns_are_null() -> None:
    """A partially enriched IP must not 500 the CTI attacker sheet.

    `ip_enrichment` rows are written incrementally: AbuseIPDB may answer without
    `blocklist_hits`, and every row created before a column was added carries
    NULL for it. The template compared those NULLs against an integer, and Jinja
    raises `TypeError: '>' not supported between NoneType and int`, so the whole
    page 500s for that IP. Rendering against an empty database never caught it
    because with no row at all the comparison is never reached.
    """
    from fastapi.testclient import TestClient

    import defensestack.app as app_module
    from defensestack.cti_engine import _ensure_enrichment_table
    from defensestack.database import _get_connection

    _ensure_enrichment_table()
    conn = _get_connection()
    conn.execute(
        "INSERT OR REPLACE INTO ip_enrichment (ip, country, city, org, lat, lon,"
        " abuse_score, blocklist_hits) VALUES (?,?,?,?,?,?,NULL,NULL)",
        ("203.0.113.99", "France", "Paris", "AS16276 OVH", 48.85, 2.35),
    )
    conn.commit()

    original = app_module.is_authenticated
    app_module.is_authenticated = lambda request: True
    try:
        client = TestClient(app_module.app, base_url="https://testserver")
        response = client.get("/cti/attacker/203.0.113.99")
    finally:
        app_module.is_authenticated = original

    assert response.status_code == 200, response.status_code


def test_login_page_renders_without_authentication() -> None:
    from fastapi.testclient import TestClient

    import defensestack.app as app_module

    client = TestClient(app_module.app, base_url="https://testserver")
    assert client.get("/login").status_code == 200


def _srgb_to_linear(c: float) -> float:
    return c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4


def _luminance(rgb) -> float:
    r, g, b = (_srgb_to_linear(v / 255) for v in rgb)
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def _contrast(fg, bg) -> float:
    lf, lb = _luminance(fg), _luminance(bg)
    hi, lo = max(lf, lb), min(lf, lb)
    return (hi + 0.05) / (lo + 0.05)


def _parse_colour(value: str):
    """Return (r, g, b, alpha) for a hex or rgb/rgba literal."""
    value = value.strip()
    if value.startswith("#"):
        h = value[1:]
        if len(h) == 3:
            h = "".join(c * 2 for c in h)
        return int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16), 1.0
    m = re.match(r"rgba?\(([^)]+)\)", value)
    if not m:
        return None
    parts = [p.strip() for p in m.group(1).split(",")]
    alpha = float(parts[3]) if len(parts) > 3 else 1.0
    return int(parts[0]), int(parts[1]), int(parts[2]), alpha


def _over(fg, bg):
    """Composite a possibly-translucent colour over an opaque one."""
    r, g, b, a = fg
    return tuple(round(a * c + (1 - a) * base) for c, base in zip((r, g, b), bg[:3]))


def _theme_tokens(css: str, selector: str) -> dict:
    start = css.index(selector)
    body = css[css.index("{", start) + 1: css.index("}", start)]
    return {
        name: value.strip()
        for name, value in re.findall(r"(--[a-z0-9-]+)\s*:\s*([^;]+);", body)
    }


THEME_SELECTORS = {"dark": ":root,\nbody.theme-dark", "modern": "body.theme-modern"}

# Floors, set just under what the tokens actually measure so this is a ratchet
# rather than a knife edge. Separation here is carried by three devices (surface
# step, border, edge or shadow), so a decorative card border is not held to the
# 3:1 that WCAG 1.4.11 requires of a control boundary; --focus is, because it is
# the only thing that says where the keyboard is.
CONTRAST_FLOORS = {
    "dark": {"surface_step": 1.12, "inset_step": 1.10, "border": 1.80,
             "border_strong": 2.60, "focus": 3.0},
    "modern": {"surface_step": 1.12, "inset_step": 1.10, "border": 1.55,
               "border_strong": 2.05, "focus": 3.0},
}


def test_theme_token_contrast_floors() -> None:
    """Hold the elevation and focus tokens to measured floors.

    Before the 2026-08-01 retune the page-to-card step was 1.076:1 (below the
    perceptual floor, so cards did not read as cards), --border sat at 1.40:1
    against its own surface, and the focus ring composited to 1.49:1 against a
    3:1 requirement. Those are all arithmetic, so they belong in the suite
    rather than in someone's judgement of a screenshot.
    """
    css = _read(STYLE)
    report = []
    for theme, selector in THEME_SELECTORS.items():
        tok = _theme_tokens(css, selector)
        floors = CONTRAST_FLOORS[theme]
        bg = _parse_colour(tok["--bg"])
        card = _parse_colour(tok["--card-bg"])
        raised = _over(_parse_colour(tok["--surface-raised"]), card)
        inset = _parse_colour(tok["--surface-inset"])

        page_to_card = _contrast(bg[:3], card[:3])
        card_to_inset = _contrast(card[:3], inset[:3])
        border = _contrast(_over(_parse_colour(tok["--border"]), card), card[:3])
        strong = _contrast(_over(_parse_colour(tok["--border-strong"]), card), card[:3])
        focus_on_card = _contrast(_over(_parse_colour(tok["--focus"]), card), card[:3])
        focus_on_bg = _contrast(_over(_parse_colour(tok["--focus"]), bg), bg[:3])

        report.append(
            f"{theme}: page/card {page_to_card:.3f}  card/inset {card_to_inset:.3f}  "
            f"border {border:.3f}  strong {strong:.3f}  focus {focus_on_card:.2f}"
        )
        assert page_to_card >= floors["surface_step"], f"{theme} page/card {page_to_card:.3f}"
        assert card_to_inset >= floors["inset_step"], f"{theme} card/inset {card_to_inset:.3f}"
        assert border >= floors["border"], f"{theme} --border {border:.3f}"
        assert strong >= floors["border_strong"], f"{theme} --border-strong {strong:.3f}"
        assert focus_on_card >= floors["focus"], f"{theme} --focus on card {focus_on_card:.2f}"
        assert focus_on_bg >= floors["focus"], f"{theme} --focus on page {focus_on_bg:.2f}"
        # A semantic colour must never be the brand accent: the sheet says so in
        # its own banner, and in the dark theme they were the same hex.
        assert tok["--info"] != tok["--accent"], f"{theme} --info equals --accent"
        # raised is only meaningful in dark; in light white is already the top
        # plane and elevation is the shadow's job, which is asserted separately.
        if theme == "dark":
            assert _contrast(raised, card[:3]) >= floors["surface_step"]

    print("\n" + "\n".join(report))


def test_light_theme_carries_elevation_with_a_shadow() -> None:
    """--surface-raised equals --card-bg in the light theme, by design.

    White is already the top plane, so a raised element cannot step up in fill
    and must be lifted by --shadow-sm instead. That makes the shadow load
    bearing there rather than decorative, so .stat-card has to carry it.
    """
    css = _read(STYLE)
    modern = _theme_tokens(css, "body.theme-modern")
    assert modern["--surface-raised"] == modern["--card-bg"]
    assert "none" not in modern["--shadow-sm"]
    block = css.split("\n.stat-card {", 1)[1].split("}", 1)[0]
    assert "box-shadow: var(--shadow-sm)" in block, ".stat-card lost its elevation"


def test_no_slop_copy() -> None:
    """Copy the audit flagged as filler, slogan, or untranslated.

    None of it carried information. The slogan headlines editorialised against
    nobody, the "Honesty." paragraph asserted a property the page either has or
    does not, and two French strings had leaked into an English-only UI.
    """
    banned = {
        "Runtime reality, not green boxes.": "slogan headline",
        "not by IP alone": "the same rhetorical construction, used twice",
        "<strong>Honesty.</strong>": "self-congratulatory meta paragraph",
        "Click to disable.": "a control narrating the affordance it already is",
        "Click to enable.": "a control narrating the affordance it already is",
        "Requetes AI": "untranslated French",
        "Repartition par source": "untranslated French",
    }
    found = []
    for path in TEMPLATE_FILES:
        text = _read(path)
        for phrase, why in banned.items():
            if phrase in text:
                found.append(f"{path.name}: {phrase!r} ({why})")
    assert not found, "\n".join(found)


def test_no_placebo_controls() -> None:
    """A button that reports success without calling anything is a lie.

    /detection shipped one: it raised "Suggestions applied" while
    POST /api/detection/apply-suggestions existed and worked.
    """
    detection = _read(TEMPLATES / "detection.html")
    assert "showToast('Suggestions applied'" not in detection
    assert "js-apply-suggestions" in detection
    assert "fetch('/api/detection/apply-suggestions'" in detection


def test_each_page_agrees_with_the_nav_on_its_own_name_and_icon() -> None:
    """The tab title and the breadcrumb icon have to match the sidebar.

    SOC read "SOC" in the nav and "Operations" in the tab title; CTI read "CTI"
    and "Intelligence". Monitoring used fa-desktop in the nav and
    fa-satellite-dish in its own breadcrumb, Detection fa-robot then
    fa-shield-virus, so the same page had two identities depending on where you
    looked. An h1 that expands an acronym is deliberate and is not checked here.
    """
    base = _read(TEMPLATES / "base.html")
    for template, name, icon in (
        ("soc.html", "SOC", "fa-user-shield"),
        ("cti.html", "CTI", "fa-spider"),
        ("detection.html", "AI Detection", "fa-robot"),
        ("monitoring.html", "Monitoring", "fa-desktop"),
        ("identities.html", "Identities", "fa-fingerprint"),
        ("research.html", "Research", "fa-microscope"),
    ):
        page = _read(TEMPLATES / template)
        assert f"{{% block title %}}{{{{ t('{name}') }}}}{{% endblock %}}" in page, template
        crumb = page.split("{% block breadcrumbs %}", 1)[1].split("{% endblock %}", 1)[0]
        assert icon in crumb, f"{template} breadcrumb icon disagrees with the nav"
        assert icon in base, f"{icon} missing from the sidebar nav"


def test_transitions_use_duration_tokens() -> None:
    """A duration written as a literal drifts. There were 18 of them.

    The sheet ships a --dur-1..4 scale; a transition that hardcodes 0.28s is
    invisible to it, so the scale describes nothing.
    """
    css = _read(STYLE)
    offenders = [
        decl for decl in re.findall(r"transition:[^;]+;", css)
        if re.search(r"(?<![-\w])[0-9.]+m?s\b", decl)
    ]
    assert not offenders, f"transitions with a literal duration: {offenders}"


def test_one_easing_curve() -> None:
    """Two curves used to ship for the same button.

    `.btn` and five siblings declared `transition: ... ease` on their own rule
    AND were redeclared with var(--ease) by a blanket rule in the motion
    region. Equal specificity resolves property by property, so which curve
    applied depended on the property. Every timing function is a token now.
    """
    css = _read(STYLE)
    offenders = [
        decl for decl in re.findall(r"(?:transition|animation):[^;]+;", css)
        if re.search(r"(?<![-\w(])(ease|ease-in|ease-out|ease-in-out)(?![-\w])", decl)
    ]
    assert not offenders, f"declarations not using an easing token: {offenders}"


# An infinite animation on a dashboard is a permanent distraction unless it
# encodes "still happening". These two do; everything else was decoration.
ALLOWED_INFINITE = {
    "skeleton-shimmer",   # still waiting for data
    "map-halo-pulse",     # this source is scoring critical right now
}


def test_only_meaningful_animations_loop() -> None:
    css = _read(STYLE)
    looping = {
        re.match(r"[a-z-]+", decl.split(":", 1)[1].strip()).group(0)
        for decl in re.findall(r"animation:[^;]*infinite[^;]*;", css)
    }
    assert looping <= ALLOWED_INFINITE, f"unexpected infinite animations: {looping}"
    # Both must still be switched off for a reader who asked for less motion.
    reduce_block = css.split("@media (prefers-reduced-motion: reduce)", 1)[1]
    assert ".skeleton { animation: none !important" in reduce_block
    assert "prefers-reduced-motion: no-preference" in css


def test_no_decorative_sweep_or_counter() -> None:
    """The sweep fired a light bar across every card on every page load, about
    ten at once on the dashboard. The counter and the row stagger re-fired on
    each poll, so a 5s refresh became a permanent shimmer."""
    css = _read(STYLE)
    for gone in ("ds-sweep", "ds-count", "ds-radar", "ds-tick"):
        assert gone not in css, f"{gone} is back"
    assert "tbody tr { animation:" not in css, "table rows animate on every poll again"


# The documented set. Ten ad-hoc widths is not the defect on its own; emitting
# them out of order is, because then which rule wins at a given viewport is
# decided by source position rather than by how specific the breakpoint is.
CANONICAL_BREAKPOINTS = {1180, 900, 640}


def test_media_queries_are_bounded_and_ordered() -> None:
    """No selector may be governed at a narrow width before a wider one.

    The sheet used to emit 1400, then 1100, then 1180, then 1024. At a 1000px
    viewport all four matched at once and the cascade resolved by position, so
    a rule moving inside the file could silently change the layout.
    """
    css = _read(STYLE)
    widths = [int(w) for w in re.findall(r"@media \(max-width: (\d+)px\)", css)]
    unexpected = sorted(set(widths) - CANONICAL_BREAKPOINTS)
    assert not unexpected, f"breakpoints outside the documented set: {unexpected}"

    governed = {}
    for match in re.finditer(r"@media \(max-width: (\d+)px\) \{", css):
        width, index, depth = int(match.group(1)), match.end(), 1
        while depth:
            if css[index] == "{":
                depth += 1
            elif css[index] == "}":
                depth -= 1
            index += 1
        for group in re.findall(r"(?:^|\})\s*([^{}@]+?)\s*\{", css[match.end():index - 1]):
            for selector in (s.strip() for s in group.split(",")):
                if selector:
                    governed.setdefault(selector, []).append(width)
    out_of_order = {
        selector: widths_seen for selector, widths_seen in governed.items()
        if any(b > a for a, b in zip(widths_seen, widths_seen[1:]))
    }
    assert not out_of_order, f"selectors governed narrow-before-wide: {out_of_order}"


def test_the_section_nav_is_not_hidden_behind_the_header() -> None:
    """`.section-nav { top: 0 }` put a z-index 800 sticky rail underneath a
    z-index 900 sticky header, so the SOC and R&D tabs were fully occluded
    while scrolling on a phone. The header height is a variable the breakpoint
    updates instead, so `top: var(--header-h)` stays correct at every width."""
    css = _read(STYLE)
    assert ".section-nav { top: 0" not in css
    drawer = css.split("@media (max-width: 900px) {", 1)[1].split("\n}", 1)[0]
    assert "--header-h" in drawer, "the header grows here but --header-h does not"


def test_scroll_wrappers_pin_the_second_axis() -> None:
    """`overflow-x: auto` alone makes the browser promote overflow-y to auto
    too, which puts a scrollbar inside the card. The sheet's own banner warns
    about it; .decision-table-wrap did it anyway."""
    css = _read(STYLE)
    for name in (".table-wrap", ".decision-table-wrap"):
        block = css.split(name + " {", 1)[1].split("}", 1)[0]
        if "overflow-x" in block:
            assert "overflow-y" in block, f"{name} leaves the second axis to the browser"


def test_focus_ring_is_an_outline() -> None:
    """A box-shadow ring is clipped by every overflow:hidden ancestor, and the
    old rule also forced a border-radius, squaring off every focused pill."""
    css = _read(STYLE)
    rule = css.split(":focus-visible {", 1)[1].split("}", 1)[0]
    assert "outline:" in rule and "outline: none" not in rule
    assert "border-radius" not in rule


def test_theme_switch_cross_fades() -> None:
    css = _read(STYLE)
    base = _read(TEMPLATES / "base.html")
    assert ".theme-anim" in css
    assert "theme-anim" in base, "the switcher never applies the cross-fade class"
    assert "classList.remove('theme-anim')" in base, "the class is never removed"


def test_no_text_below_eleven_pixels() -> None:
    """9px and 10px text is what makes a dense view read as grey noise.

    The scale bottoms out at --fs-3xs, and every size in the sheet comes from a
    token, so a raw px font-size cannot creep back in either.
    """
    css = _read(STYLE)
    raw = re.findall(r"font-size:\s*([0-9.]+(?:px|rem))", css)
    assert not raw, f"font sizes bypassing the scale: {sorted(set(raw))}"
    scale = dict(re.findall(r"(--fs-[a-z0-9-]+)\s*:\s*([^;]+);", css))
    for name in ("--fs-micro", "--fs-nano"):
        assert scale[name] == "var(--fs-3xs)", f"{name} should alias --fs-3xs"
    assert scale["--fs-3xs"] == "11px"
    # A card title has to be a real step above its own body copy.
    assert scale["--fs-h3"] == "17px" and scale["--fs-body"] == "15px"


_THEME_BLOCK = re.compile(r"theme-(dark|modern)|^:root$")
_NUMERIC_COLOUR = re.compile(r"#[0-9a-fA-F]{3,8}\b|\brgba?\s*\(|\bhsla?\s*\(")
_NAMED_COLOUR = re.compile(
    r"\b(?:white|black|red|blue|green|yellow|orange|purple|pink|gray|grey|silver|gold)\b"
)
# A named colour only counts inside a property that takes one. Matching it
# anywhere flags `white-space: nowrap`, which is not a colour at all.
_COLOUR_PROPERTIES = (
    "color", "background", "border", "outline", "fill", "stroke", "shadow",
    "caret", "accent-color", "column-rule", "text-decoration",
)


def _declaration_has_literal_colour(decl: str) -> bool:
    # A token reference is the point of the exercise, and several are named
    # after a colour (--text-white), so strip them before looking for one.
    decl = re.sub(r"var\([^)]*\)", "", decl)
    if _NUMERIC_COLOUR.search(decl):
        return True
    if ":" not in decl:
        return False
    prop, value = decl.split(":", 1)
    prop = prop.strip().lower()
    if prop == "white-space" or not any(k in prop for k in _COLOUR_PROPERTIES):
        return False
    return bool(_NAMED_COLOUR.search(value))


def _strip_comments(text: str) -> str:
    return re.sub(r"/\*.*?\*/", "", text, flags=re.DOTALL)


def _literal_colour_sites_in_css(css: str):
    """Literal colours in style.css outside the theme definition blocks."""
    sites = []
    for selector, body in _iter_top_level_blocks(_strip_comments(css)):
        # An at-rule wrapper (@media, @supports, @keyframes) is yielded with the
        # whole of its contents as the body, and every rule inside it is yielded
        # again on its own. Checking the wrapper would report each inner
        # declaration a second time, attributed to the query rather than to the
        # selector that carries it. A real rule body never contains a brace.
        if "{" in body:
            continue
        # Theme blocks are where literal colours belong: that is their job.
        if _THEME_BLOCK.search(selector.strip()):
            continue
        for decl in body.split(";"):
            decl = decl.strip()
            if not decl or decl.startswith("--"):
                continue
            if _declaration_has_literal_colour(decl):
                sites.append(f"{selector.strip()[:60]} :: {decl}")
    return sites


def _literal_colour_sites_in_templates():
    """Literal colours in template `<style>` blocks and `style=` attributes."""
    sites = []
    for path in TEMPLATE_FILES:
        text = _read(path)
        text = _strip_comments(text)
        chunks = re.findall(r"<style>(.*?)</style>", text, re.DOTALL)
        chunks += re.findall(r'style="([^"]*)"', text)
        for chunk in chunks:
            for decl in chunk.split(";"):
                decl = decl.strip()
                if not decl or decl.startswith("--"):
                    continue
                if _declaration_has_literal_colour(decl):
                    sites.append(f"{path.name} :: {decl[:90]}")
    return sites


def test_no_literal_colours_outside_the_theme_blocks() -> None:
    """Two themes redefine variables only, so a literal colour breaks one.

    The failure mode is silent: the rule renders fine in the theme it was
    authored against and reads as broken in the other one, which nobody has
    open.
    """
    sites = _literal_colour_sites_in_css(_read(STYLE)) + _literal_colour_sites_in_templates()
    assert not sites, "literal colours outside the theme blocks:\n" + "\n".join(sites)


def test_skip_link_present() -> None:
    """A keyboard user must be able to jump past the ~13-item nav to the content.

    The skip link is the first focusable element, targets the content region,
    and that region carries the matching id so the link lands somewhere.
    """
    base = _read(TEMPLATES / "base.html")
    assert 'class="skip-link"' in base and 'href="#main-content"' in base
    assert 'id="main-content"' in base
    assert ".skip-link" in _read(STYLE), "the skip link has no style, so it is always visible"


def test_clickable_rows_expose_a_keyboard_path() -> None:
    """A row that opens a panel on click needs a keyboard path too.

    identities.html builds .id-row with a click handler; without role/tabindex
    and a keydown handler the identity cluster detail is mouse-only, which locks
    out keyboard and screen-reader users.
    """
    ident = _read(TEMPLATES / "identities.html")
    assert 'role="button"' in ident and 'tabindex="0"' in ident
    assert "keydown" in ident
# The four dialects that used to mean "no value" in the same table, plus the
# three-dot ellipsis that competed with the character.
_NULL_DIALECTS = {
    "uppercase not-applicable": re.compile(r"N/A"),
    "lowercase not-applicable": re.compile(r"\bn/a\b"),
    "em dash entity": re.compile(r"&mdash;"),
    "em dash": re.compile("—"),
}
# A prose ellipsis, not a JavaScript spread: a spread is always followed by an
# identifier, a bracket or a brace.
_THREE_DOTS = re.compile(r"\.\.\.(?![A-Za-z_$\[{])")


def test_one_null_glyph() -> None:
    """An absent value must look the same on every page.

    The product shipped four spellings of "nothing here" (an uppercase and a
    lowercase not-applicable token, an em dash and its HTML entity) inside the
    same tables, so a reader had to learn which ones were synonyms. Em dashes
    are banned across the project anyway, so the single glyph is an en dash,
    exported once as window.NULL_GLYPH.
    """
    offenders = []
    for path in TEMPLATE_FILES:
        text = _read(path)
        for name, pattern in _NULL_DIALECTS.items():
            hits = pattern.findall(text)
            if hits:
                offenders.append(f"{path.name}: {len(hits)}x {name}")
    assert not offenders, (
        "null-value dialects are back; use window.NULL_GLYPH (en dash):\n"
        + "\n".join(offenders)
    )


def test_null_glyph_helpers_are_declared_before_content_scripts() -> None:
    """Same ordering trap as window.t and window.escapeHtml.

    base.html renders the content block before the scripts at the end of the
    body, so a page render function calling window.dash() would hit undefined if
    the helper were declared down there. It lives in the head for that reason.
    """
    base = _read(TEMPLATES / "base.html")
    head = base.split("</head>")[0]
    assert "window.NULL_GLYPH" in head
    assert "window.dash = function" in head
    assert ".null-value" in _read(STYLE), "the null glyph has no muted style"


def test_one_ellipsis_character() -> None:
    """Three dots and the ellipsis character are the same state spelled twice.

    Seventeen strings used three dots and sixteen used the character, often in
    two cards on one page. The character wins: it is one glyph, it cannot be
    mistaken for a truncated string, and it kerns.
    """
    offenders = [
        f"{path.name}: {len(_THREE_DOTS.findall(_read(path)))}x"
        for path in TEMPLATE_FILES
        if _THREE_DOTS.search(_read(path))
    ]
    assert not offenders, "three-dot ellipses are back:\n" + "\n".join(offenders)


def test_accessibility_preferences_are_answered() -> None:
    """A browser can express three display preferences; the sheet answered one.

    prefers-reduced-motion was handled from the start. prefers-contrast and
    forced-colors were not, so a reader who asked for more contrast got the
    default borders, and Windows High Contrast flattened every severity bar to
    one system colour, deleting the only thing those bars encode.
    """
    css = _read(STYLE)
    assert "@media (prefers-contrast: more)" in css
    assert "@media (forced-colors: active)" in css
    assert "forced-color-adjust: none" in css, (
        "no element opts out of forced colours, so the data visualisations lose "
        "their semantics under High Contrast"
    )


def test_close_controls_meet_the_pointer_target_floor() -> None:
    """The two dismiss buttons were drawn at glyph size.

    .alert-dismiss-btn measured about 25x17 and .toast-close about 13x17, both
    well under the 32px a thumb needs. They are raised with min-width and
    min-height plus negative margin, so the hit area grows without the alert or
    the toast changing shape.
    """
    css = _strip_comments(_read(STYLE))
    for selector in (".alert-dismiss-btn", ".toast-close"):
        bodies = [
            body for sel, body in _iter_top_level_blocks(css)
            if sel.strip() == selector
        ]
        assert bodies, f"{selector} is gone; move this assertion with it"
        body = bodies[0]
        for prop in ("min-width", "min-height"):
            match = re.search(prop + r"\s*:\s*(\d+)px", body)
            assert match, f"{selector} declares no {prop}"
            assert int(match.group(1)) >= 32, (
                f"{selector} {prop} is {match.group(1)}px, under the 32px floor"
            )


def test_stylesheet_braces_balance() -> None:
    """An orphan brace is not cosmetic: browsers recover from it by eating the
    NEXT rule wholesale. A stray `}` at line 666 (left behind when a purge
    removed some @media block's opening line but kept its close) silently
    swallowed the entire `@media (max-width: 1180px)` block in every browser:
    between 641 and 1180px no rail, landscape or layout grid ever collapsed,
    and no test saw it because `_iter_top_level_blocks` guards its pop with
    `if stack:` and forgives exactly this defect. Found 2026-08-15 via the
    CSSOM, which reported 4 media blocks where the source declares more.
    """
    css = _read(STYLE)
    depth = 0
    line = 1
    in_comment = False
    i = 0
    while i < len(css):
        ch = css[i]
        if ch == "\n":
            line += 1
        if in_comment:
            if css.startswith("*/", i):
                in_comment = False
                i += 2
                continue
            i += 1
            continue
        if css.startswith("/*", i):
            in_comment = True
            i += 2
            continue
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            assert depth >= 0, (
                f"style.css line {line}: closing brace with no open block; "
                "browsers will drop the next rule or at-block wholesale"
            )
        i += 1
    assert depth == 0, f"style.css ends with {depth} unclosed block(s)"


def test_no_conditional_colour_in_a_style_attribute() -> None:
    """A colour chosen by a Jinja conditional belongs in a class, not a style
    attribute (2026-08-19 safe-subset de-slop). ``style="width: {{ x }}%"`` for a
    computed geometry stays; ``style="color: {% if hot %}var(--danger){% endif %}"``
    is a class rendered as a style attribute and must move to a class
    (text-danger / .is-danger)."""
    bad = re.compile(r'style="[^"]*\{%[^"]*var\(--[^"]*"')
    offenders = {f.name: bad.findall(_read(f)) for f in TEMPLATE_FILES if bad.search(_read(f))}
    assert not offenders, (
        "conditional colour lives in a style attribute; render it as a class "
        f"(text-danger / .is-danger): {offenders}"
    )


# The inline-style budget is a ratchet: the count per file can only go down.
# Lower a ceiling when a file drops below it, never raise one. Bespoke layout
# combinations that want a component class are the remaining debt; computed
# geometry set inline is legitimate and still counts, so the ceiling is the
# contract, not zero.
_INLINE_STYLE_CEILING = {
    "attacker_detail.html": 53,
    "detection.html": 39,
    "cti.html": 18,
    "rd.html": 14,
    "session_detail.html": 11,
    "human_sessions.html": 11,
    "dashboard.html": 10,
    "soc.html": 6,
    "attacker.html": 5,
    "monitoring.html": 4,
    "sessions.html": 1,
    "research.html": 1,
}


@pytest.mark.parametrize("path", TEMPLATE_FILES, ids=lambda p: p.name)
def test_inline_style_budget(path: Path) -> None:
    count = len(re.findall(r'style="', _read(path)))
    ceiling = _INLINE_STYLE_CEILING.get(path.name, 0)
    assert count <= ceiling, (
        f"{path.name} has {count} inline style attributes, ceiling {ceiling}. "
        "The budget only goes down: move the new style into a class, or lower the "
        "ceiling if you reduced it."
    )
