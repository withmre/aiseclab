"""The SOC response-level tiles must agree with the pipeline that feeds them.

Two defects found together on 2026-08-24, both invisible to the suite because
every assertion about this page checked that an element existed, never that the
number inside it came from the right place.

The level map in `soc.html` was off by one against `ResponseLevel`: the OBSERVE
tile rendered the TAG count, TAG rendered TARPIT, TARPIT rendered BLOCK, and the
BLOCK tile read key `4`, which the enum has no member for, so the most severe
band on the page displayed 0 permanently. And the band labels beside them were
literals, so the BLOCK tile still announced `Score 85+` months after the band was
lowered to 80, contradicting appendix A and the published listing in the paper.

Both are the same class: a presentation surface restating a value the code owns
instead of reading it. These tests read the committed sources only, so they need
no database and never skip.
"""
from __future__ import annotations

import ast
import re
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
_SOC = _ROOT / "defensestack" / "templates" / "soc.html"
_PIPELINE = _ROOT / "defensestack" / "response_pipeline.py"


def _response_levels() -> dict[str, int]:
    """`ResponseLevel` as {name: value}, read from the AST rather than imported.

    Importing `response_pipeline` initialises a database connection, which a
    source-consistency check has no business doing.
    """
    tree = ast.parse(_PIPELINE.read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.ClassDef) and node.name == "ResponseLevel":
            return {
                stmt.targets[0].id: stmt.value.value
                for stmt in node.body
                if isinstance(stmt, ast.Assign)
                and isinstance(stmt.targets[0], ast.Name)
                and isinstance(stmt.value, ast.Constant)
            }
    raise AssertionError("ResponseLevel not found in response_pipeline.py")


def test_level_name_map_matches_the_enum() -> None:
    """The badge label map must be the enum, not an off-by-one copy of it."""
    levels = _response_levels()
    m = re.search(r"var levelName = \{([^}]*)\}", _SOC.read_text(encoding="utf-8"))
    assert m, "levelName map not found in soc.html"
    rendered = {
        int(value): name
        for value, name in re.findall(r"(\d+)\s*:\s*'([A-Z]+)'", m.group(1))
    }
    assert rendered == {value: name for name, value in levels.items()}, (
        f"soc.html labels response levels {rendered} but the pipeline's enum is "
        f"{levels}; a level printed under the wrong name mislabels every row of "
        "the Top Blocked table"
    )


def test_tiles_read_the_level_the_enum_defines() -> None:
    """Each tile must read its own band's key, and BLOCK must read a real one."""
    levels = _response_levels()
    wired = {
        tile: int(key)
        for tile, key in re.findall(
            r"_setText\('pbq1-(\w+)', levels\['(\d+)'\]", _SOC.read_text(encoding="utf-8")
        )
    }
    for tile, key in wired.items():
        expected = levels.get(tile.upper())
        assert expected is not None, f"tile pbq1-{tile} has no matching enum member"
        assert key == expected, (
            f"the {tile.upper()} tile reads levels['{key}'] but ResponseLevel."
            f"{tile.upper()} is {expected}; the tile is showing another band's count"
        )
    assert set(wired) == {"tag", "tarpit", "block"}, (
        f"expected the three recorded bands to be wired, found {sorted(wired)}; "
        "OBSERVE returns before _record_hit so level 0 is never stored, and its "
        "tile must state that absence rather than render a fabricated zero"
    )


def test_band_labels_are_not_written_into_the_template() -> None:
    """Band edges are passed in by the route; a literal here drifts silently."""
    source = _SOC.read_text(encoding="utf-8")
    # A band edge is two digits (40, 70, 80 and the values just below them). The
    # bottom of the score range is a literal 0 and stays one, since no band moves
    # it, so the rule targets multi-digit numbers rather than every digit.
    stale = re.findall(r"note='[^']*\d{2}[^']*'", source)
    assert not stale, (
        f"soc.html writes {len(stale)} band edge(s) as literals ({stale}); they must be "
        "built from the `response_bands` the /soc route passes in, or they drift "
        "from response_pipeline the next time a band moves (the BLOCK label read "
        "85 for months after the band became 80)"
    )
    assert "response_bands.block" in source, (
        "the BLOCK tile no longer reads the band passed by the route"
    )
