"""Cross-surface consistency guard for the PBQ1 agency verdict.

Why this test exists. The settled position is that the timing signal is real and
survives length- and serving-matched controls, but agency is NOT established and
the mechanism (planning versus a residual of provenance) is not identified. That
position was reached by the R1 reframe (2026-08-17) and was supposed to be
propagated everywhere. It was not: the 2026-08-19 external review found the
generated layer (`docs/results/RESULTS.md`) still asserting "So agency IS
detectable on this corpus", because the reframe had reached the ladder generator
but not its sibling `scripts/pbq1_h2_report.py`, nor three prose docs. That was
the SECOND time the same class of claim slipped through a manual grep, which is
the whole point: a grep run by hand is not a durable guard. This test is.

No published surface or generated report may assert agency as detected,
recovered, established, or intrinsic; and the load-bearing surfaces must carry
the settled "not established / mechanism unresolved" framing. Questions about
agency ("whether it reads agency", "either agency or a residual provenance") are
the honest framing and are deliberately allowed: the forbidden set below is
written to match only the assertions, never the open questions.
"""
from __future__ import annotations

import re
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]

# Substrings that assert agency as a result, or timing dispersion as intrinsic.
# Each was present on some surface before the 2026-08-19 reframe and must never
# come back. Lower-cased; the check is case-insensitive. They are written tightly
# enough that no honest "is it agency or provenance?" phrasing matches one.
FORBIDDEN = (
    "agency is detectable",
    "agency is recoverable",
    "recovers the agency",
    "the agency signal exists",
    "so the signal is agency",
    "isolates agency",
    "detectable on this corpus",
    "evasion-robust",
    "harder to fake",
    "harder signal to fake",
    "set by inference latency rather than by the operator",
    "spread is intrinsic",
    "dispersion is intrinsic",
    "a statement about agency",
    "reads agency, not",
)

# Surfaces that always exist in the main repo (not gated behind the paper build).
CORE_SURFACES = (
    "docs/results/RESULTS.md",
    "data/pbq1_h2_report.json",
    "data/pbq1_agency_report.json",
    "README.md",
    "CHANGELOG.md",
    "CLAUDE.md",
)


def _paper_surfaces() -> list[Path]:
    chapters = REPO / "paper" / "chapters"
    generated = REPO / "paper" / "generated"
    out: list[Path] = []
    if chapters.is_dir():
        out += sorted(chapters.glob("*.tex"))
    for name in ("tables.tex", "figures.tex", "plots.tex"):
        p = generated / name
        if p.exists():
            out.append(p)
    return out


# CLAUDE.md is the internal agent guide and is deliberately excluded from the
# public release, so it is guarded when present and simply skipped in a public
# clone rather than turning collection into an error.
_INTERNAL_ONLY = {"CLAUDE.md"}


def _all_surfaces() -> list[Path]:
    surfaces = [REPO / rel for rel in CORE_SURFACES]
    missing = [p for p in surfaces if not p.exists() and p.name not in _INTERNAL_ONLY]
    assert not missing, f"core surfaces missing, cannot guard them: {missing}"
    return [p for p in surfaces if p.exists()] + _paper_surfaces()


@pytest.mark.parametrize("surface", _all_surfaces(), ids=lambda p: p.name)
def test_no_surface_asserts_agency_as_a_result(surface: Path):
    text = surface.read_text(encoding="utf-8", errors="replace").lower()
    hits = [needle for needle in FORBIDDEN if needle in text]
    assert not hits, (
        f"{surface.relative_to(REPO)} asserts a retracted agency claim {hits}. "
        "The settled position is: timing separates offline and survives its "
        "controls, agency is NOT established, mechanism unresolved. Reframe the "
        "assertion into a question or the 'not established' verdict."
    )


def test_the_generated_layer_carries_the_settled_verdict():
    """The two failure surfaces of 2026-08-19 must positively affirm the null."""
    results = (REPO / "docs/results/RESULTS.md").read_text(encoding="utf-8").lower()
    assert "agency is not established" in results, (
        "RESULTS.md must state the agency null in words, not merely avoid the "
        "positive claim; this is the exact surface that contradicted the paper."
    )
    h2 = (REPO / "data/pbq1_h2_report.json").read_text(encoding="utf-8").lower()
    assert "agency is not established" in h2, (
        "the H2 report reading (scripts/pbq1_h2_report.py) is the generator the "
        "reframe missed twice; it must carry the settled verdict."
    )
    agency = (REPO / "data/pbq1_agency_report.json").read_text(encoding="utf-8").lower()
    assert "not established" in agency, (
        "the agency-classifier report reading must not present the timing "
        "dispersion as intrinsic; it must leave the mechanism unresolved."
    )


def test_the_agency_chapter_states_the_null_verdict():
    ch5 = REPO / "paper" / "chapters" / "05_agency.tex"
    if not ch5.exists():
        pytest.skip("paper chapters not present on this host")
    text = ch5.read_text(encoding="utf-8").lower()
    assert "agency is not established" in text, (
        "chapter 5's notmeasured box must state the agency null explicitly."
    )

# ---------------------------------------------------------------------------
# The class rule, added after the fifth external review (2026-08-21).
#
# The FORBIDDEN list above bans literal substrings, one per occurrence that was
# once found and fixed. That is a ratchet, not a guard: it cannot see a NEW
# sentence that asserts a mechanism the chapter it summarises only infers, which
# is exactly what the fifth review found on three surfaces at once. The defect
# had recurred four times (R1, V1-V6, W, then this) because each fix banned the
# phrase that had appeared rather than the shape of the claim.
#
# The rule below bans the shape. A clause that states a MECHANISM must carry a
# qualifier in the SAME clause. A neighbour window was tried first and it
# absolved both shipped defects, because each sat beside a careful sentence that
# hedged a different claim; that is how the over-claim survived four reviews.
# Two very different things count as a qualifier and the distinction matters:
#
#   * a hedge, which marks the claim as an inference ("not identified", "an
#     inference", "has not been run");
#   * a citation marker, for a document whose job is to quote the banned phrase
#     in order to ban it. The contract and this file both do that, and a guard
#     that could not tell quoting from asserting would forbid documenting the
#     rule it enforces.
#
# What is deliberately NOT a mechanism claim: "the separation from commodity
# traffic is carried by provenance". That one is MEASURED, by a baseline reading
# only which features exist, and the two claims must not be collapsed. Widening
# the pattern to catch "carried by provenance" would red-flag a supported result
# and teach the next reader to weaken it, which is the opposite of the point.
MECHANISM_CLAIMS = (
    r"provenance,?\s*(?:not|rather than)\s+agency",
    # "the score measures provenance", and the form that actually shipped in the
    # conclusion, "what production measures today is provenance". The subject is
    # gated on purpose: "the full-space figures measure provenance" is the PBQ1
    # discrimination result and is supported, so it must stay sayable.
    r"\b(?:score|composite|detector|production)\b[^.;!?]{0,60}\bmeasur\w*[^.;!?]{0,20}\bprovenance\b",
    r"reads?\s+(?:a\s+fixed\s+|that\s+|the\s+)?construction\s+vocabulary",
    r"reads?\s+(?:agentic\s+)?planning\b",
    r"reads?\s+agency\b",
)

QUALIFIERS = (
    # hedges
    r"not identified", r"not established", r"unresolved", r"an inference",
    r"has not been run", r"left open", r"is not a valid measure", r"whether",
    r"invites the reading", r"rather than a result", r"open question",
    r"unidentified hypothesis", r"not yet",
    # citation markers
    r"banned", r"must never", r"forbidden", r"second edition", r"over-claim",
    r"is wrong", r"asserts a mechanism", r"retracted",
)

_MECHANISM = re.compile("|".join(MECHANISM_CLAIMS), re.I)
_QUALIFIER = re.compile("|".join(QUALIFIERS), re.I)

# Surfaces that summarise a chapter rather than argue it. These are the ones
# that drifted: a chapter states the inference and its summary states the
# mechanism.
SUMMARY_SURFACES = (
    "README.md",
    "CHANGELOG.md",
    "CLAUDE.md",
    "docs/results/RESULTS.md",
    "data/pbq1_h2_report.json",
    "data/pbq1_h2_ladder_report.json",
    "data/pbq1_agency_report.json",
    "paper/chapters/00_executive_summary.tex",
    "paper/chapters/00_how_to_read.tex",
    "paper/chapters/10_conclusion.tex",
    "paper/generated/tables.tex",
    "paper/INSTRUCTIONS.md",
)


def _clauses(text: str) -> list[str]:
    """Split into clauses, on sentence ends and on semicolons.

    A semicolon has to split. The conclusion's defect was one sentence,
    "What production measures today is provenance; what the timing classifier
    separates offline survives ... but whether it reads agency ... is not
    identified", where the hedge belonged to the clause after the semicolon and
    covered a different claim. A colon does not split: it introduces the
    elaboration of the same claim, so the two halves belong together.
    """
    return re.split(r"(?<=[.!?;])\s+", re.sub(r"\s+", " ", text))


def unqualified_mechanism_claims(text: str) -> list[str]:
    """Clauses asserting a mechanism with no qualifier in the same clause.

    The qualifier must be in the clause itself, not merely nearby. A neighbour
    window was tried first and it absolved both historical defects: each sat
    beside a careful sentence that hedged a *different* claim, which is exactly
    how the over-claim survived four reviews. If a mechanism is worth asserting
    it is worth qualifying in the same breath.
    """
    offenders = []
    for clause in _clauses(text):
        if _MECHANISM.search(clause) and not _QUALIFIER.search(clause):
            offenders.append(clause.strip())
    return offenders


@pytest.mark.parametrize("rel", SUMMARY_SURFACES)
def test_a_summary_surface_never_asserts_a_mechanism_unqualified(rel: str):
    surface = REPO / rel
    if not surface.exists():
        pytest.skip(f"{rel} absent on this host")

    offenders = unqualified_mechanism_claims(
        surface.read_text(encoding="utf-8", errors="replace")
    )

    assert not offenders, (
        f"{rel} states a mechanism with nothing marking it as an inference:\n"
        + "\n".join(f"  {sentence[:220]}" for sentence in offenders)
        + "\n\nThe settled position is that the commodity separation is carried by "
        "provenance (measured) while the matched-channel reading, that the "
        "structural channel separates on a fixed construction vocabulary, is an "
        "inference the open-vocabulary arm has not yet tested. Summaries may "
        "state the inference; they may not state it as a result."
    )


class TestTheClassRuleItself:
    def test_the_thesis_that_was_banned_is_caught(self):
        text = "The deployed detector separates provenance, not agency."

        assert unqualified_mechanism_claims(text) == [text]

    def test_the_same_claim_with_its_hedge_passes(self):
        text = (
            "The reading is that the structural channel separates on that "
            "construction vocabulary. That reading is an inference from the "
            "invariance and the arm that would identify it has not been run."
        )

        assert unqualified_mechanism_claims(text) == []

    def test_a_document_quoting_the_phrase_to_ban_it_passes(self):
        text = ('The phrase "provenance, not agency" is banned outright, because '
                "it asserts a mechanism the controls do not identify.")

        assert unqualified_mechanism_claims(text) == []

    def test_the_supported_commodity_claim_is_not_flagged(self):
        """The measured half must stay sayable, or the guard teaches the wrong lesson."""
        text = ("Against commodity attack traffic the separation is carried by "
                "provenance, the shape a harness-driven campaign gives the record.")

        assert unqualified_mechanism_claims(text) == []

    def test_a_hedge_in_a_neighbouring_sentence_does_not_absolve(self):
        text = (
            "The composite measures provenance. Whether it reads agency is not "
            "identified."
        )

        assert unqualified_mechanism_claims(text), (
            "a hedge on a different claim must not license the assertion; this "
            "is precisely how the over-claim survived four reviews"
        )

    def test_a_hedge_after_a_semicolon_still_counts_as_the_same_breath(self):
        text = (
            "The structural channel separates on that construction vocabulary; "
            "the reading is an inference and the arm that would identify it has "
            "not been run."
        )

        assert unqualified_mechanism_claims(text) == []

    def test_the_three_surfaces_the_fifth_review_found_are_all_caught(self):
        """Regression: each of these shipped, and each must fail this rule now."""
        readme = (
            "Its central finding: the deployed detector separates provenance, not "
            "agency. It tells an agent apart from commodity attack traffic, but not "
            "from a scripted tool chain doing the same job, and whether a residual "
            "timing signal reads agency is left open."
        )
        conclusion = (
            "The deployed score separates an agent from commodity attack traffic and "
            "cannot separate it from a scripted twin doing the same job; a classifier "
            "over timing variance can. What production measures today is provenance; "
            "what the timing classifier separates offline survives a length- and "
            "serving-matched control, but whether it reads agency or a residual of "
            "provenance is not identified."
        )
        chapter_five = (
            "What the three scripted arms share, and the agent does not, is a fixed "
            "tool and payload repertoire; the structural channel reads that "
            "construction vocabulary, a provenance property, rather than the planning "
            "the timing channel reads."
        )

        assert unqualified_mechanism_claims(readme)
        assert unqualified_mechanism_claims(conclusion)
        assert unqualified_mechanism_claims(chapter_five)

    def test_the_measured_discrimination_result_stays_sayable(self):
        """The subject gate: this is the PBQ1 provenance-space finding, supported."""
        text = "In the full space the figures measure provenance rather than behaviour."

        assert unqualified_mechanism_claims(text) == []
