"""The published rubric table must agree with the code that scores.

`docs/phase1_findings.md` announced "21 signals, max 148 points" for months
while `compute_lab_score` had grown to 39 terms and a 252-point ceiling. It had
been annotated as stale rather than regenerated, which is worse than either: a
warning above a table does not travel with the table when the RAG indexes an
extract of it.

These tests make that drift impossible by construction. The block is generated
from the AST, so prose can only disagree with the scorer by turning the gate red.
"""

from __future__ import annotations

import pathlib
import re
import sys

import pytest

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

from emit_rubric_block import collect, main  # noqa: E402

PAPER = REPO_ROOT / "docs" / "phase1_findings.md"


@pytest.fixture(scope="module")
def paper() -> str:
    return PAPER.read_text(encoding="utf-8")


@pytest.fixture(scope="module")
def rubric():
    return collect()


class TestGeneratedBlockIsCurrent:
    def test_the_committed_block_matches_the_scorer(self):
        """The whole point: regenerating must be a no-op.

        If this fails, someone changed `compute_lab_score` without re-running
        `python scripts/emit_rubric_block.py`. That is the fix, not editing the
        table by hand.
        """
        assert main(["--check"]) == 0

    def test_the_paper_still_carries_the_markers(self, paper):
        assert "<!-- rubric:begin -->" in paper
        assert "<!-- rubric:end -->" in paper

    def test_the_stale_v5_figures_are_gone(self, paper):
        """The two numbers the paper published wrongly for months."""
        assert "21 signaux" not in paper
        assert "148 pts" not in paper


class TestTheRubricItself:
    def test_the_direct_sum_matches_the_pinned_invariant(self, rubric):
        """Cross-check against `tests/test_run_sequence_scoring.py`.

        That test pins the sum of literal `score += N` increments at 225 (was
        237 before the ml_probability leakage term was removed on 2026-08-10).
        If the two extractions disagree, one of them is wrong and the published
        table cannot be trusted.
        """
        _, totals = rubric
        assert totals["direct_only"] == 225

    def test_the_uncapped_ceiling_exceeds_the_direct_sum(self, rubric):
        """225 is a guard, not the ceiling.

        `score += max(entropy_score, lexical_score)` is not a constant, so the
        pinned guard cannot see it. Counting the deferred branch gives 240. A
        table publishing 225 as the maximum would understate it.
        """
        _, totals = rubric
        assert totals["uncapped"] == 240
        assert totals["uncapped"] > totals["direct_only"]

    def test_exactly_the_five_documented_terms_are_lab_only(self, rubric):
        """The matched/full channel split is load-bearing for PBQ1.

        A behavioural claim may only rest on terms both channels observe. If a
        new term is added behind `is_lab` without being listed here, the paper
        would silently count harness telemetry as behaviour.
        """
        terms, _ = rubric
        lab_keys = {k for t in terms if t["lab"] for k in t["keys"]}
        assert lab_keys == {
            "mean_llm_latency_ms",
            "decision_time_cov",
            "llm_signature",
            "safety_refusal_rate",
            "re_prompt_rate_proxy",
        }

    def test_the_matched_channel_carries_most_of_the_weight(self, rubric):
        """Guards the headline reading of the generated block."""
        _, totals = rubric
        assert totals["lab_only"] == 42
        matched = totals["uncapped"] - totals["lab_only"]
        assert matched == 198
        assert matched > totals["lab_only"]

    def test_the_appendix_transcription_agrees_with_the_scorer(self, rubric):
        r"""Appendix A transcribes these four figures by hand, so pin the transcription.

        The appendix says so in its own header and sends the reader to the
        generated block for anything checkable, which is a defensible position
        and the reason `test_no_hand_typed_decimals` exempts appendices. It is
        defensible only while the transcription is true. Nothing checked it: an
        adversarial pass on 2026-08-22 found the hand-typed `17.5`, `42`, `240`
        and `198` sitting in a published document with no tie to the scorer that
        produces them, and the split of 2026-08-22 made that document one of the
        two the project ships.

        These four are pinned rather than all of the appendix's numbers because
        they are the derived ones. The per-term point values are read straight
        off the same table the generator writes.
        """
        appendix = (REPO_ROOT / "paper" / "appendices" / "A_rubric.tex")
        if not appendix.exists():
            pytest.skip("paper/appendices/A_rubric.tex not present")
        text = appendix.read_text(encoding="utf-8")
        _, totals = rubric
        uncapped = totals["uncapped"]
        lab_only = totals["lab_only"]
        matched = uncapped - lab_only
        share = round(lab_only / uncapped * 100.0, 1)
        for value, role in (
            (lab_only, "harness-only points"),
            (uncapped, "uncapped ceiling"),
            (matched, "matched channel"),
        ):
            assert re.search(rf"(?<!\d){value}(?!\d)", text), (
                f"A_rubric.tex no longer states the {role} ({value}) the scorer "
                "computes. Regenerate docs/phase1_findings.md and retype the "
                "appendix from it."
            )
        assert re.search(rf"(?<!\d){share:g}\s*\\,\\%", text), (
            f"A_rubric.tex states a harness-only share that is not {share:g}%, "
            f"which is what {lab_only} of {uncapped} comes to."
        )


class TestResultsGeneratorRefusesPartialHosts:
    """Regenerating on a host missing artifacts must not delete published work.

    This ran once on a box holding 3 of the 7 artifacts and silently replaced
    107 committed lines, including the whole variance and latency sections, with
    "absent on this host". An absent artifact is a reason to stop.
    """

    def test_it_refuses_to_write_when_an_artifact_is_missing(self, tmp_path, monkeypatch):
        import emit_results_block as gen

        monkeypatch.setattr(gen, "VARIANCE", tmp_path / "does_not_exist.json")
        assert gen.main([]) == 2

    def test_allow_partial_is_the_explicit_escape_hatch(self, tmp_path, monkeypatch):
        """The escape hatch exists, but it has to be asked for by name."""
        import emit_results_block as gen

        monkeypatch.setattr(gen, "VARIANCE", tmp_path / "does_not_exist.json")
        monkeypatch.setattr(gen, "OUTPUT", tmp_path / "RESULTS.md")
        assert gen.main(["--allow-partial"]) == 0
        assert "absent on this host" in (tmp_path / "RESULTS.md").read_text(encoding="utf-8")

    def test_check_still_works_on_a_partial_host(self, tmp_path, monkeypatch):
        """`--check` reads, it does not write, so it must not be blocked."""
        import emit_results_block as gen

        monkeypatch.setattr(gen, "VARIANCE", tmp_path / "does_not_exist.json")
        assert gen.main(["--check"]) in (0, 1)


class TestTheThreeScales:
    """Naming the three score scales is backlog item 16.

    Conflating them is how "the threshold is 70" survived in the paper: 70 is a
    response band, not the classification threshold.
    """

    def test_the_paper_separates_the_three_scales(self, paper):
        assert "Trois échelles à ne pas confondre" in paper

    def test_it_says_the_response_bands_are_not_calibrated(self, paper):
        assert "jamais calibrées" in paper

    def test_it_still_names_the_active_threshold(self, paper):
        assert "13.0" in paper
