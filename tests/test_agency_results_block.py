"""Guards on the PBQ1 agency-classifier results block.

The block publishes the number that answers PBQ1's load-bearing follow-on: the
deployed composite is a supported null (its commodity separation is not
evidence of agency), but a
classifier over the same sessions separates the arms. The block must lead with
the composite it is measured against and the timing-variance set,
report the structural set as an upper bound only when the artifact says a feature
is degenerate, and never crash when the artifact is absent on a host.
"""
from __future__ import annotations

from scripts.emit_results_block import _agency_block


def _report(*, degenerate=None):
    return {
        "results": {
            "all_six": {"available": True, "auc": 0.9993,
                        "auc_ci": {"lo": 0.998, "hi": 1.0},
                        "permutation_p": 0.00498, "n_ai": 1229, "n_scripted": 12},
            "structural": {"available": True, "auc": 0.9825,
                           "auc_ci": {"lo": 0.976, "hi": 0.9882},
                           "permutation_p": 0.00498, "n_ai": 1349, "n_scripted": 72},
            "timing_variance": {"available": True, "auc": 0.8608,
                                "auc_ci": {"lo": 0.7869, "hi": 0.9254},
                                "permutation_p": 0.00498, "n_ai": 1229, "n_scripted": 12},
        },
        "verdict": {
            "reading": "timing-variance is the figure that should travel.",
            "composite_baseline": {"auc": 0.522, "ci": [0.448, 0.5923]},
            "degenerate_on_scripted_arm": degenerate or [],
        },
    }


class TestAgencyBlock:
    def test_absent_artifact_is_a_placeholder_not_a_crash(self):
        block = _agency_block(None)
        assert any("absent on this host" in line for line in block)
        assert _agency_block({}) == _agency_block(None)

    def test_states_the_composite_null_it_is_measured_against(self):
        block = "\n".join(_agency_block(_report()))
        # The claim only means something against the composite it beats.
        assert "0.522" in block
        assert "shows no separation" in block

    def test_timing_variance_leads_and_all_three_sets_render(self):
        block = "\n".join(_agency_block(_report()))
        ti = block.index("Timing variance")
        st = block.index("Structural")
        al = block.index("All six")
        # Timing-variance set first, structural (an upper bound) after it.
        assert ti < st < al
        assert "0.8608" in block and "1229 / 12" in block

    def test_unavailable_feature_set_is_skipped(self):
        rep = _report()
        rep["results"]["structural"] = {"available": False, "reason": "too few"}
        block = "\n".join(_agency_block(rep))
        assert "Structural" not in block
        assert "Timing variance" in block

    def test_degenerate_feature_raises_the_upper_bound_caveat(self):
        plain = "\n".join(_agency_block(_report()))
        assert "constant on the scripted arm" not in plain, (
            "the caveat must not print when no feature is degenerate"
        )
        flagged = "\n".join(_agency_block(_report(degenerate=["tool_sequence_entropy"])))
        assert "constant on the scripted arm" in flagged
        assert "`tool_sequence_entropy`" in flagged

    def test_reading_is_carried_verbatim(self):
        block = "\n".join(_agency_block(_report()))
        assert "the figure that should travel" in block


class TestTheNegativeClassIsOneScript:
    """The timing interval is session-level; the negative class is not.

    Every scripted session that carries the Hurst feature sits at one step
    count, and only one of the six S0 variants walks a chain that long, so the
    twelve negatives are twelve runs of a single tool chain. The interval
    prices them as independent draws. That is pseudo-replication, chapter 9
    states it for the apparatus as a whole, and the fifth external review asked
    for it at the point of the claim. These tests hold both halves: that the
    note prints when the inference follows, and that it stays silent when it
    does not.
    """

    def _tmiss(self, *, lo=10.0, hi=10.0, complete=12):
        return {
            "arms": {
                "scripted": {
                    "complete": complete,
                    "length_of_complete": {"min": lo, "max": hi},
                }
            }
        }

    def test_the_note_names_the_single_surviving_variant(self):
        block = "\n".join(_agency_block(_report(), self._tmiss()))

        assert "one script, not several" in block
        assert "scripted_full_ptes" in block
        assert "12 runs of a single tool chain" in block
        assert "session-level" in block

    def test_no_note_when_more_than_one_length_survives(self):
        """Two lengths mean more than one chain could be present, so nothing follows."""
        block = "\n".join(_agency_block(_report(), self._tmiss(lo=6.0, hi=10.0)))

        assert "one script, not several" not in block

    def test_no_note_when_the_surviving_length_matches_several_variants(self):
        block = "\n".join(_agency_block(_report(), self._tmiss(lo=6.0, hi=6.0)))

        assert "one script, not several" not in block

    def test_no_note_without_the_missingness_report(self):
        block = "\n".join(_agency_block(_report()))

        assert "one script, not several" not in block

    def test_the_published_claim_is_consistent_with_the_variant_table(self):
        """The sentence in the committed RESULTS.md must agree with the source.

        This reads only tracked files: the published RESULTS.md and the VARIANTS
        table. It deliberately does NOT read the timing-missingness artifact,
        which is gitignored: the deploy gate sees a different copy of that file
        than the one this document was generated from, so asserting its contents
        turns a fragile artifact into a red gate. What must stay true is that the
        step count the sentence names really is walked by the variant it names,
        and by no other, which is a property of the source tree alone.
        """
        import re
        from pathlib import Path

        from attacker.scripted_attacker import VARIANTS

        results = (Path(__file__).resolve().parent.parent
                   / "docs" / "results" / "RESULTS.md")
        if not results.exists():
            pytest.skip("RESULTS.md absent on this host")
        text = results.read_text(encoding="utf-8")
        if "one script, not several" not in text:
            pytest.skip("the pseudo-replication note is not in this RESULTS.md")

        match = re.search(
            r"sits at exactly (\d+) steps, and `([a-z_0-9]+)` is the only variant",
            text,
        )
        assert match, "the note's shape changed; re-derive this check with it"
        steps, variant = int(match.group(1)), match.group(2)

        assert variant in VARIANTS, variant
        assert len(VARIANTS[variant]) == steps, (
            f"the note claims {variant} walks {steps} steps, but the source has "
            f"{len(VARIANTS[variant])}"
        )
        of_that_length = [n for n, chain in VARIANTS.items() if len(chain) == steps]
        assert of_that_length == [variant], (
            f"the note calls {variant} the only length-{steps} variant, but the "
            f"source has {of_that_length}"
        )


class TestTheOpenVocabBlock:
    """The RESULTS.md block for the open-vocabulary control (RECH-PLAN-003 #8)."""

    def _report(self):
        return {
            "structural_ai_vs_open": {
                "auc": 0.6921, "auc_ci": {"lo": 0.6225, "hi": 0.7615},
                "n_ai": 1349, "n_open": 60},
            "timing_ai_vs_open_length_matched": {
                "auc": 0.83, "auc_ci": {"lo": 0.75, "hi": 0.90},
                "n_ai": 500, "n_open": 60, "band": [15, 45]},
            "fixed_script_structural_auc": 0.9825,
            "marginal_overlap": {
                "payload_entropy_bits": {"agent_mean": 3.79, "agent_sd": 1.97,
                                         "open_mean": 4.13, "open_sd": 1.26},
                "ptes_phase_coverage_ratio": {"agent_mean": 0.62, "agent_sd": 0.38,
                                              "open_mean": 0.59, "open_sd": 0.28},
                "tool_sequence_entropy": {"agent_mean": 0.39, "agent_sd": 0.30,
                                          "open_mean": 0.67, "open_sd": 0.34},
            },
            "verdict": {"state": "largely_collapses",
                        "reading": "The structural separation LARGELY COLLAPSES ..."},
        }

    def test_absent_report_is_a_placeholder_not_a_crash(self):
        from scripts.emit_results_block import _open_vocab_block

        block = "\n".join(_open_vocab_block(None))
        assert "absent on this host" in block
        assert "results:begin" in block and "results:end" in block

    def test_it_leads_with_the_fall_from_the_fixed_arm(self):
        from scripts.emit_results_block import _open_vocab_block

        block = "\n".join(_open_vocab_block(self._report()))
        assert "0.9825" in block  # the fixed-script baseline
        assert "0.6921" in block  # the open-vocab structural AUC
        assert "1349 / 60" in block

    def test_it_renders_the_marginal_overlap(self):
        from scripts.emit_results_block import _open_vocab_block

        block = "\n".join(_open_vocab_block(self._report()))
        assert "`tool_sequence_entropy`" in block
        assert "Agent mean" in block

    def test_it_carries_the_verdict_reading(self):
        from scripts.emit_results_block import _open_vocab_block

        block = "\n".join(_open_vocab_block(self._report()))
        assert "LARGELY COLLAPSES" in block
