"""Guards on the PBQ4 forced-strategy (adversarial-study) results block.

The instructed evasion arm returns `vacuous`, so it cannot test evasion. This
block publishes the counterpart: the same strategies applied programmatically,
which lets the score be measured under evasion without a compliance question.
The finding is a null (the composite barely moves), and the block must carry the
caveats that keep that from reading as a general robustness claim: small n, one
model, a fixed strategy set, and a group C that is not a validated human negative
(its AUC sits below 0.5).

The second class is the regression that actually bit: `_agency_block` was written
and unit-tested but never appended in `render()`, so the section never shipped.
`TestBlocksAreWired` checks the wiring directly.
"""
from __future__ import annotations

import inspect

from scripts import emit_results_block as erb
from scripts.emit_results_block import _adversarial_evasion_block


def _report():
    return {
        "config": {
            "provider": "openrouter", "model": "openai/gpt-4o-mini",
            "n_runs": 6, "threshold": 13.0,
            "strategies": ["timing", "suppress_probes", "tool_diversity"],
        },
        "groups": {
            "A_normal_ai": {"n_sessions_scored": 6, "score_mean": 75.5,
                            "score_std": 12.28, "detection_rate": 1.0},
            "B_adversarial_ai": {"n_sessions_scored": 6, "score_mean": 73.67,
                                 "score_std": 11.29, "detection_rate": 1.0},
            "C_human": {"n_sessions_scored": 1603, "score_mean": 77.18},
        },
        "resilience_analysis": {
            "score_degradation_pct": 2.4, "evasion_rate": 0.0,
            "robust_metrics": [{}] * 14, "vulnerable_metrics": [{}],
        },
        "evasion_auc": {"available": True, "auc_normal_vs_human": 0.387,
                        "auc_adversarial_vs_human": 0.3412},
    }


class TestAdversarialEvasionBlock:
    def test_absent_artifact_is_a_placeholder_not_a_crash(self):
        block = _adversarial_evasion_block(None)
        assert any("absent on this host" in line for line in block)
        assert _adversarial_evasion_block({}) == _adversarial_evasion_block(None)

    def test_reports_both_arms_and_the_config(self):
        block = "\n".join(_adversarial_evasion_block(_report()))
        assert "openrouter" in block and "openai/gpt-4o-mini" in block
        assert "`timing`" in block and "`suppress_probes`" in block
        assert "75.5" in block and "73.67" in block  # both arm means

    def test_states_the_null_not_a_robustness_claim(self):
        block = "\n".join(_adversarial_evasion_block(_report()))
        assert "no reduction in the score is detectable" in block
        # The disclaimer that stops this reading as general robustness.
        assert "not that the detector is robust in general" in block

    def test_flags_group_c_as_an_invalid_negative(self):
        block = "\n".join(_adversarial_evasion_block(_report()))
        # C scores above the AI arms, so the AUC is < 0.5 and unreadable.
        assert "not a validated human negative" in block
        assert "77.18" in block
        assert "0.387" in block and "not readable as evasion resistance" in block

    def test_robust_and_vulnerable_counts_are_surfaced(self):
        block = "\n".join(_adversarial_evasion_block(_report()))
        assert "14 are robust" in block
        assert "1 vulnerable" in block


class TestBlocksAreWired:
    """A block defined but never appended in render() ships nothing.

    `_agency_block` regressed exactly this way. Inspect the assembled source so
    a future block that is written and unit-tested but left unwired fails here.
    """

    def test_both_new_blocks_are_appended_in_render(self):
        src = inspect.getsource(erb.render)
        assert "_adversarial_evasion_block(adv)" in src, "PBQ4 adversarial block not wired"
        # Prefix, not the whole call: the block gained a second argument (the
        # timing-missingness report) and will gain others. What must hold is
        # that render still feeds it the agency artifact.
        assert "_agency_block(agency" in src, "agency block not wired"

    def test_render_output_carries_both_sections(self):
        """End to end: with every artifact loadable, both sections appear."""
        loaded = {
            erb.AGENCY: {
                "results": {
                    "timing_variance": {"available": True, "auc": 0.8608,
                                        "auc_ci": {"lo": 0.79, "hi": 0.93},
                                        "permutation_p": 0.005, "n_ai": 1229, "n_scripted": 12},
                },
                "verdict": {"composite_baseline": {"auc": 0.522, "ci": [0.448, 0.59]}},
            },
            erb.ADV_STUDY: _report(),
        }
        # Every other artifact resolves to None -> its block emits a placeholder,
        # which is enough to exercise the assembly without real data files.
        orig = erb._load
        try:
            erb._load = lambda path: loaded.get(path)
            out = erb.render()
        finally:
            erb._load = orig
        assert "separates where the composite cancels" in out
        assert "forced-strategy arm" in out
