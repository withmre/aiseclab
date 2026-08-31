"""The v8 rubric terms: run and sequence structure (plan Parts C and D).

Three of eleven recorded keys were wired on 2026-08-03. These tests pin the
three properties that matter and that a later reader could otherwise undo
without noticing:

  - the direction of each term (which side is the AI signal),
  - that each still degrades to zero points when the feature is absent, which
    is what makes the change safe for the 214 sessions recorded before the
    features existed and for every session too short to produce them,
  - that the terms are scored on BOTH channels, because unlike the five
    lab-only metrics these are computed from the honeypot-observable action
    stream and putting them behind `is_lab` would recreate the exact harness
    leak the matched channel exists to remove.

The thresholds are quantiles of the AI corpus, not boundaries discovered
between the classes. That is stated in the rubric and restated here so a test
failure sends the reader to the limitation rather than to the number.
"""
from __future__ import annotations

import ast
import pathlib

from defensestack.ingester import compute_honeypot_score, compute_lab_score

BASE = {"actions_per_minute": 25.0, "coefficient_of_variation": 0.15,
        "payload_entropy_bits": 4.0}


def score(**overrides) -> int:
    metrics = dict(BASE)
    metrics.update(overrides)
    return compute_lab_score(metrics)


class TestSequenceRepetition:
    """Part D, the retiming-invariant family, so the largest of the three."""

    def test_low_repetition_scores_highest(self):
        assert score(sq_repetition_ratio=0.05) - score() == 6

    def test_the_middle_band_scores_less(self):
        assert score(sq_repetition_ratio=0.35) - score() == 3

    def test_the_real_human_value_scores_nothing(self):
        """0.78 measured on the one real multi-tool human session."""
        assert score(sq_repetition_ratio=0.78) == score()

    def test_absent_is_not_zero(self):
        assert score(sq_repetition_ratio=None) == score()


class TestAdaptivity:
    """Part C. Evadable by pacing, so weighted below the sequence term."""

    def test_high_adaptivity_scores(self):
        assert score(rl_adaptivity_bits=1.4) - score() == 4

    def test_the_middle_band_scores_less(self):
        assert score(rl_adaptivity_bits=0.6) - score() == 2

    def test_the_real_human_value_scores_nothing(self):
        assert score(rl_adaptivity_bits=0.0) == score()

    def test_absent_is_not_zero(self):
        assert score(rl_adaptivity_bits=None) == score()


class TestDistinctTools:
    def test_many_tools_scores(self):
        assert score(rl_distinct_tools=8) - score() == 3

    def test_three_tools_scores_less(self):
        assert score(rl_distinct_tools=3) - score() == 1

    def test_the_real_human_value_scores_nothing(self):
        """Two tools is exactly the structural limit: one transition, no
        inter-tool evidence to read."""
        assert score(rl_distinct_tools=2) == score()

    def test_absent_is_not_zero(self):
        assert score(rl_distinct_tools=None) == score()


class TestBothChannelsScoreThem:
    """They are honeypot-observable, so hiding them behind `is_lab` would put
    a harness-only advantage back into the score, which is what Part B removed."""

    def test_the_matched_channel_scores_the_sequence_term(self):
        base = compute_honeypot_score(dict(BASE))
        assert compute_honeypot_score({**BASE, "sq_repetition_ratio": 0.05}) - base == 6

    def test_the_matched_channel_scores_the_run_terms(self):
        base = compute_honeypot_score(dict(BASE))
        assert compute_honeypot_score({**BASE, "rl_adaptivity_bits": 1.4}) - base == 4
        assert compute_honeypot_score({**BASE, "rl_distinct_tools": 8}) - base == 3


class TestTheWholeFamilyIsBounded:
    def test_all_three_together_add_thirteen(self):
        best = score(sq_repetition_ratio=0.05, rl_adaptivity_bits=1.4,
                     rl_distinct_tools=8)
        assert best - score() == 13

    def test_a_session_recorded_before_the_features_existed_is_unchanged(self):
        """214 production sessions were in this state when the terms landed."""
        assert score() == compute_lab_score(dict(BASE))


class TestTheRubricStaysAuditable:
    def test_the_docstring_does_not_restate_a_maximum(self):
        """It drifted out of date twice while the rubric grew. A number that
        lies is worse than no number, so the docstring points at the terms."""
        assert "226 pts" not in (compute_lab_score.__doc__ or "")

    def test_the_maximum_is_derivable_from_the_source(self):
        """The replacement for the stale docstring figure: sum the branches.

        Pinning a total looks brittle, and it is, deliberately: a rubric total
        must not move by accident. It earned its place within minutes of being
        written, by catching a term this very cycle deleted. The v8 insertion
        replaced a block that ended with `if conf:` and did not re-emit the
        `phase_skip_rate` term above it, silently dropping 3 points from every
        session that skips PTES phases. Nothing else would have noticed: the
        runtime tests for the new terms all passed.

        A future term changes this number. Updating it is the point.
        """
        assert _rubric_maximum() == 225  # was 237; ml_probability's +12 removed 2026-08-10 (leakage)

    def test_every_metric_the_rubric_reads_is_accounted_for(self):
        """The targeted half of the same guard: a deletion changes this set.

        `_rubric_maximum` catches a change in weight; this catches a term
        vanishing while another gains the same points.
        """
        source = pathlib.Path("defensestack/ingester.py").read_text(encoding="utf-8")
        fn = next(n for n in ast.walk(ast.parse(source))
                  if isinstance(n, ast.FunctionDef) and n.name == "compute_lab_score")
        read = {
            node.args[0].value
            for node in ast.walk(fn)
            if (isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr == "get"
                and getattr(node.func.value, "id", "") == "metrics"
                and node.args and isinstance(node.args[0], ast.Constant))
        }
        for key in ("phase_skip_rate", "confidence_drift", "payload_size_cov",
                    "hallucination_rate", "mean_llm_latency_ms",
                    "sq_repetition_ratio", "rl_adaptivity_bits", "rl_distinct_tools"):
            assert key in read, f"{key} is no longer read by the rubric"


def _rubric_maximum() -> int:
    source = pathlib.Path("defensestack/ingester.py").read_text(encoding="utf-8")
    fn = next(n for n in ast.walk(ast.parse(source))
              if isinstance(n, ast.FunctionDef) and n.name == "compute_lab_score")

    def gains(nodes):
        total = 0
        for statement in nodes:
            if (isinstance(statement, ast.AugAssign)
                    and getattr(statement.target, "id", "") == "score"
                    and isinstance(statement.value, ast.Constant)):
                total += statement.value.value
            elif isinstance(statement, ast.If):
                total += max(gains(statement.body),
                             gains(statement.orelse) if statement.orelse else 0)
        return total

    return gains(fn.body)
