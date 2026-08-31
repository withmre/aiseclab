"""The corpus loader must not admit a run that recorded nothing, in EITHER class.

Found on production 2026-08-03. `load_dataset` applied its only validity test
under `if label == 1`, so the AI class had a floor and the human class had
none. Two human sessions declaring 15 and 144 iterations have **0-byte** JSONL
files; they entered the corpus as real negatives on the strength of three
metric keys computed elsewhere, and both calibration guards counted them among
the three real humans that the entire unblock condition is measured against.

Two of three real negatives described nothing. The threshold sweep at plan item
71a quotes their scores, 11 and 23, as human observations.

This is the same defect the project already fixed once under "stop the scorer
branching on the label", in a different file: a rule that applies to one class
is not a rule, it is a bias with a comment.
"""
from __future__ import annotations

import pytest

from analyzer.score_calibration import (
    MIN_RECORDED_ACTIONS,
    _has_no_recorded_behaviour,
    _is_below_iteration_floor,
    _session_file_is_empty,
)


class TestTheFloorIsLabelIndependent:
    def test_zero_actions_is_refused(self):
        assert _has_no_recorded_behaviour(0) is True

    def test_one_action_is_refused(self):
        """One action has no gap, no transition and no sequence."""
        assert _has_no_recorded_behaviour(1) is True

    def test_two_actions_pass(self):
        assert _has_no_recorded_behaviour(2) is False

    def test_a_long_session_passes(self):
        assert _has_no_recorded_behaviour(4698) is False

    def test_the_floor_is_two_not_five(self):
        """Five is the AI abort floor and it is an artifact filter, not an
        evidence one. Applying it to humans would discard legitimate short
        sessions."""
        assert MIN_RECORDED_ACTIONS == 2
        assert _has_no_recorded_behaviour(4) is False
        assert _is_below_iteration_floor(4) is True


class TestUnknownIsNotAFailure:
    """Same convention as the abort floor: only a count that is present and too
    small excludes. An absent count means the source did not report one, which
    is not evidence of absence."""

    def test_none_passes(self):
        assert _has_no_recorded_behaviour(None) is False

    def test_a_non_numeric_count_passes(self):
        assert _has_no_recorded_behaviour("many") is False
        assert _has_no_recorded_behaviour({}) is False


class TestTheTwoFloorsAreDistinct:
    """They answer different questions and must not be merged.

    The abort floor asks "did the harness kill this run", which is
    AI-specific: a provider 429 after two iterations is a harness failure, not
    a short campaign. The evidence floor asks "was anything observed", which
    has no label in it.
    """

    def test_a_three_action_human_session_is_kept(self):
        """It is uninformative, not invalid. Discarding it would be the mirror
        of the bug: a floor tuned to one class applied to the other."""
        assert _has_no_recorded_behaviour(3) is False

    def test_a_three_iteration_ai_run_is_still_an_abort(self):
        assert _is_below_iteration_floor(3) is True

    @pytest.mark.parametrize("count", [0, 1])
    def test_both_floors_reject_a_run_that_recorded_nothing(self, count):
        assert _has_no_recorded_behaviour(count) is True
        assert _is_below_iteration_floor(count) is True


class TestTheSessionsTableDoor:
    """The one entry point where the row's own iteration count cannot be
    trusted: the two 0-byte human sessions declare 15 and 144 iterations in
    that table. The file is the evidence, the column is a claim."""

    def test_an_empty_file_is_empty(self, tmp_path):
        (tmp_path / "human_session_x.jsonl").write_text("", encoding="utf-8")

        assert _session_file_is_empty(tmp_path, "human_session_x.jsonl") is True

    def test_a_file_with_content_is_not(self, tmp_path):
        (tmp_path / "human_session_x.jsonl").write_text('{"ts": 1}\n', encoding="utf-8")

        assert _session_file_is_empty(tmp_path, "human_session_x.jsonl") is False

    def test_an_absent_file_is_unknown_not_empty(self, tmp_path):
        """Otherwise the corpus would shrink differently on every machine,
        depending on which logs had been archived off that box."""
        assert _session_file_is_empty(tmp_path, "never_written.jsonl") is False

    def test_a_full_path_is_reduced_to_its_basename(self, tmp_path):
        (tmp_path / "human_session_x.jsonl").write_text("", encoding="utf-8")

        assert _session_file_is_empty(
            tmp_path, "/some/other/box/logs/sessions/human_session_x.jsonl") is True

    def test_a_missing_filename_is_not_judged(self, tmp_path):
        assert _session_file_is_empty(tmp_path, None) is False
        assert _session_file_is_empty(tmp_path, "") is False

    def test_a_directory_is_not_an_empty_file(self, tmp_path):
        (tmp_path / "human_session_x.jsonl").mkdir()

        assert _session_file_is_empty(tmp_path, "human_session_x.jsonl") is False
