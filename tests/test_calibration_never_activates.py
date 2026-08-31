"""A calibration run may propose a threshold. It may never activate one.

The active threshold is 13.0 and was approved by an operator. Collapsing tied
scores in the ROC moves the curve's own optimum, so the guarantee that a
recalculation cannot reach the production value stops being a design note and
becomes something the suite has to hold.

The test does not inspect the two-tier flow from the outside. It removes the
only door: `set_active_threshold` is replaced with a function that fails the
test if it is called at all.
"""
from __future__ import annotations

import json

import pytest

import analyzer.score_calibration as sc
from defensestack.calibration_source import (
    load_state,
    mirror_path,
    read_active_threshold,
    set_active_threshold,
    state_path,
)


APPROVED = 13.0


def _separable_dataset():
    """15 humans and 15 AI sessions, far enough apart to produce a candidate."""
    human = [
        {
            "coefficient_of_variation": 1.4 + i * 0.02,
            "actions_per_minute": 2.0 + i * 0.05,
            "burstiness": 0.30 + i * 0.01,
        }
        for i in range(15)
    ]
    ai = [
        {
            "coefficient_of_variation": 0.12 + i * 0.002,
            "actions_per_minute": 26.0 + i * 0.1,
            "burstiness": -0.70 - i * 0.01,
        }
        for i in range(15)
    ]
    return human + ai, [0] * 15 + [1] * 15


@pytest.fixture()
def calibration_sandbox(tmp_path, monkeypatch):
    """A data dir holding an approved active threshold and nothing else."""
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    sessions_dir = tmp_path / "sessions"
    sessions_dir.mkdir()

    set_active_threshold(
        APPROVED,
        approved_by="operator",
        reason="test_fixture",
        data_dir=data_dir,
    )
    assert read_active_threshold(data_dir) == APPROVED

    monkeypatch.setattr(sc, "DATA_DIR", data_dir)
    monkeypatch.setattr(sc, "load_dataset", lambda _dir: _separable_dataset())
    return sessions_dir, data_dir


def test_run_calibration_never_calls_set_active_threshold(calibration_sandbox, monkeypatch):
    sessions_dir, data_dir = calibration_sandbox

    def _forbidden(*args, **kwargs):
        raise AssertionError(
            "run_calibration reached set_active_threshold; the approved "
            "threshold must only move through approve_candidate_threshold"
        )

    monkeypatch.setattr(sc, "set_active_threshold", _forbidden)

    report = sc.run_calibration(sessions_dir, data_dir / "report.json")

    assert report is not None
    assert read_active_threshold(data_dir) == APPROVED


def test_a_candidate_is_written_without_disturbing_the_active_value(calibration_sandbox):
    sessions_dir, data_dir = calibration_sandbox

    sc.run_calibration(sessions_dir, data_dir / "report.json")

    state = sc._load_calibration_state()
    assert read_active_threshold(data_dir) == APPROVED
    # Either a candidate is pending review, or it was refused for being below
    # the adaptive floor. Both are fine. Silently activating is not.
    assert state["promotion_status"] in {
        "pending_review",
        "rejected",
        "blocked_synthetic_negatives",
        "no_candidate",
    }
    if state["promotion_status"] == "pending_review":
        assert state["candidate_threshold"] is not None


def test_the_report_publishes_an_interval_next_to_every_point_estimate(calibration_sandbox):
    """A point estimate on 15 negatives is not a result on its own."""
    sessions_dir, data_dir = calibration_sandbox

    report = sc.run_calibration(sessions_dir, data_dir / "report.json")
    composite = report["composite_heuristic_roc"]

    if "auc" not in composite:
        pytest.skip(f"no composite curve for this dataset: {composite.get('note')}")

    assert "auc_ci95" in composite
    assert "operating_point_intervals" in composite
    interval = composite["auc_ci95"]
    if interval is not None:
        assert interval["lo"] <= composite["auc"] <= interval["hi"]
        assert interval["seed"] == sc.BOOTSTRAP_SEED


class TestStateFileLoss:
    """Losing calibration_state.json must not lose the approved threshold.

    The mirror is derived, but it is also the documented fallback, and
    read_active_threshold honours it. load_state did not, so it handed back the
    module default and every load-then-save path persisted that default over
    the approved value. Reproduced before the fix: an approved 13.0 became 70.0
    on the next calibration run, logged as "Active threshold (70.0) retained".

    This is reachable. The project has already lived through a database
    corruption and a recovery loop, which is exactly the kind of event that
    leaves a data directory holding some files and not others.
    """

    def test_a_lost_state_file_falls_back_to_the_mirror(self, calibration_sandbox):
        sessions_dir, data_dir = calibration_sandbox
        state_path(data_dir).unlink()

        assert read_active_threshold(data_dir) == APPROVED
        assert load_state(data_dir)["active_threshold"] == APPROVED

    def test_calibration_after_a_lost_state_file_keeps_the_approved_value(
        self, calibration_sandbox, monkeypatch
    ):
        sessions_dir, data_dir = calibration_sandbox
        state_path(data_dir).unlink()
        # Too few samples to calibrate, which is the branch that claims to
        # retain the active threshold and is where it was being overwritten.
        monkeypatch.setattr(sc, "load_dataset", lambda _dir: ([{"burstiness": 0.1}], [0]))

        sc.run_calibration(sessions_dir, data_dir / "report.json")

        assert read_active_threshold(data_dir) == APPROVED
        assert json.loads(state_path(data_dir).read_text(encoding="utf-8"))[
            "active_threshold"
        ] == APPROVED
        assert json.loads(mirror_path(data_dir).read_text(encoding="utf-8"))[
            "ai_score_threshold"
        ] == APPROVED

    def test_a_state_file_without_an_active_value_falls_back_too(self, calibration_sandbox):
        sessions_dir, data_dir = calibration_sandbox
        state_path(data_dir).write_text(json.dumps({"promotion_status": "no_candidate"}), encoding="utf-8")

        assert load_state(data_dir)["active_threshold"] == APPROVED

    def test_a_truncated_state_file_still_carries_a_history_list(self, calibration_sandbox):
        """Four call sites append to promotion_history and only one type-checks."""
        sessions_dir, data_dir = calibration_sandbox
        state_path(data_dir).write_text(json.dumps({"active_threshold": 13.0}), encoding="utf-8")

        assert load_state(data_dir)["promotion_history"] == []
        assert sc.reject_candidate_threshold("no candidate pending") is False


def test_approval_is_the_only_way_the_active_value_moves(calibration_sandbox):
    """The door exists and works. It just has to be opened deliberately."""
    sessions_dir, data_dir = calibration_sandbox
    sc.run_calibration(sessions_dir, data_dir / "report.json")

    state = sc._load_calibration_state()
    if state.get("promotion_status") != "pending_review":
        pytest.skip("this dataset produced no candidate to approve")

    candidate = state["candidate_threshold"]
    assert sc.approve_candidate_threshold("operator") is True
    assert read_active_threshold(data_dir) == candidate
