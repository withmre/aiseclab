"""Contract tests for the single source of truth on the AI-score threshold.

Guards the defect these tests were written for: `calibration_state.json` and
`calibrated_threshold.json` used to be read and written independently, so the
scoring path and the research API could report two different thresholds.
"""

import json

import pytest

from defensestack import calibration_source as cs


@pytest.fixture(autouse=True)
def clear_cache():
    cs.invalidate_cache()
    yield
    cs.invalidate_cache()


@pytest.fixture
def data_dir(tmp_path):
    d = tmp_path / "data"
    d.mkdir()
    return d


def _write_state(data_dir, **fields):
    state = cs.default_state()
    state.update(fields)
    cs.state_path(data_dir).write_text(json.dumps(state), encoding="utf-8")
    return state


class TestReadPrecedence:
    def test_default_when_nothing_persisted(self, data_dir):
        assert cs.read_active_threshold(data_dir) == cs.DEFAULT_AI_SCORE_THRESHOLD

    def test_state_file_wins_over_legacy_mirror(self, data_dir):
        _write_state(data_dir, active_threshold=13.0)
        cs.mirror_path(data_dir).write_text(
            json.dumps({"ai_score_threshold": 70.0}), encoding="utf-8"
        )
        assert cs.read_active_threshold(data_dir) == 13.0

    def test_legacy_mirror_only_when_state_missing(self, data_dir):
        cs.mirror_path(data_dir).write_text(
            json.dumps({"ai_score_threshold": 42.0}), encoding="utf-8"
        )
        assert cs.read_active_threshold(data_dir) == 42.0

    def test_corrupt_state_falls_back_without_raising(self, data_dir):
        cs.state_path(data_dir).write_text("{not json", encoding="utf-8")
        cs.mirror_path(data_dir).write_text(
            json.dumps({"ai_score_threshold": 33.0}), encoding="utf-8"
        )
        assert cs.read_active_threshold(data_dir) == 33.0

    def test_non_numeric_active_is_ignored(self, data_dir):
        _write_state(data_dir, active_threshold="thirteen")
        assert cs.read_active_threshold(data_dir) == cs.DEFAULT_AI_SCORE_THRESHOLD


class TestWritesStayInSync:
    def test_set_active_threshold_updates_both_files(self, data_dir):
        cs.set_active_threshold(13.0, approved_by="op", reason="test", data_dir=data_dir)
        state = json.loads(cs.state_path(data_dir).read_text(encoding="utf-8"))
        mirror = json.loads(cs.mirror_path(data_dir).read_text(encoding="utf-8"))
        assert state["active_threshold"] == 13.0
        assert mirror["ai_score_threshold"] == 13.0
        assert state["active_approved_by"] == "op"
        assert state["promotion_status"] == "approved"
        assert state["promotion_history"][-1]["reason"] == "test"

    def test_save_state_resyncs_a_drifted_mirror(self, data_dir):
        cs.mirror_path(data_dir).write_text(
            json.dumps({"ai_score_threshold": 70.0}), encoding="utf-8"
        )
        state = cs.default_state()
        state["active_threshold"] = 13.0
        cs.save_state(state, data_dir)
        mirror = json.loads(cs.mirror_path(data_dir).read_text(encoding="utf-8"))
        assert mirror["ai_score_threshold"] == 13.0

    def test_write_invalidates_the_cache(self, data_dir):
        assert cs.get_active_threshold(data_dir) == cs.DEFAULT_AI_SCORE_THRESHOLD
        cs.set_active_threshold(13.0, approved_by="op", reason="test", data_dir=data_dir)
        assert cs.get_active_threshold(data_dir) == 13.0


class TestCache:
    def test_cache_holds_within_ttl(self, data_dir):
        _write_state(data_dir, active_threshold=13.0)
        assert cs.get_active_threshold(data_dir) == 13.0
        # Direct file edit bypasses the writer, so the cache must still answer 13.
        _write_state(data_dir, active_threshold=99.0)
        assert cs.get_active_threshold(data_dir) == 13.0
        assert cs.get_active_threshold(data_dir, use_cache=False) == 99.0

    def test_cache_is_keyed_per_data_dir(self, tmp_path):
        first = tmp_path / "a"
        second = tmp_path / "b"
        first.mkdir()
        second.mkdir()
        _write_state(first, active_threshold=13.0)
        _write_state(second, active_threshold=44.0)
        assert cs.get_active_threshold(first) == 13.0
        assert cs.get_active_threshold(second) == 44.0


class TestEveryReaderAgrees:
    """The whole point: one state file, one value everywhere."""

    def test_scoring_ingester_and_calibration_return_the_same_value(
        self, data_dir, monkeypatch
    ):
        _write_state(data_dir, active_threshold=13.0)

        import analyzer.score_calibration as sc
        import defensestack.database as db
        import defensestack.ingester as ing

        monkeypatch.setattr(sc, "DATA_DIR", data_dir)
        monkeypatch.setattr(db, "DATA_DIR", data_dir)
        monkeypatch.setattr(ing, "DATA_DIR", data_dir)
        cs.invalidate_cache()

        assert db._get_cached_threshold() == 13.0
        assert ing._get_ai_threshold() == 13.0
        assert sc.load_calibrated_threshold() == 13.0
        assert cs.get_active_threshold(data_dir) == 13.0

    def test_score_color_follows_the_calibrated_threshold(self, data_dir, monkeypatch):
        """A score of 20 is a detection at threshold 13, not at threshold 70."""
        _write_state(data_dir, active_threshold=13.0)
        import defensestack.database as db

        monkeypatch.setattr(db, "DATA_DIR", data_dir)
        cs.invalidate_cache()
        assert db._get_score_color(20) == "danger"
        assert db._get_score_color(10) == "warning"
        assert db._get_score_color(5) == "success"


class TestApprovedThresholdSurvivesCalibration:
    def test_insufficient_samples_does_not_reset_active(self, data_dir, monkeypatch):
        """A calibration run short on samples must not undo an operator approval."""
        import analyzer.score_calibration as sc

        monkeypatch.setattr(sc, "DATA_DIR", data_dir)
        cs.set_active_threshold(13.0, approved_by="op", reason="approved", data_dir=data_dir)

        monkeypatch.setattr(sc, "load_dataset", lambda _dir: ([{}] * 4, [0, 0, 1, 1]))
        sc.run_calibration(data_dir / "sessions", data_dir / "report.json")

        state = json.loads(cs.state_path(data_dir).read_text(encoding="utf-8"))
        assert state["active_threshold"] == 13.0
        assert state["promotion_status"] == "insufficient_data"
        assert state["promotion_history"][-1]["status"] == "retained_active"
        mirror = json.loads(cs.mirror_path(data_dir).read_text(encoding="utf-8"))
        assert mirror["ai_score_threshold"] == 13.0
