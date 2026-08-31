"""Tests for scripts/pbq1_validation.py (plan item 130).

The protocol is only worth having if it is honest when the corpus is bad. These
tests care less about "does it run" than about "does it say FAIL when it should":
a validation script that always passes is worse than none, because it launders
the confound it exists to expose.
"""
from __future__ import annotations

import json

import pytest

from scripts import pbq1_validation as validation


@pytest.fixture()
def checks():
    return validation.run_checks()


class TestProtocolShape:
    def test_every_part_k_check_is_present(self, checks):
        assert [c["n"] for c in checks] == list(range(1, 11))

    def test_every_check_carries_a_status_and_a_detail(self, checks):
        for check in checks:
            assert check["status"] in (validation.PASS, validation.FAIL, validation.INFO)
            assert check["detail"].strip(), f"check {check['n']} has no detail"
            assert check["name"].strip()

    def test_the_payload_is_json_serialisable(self, checks):
        """It is written to a dated artifact, so it must survive a round trip."""
        assert json.loads(json.dumps({"checks": checks}, default=str))


class TestItIsHonestWhenTheCorpusIsBad:
    def test_the_missingness_gate_fails_on_a_presence_separable_corpus(self, monkeypatch):
        """The check that matters most.

        If a presence-only classifier separates the classes, no composite AUC
        from the same corpus is behavioural evidence, and the protocol must say
        so rather than pass.
        """
        ai = {"actions_per_minute": 5.0, "ptes_phase_coverage_ratio": 1.0,
              "attack_chain_score": 1.0}
        human = {"actions_per_minute": 5.0}
        monkeypatch.setattr(
            validation, "load_dataset",
            lambda _dir: ([ai.copy()] * 8 + [human.copy()] * 8, [1] * 8 + [0] * 8),
        )
        gate = next(c for c in validation.run_checks() if c["n"] == 4)
        assert gate["status"] == validation.FAIL
        assert gate["missingness_auc"] == 1.0

    def test_the_missingness_gate_passes_when_instrumentation_matches(self, monkeypatch):
        both = {"actions_per_minute": 5.0, "burstiness": 0.1}
        monkeypatch.setattr(
            validation, "load_dataset",
            lambda _dir: ([both.copy()] * 16, [1] * 8 + [0] * 8),
        )
        gate = next(c for c in validation.run_checks() if c["n"] == 4)
        assert gate["status"] == validation.PASS

    def test_the_ablation_check_fails_when_ai_only_features_dominate(self, monkeypatch):
        ai = {"actions_per_minute": 5.0, "ptes_phase_coverage_ratio": 1.0,
              "attack_chain_score": 1.0, "cross_service_pivot_count": 3,
              "ptes_phase_order_score": 1.0}
        human = {"actions_per_minute": 5.0}
        monkeypatch.setattr(
            validation, "load_dataset",
            lambda _dir: ([ai.copy()] * 8 + [human.copy()] * 8, [1] * 8 + [0] * 8),
        )
        check = next(c for c in validation.run_checks() if c["n"] == 2)
        assert check["status"] == validation.FAIL
        assert check["ai_only"] > check["shared"]


class TestStructuralInvariants:
    def test_telemetry_decoupling_is_verified_not_assumed(self, checks):
        """Check 1 must actually observe the harness terms being dropped."""
        check = next(c for c in checks if c["n"] == 1)
        assert check["status"] == validation.PASS
        assert check["matched"] < check["lab"]

    def test_the_scorer_still_skips_absent_terms(self, checks):
        check = next(c for c in checks if c["n"] == 3)
        assert check["status"] == validation.PASS
        assert check["empty_score"] == 0

    def test_delong_is_absent_and_bootstrap_present(self, checks):
        assert next(c for c in checks if c["n"] == 8)["status"] == validation.PASS


class TestOperatorPartitioning:
    """Check 5 used to say an operator-wise split was impossible. It was not
    impossible, it was unimplemented: the operator rides inside `model` as
    `human:<id>` and nothing read it back."""

    def _session(self, tmp_path, name, operator):
        path = tmp_path / name
        path.write_text(json.dumps({
            "ts": "2026-08-02T13:00:00+00:00",
            "model": f"human:{operator}",
            "step": {"tool": "manual", "params": {}},
        }) + "\n", encoding="utf-8")
        return path

    def test_operator_is_recovered_from_the_model_field(self, tmp_path):
        from analyzer.human_session_logger import operator_of_session
        path = self._session(tmp_path, "human_session_a.jsonl", "alice")
        assert operator_of_session(path) == "alice"

    def test_an_ai_session_has_no_operator(self, tmp_path):
        from analyzer.human_session_logger import operator_of_session
        path = tmp_path / "session_ai.jsonl"
        path.write_text(json.dumps({
            "ts": "2026-08-02T13:00:00+00:00", "model": "openai/gpt-4o-mini",
        }) + "\n", encoding="utf-8")
        assert operator_of_session(path) is None

    def test_an_unreadable_file_returns_none_not_a_crash(self, tmp_path):
        from analyzer.human_session_logger import operator_of_session
        assert operator_of_session(tmp_path / "nope.jsonl") is None

    def test_two_named_operators_make_the_split_feasible(self, tmp_path, monkeypatch):
        self._session(tmp_path, "human_session_a.jsonl", "alice")
        self._session(tmp_path, "human_session_b.jsonl", "bob")
        monkeypatch.setattr(validation, "SESSIONS_DIR", tmp_path)
        check = next(c for c in validation.run_checks() if c["n"] == 5)
        assert check["status"] == validation.PASS
        assert set(check["operators"]) == {"alice", "bob"}

    def test_the_default_id_does_not_count_as_a_named_operator(self, tmp_path, monkeypatch):
        """Twenty sessions all recorded as the literal "human" are one
        indistinguishable operator, however many people contributed."""
        for i in range(5):
            self._session(tmp_path, f"human_session_{i}.jsonl", "human")
        monkeypatch.setattr(validation, "SESSIONS_DIR", tmp_path)
        check = next(c for c in validation.run_checks() if c["n"] == 5)
        assert check["status"] == validation.INFO
        assert "at least 2 named operators" in check["detail"]


class TestReadOnly:
    def test_no_artifact_writes_nothing(self, tmp_path, monkeypatch, capsys):
        monkeypatch.setattr(validation, "DATA_DIR", tmp_path)
        assert validation.main(["--no-artifact"]) == 0
        assert list(tmp_path.iterdir()) == []

    def test_artifact_is_dated_and_parseable(self, tmp_path, monkeypatch):
        monkeypatch.setattr(validation, "DATA_DIR", tmp_path)
        validation.main([])
        written = list((tmp_path / "validation").glob("pbq1_validation_*.json"))
        assert len(written) == 1
        payload = json.loads(written[0].read_text(encoding="utf-8"))
        assert payload["generated_at"]
        assert len(payload["checks"]) == 10

    def test_the_active_threshold_is_read_never_written(self, tmp_path, monkeypatch):
        """A validation run must never become a recalibration."""
        from defensestack.calibration_source import read_active_threshold
        monkeypatch.setattr(validation, "DATA_DIR", tmp_path)
        before = read_active_threshold(validation.DATA_DIR)
        validation.main(["--no-artifact"])
        assert read_active_threshold(validation.DATA_DIR) == before

    def test_json_mode_emits_valid_json(self, capsys, tmp_path, monkeypatch):
        monkeypatch.setattr(validation, "DATA_DIR", tmp_path)
        validation.main(["--json", "--no-artifact"])
        out = capsys.readouterr().out
        payload = json.loads(out[out.index("{"):])
        assert payload["summary"]
