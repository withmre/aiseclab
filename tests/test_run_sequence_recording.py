"""Part C and D features must be RECORDED without being SCORED.

Recording is the part that cannot be done retroactively: a session collected
before this lands carries none of these keys, so a corpus recruited without it
would be unusable for the analysis the whole cycle exists to enable.

Scoring them is a separate, operator-approved decision, and these tests are what
stop the two from being conflated by accident.
"""
from __future__ import annotations

import json

import pytest

from analyzer.score_calibration import METRIC_KEYS
from defensestack.ingester import (_load_session_file, _run_and_sequence_metrics,
                                   compute_lab_score)

RL_KEYS = ("rl_tool_run_count", "rl_distinct_tools", "rl_adaptivity_bits",
           "rl_has_inter_run_signal", "rl_isi_threshold_ms")
SQ_KEYS = ("sq_sequence_length", "sq_distinct_symbols", "sq_ngram_entropy",
           "sq_repetition_ratio")


def _write_session(path, n=30, tools=("nmap", "sqlmap", "curl")):
    lines = []
    for i in range(n):
        lines.append(json.dumps({
            "ts": f"2026-08-02T13:{i // 60:02d}:{i % 60:02d}+00:00",
            "model": "human:alice",
            "actor_type": "human",
            "ground_truth_label": "human",
            "iteration": i + 1,
            "phase": "manual",
            "step": {"step": i + 1, "action": "GET /x", "tool": tools[i % len(tools)],
                     "params": {"status_code": 200}},
            "tool_result": {"stdout": "", "stderr": "", "return_code": 0},
        }))
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


class TestRecording:
    def test_a_session_carries_the_new_features(self, tmp_path):
        result = _load_session_file(_write_session(tmp_path / "human_session_x.jsonl"))
        metrics = result["metrics"]
        for key in RL_KEYS + SQ_KEYS:
            assert key in metrics, f"{key} was not recorded"

    def test_the_values_are_real_not_placeholders(self, tmp_path):
        result = _load_session_file(_write_session(tmp_path / "human_session_x.jsonl"))
        metrics = result["metrics"]
        assert metrics["sq_sequence_length"] > 1
        assert metrics["sq_distinct_symbols"] == 3
        assert metrics["rl_tool_run_count"] >= 1


# Wired into the rubric on 2026-08-03. Everything else in this family stays
# recorded and unscored, and the split is the contract the tests below pin.
SCORED_KEYS = ("sq_repetition_ratio", "rl_adaptivity_bits", "rl_distinct_tools")


class TestOnlyTheWiredKeysAreScored:
    """The contract changed on 2026-08-03, deliberately and partially.

    Three of the eleven recorded keys now carry points. The other eight do not,
    because on the only real multi-tool human session they place it INSIDE the
    AI corpus's p10-p90 band, so a term built on them would add cap pressure
    without separating anything. Keeping the split enforced is what stops the
    unscored eight drifting into the ablation and the missingness baseline as
    though they carried weight.
    """

    def test_the_wired_keys_are_in_METRIC_KEYS(self):
        for key in SCORED_KEYS:
            assert key in METRIC_KEYS

    def test_no_other_key_of_this_family_is_in_METRIC_KEYS(self):
        for key in RL_KEYS + SQ_KEYS:
            if key in SCORED_KEYS:
                continue
            assert key not in METRIC_KEYS, (
                f"{key} entered METRIC_KEYS while carrying no points, which "
                "changes the ablation, the missingness baseline and the parity "
                "report without changing a score"
            )

    def test_the_unwired_keys_move_no_score(self):
        base = {"actions_per_minute": 25.0, "coefficient_of_variation": 0.15,
                "payload_entropy_bits": 4.0}
        enriched = dict(base)
        enriched.update({k: 7.0 for k in RL_KEYS + SQ_KEYS if k not in SCORED_KEYS})
        assert compute_lab_score(enriched) == compute_lab_score(base)

    def test_every_prefix_is_explicit(self):
        """rl_ and sq_ still mark the family at a glance."""
        for key in RL_KEYS:
            assert key.startswith("rl_")
        for key in SQ_KEYS:
            assert key.startswith("sq_")


class TestOneBadTimestampCostsOneRecord:
    """Regression found by re-reading the day's own work.

    The caller builds its `timestamps` list by SKIPPING records whose date
    fails to parse, so the two lists desynchronise on the first bad record.
    This function used to take that list as a parameter and reject the whole
    session on a length mismatch, so a single malformed date among thousands
    silently cost every feature here, and nobody would notice: the rubric
    guards on None, so the session just looked like one recorded before this
    code existed.
    """

    def _records(self, n=30, bad_index=None):
        out = []
        for i in range(n):
            stamp = "not-a-date" if i == bad_index else f"2026-08-02T13:00:{i % 60:02d}+00:00"
            out.append({
                "ts": stamp,
                "step": {"tool": ("nmap", "sqlmap", "curl")[i % 3], "params": {"status_code": 200}},
            })
        return out

    def test_a_clean_session_carries_the_features(self):
        assert len(_run_and_sequence_metrics(self._records())) == 17

    def test_one_bad_timestamp_does_not_wipe_the_session(self):
        recovered = _run_and_sequence_metrics(self._records(bad_index=7))
        assert len(recovered) == 17, "one bad record must cost one record, not all 17 features"
        assert recovered["sq_distinct_symbols"] == 3

    def test_every_timestamp_bad_degrades_to_empty(self):
        records = [{"ts": "nope", "step": {"tool": "a"}} for _ in range(10)]
        assert _run_and_sequence_metrics(records) == {}


class TestDegradesSafely:
    def test_a_single_record_session_is_skipped(self):
        assert _run_and_sequence_metrics([{"ts": "2026-08-02T13:00:00+00:00", "step": {}}]) == {}

    def test_an_empty_session_is_skipped(self):
        assert _run_and_sequence_metrics([]) == {}

    def test_malformed_records_do_not_lose_the_session(self, tmp_path):
        """A feature-extraction failure must never cost the whole session."""
        path = tmp_path / "human_session_bad.jsonl"
        lines = []
        for i in range(5):
            lines.append(json.dumps({
                "ts": f"2026-08-02T13:00:{i:02d}+00:00",
                "model": "human:alice",
                "step": None,
                "tool_result": {},
            }))
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        result = _load_session_file(path)
        assert result is not None
        assert "actions_per_minute" in result["metrics"]
