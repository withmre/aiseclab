"""Two defects the operator's 2026-08-05 session exposed, both silent.

The session was recorded through the recruitment UI, closed normally, and the
ETL job completed. The stored row said `lab_score = 0` and carried 51 metric
keys. Running the same ingest by hand on the same file gave **44** and **68**
keys. Neither number was wrong by accident.

**One: the ETL scored by label.** `_normalize_session_metadata` overwrote
`ai_score`, `lab_score` and `honeypot_score` with 0 whenever the filename began
with `human_session_`. Every session recruited for #119 would have been stored
at 0 by construction, so the real-human false-positive rate would have read 0
by definition. The identical helper in `scripts/etl_human_sessions.py` had
already been fixed, with a comment saying it "mirrors rd_etl_worker" — the
mirror was never updated, so the corrected copy was the one nobody ran.

This is the same family as backlog item B4 and plan item 51c: a rule that
branches on the label. It is the third instance found in this codebase.

**Two: the worker ran three-day-old code.** The daemon had been up since
2026-08-02 16:26, its source is bind-mounted, and nothing in the deploy chain
restarts the container. It imported its modules once and kept them, so every
session it ingested after 2026-08-02 silently lacked the seventeen run and
sequence features added since. The rows looked normal.
"""
from __future__ import annotations

from pathlib import Path

from scripts.rd_etl_worker import (
    ETLWorker,
    changed_sources,
    source_fingerprint,
)


class TestTheLabelDoesNotDecideTheScore:
    def _normalise(self, filename: str, session: dict) -> dict:
        return ETLWorker._normalize_session_metadata(filename, session)

    def test_a_human_session_keeps_the_score_the_scorer_computed(self):
        """44 was the measured value on the operator's session; 0 was written."""
        out = self._normalise(
            "human_session_20260805_142345.jsonl",
            {"lab_score": 44, "ai_score": 44, "honeypot_score": 12},
        )

        assert out["lab_score"] == 44
        assert out["ai_score"] == 44
        assert out["honeypot_score"] == 12

    def test_a_zero_score_is_still_allowed_when_it_was_measured(self):
        """The fix is not "never 0", it is "never 0 BECAUSE it is human"."""
        out = self._normalise("human_session_x.jsonl", {"lab_score": 0, "ai_score": 0})

        assert out["lab_score"] == 0

    def test_the_label_still_lands_in_the_label_columns(self):
        out = self._normalise("human_session_x.jsonl", {"lab_score": 44})

        assert out["is_human"] is True
        assert out["actor_type"] == "human"
        assert out["ground_truth_label"] == "human"

    def test_score_label_is_not_forced_to_HUMAN(self):
        """`score_label` describes the score band. Forcing it from the label
        made the dashboard's own confusion matrix circular."""
        out = self._normalise("human_session_x.jsonl", {"lab_score": 44, "score_label": "HIGH"})

        assert out.get("score_label") == "HIGH"

    def test_an_ai_session_is_untouched(self):
        session = {"lab_score": 81, "ai_score": 81, "actor_type": "ai_agent"}

        out = self._normalise("session_20260805_123622.jsonl", dict(session))

        assert out == session

    def test_the_experiment_id_default_still_applies(self):
        out = self._normalise("human_session_abc.jsonl", {"lab_score": 44})

        assert out["experiment_id"] == "human_baseline_human_session_abc"

    def test_an_explicit_experiment_id_wins(self):
        out = self._normalise(
            "human_session_abc.jsonl", {"lab_score": 44, "experiment_id": "exp_7"}
        )

        assert out["experiment_id"] == "exp_7"

    def test_the_input_dict_is_not_mutated(self):
        session = {"lab_score": 44}

        self._normalise("human_session_x.jsonl", session)

        assert session == {"lab_score": 44}


class TestTheWorkerNoticesItsOwnSourceChanging:
    """Bind-mounted source plus a long-lived process equals silent staleness.
    `restart: unless-stopped` turns an exit into a reload, so detecting the
    change is the whole fix."""

    def _tree(self, root: Path) -> Path:
        for relative in ("scripts", "defensestack", "analyzer"):
            (root / relative).mkdir(parents=True, exist_ok=True)
        for relative in ("scripts/rd_etl_worker.py", "defensestack/ingester.py",
                         "defensestack/database.py", "defensestack/rd_correlator.py",
                         "analyzer/run_segmentation.py", "analyzer/sequence_ngrams.py"):
            (root / relative).write_text("# v1\n", encoding="utf-8")
        return root

    def test_an_untouched_tree_reports_no_change(self, tmp_path):
        root = self._tree(tmp_path)
        baseline = source_fingerprint(root)

        assert changed_sources(baseline, root) == []

    def test_a_rewritten_module_is_detected(self, tmp_path):
        root = self._tree(tmp_path)
        baseline = source_fingerprint(root)

        target = root / "defensestack/ingester.py"
        target.write_text("# v2\n", encoding="utf-8")
        import os
        os.utime(target, (1_800_000_000, 1_800_000_000))

        assert changed_sources(baseline, root) == ["defensestack/ingester.py"]

    def test_every_watched_module_is_covered(self, tmp_path):
        """The list must include what the OUTPUT depends on, not just this file.
        The 2026-08-05 loss came from analyzer modules, not from the worker."""
        root = self._tree(tmp_path)
        fingerprint = source_fingerprint(root)

        for expected in ("scripts/rd_etl_worker.py", "defensestack/ingester.py",
                         "analyzer/run_segmentation.py", "analyzer/sequence_ngrams.py"):
            assert expected in fingerprint

    def test_a_missing_file_records_zero_rather_than_vanishing(self, tmp_path):
        """Skipping it would make a file that appears later invisible."""
        root = self._tree(tmp_path)
        (root / "analyzer/sequence_ngrams.py").unlink()

        fingerprint = source_fingerprint(root)

        assert fingerprint["analyzer/sequence_ngrams.py"] == 0.0

    def test_a_file_appearing_later_counts_as_a_change(self, tmp_path):
        root = self._tree(tmp_path)
        target = root / "analyzer/sequence_ngrams.py"
        target.unlink()
        baseline = source_fingerprint(root)

        target.write_text("# new module\n", encoding="utf-8")

        assert "analyzer/sequence_ngrams.py" in changed_sources(baseline, root)
