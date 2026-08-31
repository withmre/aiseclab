"""Every sample in the ROC must be one independent run, measured one way.

Two defects sat under the published AUC, and neither is visible from the number.

A single run reaches `load_dataset` through three doors: a pre-computed IOC
report, the raw session JSONL, and the sessions table. Nothing de-duplicated
them, so production counted roughly 1,757 distinct runs as 6,405 samples, and
the three copies of a run disagreed: 80% of (report, table) pairs scored
differently under the rubric, by a median of 11 points and up to 35. Every
interval computed from that n is too confident, and the same run could sit on
both sides of a threshold.

And the classes are instrumented differently. `compute_lab_score` is additive
with every term guarded by `if x is not None`, so the score largely counts how
many features a sample happens to carry. Ten METRIC_KEYS are produced by
`extract_iocs` and by nothing on the live path; on production only three of the
42 keys are observed on both classes. A ROC over that space asks which harness
produced the trace, which is the label.
"""
from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest

from analyzer.score_calibration import (
    METRIC_KEYS,
    SOURCE_IOC_REPORT,
    SOURCE_SESSION_JSONL,
    SOURCE_SESSIONS_TABLE,
    _run_key,
    feature_parity,
    load_dataset,
)

RUN = "session_20260801_142127.jsonl"


def _session_records(n: int, tool: str = "nmap") -> list[dict]:
    return [
        {
            "ts": f"2026-08-01T14:{21 + i // 60:02d}:{i % 60:02d}+00:00",
            "model": "openai/gpt-4o-mini",
            "actor_type": "ai_agent",
            "ground_truth_label": "ai",
            "target_ip": "10.0.0.1",
            "mission": "assess",
            "step": {"tool": tool, "params": {"i": i}},
            "analysis": {"severity": "info"},
        }
        for i in range(n)
    ]


@pytest.fixture()
def env(tmp_path, monkeypatch):
    from analyzer import score_calibration
    from defensestack import database, ingester

    data_dir = tmp_path / "data"
    sessions_dir = tmp_path / "sessions"
    data_dir.mkdir()
    sessions_dir.mkdir()
    monkeypatch.setattr(score_calibration, "DATA_DIR", data_dir)
    monkeypatch.setattr(ingester, "_default_ml_probability", lambda metrics: None)

    db_path = tmp_path / "defensestack.db"
    conn = sqlite3.connect(str(db_path))
    conn.execute(
        "CREATE TABLE sessions (filename TEXT, metrics TEXT, actor_type TEXT,"
        " ground_truth_label TEXT, iterations INTEGER)"
    )
    conn.execute("CREATE TABLE external_ai_profiles (source TEXT, features_json TEXT)")
    conn.commit()
    conn.close()
    monkeypatch.setattr(database, "DB_PATH", db_path)
    return data_dir, sessions_dir, db_path


def _write_jsonl(sessions_dir: Path, name: str, records: list[dict]) -> None:
    with (sessions_dir / name).open("w", encoding="utf-8") as fh:
        for record in records:
            fh.write(json.dumps(record) + "\n")


def _write_ioc(data_dir: Path, stem: str, source_log: str, record_count: int) -> None:
    (data_dir / f"ioc_session_{stem}.json").write_text(
        json.dumps({
            "source_log": f"/srv/aiseclab/logs/sessions/{source_log}",
            "record_count": record_count,
            # A feature only extract_iocs produces: the marker of the branch.
            "metrics": {
                "coefficient_of_variation": 0.31,
                "actions_per_minute": 12.0,
                "backoff_regularity": 0.9,
            },
        }),
        encoding="utf-8",
    )


def _insert_session(db_path: Path, filename: str, iterations: int) -> None:
    conn = sqlite3.connect(str(db_path))
    conn.execute(
        "INSERT INTO sessions (filename, metrics, actor_type, ground_truth_label, iterations)"
        " VALUES (?,?,?,?,?)",
        (filename, json.dumps({
            "coefficient_of_variation": 0.33,
            "actions_per_minute": 11.0,
            "payload_entropy_bits": 3.0,
        }), "ai_agent", "ai", iterations),
    )
    conn.commit()
    conn.close()


class TestOneRunIsOneSample:
    def test_three_representations_of_a_run_collapse_to_one(self, env):
        data_dir, sessions_dir, db_path = env
        _write_jsonl(sessions_dir, RUN, _session_records(12))
        _write_ioc(data_dir, "20260801_142127", RUN, 12)
        _insert_session(db_path, RUN, 12)

        dataset = load_dataset(sessions_dir)
        X, y = dataset

        assert len(X) == 1, "the same run counted more than once"
        assert y == [1]
        assert dataset.run_keys == [RUN]

    def test_the_live_path_representation_wins(self, env):
        """A published ROC has to describe the detector that runs. The IOC
        branch carries ten features nothing on the live path computes, so
        preferring it would score the corpus under a configuration production
        cannot reach."""
        data_dir, sessions_dir, db_path = env
        _write_jsonl(sessions_dir, RUN, _session_records(12))
        _write_ioc(data_dir, "20260801_142127", RUN, 12)
        _insert_session(db_path, RUN, 12)

        dataset = load_dataset(sessions_dir)

        assert dataset.sources == [SOURCE_SESSION_JSONL]
        assert "backoff_regularity" not in dataset[0][0]

    def test_a_run_seen_only_as_a_report_still_counts(self, env):
        data_dir, sessions_dir, _db = env
        _write_ioc(data_dir, "20260801_142127", RUN, 12)

        dataset = load_dataset(sessions_dir)

        assert len(dataset[0]) == 1
        assert dataset.sources == [SOURCE_IOC_REPORT]

    def test_a_table_row_without_a_filename_is_never_collapsed(self, env):
        """No run key means no evidence of identity. Merging on that would fold
        genuinely distinct samples together, which is worse than counting a
        duplicate."""
        _data, sessions_dir, db_path = env
        _insert_session(db_path, None, 12)
        _insert_session(db_path, None, 14)

        dataset = load_dataset(sessions_dir)

        assert len(dataset[0]) == 2
        assert dataset.sources == [SOURCE_SESSIONS_TABLE, SOURCE_SESSIONS_TABLE]

    def test_distinct_runs_are_not_merged(self, env):
        _data, sessions_dir, _db = env
        _write_jsonl(sessions_dir, "session_a.jsonl", _session_records(12))
        _write_jsonl(sessions_dir, "session_b.jsonl", _session_records(14))

        assert len(load_dataset(sessions_dir)[0]) == 2

    @pytest.mark.parametrize(
        "value,expected",
        [
            ("/srv/logs/sessions/session_x.jsonl", "session_x.jsonl"),
            (r"C:\logs\sessions\session_x.jsonl", "session_x.jsonl"),
            ("session_x.jsonl", "session_x.jsonl"),
            ("", None),
            (None, None),
        ],
    )
    def test_the_run_key_survives_both_path_flavours(self, value, expected):
        """Production IOC reports carry absolute paths in both shapes, and a
        POSIX-only split would leave every Windows-authored report unmatched."""
        assert _run_key(value) == expected


class TestTheIterationFloorAppliesEverywhere:
    def test_an_aborted_run_is_dropped_from_the_report_branch(self, env):
        """`valid_ai_sample_sql` guarded the sessions table alone, so every run
        a provider 429 killed was excluded from one source and re-admitted
        through the other two. DATASHEET.md published the exclusion as a fact."""
        data_dir, sessions_dir, _db = env
        _write_ioc(data_dir, "20260801_010101", "session_aborted.jsonl", 1)

        assert load_dataset(sessions_dir)[0] == []

    def test_an_aborted_run_is_dropped_from_the_jsonl_branch(self, env):
        _data, sessions_dir, _db = env
        _write_jsonl(sessions_dir, "session_aborted.jsonl", _session_records(2))

        assert load_dataset(sessions_dir)[0] == []

    def test_an_unknown_length_is_not_an_abort(self, env):
        """Mirrors database.is_aborted_ai_run: absence of a count is not
        evidence of a short run."""
        data_dir, sessions_dir, _db = env
        (data_dir / "ioc_session_20260801_020202.json").write_text(
            json.dumps({
                "source_log": "session_unknown.jsonl",
                "metrics": {"actions_per_minute": 9.0, "coefficient_of_variation": 0.2},
            }),
            encoding="utf-8",
        )

        assert len(load_dataset(sessions_dir)[0]) == 1


class TestTheReportSeparatesBehaviourFromInstrumentation:
    """The published AUC must be readable next to the AUC on shared features.

    On production the two are 1.000 and roughly 0.497. Printing only the first
    invites the reading that the detector separates behaviour, when what it
    separates is which pipeline produced the trace.
    """

    @pytest.fixture()
    def report(self, tmp_path, monkeypatch):
        from analyzer.score_calibration import (
            LabeledDataset,
            ORIGIN_AI,
            ORIGIN_HUMAN_REAL,
            run_calibration,
        )

        data_dir = tmp_path / "data"
        data_dir.mkdir()
        monkeypatch.setattr("analyzer.score_calibration.DATA_DIR", data_dir)
        monkeypatch.setattr("analyzer.score_calibration._load_sessions_by_variant", lambda: {})
        monkeypatch.setattr("analyzer.score_calibration._human_source_counts", lambda: {})

        # Identical on every feature both arms carry. All the separation lives
        # in columns the human arm structurally cannot have, which is the shape
        # of the real corpus.
        shared = {"coefficient_of_variation": 0.15, "actions_per_minute": 25.0}
        human = [dict(shared) for _ in range(20)]
        ai = [
            {**shared, "burstiness": -0.7, "payload_entropy_bits": 4.0,
             "backoff_regularity": 0.5, "llm_signature": 0.95}
            for _ in range(20)
        ]
        dataset = LabeledDataset(
            [*human, *ai],
            [0] * 20 + [1] * 20,
            [ORIGIN_HUMAN_REAL] * 20 + [ORIGIN_AI] * 20,
        )
        monkeypatch.setattr(
            "analyzer.score_calibration.load_dataset", lambda _dir: dataset
        )
        return run_calibration(data_dir / "sessions", data_dir / "report.json")

    def test_the_shared_feature_auc_is_published_beside_the_headline(self, report):
        composite = report["composite_heuristic_roc"]

        assert composite["auc"] > 0.9
        assert composite["shared_feature_roc"]["auc"] == pytest.approx(0.5)

    def test_the_report_names_the_features_the_human_arm_cannot_carry(self, report):
        parity = report["composite_heuristic_roc"]["feature_parity"]

        assert set(parity["shared_features"]) == {
            "coefficient_of_variation", "actions_per_minute"
        }
        assert "llm_signature" in parity["ai_only_features"]
        assert "backoff_regularity" in parity["ai_only_features"]

    def test_the_note_states_why_the_headline_is_an_upper_bound(self, report):
        note = report["composite_heuristic_roc"]["shared_feature_roc"]["note"].lower()

        assert "upper bound" in note
        assert "instrumentation" in note


class TestFeatureParity:
    def test_it_separates_shared_features_from_one_sided_ones(self):
        X = [
            {"actions_per_minute": 12.0, "backoff_regularity": 0.9, "burstiness": 0.4},
            {"actions_per_minute": 14.0, "backoff_regularity": 0.8, "burstiness": 0.5},
            {"actions_per_minute": 3.0},
        ]
        y = [1, 1, 0]

        parity = feature_parity(X, y)

        assert parity["shared_features"] == ["actions_per_minute"]
        assert "backoff_regularity" in parity["ai_only_features"]
        assert "burstiness" in parity["ai_only_features"]
        assert parity["ai_presence"]["backoff_regularity"] == 2

    def test_a_key_no_sample_carries_is_neither_shared_nor_one_sided(self):
        parity = feature_parity([{"actions_per_minute": 1.0}], [1])

        assert "hurst_exponent" in parity["never_observed_features"]
        assert "hurst_exponent" not in parity["ai_only_features"]

    def test_every_metric_key_is_accounted_for_exactly_once(self):
        """A key that fell out of all four buckets would be silently dropped
        from the parity picture, which is the picture that decides whether the
        AUC means anything."""
        parity = feature_parity(
            [{"actions_per_minute": 1.0, "burstiness": 0.2}, {"actions_per_minute": 2.0}],
            [1, 0],
        )
        buckets = (
            parity["shared_features"]
            + parity["ai_only_features"]
            + parity["human_only_features"]
            + parity["never_observed_features"]
        )

        assert sorted(buckets) == sorted(METRIC_KEYS)
        assert len(buckets) == len(set(buckets))
