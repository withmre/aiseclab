"""Unit tests for scripts/pbq1_feature_ablation.py.

Everything runs on a synthetic dataset built here: the ablation must be
verifiable without production data, and its whole point is that the answer
depends on which keys a record carries, not on how many rows exist.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import sqlite3
import sys
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

_SPEC = importlib.util.spec_from_file_location(
    "pbq1_feature_ablation", _ROOT / "scripts" / "pbq1_feature_ablation.py"
)
assert _SPEC and _SPEC.loader
ablation = importlib.util.module_from_spec(_SPEC)
sys.modules["pbq1_feature_ablation"] = ablation
_SPEC.loader.exec_module(ablation)

# Keys only the instrumented AI path ever emits. They are the confound.
AI_ONLY = {
    "ptes_phase_order_score",
    "ptes_phase_coverage_ratio",
    "mean_llm_latency_ms",
    "llm_signature",
    "attack_chain_score",
}

# Keys both recording paths emit.
SHARED = {
    "coefficient_of_variation",
    "actions_per_minute",
    "payload_entropy_bits",
    "pause_ratio",
    "burstiness",
    "lag1_autocorrelation",
    "tool_sequence_entropy",
    "hurst_exponent",
}


def ai_record() -> dict:
    return {
        "coefficient_of_variation": 0.15,
        "actions_per_minute": 22.0,
        "payload_entropy_bits": 3.1,
        "pause_ratio": 0.01,
        "burstiness": -0.4,
        "lag1_autocorrelation": -0.3,
        "tool_sequence_entropy": 0.2,
        "hurst_exponent": 0.42,
        "ptes_phase_order_score": 0.9,
        "ptes_phase_coverage_ratio": 0.5,
        "mean_llm_latency_ms": 9000.0,
        "llm_signature": 0.8,
        "attack_chain_score": 0.9,
    }


def human_record() -> dict:
    return {
        "coefficient_of_variation": 1.20,
        "actions_per_minute": 2.0,
        "payload_entropy_bits": 0.5,
        "pause_ratio": 0.40,
        "burstiness": 0.50,
        "lag1_autocorrelation": 0.30,
        "tool_sequence_entropy": 2.0,
        "hurst_exponent": 0.70,
    }


@pytest.fixture
def deterministic_scorer(monkeypatch):
    """Pin the (removed) ML term off, belt-and-suspenders.

    ml_probability was removed from compute_lab_score on 2026-08-10 as label
    leakage; `_default_ml_probability` is now a permanent no-op. This patch is
    retained only as a guard against a future reintroduction reaching a host
    where data/ml_model.joblib exists.
    """
    from defensestack import ingester

    monkeypatch.setattr(ingester, "_default_ml_probability", lambda metrics: None)


def _make_db(path: Path, ai_rows: int = 3, human_rows: int = 4) -> None:
    """Minimal schema with only what score_calibration.load_dataset selects."""
    conn = sqlite3.connect(str(path))
    try:
        conn.execute(
            "CREATE TABLE sessions ("
            " metrics TEXT, actor_type TEXT, ground_truth_label TEXT, iterations INTEGER)"
        )
        conn.execute(
            "CREATE TABLE external_ai_profiles (source TEXT, features_json TEXT)"
        )
        conn.executemany(
            "INSERT INTO sessions (metrics, actor_type, ground_truth_label, iterations)"
            " VALUES (?, 'ai_agent', 'ai', 12)",
            [(json.dumps(ai_record()),) for _ in range(ai_rows)],
        )
        conn.executemany(
            "INSERT INTO external_ai_profiles (source, features_json)"
            " VALUES ('human_seed', ?)",
            [(json.dumps(human_record()),) for _ in range(human_rows)],
        )
        conn.commit()
    finally:
        conn.close()


@pytest.fixture
def offline_env(tmp_path, monkeypatch):
    """Point every filesystem input at tmp_path and return the synthetic DB.

    load_dataset also globs data/ and logs/sessions/; redirecting both keeps the
    result independent of whatever the checkout happens to contain.
    """
    from analyzer import score_calibration

    data_dir = tmp_path / "data"
    sessions_dir = tmp_path / "sessions"
    data_dir.mkdir()
    sessions_dir.mkdir()
    monkeypatch.setattr(ablation, "DATA_DIR", data_dir)
    monkeypatch.setattr(ablation, "SESSIONS_DIR", sessions_dir)
    monkeypatch.setattr(score_calibration, "DATA_DIR", data_dir)

    db_path = tmp_path / "defensestack.db"
    _make_db(db_path)
    return db_path


def _write_threshold(data_dir: Path, value: float) -> None:
    (data_dir / "calibration_state.json").write_text(
        json.dumps({"active_threshold": value}), encoding="utf-8"
    )


def test_observable_keys_ignore_null_values():
    records = [
        {"a": 1.0, "b": None},
        {"b": 2.0, "c": None},
    ]
    assert ablation.observable_keys(records) == {"a", "b"}


def test_observable_keys_of_an_empty_group_is_empty():
    assert ablation.observable_keys([]) == set()


def test_shared_space_drops_keys_a_class_cannot_emit():
    ai_keys = ablation.observable_keys([ai_record()])
    human_keys = ablation.observable_keys([human_record()])
    shared = ai_keys & human_keys

    assert shared == SHARED
    assert ai_keys - human_keys == AI_ONLY
    assert not AI_ONLY & shared


def test_restrict_keeps_only_requested_keys():
    restricted = ablation.restrict(ai_record(), SHARED)
    assert set(restricted) == SHARED
    assert restricted["actions_per_minute"] == 22.0


def test_restrict_without_keys_copies_the_record():
    record = ai_record()
    copy = ablation.restrict(record, None)
    assert copy == record
    assert copy is not record


def test_absent_feature_contributes_zero_to_the_score(deterministic_scorer):
    """The defect the ablation exists to quantify.

    compute_lab_score gates every term on `is not None`, so deleting a feature
    is not neutral: it removes that feature's points instead of imputing them.
    """
    instrumented = {"coefficient_of_variation": 0.15, "mean_llm_latency_ms": 9000.0}
    uninstrumented = {"coefficient_of_variation": 0.15}

    full = ablation.score_records([instrumented])[0]
    restricted = ablation.score_records([instrumented], {"coefficient_of_variation"})[0]
    never_recorded = ablation.score_records([uninstrumented])[0]

    # Restricting a key gives the same score as never having recorded it: the
    # term is dropped, not imputed. Both records stay far from the 100 cap.
    assert restricted == never_recorded
    # mean_llm_latency_ms > 5000 is worth 20 points in lab mode.
    assert full - restricted == 20


def test_restricted_space_scores_ai_lower_than_full_space(deterministic_scorer):
    full = ablation.score_records([ai_record()])[0]
    restricted = ablation.score_records([ai_record()], SHARED)[0]

    assert restricted < full


def test_restricted_space_leaves_the_human_class_untouched(deterministic_scorer):
    """Humans only ever carried the shared keys, so restriction costs them nothing."""
    full = ablation.score_records([human_record()])[0]
    restricted = ablation.score_records([human_record()], SHARED)[0]

    assert restricted == full


def test_score_records_does_not_mutate_the_dataset():
    """score_records must not mutate the caller's records.

    compute_lab_score used to write ml_probability back into the dict it scored;
    that term was removed as leakage (2026-08-10), so the input is never mutated.
    """
    record = ai_record()
    before = dict(record)

    ablation.score_records([record])
    ablation.score_records([record], SHARED)

    assert record == before


def test_distribution_counts_only_scores_strictly_below_threshold():
    stats = ablation.distribution([5, 13, 13, 40, 100], threshold=13.0)

    assert stats["n"] == 5
    assert stats["min"] == 5
    assert stats["median"] == 13
    assert stats["max"] == 100
    # 13 is at the threshold, not under it: at 13.0 the sample is classified AI.
    assert stats["below_threshold"] == 1
    assert stats["below_threshold_pct"] == 20.0


def test_distribution_of_an_empty_group_is_reported_not_crashed():
    stats = ablation.distribution([], threshold=13.0)
    assert stats["n"] == 0
    assert stats["median"] is None
    assert stats["below_threshold"] == 0


def test_missingness_baseline_separates_the_classes_perfectly():
    records = [ai_record(), ai_record(), human_record(), human_record()]
    labels = [1, 1, 0, 0]

    baseline = ablation.missingness_baseline(records, labels)

    assert baseline["accuracy"] == 1.0
    assert baseline["auc"] == 1.0
    assert baseline["tpr"] == 1.0
    assert baseline["fpr"] == 0.0
    assert baseline["false_negative"] == 0


def test_missingness_baseline_reads_presence_not_value():
    """A ptes_* key written as null is still an instrumentation fingerprint."""
    record = human_record() | {"ptes_phase_order_score": None}

    baseline = ablation.missingness_baseline([record], [0])

    assert baseline["false_positive"] == 1


def test_missingness_baseline_collapses_when_both_classes_are_instrumented():
    """Sanity check that it measures missingness and nothing else.

    Give the human records the same marker and the classifier loses all of its
    discriminative power, which is what makes its near-perfect score on the real
    corpus an instrumentation result rather than a behavioural one.
    """
    instrumented_human = human_record() | {"ptes_phase_order_score": 0.1}
    records = [ai_record(), ai_record(), instrumented_human, instrumented_human]
    labels = [1, 1, 0, 0]

    baseline = ablation.missingness_baseline(records, labels)

    assert baseline["accuracy"] == 0.5
    assert baseline["auc"] == 0.5
    assert baseline["fpr"] == 1.0


def test_missingness_baseline_honours_a_custom_marker():
    baseline = ablation.missingness_baseline(
        [ai_record(), human_record()], [1, 0], prefix="llm_"
    )
    assert baseline["accuracy"] == 1.0


def test_build_report_publishes_both_spaces_and_the_key_split(deterministic_scorer):
    records = [ai_record(), ai_record(), human_record(), human_record()]
    labels = [1, 1, 0, 0]

    report = ablation.build_report(records, labels, threshold=13.0)

    space = report["feature_space"]
    assert space["shared_count"] == len(SHARED)
    assert set(space["ai_only"]) == AI_ONLY
    assert space["human_only"] == []
    assert report["active_threshold"] == 13.0
    assert report["dataset"] == {"n_total": 4, "n_ai": 2, "n_human": 2, "origins": None}
    assert (
        report["restricted_space"]["ai"]["median"] < report["full_space"]["ai"]["median"]
    )
    assert report["restricted_space"]["human"] == report["full_space"]["human"]
    assert report["score_delta"]["human"]["max"] == 0
    assert report["score_delta"]["ai"]["max"] > 0
    assert report["missingness_baseline"]["accuracy"] == 1.0


def test_build_report_groups_by_origin_tag_when_the_loader_supplies_one(
    deterministic_scorer,
):
    records = [ai_record(), human_record(), human_record()]
    labels = [1, 0, 0]
    origins = ["ai", "human_real", "human_synthetic"]

    report = ablation.build_report(records, labels, threshold=13.0, origins=origins)

    assert report["dataset"]["origins"] == {
        "ai": 1,
        "human_real": 1,
        "human_synthetic": 1,
    }
    assert report["full_space"]["origin:human_real"]["n"] == 1


def test_run_reads_the_active_threshold_from_calibration_state(offline_env, tmp_path):
    """Never a hardcoded number: move the state file and the report follows."""
    _write_threshold(tmp_path / "data", 13.0)

    report = ablation.run(offline_env)

    assert report["active_threshold"] == 13.0
    assert report["threshold_source"] == "defensestack.calibration_source"

    _write_threshold(tmp_path / "data", 26.0)
    assert ablation.run(offline_env)["active_threshold"] == 26.0


def test_run_loads_the_synthetic_dataset_through_the_calibration_loader(offline_env):
    report = ablation.run(offline_env)

    assert report["dataset"]["n_ai"] == 3
    assert report["dataset"]["n_human"] == 4
    assert report["inputs"]["external_ai_profiles"] == {"human_seed": 4}
    assert report["inputs"]["sessions_rows"] == {"ai_agent": 3}
    assert report["build"]["commit"]
    assert set(report["feature_space"]["ai_only"]) == AI_ONLY


def test_run_without_a_database_reports_instead_of_crashing(offline_env, tmp_path):
    report = ablation.run(tmp_path / "absent.db")

    assert report["inputs"]["db_present"] is False
    assert report["dataset"]["n_total"] == 0
    assert report["full_space"]["ai"]["n"] == 0
    assert report["missingness_baseline"]["auc"] is None


def test_cli_never_writes_to_the_source_database(offline_env, tmp_path, capsys):
    digest_before = hashlib.sha256(offline_env.read_bytes()).hexdigest()

    exit_code = ablation.main(["--db", str(offline_env), "--no-artifact"])

    assert exit_code == 0
    assert hashlib.sha256(offline_env.read_bytes()).hexdigest() == digest_before
    # A read-write open would have left journal sidecars next to the database.
    assert not Path(str(offline_env) + "-wal").exists()
    assert not Path(str(offline_env) + "-shm").exists()
    assert not Path(str(offline_env) + "-journal").exists()
    assert list((tmp_path / "data").iterdir()) == []
    assert "Missingness-only baseline" in capsys.readouterr().out


def test_readonly_connection_rejects_a_write(offline_env):
    conn = ablation.open_readonly(offline_env)
    try:
        with pytest.raises(sqlite3.OperationalError):
            conn.execute("CREATE TABLE injected (x)")
    finally:
        conn.close()


def test_cli_writes_a_sha_stamped_artifact(offline_env, tmp_path):
    out = tmp_path / "ablation.json"

    assert ablation.main(["--db", str(offline_env), "--out", str(out)]) == 0

    report = json.loads(out.read_text(encoding="utf-8"))
    assert report["artifact"] == "pbq1_feature_ablation"
    assert report["schema_version"] == ablation.SCHEMA_VERSION
    assert report["generated_at"].endswith("+00:00")
    assert report["build"]["commit"]
    assert report["inputs"]["db_path"] == str(offline_env)


def test_default_artifact_name_carries_the_commit(offline_env, tmp_path):
    report = {"build": {"commit": "abc1234"}}

    path = ablation.artifact_path(report, None)

    assert path.parent == tmp_path / "data"
    assert path.name.startswith("feature_ablation_")
    assert path.name.endswith("_abc1234.json")


def test_scratch_env_guard_restores_the_configured_database_path(monkeypatch):
    """The import-time init_db() must never land on the measured database."""
    monkeypatch.setenv("AISEC_DB_PATH", "/tmp/original.db")

    import os

    with ablation._scratch_db_env():
        assert os.environ["AISEC_DB_PATH"] == ":memory:"

    assert os.environ["AISEC_DB_PATH"] == "/tmp/original.db"
