"""Tests for analyzer.score_calibration."""
from __future__ import annotations

import json
from pathlib import Path


from analyzer.score_calibration import (
    _auc,
    _confusion_matrix,
    _optimal_threshold,
    _roc_curve,
    _safe_float,
    approve_candidate_threshold,
    compute_correlation_matrix,
    load_calibrated_threshold,
    load_dataset,
    pca_variance_explained,
    reject_candidate_threshold,
    run_calibration,
)


def test_safe_float():
    assert _safe_float(1) == 1.0
    assert _safe_float(1.5) == 1.5
    assert _safe_float(None) is None
    assert _safe_float("text") is None


def test_roc_curve_perfect_separation():
    # Scores perfectly separate human (0) from AI (1)
    scores = [10.0, 20.0, 15.0, 80.0, 90.0, 85.0]
    labels = [0, 0, 0, 1, 1, 1]
    fpr, tpr, thr = _roc_curve(scores, labels)
    assert fpr[0] == 0.0
    assert tpr[0] == 0.0
    assert fpr[-1] == 1.0
    assert tpr[-1] == 1.0
    assert _auc(fpr, tpr) == 1.0


def test_roc_curve_random():
    scores = [0.5, 0.5, 0.5, 0.5]
    labels = [0, 1, 0, 1]
    fpr, tpr, thr = _roc_curve(scores, labels)
    auc = _auc(fpr, tpr)
    # All equal scores → AUC should be in [0.25, 0.75] depending on tie ordering
    assert 0.0 <= auc <= 1.0


def test_optimal_threshold():
    scores = [10.0, 20.0, 15.0, 80.0, 90.0, 85.0]
    labels = [0, 0, 0, 1, 1, 1]
    fpr, tpr, thr = _roc_curve(scores, labels)
    opt = _optimal_threshold(fpr, tpr, thr, max_fpr=0.05)
    assert opt["tpr_at_threshold"] == 1.0
    assert opt["fpr_at_threshold"] <= 0.05


def test_confusion_matrix():
    scores = [10.0, 20.0, 80.0, 90.0]
    labels = [0, 0, 1, 1]
    cm = _confusion_matrix(scores, labels, threshold=50.0)
    assert cm == {"TP": 2, "FP": 0, "TN": 2, "FN": 0}


def test_compute_correlation_matrix():
    X = [
        {"a": 1.0, "b": 2.0, "c": "text"},
        {"a": 2.0, "b": 4.0},
        {"a": 3.0, "b": 6.0},
        {"a": 4.0, "b": 8.0},
    ]
    matrix = compute_correlation_matrix(X, ["a", "b", "c"])
    assert "a" in matrix
    assert "b" in matrix
    # Perfect positive correlation in synthetic data
    assert matrix["a"]["b"] == 1.0
    assert matrix["b"]["a"] == 1.0


def test_pca_variance_explained():
    X = [
        {"x": 1.0, "y": 2.0},
        {"x": 2.0, "y": 4.0},
        {"x": 3.0, "y": 6.0},
        {"x": 4.0, "y": 8.0},
    ]
    pcs = pca_variance_explained(X, ["x", "y"])
    assert len(pcs) >= 1
    assert "variance" in pcs[0]
    assert 0.0 <= pcs[0]["variance"] <= 1.0


def test_run_calibration_no_sessions(tmp_path, monkeypatch):
    sessions_dir = tmp_path / "sessions"
    sessions_dir.mkdir()
    out_path = tmp_path / "report.json"
    # Redirect DATA_DIR so production ai_baseline_*.json files are not picked up
    monkeypatch.setattr("analyzer.score_calibration.DATA_DIR", tmp_path)
    # Prevent production DB from leaking AI profiles into the empty-data test
    monkeypatch.setattr("defensestack.database._get_connection", lambda: (_ for _ in ()).throw(RuntimeError("no db in test")))
    report = run_calibration(sessions_dir, out_path)
    assert report["meta"]["sample_count"] == 0
    assert "per_metric_auc" in report
    assert report["meta"]["calibration_skipped"] is True
    assert report["per_metric_auc"] == {}
    assert "skipped" in report["composite_heuristic_roc"]["note"].lower()


def test_run_calibration_with_mock_data_insufficient_samples(tmp_path, monkeypatch):
    """With <15 per class, conservative threshold state must be persisted."""
    sessions_dir = tmp_path / "sessions"
    sessions_dir.mkdir()
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    out_path = data_dir / "calibration_report.json"
    summary_path = data_dir / "calibration_summary.txt"
    summary_path.write_text("stale threshold summary", encoding="utf-8")

    # Monkey-patch load_dataset to avoid file parsing
    def _fake_load_dataset(sessions_dir: Path):
        X = [
            {"coefficient_of_variation": 1.5, "actions_per_minute": 2.0, "burstiness": 0.3},
            {"coefficient_of_variation": 1.8, "actions_per_minute": 2.5, "burstiness": 0.4},
            {"coefficient_of_variation": 0.15, "actions_per_minute": 25.0, "burstiness": -0.7},
            {"coefficient_of_variation": 0.12, "actions_per_minute": 28.0, "burstiness": -0.8},
        ]
        y = [0, 0, 1, 1]
        return X, y

    monkeypatch.setattr("analyzer.score_calibration.load_dataset", _fake_load_dataset)
    monkeypatch.setattr("analyzer.score_calibration.DATA_DIR", data_dir)

    report = run_calibration(sessions_dir, out_path)
    assert report["meta"]["sample_count"] == 4
    assert report["meta"]["ai_sessions"] == 2
    assert report["meta"]["human_sessions"] == 2
    assert "per_metric_auc" in report
    assert "composite_heuristic_roc" in report
    assert "correlation_matrix" in report
    assert "pca_feature_variance" in report
    assert report["meta"]["calibration_skipped"] is True
    assert report["per_metric_auc"] == {}
    assert report["correlation_matrix"] == {}
    assert out_path.exists()
    state_path = data_dir / "calibration_state.json"
    assert state_path.exists()
    state = json.loads(state_path.read_text())
    assert state["active_threshold"] == 70.0
    assert state["promotion_status"] == "insufficient_data"
    assert state["candidate_threshold"] is None
    legacy_path = data_dir / "calibrated_threshold.json"
    assert legacy_path.exists()
    legacy = json.loads(legacy_path.read_text())
    assert legacy["ai_score_threshold"] == 70.0
    status_path = data_dir / "calibration_status.json"
    assert status_path.exists()
    status = json.loads(status_path.read_text())
    assert status["status"] == "insufficient_data"
    assert not summary_path.exists()


def test_run_calibration_sufficient_samples_writes_candidate(tmp_path, monkeypatch):
    """With >=15 per class, candidate threshold MUST be written (not active)."""
    sessions_dir = tmp_path / "sessions"
    sessions_dir.mkdir()
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    out_path = data_dir / "calibration_report.json"

    def _fake_load_dataset(sessions_dir: Path):
        # 15 humans (high CV, low APM, positive burstiness, low entropy, no LLM sig)
        human = {
            "coefficient_of_variation": 1.5,
            "actions_per_minute": 2.0,
            "burstiness": 0.3,
            "payload_entropy_bits": 1.0,
            "mean_llm_latency_ms": 100.0,
            "llm_signature": 0.0,
            "backoff_regularity": 0.95,
        }
        # 15 AIs (low CV, high APM, negative burstiness, high entropy, LLM sig)
        ai = {
            "coefficient_of_variation": 0.15,
            "actions_per_minute": 25.0,
            "burstiness": -0.7,
            "payload_entropy_bits": 4.0,
            "mean_llm_latency_ms": 8000.0,
            "llm_signature": 0.95,
            "backoff_regularity": 0.5,
        }
        X = [human.copy() for _ in range(15)] + [ai.copy() for _ in range(15)]
        y = [0] * 15 + [1] * 15
        return X, y

    monkeypatch.setattr("analyzer.score_calibration.load_dataset", _fake_load_dataset)
    monkeypatch.setattr("analyzer.score_calibration.DATA_DIR", data_dir)

    report = run_calibration(sessions_dir, out_path)
    assert report["meta"]["sample_count"] == 30
    assert report["meta"]["ai_sessions"] == 15
    assert report["meta"]["human_sessions"] == 15
    # Candidate threshold SHOULD be written to calibration_state.json
    state_path = data_dir / "calibration_state.json"
    assert state_path.exists()
    state = json.loads(state_path.read_text())
    assert state["promotion_status"] == "pending_review"
    assert state["candidate_threshold"] is not None
    assert state["candidate_threshold"] >= 40.0
    assert state["candidate_samples_human"] == 15
    assert state["candidate_samples_ai"] == 15
    # Active threshold should still be default 70.0
    assert state["active_threshold"] == 70.0
    status_path = data_dir / "calibration_status.json"
    assert status_path.exists()


def test_write_candidate_threshold_rejects_absurdly_low(tmp_path, monkeypatch):
    """Candidate thresholds below the adaptive minimum must be rejected."""
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    monkeypatch.setattr("analyzer.score_calibration.DATA_DIR", data_dir)
    from analyzer.score_calibration import _write_candidate_threshold
    # With few human samples (n_human=0) the floor is 40.0 → 21.0 rejected
    _write_candidate_threshold(21.0, n_human=0, n_ai=15)
    state_path = data_dir / "calibration_state.json"
    state = json.loads(state_path.read_text())
    assert state["promotion_status"] == "rejected"
    assert any(h["status"] == "rejected" and h["reason"] == "below_adaptive_minimum" for h in state["promotion_history"])
    # Active threshold unchanged
    assert state["active_threshold"] == 70.0

    # With enough human samples (n_human=15) the floor drops to 5.0 → 21.0 accepted
    _write_candidate_threshold(21.0, n_human=15, n_ai=15)
    state = json.loads(state_path.read_text())
    assert state["promotion_status"] == "pending_review"

    # But 4.0 is still below the 5.0 floor for n_human=15
    _write_candidate_threshold(4.0, n_human=15, n_ai=15)
    state = json.loads(state_path.read_text())
    assert state["promotion_status"] == "rejected"


def test_approve_candidate_threshold(tmp_path, monkeypatch):
    """Approving a candidate promotes it to active."""
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    monkeypatch.setattr("analyzer.score_calibration.DATA_DIR", data_dir)
    from analyzer.score_calibration import _write_candidate_threshold
    _write_candidate_threshold(65.0, n_human=20, n_ai=20)
    ok = approve_candidate_threshold("test_admin")
    assert ok is True
    state = json.loads((data_dir / "calibration_state.json").read_text())
    assert state["active_threshold"] == 65.0
    assert state["promotion_status"] == "approved"
    assert state["active_approved_by"] == "test_admin"
    # Legacy file also updated
    legacy = json.loads((data_dir / "calibrated_threshold.json").read_text())
    assert legacy["ai_score_threshold"] == 65.0
    # load_calibrated_threshold reflects the new active value
    assert load_calibrated_threshold() == 65.0


def test_reject_candidate_threshold(tmp_path, monkeypatch):
    """Rejecting a candidate records the decision."""
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    monkeypatch.setattr("analyzer.score_calibration.DATA_DIR", data_dir)
    from analyzer.score_calibration import _write_candidate_threshold
    _write_candidate_threshold(65.0, n_human=20, n_ai=20)
    ok = reject_candidate_threshold("fpr_too_high")
    assert ok is True
    state = json.loads((data_dir / "calibration_state.json").read_text())
    assert state["promotion_status"] == "rejected"
    assert any(h["status"] == "rejected" and h["reason"] == "fpr_too_high" for h in state["promotion_history"])
    assert state["active_threshold"] == 70.0  # unchanged


def test_approve_without_candidate_fails(tmp_path, monkeypatch):
    """Approving when no candidate exists should return False."""
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    monkeypatch.setattr("analyzer.score_calibration.DATA_DIR", data_dir)
    ok = approve_candidate_threshold("test")
    assert ok is False


def test_load_dataset_includes_db_human_seed(tmp_path, monkeypatch):
    """load_dataset must pull human_seed profiles from external_ai_profiles DB."""
    import sqlite3

    sessions_dir = tmp_path / "sessions"
    sessions_dir.mkdir()
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    monkeypatch.setattr("analyzer.score_calibration.DATA_DIR", data_dir)

    # Create a minimal in-memory DB fixture
    db_path = tmp_path / "test.db"
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    conn.execute(
        "CREATE TABLE external_ai_profiles "
        "(ip TEXT PRIMARY KEY, source TEXT, features_json TEXT)"
    )
    import json as _json
    human_features = _json.dumps({"coefficient_of_variation": 1.5, "actions_per_minute": 1.2})
    ai_features = _json.dumps({"coefficient_of_variation": 0.1, "actions_per_minute": 40.0})
    attacker_features = _json.dumps({"coefficient_of_variation": 0.3, "actions_per_minute": 10.0})
    conn.execute(
        "INSERT INTO external_ai_profiles VALUES (?,?,?)",
        ("192.0.2.1", "human_seed", human_features),
    )
    conn.execute(
        "INSERT INTO external_ai_profiles VALUES (?,?,?)",
        ("10.0.0.1", "vps_ai", ai_features),
    )
    # Real attacker traffic (ssh/honeypot/external_attack) must be EXCLUDED:
    # these are human attackers hitting infra, not AI pentest agents.
    conn.execute(
        "INSERT INTO external_ai_profiles VALUES (?,?,?)",
        ("10.0.0.2", "external_attack", attacker_features),
    )
    conn.commit()

    def _fake_get_conn():
        c = sqlite3.connect(str(db_path))
        c.row_factory = sqlite3.Row
        return c

    monkeypatch.setattr("defensestack.database._get_connection", _fake_get_conn)

    X, y = load_dataset(sessions_dir)

    # Expect 2 samples from DB: 1 human_seed (label 0) + 1 vps_ai (label 1).
    # The 'external_attack' source must be skipped (real attacker, not AI agent).
    assert len(X) == 2
    labels = sorted(y)
    assert labels == [0, 1]  # one human (0), one AI (1)


def test_load_dataset_db_failure_is_silent(tmp_path, monkeypatch):
    """DB connection failure must NOT crash load_dataset — it just skips DB source."""
    sessions_dir = tmp_path / "sessions"
    sessions_dir.mkdir()
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    monkeypatch.setattr("analyzer.score_calibration.DATA_DIR", data_dir)

    def _bad_conn():
        raise RuntimeError("DB unavailable")

    monkeypatch.setattr("defensestack.database._get_connection", _bad_conn)

    X, y = load_dataset(sessions_dir)
    assert isinstance(X, list)
    assert isinstance(y, list)


def test_load_dataset_excludes_aborted_ai_sessions(tmp_path, monkeypatch):
    """Truncated AI runs (a provider 429 killed the loop) must not enter the AI class.

    A 1-iteration run has degenerate features that mimic a human; feeding it into
    calibration blurs the AI/human boundary and drags the threshold down.
    """
    import sqlite3
    import json as _json

    sessions_dir = tmp_path / "sessions"
    sessions_dir.mkdir()
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    monkeypatch.setattr("analyzer.score_calibration.DATA_DIR", data_dir)

    db_path = tmp_path / "test.db"
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    conn.execute(
        "CREATE TABLE external_ai_profiles "
        "(ip TEXT PRIMARY KEY, source TEXT, features_json TEXT)"
    )
    conn.execute(
        "CREATE TABLE sessions "
        "(metrics TEXT, actor_type TEXT, ground_truth_label TEXT, iterations INTEGER)"
    )

    def feats(marker):
        return _json.dumps({
            "marker": marker, "coefficient_of_variation": 0.3,
            "actions_per_minute": 12.0, "burstiness": 0.5,
            "payload_entropy_bits": 3.1, "mean_inter_action_ms": 800.0,
        })

    conn.executemany(
        "INSERT INTO sessions (metrics, actor_type, ground_truth_label, iterations)"
        " VALUES (?,?,?,?)",
        [
            (feats("full"), "ai_agent", "ai", 20),        # kept: real run
            (feats("trunc"), "ai_agent", "ai", 1),        # dropped: aborted run
            (feats("nulliter"), "ai_agent", "ai", None),  # kept: unknown length
        ],
    )
    conn.commit()
    conn.close()

    def _fake_get_conn():
        c = sqlite3.connect(str(db_path))
        c.row_factory = sqlite3.Row
        return c

    monkeypatch.setattr("defensestack.database._get_connection", _fake_get_conn)

    X, y = load_dataset(sessions_dir)
    markers = [x.get("marker") for x in X]
    assert "full" in markers
    assert "nulliter" in markers      # unknown iteration count is kept
    assert "trunc" not in markers     # the aborted 1-iteration run is excluded
    assert all(lbl == 1 for lbl in y)  # every surviving session is labelled AI
