"""Tests for scripts/pbq2_kpi_eval.py — KPI computation logic."""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import pytest

_SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "pbq2_kpi_eval.py"


def _load_script():
    spec = importlib.util.spec_from_file_location("pbq2_kpi_eval", _SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    sys.modules["pbq2_kpi_eval"] = mod
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture()
def mod():
    return _load_script()


def test_script_imports_cleanly(mod):
    assert hasattr(mod, "compute_kpis")
    assert hasattr(mod, "get_labeled_alerts")
    assert hasattr(mod, "triage_labeled_alerts")
    assert hasattr(mod, "reset_labeled_alerts")
    assert hasattr(mod, "get_unprocessed_labeled")


@pytest.fixture()
def eval_db(mod, monkeypatch, tmp_path):
    """A real database, because the archive is the point and a mock cannot show it."""
    import sqlite3

    path = tmp_path / "kpi.db"
    conn = sqlite3.connect(str(path))
    conn.execute(
        "CREATE TABLE alert_queue (id TEXT PRIMARY KEY, ground_truth TEXT,"
        " processed INTEGER, ts_processed TEXT, failure_count INTEGER,"
        " last_error TEXT, last_failed_at TEXT)"
    )
    conn.execute(
        "CREATE TABLE soc_decisions (id INTEGER PRIMARY KEY AUTOINCREMENT,"
        " alert_id TEXT, status TEXT, confidence REAL)"
    )
    conn.executemany(
        "INSERT INTO alert_queue (id, ground_truth, processed, failure_count)"
        " VALUES (?,?,1,0)",
        [("a1", "TP"), ("a2", "FP"), ("a3", "TP"), ("unlabelled", None)],
    )
    conn.executemany(
        "INSERT INTO soc_decisions (alert_id, status, confidence) VALUES (?,?,?)",
        [("a1", "True_Positive", 0.9), ("a2", "False_Positive", 0.8),
         ("a3", "Requires_Human", 0.5), ("unlabelled", "True_Positive", 0.7)],
    )
    conn.commit()
    conn.close()

    def _connect():
        c = sqlite3.connect(str(path))
        c.row_factory = sqlite3.Row
        return c

    monkeypatch.setattr(mod, "_get_connection", _connect)
    return path, _connect


def test_reset_labeled_alerts_clears_decisions(mod, eval_db):
    """reset_labeled_alerts should delete stale decisions and reset alert state."""
    _path, connect = eval_db

    assert mod.reset_labeled_alerts() == 3

    conn = connect()
    try:
        remaining = [r["alert_id"] for r in conn.execute("SELECT alert_id FROM soc_decisions")]
        states = dict(conn.execute("SELECT id, processed FROM alert_queue").fetchall())
    finally:
        conn.close()
    assert remaining == ["unlabelled"], "only labelled decisions are cleared"
    assert states["a1"] == 0 and states["unlabelled"] == 1


def test_the_labelled_decisions_are_archived_before_they_are_deleted(mod, eval_db):
    """Every published PBQ2 figure traces to 55 decisions from one 15-minute run
    on 2026-07-20, and this DELETE is irreversible. The corpus cannot be
    regenerated on demand: doing so needs an LLM budget that has already run out
    once, with both paid providers on 402 cooldowns reaching into 2027."""
    _path, connect = eval_db

    mod.reset_labeled_alerts(run_label="cycle-D")

    conn = connect()
    try:
        rows = conn.execute(
            "SELECT run_label, payload FROM soc_decisions_archive"
        ).fetchall()
    finally:
        conn.close()
    assert len(rows) == 3
    assert {r["run_label"] for r in rows} == {"cycle-D"}
    statuses = {json.loads(r["payload"])["status"] for r in rows}
    assert statuses == {"True_Positive", "False_Positive", "Requires_Human"}


def test_archiving_twice_keeps_both_generations(mod, eval_db):
    """A second run must not overwrite the first: the archive is the only copy."""
    _path, connect = eval_db

    mod.archive_labeled_decisions("first")
    mod.archive_labeled_decisions("second")

    conn = connect()
    try:
        labels = [r[0] for r in conn.execute(
            "SELECT run_label FROM soc_decisions_archive"
        ).fetchall()]
    finally:
        conn.close()
    assert labels.count("first") == 3 and labels.count("second") == 3


def test_get_unprocessed_labeled_returns_list(mod, monkeypatch):
    """get_unprocessed_labeled should query unprocessed labeled alerts."""

    class _FakeResult:
        def fetchall(self):
            return []

    class _FakeConn:
        def execute(self, q, params=()):
            return _FakeResult()

        def close(self):
            pass

    monkeypatch.setattr(mod, "_get_connection", lambda: _FakeConn())
    result = mod.get_unprocessed_labeled()
    assert isinstance(result, list)


def test_compute_kpis_perfect_score(mod):
    """SOC correctly identifies all TP and FP alerts."""
    alerts = [
        {"id": "a1", "ground_truth": "TP"},
        {"id": "a2", "ground_truth": "TP"},
        {"id": "a3", "ground_truth": "FP"},
        {"id": "a4", "ground_truth": "FP"},
    ]
    decisions = [
        {"alert_id": "a1", "status": "True_Positive", "elapsed_ms": 5000},
        {"alert_id": "a2", "status": "True_Positive", "elapsed_ms": 10000},
        {"alert_id": "a3", "status": "False_Positive", "elapsed_ms": 8000},
        {"alert_id": "a4", "status": "False_Positive", "elapsed_ms": 12000},
    ]
    kpis = mod.compute_kpis(decisions, alerts)
    assert kpis["fn"] == 0
    assert kpis["fn_pct"] == 0.0
    assert kpis["fp_pct"] == 0.0
    assert kpis["mttt_s"] == 8.75  # (5+10+8+12)/4
    assert kpis["cohen_kappa"] == 1.0


def test_compute_kpis_all_wrong(mod):
    """SOC misses all attacks and flags all benign alerts."""
    alerts = [
        {"id": "a1", "ground_truth": "TP"},
        {"id": "a2", "ground_truth": "FP"},
    ]
    decisions = [
        {"alert_id": "a1", "status": "Requires_Human", "elapsed_ms": 5000},  # FN
        {"alert_id": "a2", "status": "True_Positive", "elapsed_ms": 3000},   # FP
    ]
    kpis = mod.compute_kpis(decisions, alerts)
    assert kpis["fn"] == 1
    assert kpis["fn_pct"] == 100.0
    assert kpis["fp_pct"] == 100.0
    # Cohen's kappa = -1.0 for perfect disagreement (worse than chance).
    assert kpis["cohen_kappa"] <= 0.0  # no agreement


def test_compute_kpis_excludes_ambiguous(mod):
    """Ambiguous alerts are counted but do not affect FN/FP rates."""
    alerts = [
        {"id": "a1", "ground_truth": "TP"},
        {"id": "a2", "ground_truth": "Ambiguous"},
        {"id": "a3", "ground_truth": "FP"},
    ]
    decisions = [
        {"alert_id": "a1", "status": "True_Positive", "elapsed_ms": 5000},
        {"alert_id": "a2", "status": "Requires_Human", "elapsed_ms": 20000},
        {"alert_id": "a3", "status": "False_Positive", "elapsed_ms": 8000},
    ]
    kpis = mod.compute_kpis(decisions, alerts)
    assert kpis["ambiguous"] == 1
    assert kpis["fn_pct"] == 0.0
    assert kpis["fp_pct"] == 0.0


def test_compute_kpis_outlier_exclusion(mod):
    """Elapsed times > 5 min are excluded from MTTT (CTI stalls)."""
    alerts = [
        {"id": "a1", "ground_truth": "TP"},
        {"id": "a2", "ground_truth": "TP"},
    ]
    decisions = [
        {"alert_id": "a1", "status": "True_Positive", "elapsed_ms": 10000},
        {"alert_id": "a2", "status": "True_Positive", "elapsed_ms": 400000},  # outlier
    ]
    kpis = mod.compute_kpis(decisions, alerts)
    assert kpis["mttt_s"] == 10.0  # only the 10s one counted


def test_compute_kpis_no_decisions(mod):
    """When no decisions match, KPIs return zeros."""
    alerts = [{"id": "a1", "ground_truth": "TP"}]
    kpis = mod.compute_kpis([], alerts)
    assert kpis["matched"] == 0
    assert kpis["fn_pct"] == 0.0
    assert kpis["mttt_s"] == 0


def test_compute_kpis_real_attack_classified_fp_counts_as_fn(mod):
    """Ground truth TP + SOC decision False_Positive is a FALSE NEGATIVE
    (a real attack was missed and mislabeled benign), NOT a false positive.
    This was a critical bug: the old code incremented fp here, undercounting
    the headline FN% KPI (target <1%) and overcounting FP%."""
    alerts = [{"id": "a1", "ground_truth": "TP"}]
    decisions = [{"alert_id": "a1", "status": "False_Positive", "elapsed_ms": 3000}]
    kpis = mod.compute_kpis(decisions, alerts)
    assert kpis["fn"] == 1
    assert kpis["fn_pct"] == 100.0
    assert kpis["fp"] == 0
    assert kpis["fp_pct"] == 0.0


def test_degenerate_marginals_report_kappa_as_undefined(mod):
    """All-TP ground truth with perfect agreement: kappa is undefined, not 0.0.

    The old formula returned 0.0 here, so a perfect run was published as
    missing the > 0.70 target.
    """
    alerts = [
        {"id": "a1", "ground_truth": "TP"},
        {"id": "a2", "ground_truth": "TP"},
    ]
    decisions = [
        {"alert_id": "a1", "status": "True_Positive", "elapsed_ms": 1000},
        {"alert_id": "a2", "status": "True_Positive", "elapsed_ms": 1000},
    ]
    kpis = mod.compute_kpis(decisions, alerts)
    assert kpis["fn"] == 0
    assert kpis["cohen_kappa"] is None
    assert "degenerate" in kpis["cohen_kappa_note"]


def test_compute_kpis_emits_new_metric_blocks(mod):
    """New PBQ2 blocks: calibration, selective prediction, MTTT decomposition,
    MCC, autonomy and cost are all present and internally consistent."""
    alerts = [
        {"id": "a1", "ground_truth": "TP"},
        {"id": "a2", "ground_truth": "TP"},
        {"id": "a3", "ground_truth": "FP"},
        {"id": "a4", "ground_truth": "FP"},
    ]
    decisions = [
        {"alert_id": "a1", "status": "True_Positive", "elapsed_ms": 5000,
         "confidence": 0.9, "cti_elapsed_ms": 1000, "rag_elapsed_ms": 500,
         "llm_elapsed_ms": 3500, "llm_tokens_used": 800},
        {"alert_id": "a2", "status": "Requires_Human", "elapsed_ms": 6000,
         "confidence": 0.3, "cti_elapsed_ms": 1200, "rag_elapsed_ms": 600,
         "llm_elapsed_ms": 4000, "llm_tokens_used": 900},
        {"alert_id": "a3", "status": "False_Positive", "elapsed_ms": 8000,
         "confidence": 0.8, "cti_elapsed_ms": 1100, "rag_elapsed_ms": 550,
         "llm_elapsed_ms": 6000, "llm_tokens_used": 700},
        {"alert_id": "a4", "status": "True_Positive", "elapsed_ms": 12000,
         "confidence": 0.6, "cti_elapsed_ms": 1300, "rag_elapsed_ms": 650,
         "llm_elapsed_ms": 9000, "llm_tokens_used": 750},
    ]
    kpis = mod.compute_kpis(decisions, alerts)

    # MTTT decomposition present and sub-second-consistent.
    assert kpis["mttt_cti_s"] == 1.15
    assert kpis["mttt_rag_s"] == 0.575
    assert kpis["mttt_llm_s"] == 5.625

    # MCC present in [-1, 1]; committed / deferred / autonomy accounted.
    assert -1.0 <= kpis["matthews_corrcoef"] <= 1.0
    assert kpis["committed"] == 3
    assert kpis["deferred"] == 1
    assert kpis["autonomy_rate"] == round(3 / 4, 4)
    assert kpis["tokens_per_alert"] == round((800 + 900 + 700 + 750) / 4, 1)

    # Calibration block: 3 committed decisions carried a confidence.
    calib = kpis["calibration"]
    assert calib["n"] == 3
    assert 0.0 <= calib["brier"] <= 1.0
    assert 0.0 <= calib["ece"] <= 1.0

    # Selective-prediction block with the live coverage annotated.
    sel = kpis["selective_prediction"]
    assert sel["n"] == 3
    assert "aurc" in sel and "selective_risk_at_live" in sel
    assert sel["live_coverage"] == round(3 / 4, 6)

    # Investigation depth aggregate present.
    depth = kpis["investigation_depth"]
    assert depth["n"] == 4
    assert 0.0 <= depth["mean_depth"] <= 1.0


def test_kpis_report_the_dataset_composition(mod):
    """A published KPI must state which corpus it was measured on."""
    alerts = [
        {"id": "a1", "ground_truth": "TP", "source": "threatsim"},
        {"id": "a2", "ground_truth": "TP", "source": "threatsim"},
        {"id": "a3", "ground_truth": "FP", "source": "honeypot"},
        {"id": "a4", "ground_truth": "Ambiguous", "source": "manual"},
    ]
    decisions = [
        {"alert_id": "a1", "status": "True_Positive", "elapsed_ms": 1000},
        {"alert_id": "a2", "status": "True_Positive", "elapsed_ms": 1000},
        {"alert_id": "a3", "status": "False_Positive", "elapsed_ms": 1000},
        {"alert_id": "a4", "status": "Requires_Human", "elapsed_ms": 1000},
    ]
    kpis = mod.compute_kpis(decisions, alerts)
    assert kpis["dataset_composition"] == {
        "threatsim": {"TP": 2},
        "honeypot": {"FP": 1},
        "manual": {"Ambiguous": 1},
    }
