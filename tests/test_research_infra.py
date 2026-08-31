"""Guards for the research-infrastructure batch: detection rollup retention,
feature-drift monitor, operator-label promotion + Cohen's kappa, escalation
analysis, JA4 diagnostic.

All run against the isolated test database.
"""

import importlib

import pytest


# ── detection_logs rollup (retention) ──

def test_rollup_aggregates_before_eviction():
    from defensestack import database as db
    conn = db._get_connection()
    try:
        conn.execute("DELETE FROM detection_logs")
        conn.execute("DELETE FROM detection_rollup")
        now_rows = [
            ("1.2.3.4", 1, "honeypot"),
            ("1.2.3.4", 0, "honeypot"),
            ("5.6.7.8", 1, "honeypot"),
        ]
        for ip, ai, src in now_rows:
            conn.execute(
                "INSERT INTO detection_logs (timestamp, src_ip, is_ai_detected, source) "
                "VALUES (datetime('now'), ?, ?, ?)",
                (ip, ai, src),
            )
        conn.commit()
    finally:
        conn.close()

    written = db.rollup_detection_logs(lookback_hours=72)
    assert written >= 1
    buckets = db.get_detection_rollup(days=1, source="honeypot")
    assert buckets
    total = sum(b["total_events"] for b in buckets)
    ai = sum(b["ai_events"] for b in buckets)
    assert total == 3 and ai == 2


def test_rollup_is_idempotent():
    from defensestack import database as db
    conn = db._get_connection()
    try:
        conn.execute("DELETE FROM detection_logs")
        conn.execute("DELETE FROM detection_rollup")
        conn.execute(
            "INSERT INTO detection_logs (timestamp, src_ip, is_ai_detected, source) "
            "VALUES (datetime('now'), '9.9.9.9', 1, 'siem')"
        )
        conn.commit()
    finally:
        conn.close()
    db.rollup_detection_logs()
    db.rollup_detection_logs()  # second pass must not double-count
    buckets = db.get_detection_rollup(days=1, source="siem")
    assert sum(b["total_events"] for b in buckets) == 1


# ── feature drift (PSI) ──

def test_psi_zero_for_identical_distributions():
    from defensestack.feature_drift import _psi
    sample = [float(i % 10) for i in range(200)]
    psi = _psi(sample, list(sample))
    assert psi is not None and psi < 0.01


def test_psi_flags_a_shift():
    from defensestack.feature_drift import _psi, PSI_SIGNIFICANT
    base = [float(i % 10) for i in range(300)]          # spread 0..9
    recent = [9.0 + (i % 3) for i in range(300)]        # shifted high
    psi = _psi(base, recent)
    assert psi is not None and psi >= PSI_SIGNIFICANT


def test_psi_none_below_min_samples():
    from defensestack.feature_drift import _psi
    assert _psi([1.0, 2.0], [3.0, 4.0]) is None


def test_check_drift_runs_on_empty_db():
    import defensestack.feature_drift as fd
    importlib.reload(fd)
    report = fd.check_drift()
    assert "features" in report and report["drifted"] is False
    # Every feature reports insufficient_data on an empty corpus, not a false alarm.
    assert all(f["level"] == "insufficient_data" for f in report["features"].values())


def test_run_drift_check_never_raises(monkeypatch):
    import defensestack.feature_drift as fd
    # Even if the alert path blows up, the monitor must not propagate.
    monkeypatch.setattr(fd, "check_drift", lambda *a, **k: {"drifted": True,
        "features": {"apm": {"psi": 0.4, "level": "significant"}},
        "worst_feature": "apm", "worst_psi": 0.4})
    report = fd.run_drift_check()
    assert report.get("worst_feature") == "apm"


# ── Cohen's kappa + operator-label promotion ──

def test_cohens_kappa_perfect_and_chance():
    from scripts.promote_operator_labels import _cohens_kappa
    perfect = [("TP", "TP"), ("FP", "FP"), ("TP", "TP")]
    assert _cohens_kappa(perfect) == pytest.approx(1.0)
    assert _cohens_kappa([]) is None
    # Systematic disagreement gives a negative kappa.
    disagree = [("TP", "FP"), ("FP", "TP"), ("TP", "FP"), ("FP", "TP")]
    assert _cohens_kappa(disagree) < 0


def test_promote_derivation_table():
    from scripts.promote_operator_labels import _DERIVE
    assert _DERIVE[("True_Positive", "wrong")] == "FP"
    assert _DERIVE[("False_Positive", "wrong")] == "TP"
    assert ("Requires_Human", "correct") not in _DERIVE  # escalations not derivable


def test_promote_analyse_runs_on_empty_db():
    import scripts.promote_operator_labels as pol
    importlib.reload(pol)
    rep = pol.analyse()
    assert rep["reviewed"] == 0 and rep["kappa"] is None


def _seed_reviewed_decision(alert_id: str, status: str, override: str) -> int:
    """Insert one alert + its triage decision carrying an operator verdict."""
    from defensestack import database as db
    conn = db._get_connection()
    try:
        conn.execute(
            "INSERT OR REPLACE INTO alert_queue "
            "(id, ts_created, ip, source, alert_type, severity, raw_log) "
            "VALUES (?, datetime('now'), '203.0.113.9', 'test', 'probe', 'High', 'seeded')",
            (alert_id,),
        )
        cur = conn.execute(
            "INSERT INTO soc_decisions (alert_id, ip, ts, status, severity, confidence, human_override) "
            "VALUES (?, '203.0.113.9', strftime('%s','now'), ?, 'High', 0.9, ?)",
            (alert_id, status, override),
        )
        conn.commit()
        return cur.lastrowid
    finally:
        conn.close()


def test_promote_derives_and_writes_ground_truth():
    """The full PBQ2 loop: operator verdict -> derived ground truth -> kappa."""
    from defensestack import database as db
    import scripts.promote_operator_labels as pol
    importlib.reload(pol)

    conn = db._get_connection()
    try:
        conn.execute("DELETE FROM soc_decisions")
        conn.execute("DELETE FROM alert_queue")
        conn.commit()
    finally:
        conn.close()

    _seed_reviewed_decision("alert-tp-agree", "True_Positive", "correct")   # -> TP
    _seed_reviewed_decision("alert-tp-overrule", "True_Positive", "wrong")  # -> FP
    _seed_reviewed_decision("alert-fp-agree", "False_Positive", "correct")  # -> FP
    _seed_reviewed_decision("alert-rh", "Requires_Human", "correct")        # skipped

    rep = pol.analyse()
    assert rep["reviewed"] == 4
    assert rep["skipped_requires_human"] == 1
    derived = dict(rep["promotions"])
    assert derived["alert-tp-agree"] == "TP"
    assert derived["alert-tp-overrule"] == "FP"
    assert derived["alert-fp-agree"] == "FP"
    assert rep["kappa"] is not None and rep["kappa_n"] == 3

    written = pol.apply(rep["promotions"], force=False)
    assert written == 3
    conn = db._get_connection()
    try:
        labels = dict(conn.execute(
            "SELECT id, ground_truth FROM alert_queue WHERE ground_truth IS NOT NULL"
        ).fetchall())
    finally:
        conn.close()
    assert labels["alert-tp-overrule"] == "FP"  # operator flipped the agent


def test_promote_does_not_overwrite_existing_label_without_force():
    from defensestack import database as db
    import scripts.promote_operator_labels as pol

    conn = db._get_connection()
    try:
        conn.execute("DELETE FROM soc_decisions")
        conn.execute("DELETE FROM alert_queue")
        conn.commit()
    finally:
        conn.close()
    _seed_reviewed_decision("alert-keep", "True_Positive", "correct")
    conn = db._get_connection()
    try:
        conn.execute("UPDATE alert_queue SET ground_truth = 'FP' WHERE id = 'alert-keep'")
        conn.commit()
    finally:
        conn.close()

    rep = pol.analyse()
    assert pol.apply(rep["promotions"], force=False) == 0  # existing label preserved
    assert pol.apply(rep["promotions"], force=True) == 1   # explicit override wins


# ── escalation analysis ──

def test_escalation_analyse_runs_on_empty_db():
    import scripts.analyze_escalation as ae
    importlib.reload(ae)
    r = ae.analyse()
    assert set(r) >= {"total_decisions", "escalations", "autonomy_rate_pct", "automatable_estimate"}


def test_escalation_band_boundaries():
    from scripts.analyze_escalation import _band
    assert _band(90) == "85-100"
    assert _band(70) == "70-84"
    assert _band(10) == "0-39"
    assert _band(None) == "unknown"


# ── JA4 diagnostic ──

def test_ja4_diagnose_pcap_dirs_resolve():
    import scripts.diagnose_ja4 as dj
    dirs = dj._pcap_dirs()
    assert dirs and all(str(d).endswith(("pcap", "data")) for d in dirs)
