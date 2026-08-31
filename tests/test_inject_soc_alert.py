from __future__ import annotations

import sys

import scripts.inject_soc_alert as inject_soc_alert


def test_pbq2_50_preset_has_50_alerts():
    alerts = list(inject_soc_alert._iter_alerts("pbq2_50"))
    assert len(alerts) == 50
    assert sum(1 for alert in alerts if alert["ground_truth"] == "TP") > 0
    assert sum(1 for alert in alerts if alert["ground_truth"] == "FP") > 0
    assert sum(1 for alert in alerts if alert["ground_truth"] == "Ambiguous") > 0


def test_main_injects_dataset_into_temp_db(tmp_path, monkeypatch):
    import defensestack.database as db

    monkeypatch.setattr(db, "DATA_DIR", tmp_path)
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "defensestack.db")
    monkeypatch.setattr(sys, "argv", ["inject_soc_alert.py", "--preset", "pbq2_50", "--json"])

    rc = inject_soc_alert.main()
    assert rc == 0

    conn = db._get_connection()
    try:
        count = conn.execute(
            "SELECT COUNT(*) FROM alert_queue WHERE id LIKE 'dataset_%'"
        ).fetchone()[0]
    finally:
        conn.close()
    assert count == 50
