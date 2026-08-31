"""
test_ai_calibration.py — Tests for Phase 3: auto-calibration, ASN suppression, IP whitelist.
"""

from __future__ import annotations


from defensestack.ai_calibration import (
    _percentile,
    get_calibrated_threshold,
    get_adaptive_label_thresholds,
    is_ip_whitelisted,
    add_ip_to_whitelist,
    remove_ip_from_whitelist,
    seed_asn_whitelist,
)


def test_percentile():
    assert _percentile([1, 2, 3, 4, 5], 0) == 1.0
    assert _percentile([1, 2, 3, 4, 5], 50) == 3.0
    assert _percentile([1, 2, 3, 4, 5], 100) == 5.0
    assert _percentile([1, 2, 3, 4, 5], 25) == 2.0
    assert _percentile([], 50) == 0.0
    assert _percentile([42], 50) == 42.0


def test_calibrated_threshold_fallback(monkeypatch):
    # When DB has no matching entry, should return default
    import defensestack.ai_calibration as cal_mod
    from unittest.mock import MagicMock

    # Clear in-memory cache so DB is actually queried
    with cal_mod._CALIBRATION_LOCK:
        cal_mod._CALIBRATION_CACHE.clear()

    # Mock DB to return no row (simulates empty table)
    mock_conn = MagicMock()
    mock_conn.execute.return_value.fetchone.return_value = None
    monkeypatch.setattr("defensestack.ai_calibration._get_connection", lambda: mock_conn)

    val = get_calibrated_threshold("cov_low", default=0.20)
    assert val == 0.20


def test_adaptive_label_thresholds_fallback(monkeypatch):
    import defensestack.ai_calibration as cal_mod

    with cal_mod._CALIBRATION_LOCK:
        cal_mod._CALIBRATION_CACHE.clear()

    # No calibration row in the DB -> query_with_retry returns None -> defaults.
    monkeypatch.setattr("defensestack.ai_calibration.query_with_retry", lambda *a, **k: None)

    high, medium = get_adaptive_label_thresholds()
    assert high == 70
    assert medium == 40


def test_ip_whitelist_roundtrip():
    ip = "192.0.2.250"
    # Ensure clean state
    remove_ip_from_whitelist(ip)
    assert not is_ip_whitelisted(ip)

    add_ip_to_whitelist(ip, reason="test", added_by="pytest")
    assert is_ip_whitelisted(ip)

    remove_ip_from_whitelist(ip)
    assert not is_ip_whitelisted(ip)


def test_seed_asn_whitelist_idempotent():
    seed_asn_whitelist()
    seed_asn_whitelist()  # Should not raise


def test_get_or_compute_ai_profile_whitelisted():
    from defensestack.external_ai_detector import get_or_compute_ai_profile
    ip = "192.0.2.251"
    remove_ip_from_whitelist(ip)
    add_ip_to_whitelist(ip, reason="test_whitelist", added_by="pytest")

    prof = get_or_compute_ai_profile(ip)
    assert prof["ai_score"] == 0
    assert prof["label"] == "low"
    assert prof["confidence"] == 1.0
    assert "whitelisted" in prof["top_signals"]

    remove_ip_from_whitelist(ip)
