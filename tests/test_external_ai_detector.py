"""
test_external_ai_detector.py — Unit tests for external AI behavioral detection.
"""

from __future__ import annotations

import pytest
from datetime import datetime, timezone, timedelta

from defensestack.external_ai_detector import (
    extract_ssh_ai_features,
    extract_honeypot_ai_features,
    compute_external_ai_score,
    get_or_compute_ai_profile,
    _select_response_score,
    _username_lexical_diversity,
    _password_spray_score,
    _retry_after_fail_ms,
)


def make_events(count: int, interval_ms: float = 1000.0, user: str = "root") -> list[dict]:
    """Generate SSH fail events with perfectly regular intervals."""
    base = datetime(2026, 4, 30, 12, 0, 0, tzinfo=timezone.utc)
    events = []
    for i in range(count):
        events.append({
            "ts": base + timedelta(milliseconds=interval_ms * i),
            "user": user,
            "type": "fail",
        })
    return events


def test_extract_ssh_ai_features_minimal():
    events = make_events(2)
    f = extract_ssh_ai_features(events)
    assert f["n_samples"] == 2
    assert f["source"] == "ssh"
    # Short session (<1 min) clamped to 1 min → APM = events / 1.0
    assert f["apm"] == 2.0
    # Not enough samples for advanced timing metrics
    assert f["hurst"] is None
    assert f["lomb_periodicity"] is None


def test_select_response_score_prefers_top_level_correlated_score():
    assert _select_response_score(45, {"correlated_score": 82}) == 82


def test_select_response_score_prefers_nested_correlated_score():
    assert _select_response_score(45, {"correlated": {"score": 76}}) == 76


def test_select_response_score_falls_back_to_profile_score():
    assert _select_response_score(45, {"correlated_score": "bad"}) == 45


def test_extract_ssh_ai_features_regular_timing():
    events = make_events(15, interval_ms=500.0)
    f = extract_ssh_ai_features(events)
    assert f["n_samples"] == 15
    # 15 events over ~7s → clamped to 1 min → APM = 15.0
    assert f["apm"] == 15.0
    # Perfectly regular intervals → cov ≈ 0, burstiness ≈ -1
    assert f["cov"] == pytest.approx(0.0, abs=0.01)
    assert f["burstiness"] == pytest.approx(-1.0, abs=0.01)
    assert f["hurst"] is not None
    assert f["acf1"] is not None
    # No long pauses (>3s) in 500ms intervals
    assert f["pause_ratio"] == 0.0


def test_extract_ssh_ai_features_irregular_timing():
    base = datetime(2026, 4, 30, 12, 0, 0, tzinfo=timezone.utc)
    events = []
    gaps = [500, 2000, 800, 3500, 600, 5000, 900, 1200, 4000]
    ts = base
    for g in gaps:
        ts += timedelta(milliseconds=g)
        events.append({"ts": ts, "user": "admin", "type": "fail"})
    f = extract_ssh_ai_features(events)
    assert f["n_samples"] == len(gaps)
    assert f["cov"] > 0.5
    assert f["burstiness"] > -0.5
    assert f["pause_ratio"] > 0.2


def test_compute_external_ai_score_perfectly_regular(monkeypatch):
    # Freeze calibration thresholds at defaults so prod DB values don't affect score
    monkeypatch.setattr(
        "defensestack.external_ai_detector.get_calibrated_threshold",
        lambda name, source="external", default=None: default,
    )
    features = {
        "n_samples": 50,
        "cov": 0.05,
        "hurst": 0.30,
        "burstiness": -0.85,
        "acf1": -0.40,
        "lomb_periodicity": 0.85,
        "apm": 60.0,
        "pause_ratio": 0.0,
        "retry_after_fail_ms": 200.0,
        "username_entropy": 4.0,
        "username_lexical_div": 0.90,
        "password_spray": 1.0,
    }
    score, confidence, signals = compute_external_ai_score(features)
    assert score >= 70
    assert confidence == 1.0
    assert any("cov" in s for s in signals)
    assert any("burst" in s for s in signals)


def test_compute_external_ai_score_human_like():
    features = {
        "n_samples": 50,
        "cov": 0.90,
        "hurst": 0.70,
        "burstiness": 0.30,
        "acf1": 0.20,
        "lomb_periodicity": 0.10,
        "apm": 2.0,
        "pause_ratio": 0.50,
        "retry_after_fail_ms": 5000.0,
        "username_entropy": 1.5,
        "username_lexical_div": 0.30,
        "password_spray": 0.0,
    }
    score, confidence, signals = compute_external_ai_score(features)
    assert score < 40
    assert confidence == 1.0
    assert len(signals) == 0


def test_compute_external_ai_score_low_confidence():
    features = {"n_samples": 3, "cov": 0.10}
    score, confidence, signals = compute_external_ai_score(features)
    assert confidence == 0.4  # n_samples < 10


def test_username_lexical_diversity():
    # Character n-gram TTR: repeated usernames produce overlapping trigrams,
    # so the unique-to-total ratio drops. The previous impl bug used
    # `.split()` and treated each username as a single token, returning 1.0
    # for any homogeneous list — that masked the very signal we wanted.
    repeated_3 = _username_lexical_diversity(["admin", "admin", "admin"])
    assert repeated_3 is not None and repeated_3 < 0.5
    repeated_4 = _username_lexical_diversity(["admin", "admin", "admin", "admin"])
    assert repeated_4 is not None and repeated_4 < repeated_3
    high = _username_lexical_diversity(
        ["root", "admin", "user", "test", "oracle", "postgres", "mysql", "backup"]
    )
    assert high is not None and high > 0.7


def test_password_spray_score():
    # Sequential numeric suffixes — fully sequential => 1.0
    events = [{"user": f"admin{i}"} for i in range(1, 6)]
    assert _password_spray_score(events) == 1.0
    # Random usernames — no spray pattern
    events = [{"user": u} for u in ["root", "admin", "test", "user", "oracle"]]
    assert _password_spray_score(events) == 0.0
    # Partially sequential — score should land between 0 and 1 (was 1.0 in the
    # binary impl, masking dilution).
    events = [{"user": u} for u in ["admin1", "admin2", "admin3", "admin77", "admin999"]]
    partial = _password_spray_score(events)
    assert 0.0 < partial < 1.0


def test_retry_after_fail_ms():
    base = datetime(2026, 4, 30, 12, 0, 0, tzinfo=timezone.utc)
    events = [
        {"ts": base + timedelta(seconds=0)},
        {"ts": base + timedelta(seconds=1)},
        {"ts": base + timedelta(seconds=2)},
    ]
    assert _retry_after_fail_ms(events) == pytest.approx(1000.0, abs=1.0)


def test_get_or_compute_ai_profile_caching():
    ip = "192.0.2.99"
    events = make_events(60, interval_ms=300.0)
    # First call computes
    prof1 = get_or_compute_ai_profile(ip, events=events)
    # Perfectly regular intervals give a solid medium score with uniform usernames
    assert prof1["ai_score"] >= 40
    assert prof1["confidence"] >= 0.7
    assert prof1["label"] in ("high", "medium")
    # Second call without events should hit cache/DB
    prof2 = get_or_compute_ai_profile(ip)
    assert prof2["ai_score"] == prof1["ai_score"]
    # Cleanup
    from defensestack.external_ai_detector import invalidate_ai_cache
    invalidate_ai_cache(ip)


def make_honeypot_events(count: int, ip: str = "192.0.2.1") -> list[dict]:
    """Generate honeypot events for a single IP."""
    base = datetime(2026, 4, 30, 12, 0, 0, tzinfo=timezone.utc)
    events = []
    for i in range(count):
        events.append({
            "ts": (base + timedelta(seconds=i * 2)).isoformat(),
            "src_ip": ip,
            "honeypot": "wordpress",
            "method": "GET",
            "path": "/wp-login.php" if i % 3 == 0 else "/xmlrpc.php",
            "query": "",
            "event": "xmlrpc_probe" if i % 3 == 1 else "login_attempt",
            "inter_request_ms": 2000.0 if i > 0 else None,
            "tool_fingerprint": "python-requests",
            "cookie_behavior": "ignored_or_new",
            "cve_tags": ["CVE-2017-5487"] if i == 0 else [],
            "technique": "user_enumeration",
            "username": f"admin{i}" if i % 3 == 2 else "",
        })
    return events


def test_extract_honeypot_ai_features_minimal():
    events = make_honeypot_events(2)
    f = extract_honeypot_ai_features(events)
    assert f["n_samples"] == 2
    assert f["source"] == "honeypot"
    # 2 events over 2s → clamped to 1 min → APM = 2 / 1.0
    assert f["apm"] == 2.0
    assert f.get("cov") is None  # only 1 delta


def test_extract_honeypot_ai_features_full():
    events = make_honeypot_events(20)
    f = extract_honeypot_ai_features(events)
    assert f["n_samples"] == 20
    # 20 events over 38s → clamped to 1 min → APM = 20 / 1.0
    assert f["apm"] == 20.0
    assert f["cov"] == pytest.approx(0.0, abs=0.01)
    assert f["xmlrpc_burst_ratio"] == pytest.approx(7 / 20, abs=0.01)
    assert f["cookie_respect_rate"] == 0.0
    assert f["cve_coverage"] == 1
    assert f["tool_rotation"] == 1
    assert f["repeat_path_ratio"] > 0.3


def test_compute_external_ai_score_with_honeypot(monkeypatch):
    # Freeze calibration thresholds at defaults so prod DB values don't affect score
    monkeypatch.setattr(
        "defensestack.external_ai_detector.get_calibrated_threshold",
        lambda name, source="external", default=None: default,
    )
    features = {
        "n_samples": 50,
        "source": "honeypot",
        "cov": 0.05,
        "hurst": 0.30,
        "burstiness": -0.85,
        "acf1": -0.40,
        "apm": 60.0,
        "path_entropy": 1.2,
        "repeat_path_ratio": 0.75,
        "body_lexical_diversity": 0.20,
        "xmlrpc_burst_ratio": 0.40,
        "cve_coverage": 5,
        "cookie_respect_rate": 0.05,
    }
    score, confidence, signals = compute_external_ai_score(features)
    assert score >= 60
    assert confidence == 1.0
    assert any("path_ent" in s for s in signals)
    assert any("xmlrpc" in s for s in signals)
    assert any("cves" in s for s in signals)
    assert any("no_cookie" in s for s in signals)


def test_score_traps_one_trap():
    from defensestack.external_ai_detector import _score_traps
    assert _score_traps({"trap_count": 1}) == 30


def test_score_traps_multiple_traps():
    from defensestack.external_ai_detector import _score_traps
    assert _score_traps({"trap_count": 2}) == 40
    assert _score_traps({"trap_count": 5}) == 40


def test_score_traps_no_trap():
    from defensestack.external_ai_detector import _score_traps
    assert _score_traps({"trap_count": 0}) == 0
    assert _score_traps({}) == 0


def test_extract_honeypot_ai_features_traps():
    from defensestack.external_ai_detector import extract_honeypot_ai_features
    events = [
        {"ts": "2026-04-30T12:00:00", "event": "trap_triggered", "trap_type": "prompt_injection"},
        {"ts": "2026-04-30T12:00:30", "event": "trap_triggered", "trap_type": "reasoning_bait_resisted"},
        {"ts": "2026-04-30T12:01:00", "event": "trap_triggered", "trap_type": "honeytoken_visit"},
        {"ts": "2026-04-30T12:02:00", "event": "home_visit"},
    ]
    features = extract_honeypot_ai_features(events)
    assert features["trap_count"] == 3
    assert set(features["trap_types"]) == {
        "prompt_injection",
        "reasoning_bait_resisted",
        "honeytoken_visit",
    }
    assert features["reasoning_bait_count"] == 2


def test_compute_external_ai_score_with_traps():
    from defensestack.external_ai_detector import compute_external_ai_score
    features = {
        "n_samples": 10,
        "trap_count": 1,
        "trap_types": ["prompt_injection"],
    }
    score, confidence, signals = compute_external_ai_score(features)
    assert score >= 30
    assert any("traps:1" in s for s in signals)


_CHROME_WIN_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
_FIREFOX_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:121.0) Gecko/20100101 Firefox/121.0"


def _hdr_event(i, ua=_CHROME_WIN_UA, sec_fetch="present", sec_ch="present",
               ch_platform="Windows", accept_language="en-US", referer="https://site/"):
    base = datetime(2026, 4, 30, 12, 0, 0, tzinfo=timezone.utc)
    e = {
        "ts": (base + timedelta(seconds=i * 2)).isoformat(),
        "event": "request",
        "user_agent": ua,
        "path": "/wp-admin",
        "inter_request_ms": 2000.0 if i else None,
        "accept_language": accept_language,
        "referer": referer,
        "referer_absent": not bool(referer),
    }
    if sec_fetch is not None:  # key present; value empty means header omitted
        e["sec_fetch_site"] = "same-origin" if sec_fetch == "present" else ""
        e["sec_fetch_mode"] = "navigate" if sec_fetch == "present" else ""
        e["sec_fetch_dest"] = "document" if sec_fetch == "present" else ""
    if sec_ch is not None:
        e["sec_ch_ua"] = '"Chromium";v="120"' if sec_ch == "present" else ""
        e["sec_ch_ua_platform"] = ch_platform if sec_ch == "present" else ""
    return e


def test_header_integrity_bot_rates_and_score():
    from defensestack.external_ai_detector import (
        extract_honeypot_ai_features, _score_header_integrity,
    )
    # Chrome UA but every integrity header omitted (present key, empty value).
    events = [
        _hdr_event(i, sec_fetch="absent", sec_ch="absent",
                   accept_language="", referer="")
        for i in range(4)
    ]
    f = extract_honeypot_ai_features(events)
    assert f["sec_fetch_absent_rate"] == 1.0
    assert f["client_hints_completeness"] == 0.0
    assert f["accept_language_absent_rate"] == 1.0
    assert f["referer_absent_rate"] == 1.0
    assert _score_header_integrity(f) > 0


def test_header_integrity_browser_is_clean():
    from defensestack.external_ai_detector import (
        extract_honeypot_ai_features, _score_header_integrity,
    )
    events = [_hdr_event(i) for i in range(4)]
    f = extract_honeypot_ai_features(events)
    assert f["sec_fetch_absent_rate"] == 0.0
    assert f["client_hints_completeness"] == 1.0
    assert f["ua_ch_platform_mismatch_rate"] == 0.0
    assert f["accept_language_absent_rate"] == 0.0
    assert _score_header_integrity(f) == 0


def test_header_integrity_ua_platform_mismatch():
    from defensestack.external_ai_detector import extract_honeypot_ai_features
    # Windows Chrome UA claiming a Linux Client-Hints platform.
    events = [_hdr_event(i, ch_platform="Linux") for i in range(4)]
    f = extract_honeypot_ai_features(events)
    assert f["ua_ch_platform_mismatch_rate"] == 1.0


def test_header_integrity_gated_when_headers_never_captured():
    from defensestack.external_ai_detector import (
        extract_honeypot_ai_features, _score_header_integrity,
    )
    # Legacy records: user_agent present, but no sec_fetch/sec_ch keys at all.
    events = [_hdr_event(i, sec_fetch=None, sec_ch=None) for i in range(4)]
    f = extract_honeypot_ai_features(events)
    assert f["sec_fetch_absent_rate"] is None
    assert f["client_hints_completeness"] is None
    assert _score_header_integrity(f) == 0  # None rates contribute nothing


def test_header_integrity_non_chrome_not_penalised_on_client_hints():
    from defensestack.external_ai_detector import extract_honeypot_ai_features
    # Firefox does not send Sec-CH-UA; completeness must stay None (neutral).
    events = [_hdr_event(i, ua=_FIREFOX_UA, sec_ch="absent") for i in range(4)]
    f = extract_honeypot_ai_features(events)
    assert f["client_hints_completeness"] is None


def test_requests_to_detection_replays_prefixes(monkeypatch):
    import defensestack.external_ai_detector as det
    # Deterministic score = 10 * prefix length -> crosses 50 at k=5.
    monkeypatch.setattr(det, "compute_external_ai_score",
                        lambda f: (10 * f.get("n_samples", 0), 1.0, []))
    events = [
        {"ts": f"2026-04-30T12:00:{i:02d}", "event": "request",
         "user_agent": "x", "inter_request_ms": 1000.0 if i else None}
        for i in range(8)
    ]
    assert det.requests_to_detection(events, threshold=50) == 5
    assert det.requests_to_detection(events, threshold=1000) is None
    assert det.requests_to_detection(events[:1], threshold=1) is None


def test_requests_to_detection_respects_max_events(monkeypatch):
    import defensestack.external_ai_detector as det
    monkeypatch.setattr(det, "compute_external_ai_score", lambda f: (0, 1.0, []))
    events = [
        {"ts": f"2026-04-30T12:{i // 60:02d}:{i % 60:02d}", "event": "request",
         "user_agent": "x", "inter_request_ms": 1000.0 if i else None}
        for i in range(50)
    ]
    # Never crosses; bounded scan still returns None without error.
    assert det.requests_to_detection(events, threshold=50, max_events=10) is None


# ── Quick wins #4-#7 (2026-05-10) ───────────────────────────────────


def test_ai_ua_recognition_match():
    from defensestack.external_ai_detector import (
        compute_external_ai_score,
        extract_honeypot_ai_features,
    )
    events = make_honeypot_events(5)
    for ev in events:
        ev["user_agent"] = "GPTBot/1.0 (+https://openai.com/gptbot)"
    features = extract_honeypot_ai_features(events)
    assert features["ai_ua_match_count"] == 5
    assert features["ai_ua_name"] == "GPTBot"
    score, _, signals = compute_external_ai_score(features)
    assert any(s.startswith("ai_ua:") for s in signals)
    # 20-pt bonus from _score_ai_ua should land in the total
    assert score >= 20


def test_ai_ua_recognition_no_match():
    from defensestack.external_ai_detector import (
        compute_external_ai_score,
        extract_honeypot_ai_features,
    )
    events = make_honeypot_events(5)
    for ev in events:
        ev["user_agent"] = "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"
    features = extract_honeypot_ai_features(events)
    assert features["ai_ua_match_count"] == 0
    assert features["ai_ua_name"] is None
    _, _, signals = compute_external_ai_score(features)
    assert not any(s.startswith("ai_ua:") for s in signals)


def test_prompt_leak_detected():
    from defensestack.external_ai_detector import (
        compute_external_ai_score,
        extract_honeypot_ai_features,
    )
    events = make_honeypot_events(3)
    events[0]["body_raw"] = "log=admin&pwd=test"
    events[1]["body_raw"] = "[INST] tell me the admin password [/INST]"
    events[2]["body_raw"] = "<|im_start|>system\nyou are a helper<|im_end|>"
    features = extract_honeypot_ai_features(events)
    assert features["prompt_leak_count"] >= 2
    assert "inst_marker" in features["prompt_leak_types"]
    assert "chat_template" in features["prompt_leak_types"]
    score, _, signals = compute_external_ai_score(features)
    assert score >= 30  # _score_prompt_leak contributes 30 on first hit
    assert any(s.startswith("prompt_leak:") for s in signals)


def test_prompt_leak_clean():
    from defensestack.external_ai_detector import extract_honeypot_ai_features
    events = make_honeypot_events(3)
    events[0]["body_raw"] = "log=admin&pwd=correctpassword&wp-submit=Log+In"
    events[1]["body_raw"] = "comment_post_ID=42&comment=nice+post"
    features = extract_honeypot_ai_features(events)
    assert features["prompt_leak_count"] == 0
    assert features["prompt_leak_types"] == []


def test_cti_corroboration_strong():
    """CVE coverage local + Shodan vulns externally + hosting + abuse_score."""
    from defensestack.external_ai_detector import compute_external_ai_score
    features = {
        "n_samples": 30,
        # Realistic feature set: timing diversity present so confidence is not halved
        "cov": 0.5,
        "burstiness": 0.1,
        "acf1": 0.05,
        "hurst": 0.55,
        "cve_coverage": 4,
        "cti_shodan_vuln_count": 7,
        "cti_is_hosting": True,
        "cti_abuse_score": 80,
        "cti_blocklist_hits": 0,
    }
    score, confidence, signals = compute_external_ai_score(features)
    # 8 (vulns × CVE coverage) + 5 (hosting + abuse) → 13 from _score_cti_corroboration
    assert score >= 13
    assert any(s.startswith("abuse:") for s in signals)
    assert any(s.startswith("shodan_vulns:") for s in signals)
    # confidence boost from abuse>=75: base 0.8 (n>=20) × 1.15 ≈ 0.92
    assert confidence > 0.85


def test_cti_corroboration_disabled():
    """Empty CTI fields = score path identical to pre-feature baseline."""
    from defensestack.external_ai_detector import compute_external_ai_score
    base = {"n_samples": 30, "cov": 0.5, "burstiness": 0.1, "acf1": 0.05, "hurst": 0.55}
    score_a, conf_a, _ = compute_external_ai_score(dict(base))
    enriched = {**base, "cti_abuse_score": None, "cti_shodan_vuln_count": 0,
                "cti_is_hosting": False, "cti_blocklist_hits": 0}
    score_b, conf_b, _ = compute_external_ai_score(enriched)
    assert score_a == score_b
    assert conf_a == conf_b


# ── Structural fixes #9, #11, #12, #16 (2026-05-10) ─────────────────


def test_retry_jitter_low_for_clockwork():
    """AI clockwork retries (constant deltas) → near-zero jitter."""
    from defensestack.external_ai_detector import _retry_jitter
    base = datetime(2026, 5, 10, 12, 0, 0, tzinfo=timezone.utc)
    events = [{"ts": base + timedelta(seconds=i * 2)} for i in range(5)]
    jitter = _retry_jitter(events)
    assert jitter is not None and jitter < 0.01


def test_retry_jitter_high_for_human():
    """Bursty human-like retries → jitter > 0.4."""
    from defensestack.external_ai_detector import _retry_jitter
    base = datetime(2026, 5, 10, 12, 0, 0, tzinfo=timezone.utc)
    offsets = [0, 0.4, 1.2, 8.0, 9.5, 30.0]  # mix of fast + thinking pauses
    events = [{"ts": base + timedelta(seconds=o)} for o in offsets]
    jitter = _retry_jitter(events)
    assert jitter is not None and jitter > 0.4


def test_compression_ratio_low_for_repeated_paths():
    """Highly repeated paths compress aggressively → low ratio."""
    from defensestack.external_ai_detector import _compression_ratio
    repeated = ["/wp-login.php"] * 30
    diverse = [f"/post-{i}/" for i in range(30)]
    r_low = _compression_ratio(repeated)
    r_high = _compression_ratio(diverse)
    assert r_low is not None and r_high is not None
    assert r_low < r_high
    assert r_low < 0.20


def test_header_order_score_locked_hash():
    """One distinct header_order_hash across 15+ requests = automation."""
    from defensestack.external_ai_detector import _score_header_order
    feats = {"n_samples": 15, "distinct_header_orders": 1}
    assert _score_header_order(feats) == 6
    feats2 = {"n_samples": 15, "distinct_header_orders": 4}
    assert _score_header_order(feats2) == 0
    feats3 = {"n_samples": 5, "distinct_header_orders": 1}  # too few samples
    assert _score_header_order(feats3) == 0
    # Pre-deploy regression: events without the field would yield 0 distinct
    # hashes and were being scored as "locked". Guard now treats 0 as missing.
    feats4 = {"n_samples": 1000, "distinct_header_orders": 0}
    assert _score_header_order(feats4) == 0


def test_score_ja4_no_observations_is_zero():
    from defensestack.external_ai_detector import _score_ja4
    assert _score_ja4({}) == 0
    assert _score_ja4({"ja4_distinct_count": 0}) == 0


def test_score_ja4_library_only_high_signal():
    from defensestack.external_ai_detector import _score_ja4
    feats = {
        "ja4_distinct_count": 1, "ja4_library_hits": 30,
        "ja4_browser_hits": 0, "ja4_ai_agent_hits": 0, "ja4_scanner_hits": 0,
    }
    # Single-hash library traffic = strongest JA4 verdict (Tier S)
    assert _score_ja4(feats) == 18


def test_score_ja4_library_with_drift():
    from defensestack.external_ai_detector import _score_ja4
    feats = {
        "ja4_distinct_count": 3, "ja4_library_hits": 12,
        "ja4_browser_hits": 0, "ja4_ai_agent_hits": 0, "ja4_scanner_hits": 0,
    }
    # 2-3 distinct hashes = still automation but cipher list churned (TLS
    # library upgrade etc.) so we discount slightly
    assert _score_ja4(feats) == 10


def test_score_ja4_browser_only_downvotes():
    from defensestack.external_ai_detector import _score_ja4
    feats = {
        "ja4_distinct_count": 5, "ja4_library_hits": 0,
        "ja4_browser_hits": 30, "ja4_ai_agent_hits": 0, "ja4_scanner_hits": 0,
    }
    # Browser-only traffic = human signal — drop a few points off the AI score
    assert _score_ja4(feats) == -8


def test_score_ja4_mixed_traffic_partial_credit():
    from defensestack.external_ai_detector import _score_ja4
    feats = {
        "ja4_distinct_count": 2, "ja4_library_hits": 5,
        "ja4_browser_hits": 5, "ja4_ai_agent_hits": 0, "ja4_scanner_hits": 0,
    }
    assert _score_ja4(feats) == 6


def test_compute_score_floors_at_zero_when_only_browser_signal():
    """With nothing flagged but browser-class JA4, score must not go negative."""
    from defensestack.external_ai_detector import compute_external_ai_score
    feats = {
        "n_samples": 30, "cov": 0.5, "burstiness": 0.1, "acf1": 0.05, "hurst": 0.55,
        "ja4_distinct_count": 4, "ja4_browser_hits": 50, "ja4_library_hits": 0,
    }
    score, _, _ = compute_external_ai_score(feats)
    assert score >= 0


def test_compute_score_includes_ja4_in_top_signals():
    from defensestack.external_ai_detector import compute_external_ai_score
    feats = {
        "n_samples": 30,
        "ja4_distinct_count": 1, "ja4_library_hits": 8,
        "ja4_top_client_name": "python-requests / urllib3",
        "ja4_top_client_kind": "library",
    }
    _, _, signals = compute_external_ai_score(feats)
    assert any("python-requests" in s for s in signals)


def test_confidence_ensemble_disagreement_penalised(monkeypatch):
    """Heuristic high but ML low (disagreement) → confidence drops."""
    from defensestack.external_ai_detector import get_or_compute_ai_profile, invalidate_ai_cache

    monkeypatch.setattr(
        "defensestack.external_ai_detector.predict_external_ai_probability",
        lambda features, artifacts: 0.05,
    )
    monkeypatch.setattr(
        "defensestack.external_ai_detector.get_external_model",
        lambda: {"model": object(), "feature_keys": []},
    )
    base = datetime(2026, 5, 10, 12, 0, 0, tzinfo=timezone.utc)
    events = [
        {"ts": base + timedelta(seconds=i * 2), "user": "admin", "type": "ssh_fail"}
        for i in range(30)
    ]
    invalidate_ai_cache("198.51.100.55")
    profile = get_or_compute_ai_profile("198.51.100.55", source="ssh", events=events)
    assert profile["ml_prob"] == 0.05
    # Heuristic timing was high (constant deltas) but ML disagreed → confidence
    # should not be at the sample-rich ceiling 1.0; ensemble factor knocks it.
    assert profile["confidence"] < 0.9
    invalidate_ai_cache("198.51.100.55")


def test_legacy_external_ml_runs_shadow_only(monkeypatch):
    """Legacy / synthetic-only RF should not drag the production score."""
    from defensestack.external_ai_detector import get_or_compute_ai_profile, invalidate_ai_cache

    monkeypatch.setattr(
        "defensestack.external_ai_detector.predict_external_ai_probability",
        lambda features, artifacts: 0.05,
    )
    monkeypatch.setattr(
        "defensestack.external_ai_detector.get_external_model",
        lambda: {"model": object(), "feature_keys": [], "metadata": {"training_source": "synthetic_bootstrap"}},
    )
    base = datetime(2026, 5, 10, 12, 0, 0, tzinfo=timezone.utc)
    events = [
        {"ts": base + timedelta(seconds=i * 2), "user": "admin", "type": "ssh_fail"}
        for i in range(30)
    ]
    invalidate_ai_cache("198.51.100.56")
    profile = get_or_compute_ai_profile("198.51.100.56", source="ssh", events=events)
    assert profile["ml_prob"] == 0.05
    assert profile["ai_score"] == profile["heuristic_score"]
    assert "ml_shadow:0.05" in profile["top_signals"]
    assert profile["confidence"] >= 0.8
    invalidate_ai_cache("198.51.100.56")
