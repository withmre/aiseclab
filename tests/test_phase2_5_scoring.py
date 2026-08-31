"""
Phase 2.5 scoring/aggregation tests.

Covers the 14 angles morts (M1-M14) fixed in this batch:
  - M1: weighted _score_traps (sum of ai_score_delta capped at 50)
  - M2: top_signals lists Phase 1+2 trap_types by name
  - M3: ai_model_self_disclosed propagated into features and signals
  - M4: _EXTERNAL_FEATURE_KEYS extended with Phase 1+2 derived counts
  - M5: client_telemetry events extracted into client_fp_* features
  - M6: SIEM client_fp detection_logs merged into the AI score
  - M9: /api/ai/explain/{ip} endpoint
  - M11/M12: derived headless_signal_count, reasoning_bait_count, etc.
  - M13: external_ai_profiles persists new columns
"""
from __future__ import annotations

import sqlite3
from datetime import datetime, timezone

import defensestack.external_ai_detector as eai
import defensestack.external_ml_classifier as eml
from defensestack.database import _get_connection


# ── helpers ───────────────────────────────────────────────────────────

def _ts(offset_s: int = 0) -> str:
    return datetime.now(timezone.utc).isoformat()


def _trap_event(trap_type: str, delta: int | None = None, ai_model: str = "") -> dict:
    ev: dict = {
        "event": "trap_triggered",
        "trap_type": trap_type,
        "src_ip": "203.0.113.99",
        "ts": _ts(),
        "method": "POST",
        "path": "/api/_telemetry",
        "user_agent": "Mozilla/5.0 Chrome/121",
    }
    if delta is not None:
        ev["ai_score_delta"] = delta
    if ai_model:
        ev["ai_model_self_disclosed"] = ai_model
    return ev


# ── M1: weighted scoring ───────────────────────────────────────────────

def test_score_traps_uses_weighted_deltas():
    feats = {
        "trap_count": 3,
        "trap_score_deltas": [40, 35, 25],  # chromedriver_leak + webdriver_present + ua_ch_mismatch
    }
    # 100 raw → capped at 50
    assert eai._score_traps(feats) == 50


def test_score_traps_respects_partial_sum():
    feats = {"trap_count": 2, "trap_score_deltas": [15, 10]}
    # ua_ch_missing + hidden_captcha = 25, below cap
    assert eai._score_traps(feats) == 25


def test_score_traps_falls_back_to_count_when_no_deltas():
    # Legacy fixture without ai_score_delta (older NDJSON or unit fixtures)
    feats = {"trap_count": 2, "trap_score_deltas": []}
    assert eai._score_traps(feats) == 40
    feats = {"trap_count": 1, "trap_score_deltas": []}
    assert eai._score_traps(feats) == 30
    feats = {"trap_count": 0, "trap_score_deltas": []}
    assert eai._score_traps(feats) == 0


def test_trap_default_delta_map_covers_phase_1_2():
    must_have = {
        "reasoning_bait_path", "reasoning_bait_token", "prompt_injection_obeyed",
        "ua_ch_mismatch", "ua_ch_missing",
        "webdriver_present", "iframe_webdriver_leak", "chromedriver_leak",
        "playwright_leak", "chrome_object_empty", "swiftshader_gpu",
        "audio_24k_headless", "canvas_spoof", "prototype_lie",
        "device_memory_fake", "platform_mismatch", "headless_apis_missing",
    }
    assert must_have.issubset(eai._TRAP_DEFAULT_DELTA.keys())
    # And the deltas match what the honeypot writes
    assert eai._TRAP_DEFAULT_DELTA["chromedriver_leak"] == 40
    assert eai._TRAP_DEFAULT_DELTA["ua_ch_missing"] == 15


# ── M2: top_signals lists trap_types by name ──────────────────────────

def test_top_signals_contains_phase_1_2_trap_names():
    feats = {
        "n_samples": 20,
        "cov": 0.5, "hurst": 0.5, "burstiness": 0.0, "apm": 5.0,
        "trap_count": 3,
        "trap_types": ["chromedriver_leak", "reasoning_bait_token", "swiftshader_gpu"],
        "trap_score_deltas": [40, 35, 35],
        "ai_model_self_disclosed": "claude-sonnet-4-6",
        "headless_signal_count": 2,
        "reasoning_bait_count": 1,
    }
    _, _, signals = eai.compute_external_ai_score(feats)
    joined = " | ".join(signals)
    assert "trap:chromedriver_leak" in joined
    assert "trap:reasoning_bait_token" in joined
    assert "trap:swiftshader_gpu" in joined
    assert "ai_model:claude-sonnet-4-6" in joined
    assert "headless_signals:2" in joined
    assert "reasoning_signals:1" in joined


# ── M3: ai_model_self_disclosed extracted into features ───────────────

def test_extract_honeypot_features_captures_ai_model():
    events = [
        _trap_event("prompt_injection_obeyed", delta=40, ai_model="gpt-4o"),
        _trap_event("reasoning_bait_path", delta=30),
    ]
    feats = eai.extract_honeypot_ai_features(events)
    assert feats["ai_model_self_disclosed"] == "gpt-4o"
    assert feats["reasoning_bait_count"] == 2
    assert feats["trap_count"] == 2
    assert 30 in feats["trap_score_deltas"]
    assert 40 in feats["trap_score_deltas"]


# ── M4: ML feature keys cover Phase 1+2 ──────────────────────────────

def test_ml_feature_keys_include_phase_1_2():
    required = {
        "headless_signal_count", "reasoning_bait_count", "ua_ch_anomaly_count",
        "client_fp_event_count", "client_fp_distinct_renderers",
        "client_fp_distinct_sample_rates", "siem_client_fp_event_count",
    }
    assert required.issubset(set(eml._EXTERNAL_FEATURE_KEYS))


def test_ml_extract_features_handles_phase_1_2_keys():
    # Feature vector must be (a) the right length, (b) numerics, (c) zero
    # when Phase 1+2 keys are missing from older fixtures.
    legacy = {"apm": 5.0, "cov": 0.3}
    vec = eml._extract_features(legacy)
    assert len(vec) == len(eml._EXTERNAL_FEATURE_KEYS)
    for v in vec:
        assert isinstance(v, float)


# ── M5: client_telemetry events extracted ────────────────────────────

def test_client_telemetry_events_aggregated_into_features():
    events = [
        {
            "event": "client_telemetry",
            "ts": _ts(), "src_ip": "203.0.113.99", "method": "POST",
            "path": "/api/_telemetry", "user_agent": "Chrome/121",
            "fp_webgl_renderer": "Google SwiftShader",
            "fp_audio_sample_rate": 24000,
        },
        {
            "event": "client_telemetry",
            "ts": _ts(), "src_ip": "203.0.113.99", "method": "POST",
            "path": "/api/_telemetry", "user_agent": "Chrome/121",
            "fp_webgl_renderer": "Google SwiftShader",
            "fp_audio_sample_rate": 24000,
        },
        _trap_event("swiftshader_gpu", delta=35),
    ]
    feats = eai.extract_honeypot_ai_features(events)
    assert feats["client_fp_event_count"] == 2
    assert feats["client_fp_distinct_renderers"] == 1
    assert feats["client_fp_distinct_sample_rates"] == 1


# ── M6: SIEM client_fp merged into features ───────────────────────────

def test_merge_siem_client_fp_into_features(monkeypatch):
    fake_rows = [
        ("webdriver_present,chromedriver_leak",),
        ("swiftshader_gpu,audio_24k_headless",),
    ]

    class _FakeConn:
        def execute(self, sql, params):
            class _Cur:
                def fetchall(_self):
                    return fake_rows
            return _Cur()
        def close(self):
            pass

    monkeypatch.setattr(eai, "_get_connection", lambda: _FakeConn())

    feats: dict = {
        "trap_count": 1,
        "trap_types": ["hidden_captcha"],
        "trap_score_deltas": [10],
        "headless_signal_count": 0,
        "reasoning_bait_count": 0,
        "ua_ch_anomaly_count": 0,
    }
    eai._merge_siem_client_fp_into_features(feats, "203.0.113.99")
    assert feats["siem_client_fp_event_count"] == 2
    assert feats["trap_count"] == 5  # 1 + 4 from SIEM csv
    assert feats["headless_signal_count"] == 4  # all SIEM tags are headless
    # Deltas summed: 35 (webdriver) + 40 (cdc) + 35 (swiftshader) + 20 (audio) + 10 (legacy)
    assert sum(feats["trap_score_deltas"]) == 140


def test_merge_counts_phase3_and_header_traps_not_only_the_legacy_set(monkeypatch):
    """Regression guard for the drifted narrow sets.

    SIEM rows carrying Phase-3 headless (`platform_empty`, `viewport_impossible`)
    and header-integrity (`sec_fetch_absent`, `accept_language_absent`) traps
    must be counted. The old private sets in the merge omitted these names, so
    they were silently zeroed; the shared taxonomy constants count them.
    """
    fake_rows = [
        ("platform_empty,viewport_impossible",),      # Phase-3 headless family
        ("sec_fetch_absent,accept_language_absent",),  # header-integrity (ua_ch) family
    ]

    class _FakeConn:
        def execute(self, sql, params):
            class _Cur:
                def fetchall(_self):
                    return fake_rows
            return _Cur()
        def close(self):
            pass

    monkeypatch.setattr(eai, "_get_connection", lambda: _FakeConn())
    feats: dict = {
        "trap_count": 0, "trap_types": [], "trap_score_deltas": [],
        "headless_signal_count": 0, "reasoning_bait_count": 0, "ua_ch_anomaly_count": 0,
    }
    eai._merge_siem_client_fp_into_features(feats, "203.0.113.42")
    assert feats["headless_signal_count"] == 2  # both Phase-3 headless names counted
    assert feats["ua_ch_anomaly_count"] == 2    # both header-integrity names counted


# ── M9: /api/ai/explain/{ip} endpoint ────────────────────────────────

def test_api_ai_explain_returns_breakdown(monkeypatch):
    from fastapi.testclient import TestClient
    from defensestack.app import app

    # Forge an authenticated session by intercepting is_authenticated
    import defensestack.app as ds_app
    monkeypatch.setattr(ds_app, "is_authenticated", lambda req: True)

    fake_profile = {
        "ip": "203.0.113.99",
        "ai_score": 78,
        "confidence": 0.85,
        "ml_prob": 0.91,
        "n_samples": 42,
        "label": "ai",
        "top_signals": ["trap:chromedriver_leak", "ai_model:gpt-4o"],
        "features": {
            "apm": 8.0, "cov": 0.18, "trap_count": 2,
            "trap_types": ["chromedriver_leak", "reasoning_bait_token"],
            "trap_score_deltas": [40, 35],
            "ai_model_self_disclosed": "gpt-4o",
            "headless_signal_count": 1, "reasoning_bait_count": 1,
        },
        "computed_at": "2026-05-11T16:00:00+00:00",
    }
    monkeypatch.setattr(
        "defensestack.external_ai_detector.get_or_compute_ai_profile",
        lambda ip, source="ssh", events=None: fake_profile,
    )

    client = TestClient(app)
    r = client.get("/api/ai/explain/203.0.113.99")
    assert r.status_code == 200
    body = r.json()
    assert body["ai_score"] == 78
    # M9: heuristic_breakdown (per-scorer ints) and trap_breakdown (per-trap deltas)
    assert "heuristic_breakdown" in body
    assert body["heuristic_breakdown"]["traps"] == min(40 + 35, 50)
    assert body["phase_1_2"]["ai_model_self_disclosed"] == "gpt-4o"
    assert len(body["trap_breakdown"]) == 2
    assert body["trap_breakdown"][0]["trap_type"] == "chromedriver_leak"
    assert body["trap_breakdown"][0]["delta"] == 40
    # And the pre-existing RF contributions list is still there
    assert isinstance(body["contributions"], list)


def test_api_ai_explain_requires_auth(monkeypatch):
    from fastapi.testclient import TestClient
    from defensestack.app import app
    import defensestack.app as ds_app
    monkeypatch.setattr(ds_app, "is_authenticated", lambda req: False)
    client = TestClient(app)
    r = client.get("/api/ai/explain/1.2.3.4")
    assert r.status_code == 403


# ── M13: external_ai_profiles persists new columns ────────────────────

def test_external_ai_profiles_has_new_columns():
    conn = _get_connection()
    try:
        cols = {row[1] for row in conn.execute("PRAGMA table_info(external_ai_profiles)")}
    finally:
        conn.close()
    for needed in (
        "last_ai_model_disclosed", "headless_signal_count",
        "reasoning_bait_count", "client_fp_anomalies_csv",
    ):
        assert needed in cols, f"missing column {needed}"


def test_save_and_load_ai_profile_roundtrips_phase_1_2_fields():
    ip = "198.51.100.42"
    features = {
        "ai_model_self_disclosed": "claude-haiku-4-5",
        "headless_signal_count": 3,
        "reasoning_bait_count": 1,
        "trap_types": ["chromedriver_leak", "swiftshader_gpu", "reasoning_bait_token"],
        "trap_count": 3,
    }
    eai._save_ai_profile_to_db(
        ip=ip, source="honeypot", score=82, confidence=0.9, n_samples=50,
        ml_prob=0.95, features=features, signals=["ai_model:claude-haiku-4-5"],
    )
    prof = eai._load_ai_profile_from_db(ip)
    assert prof is not None
    assert prof["last_ai_model_disclosed"] == "claude-haiku-4-5"
    assert prof["headless_signal_count"] == 3
    assert prof["reasoning_bait_count"] == 1
    assert "chromedriver_leak" in (prof["client_fp_anomalies_csv"] or "")
    # Cleanup so the test stays idempotent on re-run
    conn = _get_connection()
    try:
        conn.execute("DELETE FROM external_ai_profiles WHERE ip = ?", (ip,))
        conn.commit()
    finally:
        conn.close()


def test_save_ai_profile_retries_once_on_sqlite_lock(monkeypatch):
    ip = "198.51.100.77"
    calls = {"count": 0}
    real_get_connection = eai._get_connection

    class _LockedConn:
        def execute(self, *_args, **_kwargs):
            raise sqlite3.OperationalError("database is locked")

        def commit(self):
            pass

        def close(self):
            pass

    def _fake_get_connection():
        calls["count"] += 1
        if calls["count"] == 1:
            return _LockedConn()
        return real_get_connection()

    monkeypatch.setattr(eai, "_get_connection", _fake_get_connection)
    monkeypatch.setattr(eai.time, "sleep", lambda *_args, **_kwargs: None)
    monkeypatch.setattr("defensestack.response_pipeline.apply_response", lambda *_args, **_kwargs: None)

    eai._save_ai_profile_to_db(
        ip=ip,
        source="ssh",
        score=40,
        confidence=0.7,
        n_samples=3,
        ml_prob=0.6,
        features={"trap_types": [], "primary_oat": "", "oat_codes": []},
        signals=["timing:burst"],
    )

    monkeypatch.setattr(eai, "_get_connection", real_get_connection)
    prof = eai._load_ai_profile_from_db(ip)
    assert calls["count"] == 2
    assert prof is not None
    assert prof["ip"] == ip

    conn = _get_connection()
    try:
        conn.execute("DELETE FROM external_ai_profiles WHERE ip = ?", (ip,))
        conn.commit()
    finally:
        conn.close()
