"""Tests for defensestack/cti_engine.py."""

from __future__ import annotations

import urllib.error

import pytest

from defensestack.cti_engine import (
    _check_public_blocklists,
    _ensure_enrichment_table,
    _fetch_abuseipdb,
    _PROVIDER_CIRCUITS,
    note_provider_http_failure,
    provider_circuit_trip,
    enrich_ip,
    export_csv_enriched,
    export_misp_event,
    export_stix_ip_profile,
    get_attacker_profile,
    get_cti_quota_status,
    get_ip_timeline,
    mitre_for_technique,
    provider_circuit_note_failure,
    provider_request_json,
    provider_circuit_note_success,
    provider_circuit_open,
)


def test_mitre_for_technique_known():
    m = mitre_for_technique("sqli")
    assert m["technique_id"] == "T1190"
    assert m["tactic"] == "Initial Access"


def test_mitre_for_technique_unknown():
    m = mitre_for_technique("totally_unknown")
    assert m["technique_id"] == "T0000"


def test_ensure_enrichment_table_idempotent():
    _ensure_enrichment_table()
    # Should not raise on second call
    _ensure_enrichment_table()


def test_enrich_ip_invalid():
    result = enrich_ip("not-an-ip", force=True)
    assert "error" in result


def test_enrich_ip_loopback():
    result = enrich_ip("127.0.0.1", force=True)
    assert result["ip"] == "127.0.0.1"
    # ip-api.com may return empty for localhost; structure must be present
    assert "enriched_at" in result


def test_check_public_blocklists_localhost():
    hits = _check_public_blocklists("127.0.0.1")
    assert isinstance(hits, int)
    assert hits >= 0


def test_get_ip_timeline_unknown_ip():
    timeline = get_ip_timeline("255.255.255.255", hours=1)
    assert timeline == []


def test_get_attacker_profile_loopback():
    prof = get_attacker_profile("127.0.0.1")
    assert prof["ip"] == "127.0.0.1"
    assert "enrichment" in prof
    assert "timeline" in prof
    assert "threat_level" in prof


def test_export_stix_ip_profile_structure():
    bundle = export_stix_ip_profile("127.0.0.1")
    assert bundle["type"] == "bundle"
    assert bundle["spec_version"] == "2.1"
    assert "objects" in bundle
    types = {obj["type"] for obj in bundle["objects"]}
    assert "indicator" in types


def test_export_misp_event_structure():
    event = export_misp_event("127.0.0.1")
    assert "Event" in event
    assert "Attribute" in event["Event"]
    values = {a["value"] for a in event["Event"]["Attribute"]}
    assert "127.0.0.1" in values


def test_export_csv_enriched(monkeypatch):
    # Prevent real HTTP enrichment calls against production IPs in the DB
    monkeypatch.setattr("defensestack.cti_engine.build_correlation_index", lambda **kw: {})
    csv_data = export_csv_enriched(hours=1)
    lines = csv_data.strip().splitlines()
    assert len(lines) >= 1
    assert "ip" in lines[0]
    assert "threat_level" in lines[0]


def test_provider_circuit_opens_and_resets(monkeypatch):
    import defensestack.cti_engine as cti

    monkeypatch.setattr(cti, "_PROVIDER_CIRCUIT_THRESHOLD", 2)
    monkeypatch.setattr(cti, "_PROVIDER_CIRCUIT_OPEN_SECONDS", 60)
    _PROVIDER_CIRCUITS["abuseipdb"] = {"failures": 0, "opened_until": 0.0, "last_error": ""}

    provider_circuit_note_failure("abuseipdb", "reset")
    assert provider_circuit_open("abuseipdb") is False
    provider_circuit_note_failure("abuseipdb", "reset")
    assert provider_circuit_open("abuseipdb") is True
    provider_circuit_note_success("abuseipdb")
    assert provider_circuit_open("abuseipdb") is False


def test_provider_circuit_trip_opens_immediately(monkeypatch):
    import defensestack.cti_engine as cti

    monkeypatch.setattr(cti, "_PROVIDER_CIRCUIT_THRESHOLD", 5)
    _PROVIDER_CIRCUITS["abuseipdb"] = {"failures": 0, "opened_until": 0.0, "last_error": ""}

    provider_circuit_trip("abuseipdb", "forced", open_seconds=120)

    assert provider_circuit_open("abuseipdb") is True
    assert _PROVIDER_CIRCUITS["abuseipdb"]["failures"] >= 5
    assert _PROVIDER_CIRCUITS["abuseipdb"]["last_error"] == "forced"
    # circuit_open_since must be set when the circuit is forced open
    assert _PROVIDER_CIRCUITS["abuseipdb"]["circuit_open_since"] > 0.0


def test_circuit_open_since_cleared_on_success():
    import time
    _PROVIDER_CIRCUITS["abuseipdb"] = {
        "failures": 5, "opened_until": time.time() + 60,
        "last_error": "err", "circuit_open_since": time.time() - 30,
    }
    provider_circuit_note_success("abuseipdb")
    assert _PROVIDER_CIRCUITS["abuseipdb"]["circuit_open_since"] == 0.0
    assert provider_circuit_open("abuseipdb") is False


def test_get_cti_quota_status_includes_circuit_fields():
    _PROVIDER_CIRCUITS["abuseipdb"] = {
        "failures": 0, "opened_until": 0.0, "last_error": "", "circuit_open_since": 0.0,
    }
    _PROVIDER_CIRCUITS["shodan"] = {
        "failures": 0, "opened_until": 0.0, "last_error": "", "circuit_open_since": 0.0,
    }
    status = get_cti_quota_status()
    for provider in ("abuseipdb", "shodan"):
        assert "circuit_open" in status[provider]
        assert "circuit_open_hours" in status[provider]
        assert status[provider]["circuit_open"] is False
        assert status[provider]["circuit_open_hours"] is None


def test_get_cti_quota_status_reports_open_hours():
    import time
    _PROVIDER_CIRCUITS["abuseipdb"] = {
        "failures": 5,
        "opened_until": time.time() + 7200,
        "last_error": "http 401",
        "circuit_open_since": time.time() - 5400,  # opened 1.5h ago
    }
    status = get_cti_quota_status()
    assert status["abuseipdb"]["circuit_open"] is True
    assert status["abuseipdb"]["circuit_open_hours"] is not None
    assert status["abuseipdb"]["circuit_open_hours"] >= 1.0
    assert status["abuseipdb"]["last_error"] is not None


def test_cti_cold_start_returns_immediately_and_starts_one_worker(monkeypatch):
    import defensestack.cti_engine as cti

    class FakeThread:
        started = 0

        def __init__(self, **kwargs):
            self.kwargs = kwargs

        def start(self):
            FakeThread.started += 1

    monkeypatch.setattr(cti, "_CTI_CACHE", {})
    monkeypatch.setattr(cti, "_CTI_COMPUTING", False)
    monkeypatch.setattr(cti, "_load_cti_cache_from_db", lambda: None)
    monkeypatch.setattr(cti.threading, "Thread", FakeThread)

    data = cti.get_cti_summary(hours=24)

    assert data["computing"] is True
    assert FakeThread.started == 1


def test_note_provider_http_failure_opens_circuit_on_429():
    _PROVIDER_CIRCUITS["abuseipdb"] = {"failures": 0, "opened_until": 0.0, "last_error": ""}
    err = urllib.error.HTTPError(
        "https://example.invalid",
        429,
        "Too Many Requests",
        {"Retry-After": "120"},
        None,
    )

    note_provider_http_failure("abuseipdb", err)

    assert provider_circuit_open("abuseipdb") is True
    assert "http 429" in _PROVIDER_CIRCUITS["abuseipdb"]["last_error"]


def test_provider_request_json_retries_transient_error(monkeypatch):
    """A transient timeout is retried once and the call then succeeds.

    Deterministic despite the old "flaky under CI load" marker: the transport is
    a stub that raises on the first call and returns on the second, and the retry
    sleep is stubbed to a no-op, so no wall-clock enters the assertion.
    """
    import defensestack.cti_engine as cti

    class _Response:
        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            return False

        def read(self):
            return b'{"ok": true}'

    calls = {"count": 0}

    def fake_urlopen(req, timeout=0):
        calls["count"] += 1
        if calls["count"] == 1:
            raise TimeoutError("The read operation timed out")
        return _Response()

    monkeypatch.setattr(cti, "_PROVIDER_HTTP_MAX_ATTEMPTS", 2)
    monkeypatch.setattr(cti, "_PROVIDER_HTTP_BACKOFF_SECONDS", 0.01)
    monkeypatch.setattr(cti.time, "sleep", lambda *_a, **_k: None)
    monkeypatch.setattr(cti.urllib.request, "urlopen", fake_urlopen)

    result = provider_request_json("abuseipdb", "https://example.invalid", timeout=1)

    assert result == {"ok": True}
    assert calls["count"] == 2


def test_fetch_abuseipdb_opens_circuit_on_unauthorized(monkeypatch):
    import defensestack.cti_engine as cti

    monkeypatch.setenv("ABUSEIPDB_KEY", "test-key")
    _PROVIDER_CIRCUITS["abuseipdb"] = {"failures": 0, "opened_until": 0.0, "last_error": ""}

    def fake_provider_request_json(*args, **kwargs):
        raise urllib.error.HTTPError(
            "https://api.abuseipdb.com/api/v2/check",
            401,
            "Unauthorized",
            {},
            None,
        )

    monkeypatch.setattr(cti, "provider_request_json", fake_provider_request_json)

    assert _fetch_abuseipdb("8.8.8.8") is None
    assert provider_circuit_open("abuseipdb") is True


def test_port_monitor_ip_filter_matches_full_scan(tmp_path, monkeypatch):
    """The grep-before-parse ip_filter must return exactly the full-scan subset.

    Guards the /cti/attacker/{ip} speed fix: the substring pre-check may never
    drop a real record, and the exact-match check must reject IPs that only
    appear as a substring (1.2.3.45, 11.2.3.4) or inside another field.
    """
    import json
    from datetime import datetime, timezone
    from defensestack import cti_engine as cti

    now = datetime.now(timezone.utc).isoformat()
    rows = [
        {"ts": now, "src_ip": "1.2.3.4", "dst_port": 22, "service": "ssh"},
        {"ts": now, "src_ip": "1.2.3.45", "dst_port": 80, "service": "http"},
        {"ts": now, "src_ip": "11.2.3.4", "dst_port": 443, "service": "https"},
        {"ts": now, "src_ip": "9.9.9.9", "dst_port": 22, "service": "1.2.3.4"},
        {"ts": now, "src_ip": "1.2.3.4", "dst_port": 8080, "service": "http-alt"},
    ]
    p = tmp_path / "port_monitor.ndjson"
    p.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
    monkeypatch.setenv("PORT_MONITOR_LOG", str(p))

    full = cti._load_port_monitor_events(hours=24)
    filtered = cti._load_port_monitor_events(hours=24, ip_filter="1.2.3.4")
    expected = [e for e in full if e["ip"] == "1.2.3.4"]

    assert {e["ip"] for e in filtered} == {"1.2.3.4"}
    assert len(filtered) == 2
    assert [e["details"] for e in filtered] == [e["details"] for e in expected]
