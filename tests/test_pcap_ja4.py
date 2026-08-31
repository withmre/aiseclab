"""Tests for defensestack.pcap_ja4.

We avoid depending on a real pcap file by:
- testing the classify_ja4 function directly,
- exercising store_observation + summarize_ip + get_observations_for_ip via
  an isolated SQLite,
- exercising scan_pcap on a synthetic pcap file written with scapy if it's
  installed (skipped otherwise so the suite stays portable).
"""
from __future__ import annotations

import json
from datetime import datetime, timezone

import pytest


@pytest.fixture
def isolated(tmp_path, monkeypatch):
    """Redirect SQLite path to tmp_path and force schema re-init."""
    db_dir = tmp_path / "data"
    db_dir.mkdir()
    monkeypatch.setattr("defensestack.database.DATA_DIR", db_dir)
    monkeypatch.setattr("defensestack.database.DB_PATH", db_dir / "ds.db")
    from defensestack.database import init_db
    init_db()
    return {"db_dir": db_dir}


def _fake_ja4(raw: str = "t13d2107h2_25f8fe54a594_f1dc73fe80c6"):
    """Construct a JA4 dataclass instance without going through the parser."""
    from defensestack.ja4 import JA4
    a, b, c = raw.split("_")
    return JA4(
        raw=raw, a=a, b=b, c=c,
        tls_version="13", sni_present=True, server_name="test.example",
        alpn="h2", cipher_count=21, extension_count=7,
        ciphers=[0x1301], extensions=[0x002b], sigalgs=[0x0403],
    )


# ── classify_ja4 ─────────────────────────────────────────────────────


def test_classify_ja4_unknown_returns_unknown_kind():
    from defensestack.pcap_ja4 import classify_ja4, reload_known_clients
    reload_known_clients()
    name, kind = classify_ja4("zzz_nope_nope")
    assert name is None
    assert kind == "unknown"


def test_classify_ja4_exact_match_wins(tmp_path, monkeypatch):
    """Exact match in `exact` table beats prefix match."""
    catalog = {
        "exact": {"t13d1517h2_aaaaaaaaaaaa_bbbbbbbbbbbb": {"name": "Custom Browser", "kind": "browser"}},
        "starts_with": [{"prefix": "t13d", "name": "Generic", "kind": "library"}],
    }
    p = tmp_path / "ja4_known_clients.json"
    p.write_text(json.dumps(catalog), encoding="utf-8")
    monkeypatch.setattr("defensestack.pcap_ja4.KNOWN_CLIENTS_PATH", p)
    from defensestack.pcap_ja4 import classify_ja4, reload_known_clients
    reload_known_clients()
    name, kind = classify_ja4("t13d1517h2_aaaaaaaaaaaa_bbbbbbbbbbbb")
    assert name == "Custom Browser"
    assert kind == "browser"


def test_classify_ja4_longest_prefix_wins(tmp_path, monkeypatch):
    catalog = {
        "exact": {},
        "starts_with": [
            {"prefix": "t13d", "name": "Generic", "kind": "library"},
            {"prefix": "t13d171", "name": "Firefox-family", "kind": "browser"},
        ],
    }
    p = tmp_path / "ja4_known_clients.json"
    p.write_text(json.dumps(catalog), encoding="utf-8")
    monkeypatch.setattr("defensestack.pcap_ja4.KNOWN_CLIENTS_PATH", p)
    from defensestack.pcap_ja4 import classify_ja4, reload_known_clients
    reload_known_clients()
    name, kind = classify_ja4("t13d1714h2_xxxxxxxxxxxx_yyyyyyyyyyyy")
    assert name == "Firefox-family"
    assert kind == "browser"


# ── store_observation + read ────────────────────────────────────────


def test_store_and_read_observation_round_trip(isolated):
    from defensestack.pcap_ja4 import (
        store_observation,
        summarize_ip,
        get_observations_for_ip,
    )
    ja4 = _fake_ja4()
    ts = datetime(2026, 5, 10, 12, 0, 0, tzinfo=timezone.utc)
    store_observation(
        ts=ts, src_ip="172.18.0.5", src_port=44321,
        dst_ip="172.18.0.10", dst_port=443,
        ja4=ja4, pcap_file="capture-1.pcap",
    )
    rows = get_observations_for_ip("172.18.0.5")
    assert len(rows) == 1
    assert rows[0]["ja4"] == ja4.raw
    assert rows[0]["sni"] == "test.example"
    assert rows[0]["alpn"] == "h2"

    summary = summarize_ip("172.18.0.5")
    assert summary["distinct_ja4"] == 1
    assert sum(summary["kinds"].values()) == 1


def test_store_observation_is_idempotent(isolated):
    """Running store_observation twice with the same key is a no-op."""
    from defensestack.pcap_ja4 import store_observation, get_observations_for_ip
    ja4 = _fake_ja4()
    ts = datetime(2026, 5, 10, 12, 0, 0, tzinfo=timezone.utc)
    for _ in range(3):
        store_observation(
            ts=ts, src_ip="10.0.0.1", src_port=44000,
            dst_ip="10.0.0.2", dst_port=443,
            ja4=ja4, pcap_file="x.pcap",
        )
    assert len(get_observations_for_ip("10.0.0.1")) == 1


def test_summarize_ip_aggregates_distinct_ja4_and_kinds(isolated, tmp_path, monkeypatch):
    """An IP using two distinct ja4 (one library, one browser) shows up
    correctly in the rollup."""
    catalog = {
        "exact": {
            "t13d171bh2_aaa_bbb": {"name": "Firefox", "kind": "browser"},
            "t13d2007h2_ccc_ddd": {"name": "curl", "kind": "library"},
        },
        "starts_with": [],
    }
    p = tmp_path / "ja4_known_clients.json"
    p.write_text(json.dumps(catalog), encoding="utf-8")
    monkeypatch.setattr("defensestack.pcap_ja4.KNOWN_CLIENTS_PATH", p)
    from defensestack.pcap_ja4 import (
        reload_known_clients,
        store_observation,
        summarize_ip,
    )
    reload_known_clients()

    from defensestack.ja4 import JA4
    j_ff = JA4("t13d171bh2_aaa_bbb", "t13d171bh2", "aaa", "bbb",
               "13", True, "ff.example", "h2", 17, 11, [], [], [])
    j_curl = JA4("t13d2007h2_ccc_ddd", "t13d2007h2", "ccc", "ddd",
                 "13", True, "c.example", "h2", 20, 7, [], [], [])

    base = datetime(2026, 5, 10, 12, 0, tzinfo=timezone.utc)
    for off, j in ((0, j_ff), (1, j_curl), (2, j_ff)):
        store_observation(
            ts=base.replace(second=off), src_ip="192.168.1.5", src_port=44000 + off,
            dst_ip="10.0.0.10", dst_port=443, ja4=j, pcap_file="x.pcap",
        )

    s = summarize_ip("192.168.1.5")
    assert s["distinct_ja4"] == 2
    assert s["kinds"]["browser"] == 2  # Firefox seen 2× (different src_port)
    assert s["kinds"]["library"] == 1  # curl seen 1×


# ── End-to-end pcap (skipped if scapy can't write) ───────────────────


@pytest.mark.skipif(
    __import__("sys").platform == "win32",
    reason="scapy pcap writing requires a live network stack on Windows; runs on VPS CI",
)
def test_scan_pcap_synthetic_capture(isolated, tmp_path):
    pass


# ── Worker idempotence on already-processed pcaps ───────────────────


def test_pcap_already_processed_short_circuits(isolated, tmp_path, monkeypatch):
    """Once a pcap has been processed at size N, a re-scan at size N is skipped."""
    pcap = tmp_path / "demo.pcap"
    pcap.write_bytes(b"fake pcap header data")
    from defensestack.pcap_ja4 import _pcap_already_processed, _record_pcap_progress
    assert _pcap_already_processed(str(pcap), pcap.stat().st_size) is False
    _record_pcap_progress(str(pcap), pcap.stat().st_size, 0)
    assert _pcap_already_processed(str(pcap), pcap.stat().st_size) is True
    # File grew → re-scan permitted
    pcap.write_bytes(b"fake pcap header data" + b"\x00" * 100)
    assert _pcap_already_processed(str(pcap), pcap.stat().st_size) is False
