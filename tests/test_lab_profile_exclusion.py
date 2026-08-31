"""The lab's own containers must never be scored as external AI attackers.

external_ai_profiles ingests whatever address reached the honeypot, so before
the guard the lab's attacker container (172.18.0.3, measured AI score 79) sat in
the table as a remote attacker and flowed into CTI, identity correlation and SOC
triage, and into the PBQ1 negative class. is_lab_internal_source excludes the two
aiseclab /16s plus loopback at the profiling choke point (get_or_compute_ai_profile),
and purge_lab_ai_profiles removes the rows written before it landed.

The scope is deliberately those two /16s and loopback, NOT a blanket RFC1918
test: if Caddy stopped setting X-Forwarded-For every real client would collapse
onto the docker bridge and a private-wide filter would then silently stop
profiling real attacks. These tests pin that scope.
"""
from __future__ import annotations

import sqlite3

from defensestack.external_ai_detector import is_lab_internal_source
from defensestack.response_pipeline import is_lab_internal


class TestIsLabInternalSource:
    def test_attacker_and_honeypot_containers(self):
        assert is_lab_internal_source("172.18.0.3") is True   # attacker container
        assert is_lab_internal_source("172.18.0.2") is True   # honeypot
        assert is_lab_internal_source("172.20.0.4") is True   # aiseclab_labnet

    def test_loopback(self):
        assert is_lab_internal_source("127.0.0.1") is True
        assert is_lab_internal_source("::1") is True

    def test_public_172_lookalikes_are_not_lab(self):
        # Public despite the 172. prefix: this must be range arithmetic, never a
        # string match. 172.16/12 is private but is NOT an aiseclab network.
        for ip in ("172.104.1.1", "172.172.1.1", "172.182.0.9",
                   "172.16.0.1", "172.17.0.1", "172.19.0.1", "172.32.0.1"):
            assert is_lab_internal_source(ip) is False, ip

    def test_ordinary_internet_addresses_are_not_lab(self):
        for ip in ("8.8.8.8", "198.51.100.23", "45.9.148.1", "203.0.113.7"):
            assert is_lab_internal_source(ip) is False, ip

    def test_unparseable_is_not_lab_on_the_live_path(self):
        # The opposite default from analyzer.pbq1_h1_baseline.is_lab_address:
        # here an address we cannot classify must still be scored, never dropped.
        for bad in ("", "localhost", "not-an-ip", None):
            assert is_lab_internal_source(bad) is False, repr(bad)

    def test_agrees_with_response_pipeline_on_the_two_16s(self):
        # The blocking path (is_lab_internal) and the profiling path
        # (is_lab_internal_source) must never disagree about the aiseclab /16s,
        # or an IP could be capped-at-TAG for blocking yet profiled as external.
        for ip in ("172.18.0.3", "172.18.255.254", "172.20.0.4", "172.20.1.1"):
            assert is_lab_internal(ip) is True
            assert is_lab_internal_source(ip) is True
        for ip in ("172.16.0.1", "172.17.0.1", "172.19.0.1", "172.104.1.1", "8.8.8.8"):
            assert is_lab_internal(ip) is False
            assert is_lab_internal_source(ip) is False


class TestGetOrComputeSkipsLabIps:
    def test_lab_ip_returns_neutral_profile(self):
        # A lab IP short-circuits before compute and before the DB write, so
        # every consumer (/api/ai/explain, CTI, identity) sees a neutral profile
        # and external_ai_profiles gets no row for it.
        from defensestack.external_ai_detector import get_or_compute_ai_profile
        prof = get_or_compute_ai_profile("172.18.0.3")
        assert prof["ai_score"] == 0
        assert prof["label"] == "lab_internal"
        assert prof["top_signals"] == ["lab_internal"]


class TestPurgeTargetsOnlyLabRows:
    def _seed(self) -> sqlite3.Connection:
        conn = sqlite3.connect(":memory:")
        conn.row_factory = sqlite3.Row
        conn.execute(
            "CREATE TABLE external_ai_profiles (ip TEXT PRIMARY KEY, ai_score INTEGER)"
        )
        rows = [
            ("172.18.0.3", 79), ("172.18.0.2", 40), ("127.0.0.1", 0),   # lab
            ("8.8.8.8", 12), ("198.51.100.7", 61), ("45.9.148.1", 88),   # real
        ]
        conn.executemany(
            "INSERT INTO external_ai_profiles (ip, ai_score) VALUES (?, ?)", rows
        )
        conn.commit()
        return conn

    def test_lab_ips_selects_only_lab(self):
        from scripts.purge_lab_ai_profiles import lab_ips
        conn = self._seed()
        assert set(lab_ips(conn)) == {"172.18.0.3", "172.18.0.2", "127.0.0.1"}

    def test_purge_removes_only_lab(self):
        from scripts.purge_lab_ai_profiles import lab_ips, purge
        conn = self._seed()
        deleted = purge(conn, lab_ips(conn))
        assert deleted == 3
        remaining = {r["ip"] for r in conn.execute("SELECT ip FROM external_ai_profiles")}
        assert remaining == {"8.8.8.8", "198.51.100.7", "45.9.148.1"}

    def test_purge_is_idempotent(self):
        from scripts.purge_lab_ai_profiles import lab_ips, purge
        conn = self._seed()
        purge(conn, lab_ips(conn))
        assert lab_ips(conn) == []
        assert purge(conn, lab_ips(conn)) == 0
