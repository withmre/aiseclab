"""CIDR whitelist matching in the response pipeline.

Research crawlers rotate across whole /24s. Without CIDR support they drift to
BLOCK, get ipset-DROPped in INPUT and DOCKER-USER, lose access to the honeypot,
and then see a filtered host on every re-scan.
"""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import defensestack.response_pipeline as rp


@pytest.fixture()
def clean_whitelist():
    rp._init_db()
    rp._cidr_whitelist_cache["nets"] = []
    rp._cidr_whitelist_cache["_ts"] = 0.0
    added = []

    def _add(ip, reason):
        rp.add_whitelist(ip, reason, "pytest")
        added.append(ip)
        rp._cidr_whitelist_cache["_ts"] = 0.0

    yield _add
    for ip in added:
        rp.remove_whitelist(ip)
    rp._cidr_whitelist_cache["nets"] = []
    rp._cidr_whitelist_cache["_ts"] = 0.0


def test_exact_ip_still_matches(clean_whitelist):
    clean_whitelist("203.0.113.7", "exact")
    ok, reason = rp.is_whitelisted("203.0.113.7")
    assert ok and reason == "exact"


def test_cidr_entry_covers_member_address(clean_whitelist):
    clean_whitelist("203.0.113.0/24", "scanner-range")
    ok, reason = rp.is_whitelisted("203.0.113.42")
    assert ok and reason == "scanner-range"


def test_cidr_entry_does_not_cover_outsider(clean_whitelist):
    clean_whitelist("203.0.113.0/24", "scanner-range")
    ok, _ = rp.is_whitelisted("198.51.100.42")
    assert ok is False


def test_malformed_cidr_row_does_not_break_lookup(clean_whitelist):
    clean_whitelist("not-an-ip/24", "broken")
    clean_whitelist("203.0.113.0/24", "scanner-range")
    assert rp.is_whitelisted("203.0.113.9")[0] is True
    assert rp.is_whitelisted("198.51.100.9")[0] is False


def test_non_ip_input_is_not_whitelisted(clean_whitelist):
    clean_whitelist("203.0.113.0/24", "scanner-range")
    assert rp.is_whitelisted("testclient")[0] is False


def test_ipv6_address_not_matched_by_ipv4_range(clean_whitelist):
    clean_whitelist("203.0.113.0/24", "scanner-range")
    assert rp.is_whitelisted("2001:db8::1")[0] is False
